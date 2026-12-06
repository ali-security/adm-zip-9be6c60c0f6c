"use strict";

const { expect } = require("chai");
const Zip = require("../adm-zip");
const Utils = require("../util/utils");
const pth = require("path");
const os = require("os");
const fs = require("fs");
const rimraf = require("rimraf");

// Regression tests for CVE-2026-76845 (symlink attack):
// sanitize() only checks that the textual entry path stays under the extraction
// root. When a symlink already exists inside the root (left behind by an earlier
// extraction, or planted by another user in a shared directory), writing an entry
// such as "link/evil.txt" follows the link on disk and creates or overwrites files
// outside the root. Extraction must refuse to write through such a symlink.

// Directory links use "junction" so they can be created on Windows without extra
// privileges; the type argument is ignored on other platforms.
function linkDir(target, linkPath) {
    fs.symlinkSync(target, linkPath, "junction");
}

// File symlinks need a privilege on Windows; report whether one could be made so
// the caller can skip instead of failing on a restricted account.
function tryLinkFile(target, linkPath) {
    try {
        fs.symlinkSync(target, linkPath, "file");
        return true;
    } catch (e) {
        if (e.code === "EPERM" || e.code === "EACCES" || e.code === "ENOSYS") return false;
        throw e;
    }
}

function makeZip(entries) {
    const zip = new Zip();
    entries.forEach((e) => zip.addFile(e.name, e.content === undefined ? null : Buffer.from(e.content)));
    return new Zip(zip.toBuffer());
}

describe("symlink extraction (CVE-2026-76845)", () => {
    let base;
    let target;
    let outside;

    beforeEach(() => {
        base = fs.mkdtempSync(pth.join(os.tmpdir(), "adm-zip-symlink-"));
        target = pth.join(base, "target");
        outside = pth.join(base, "outside");
        fs.mkdirSync(target);
        fs.mkdirSync(outside);
    });

    afterEach(() => {
        rimraf.sync(base, { disableGlob: true });
    });

    describe("extractAllTo", () => {
        it("refuses to write a file through a symlinked directory inside the target", () => {
            linkDir(outside, pth.join(target, "link"));
            const zip = makeZip([{ name: "link/evil.txt", content: "pwned" }]);

            expect(() => zip.extractAllTo(target, true)).to.throw(/file in the way/);
            expect(fs.existsSync(pth.join(outside, "evil.txt"))).to.be.false;
            expect(fs.readdirSync(outside)).to.deep.equal([]);
        });

        it("refuses to write a file through a nested symlinked directory", () => {
            fs.mkdirSync(pth.join(target, "a"));
            linkDir(outside, pth.join(target, "a", "link"));
            const zip = makeZip([{ name: "a/link/b/evil.txt", content: "pwned" }]);

            expect(() => zip.extractAllTo(target, true)).to.throw(/file in the way/);
            expect(fs.readdirSync(outside)).to.deep.equal([]);
        });

        it("refuses to create a directory through a symlinked directory inside the target", () => {
            linkDir(outside, pth.join(target, "link"));
            const zip = makeZip([{ name: "link/sub/" }]);

            expect(() => zip.extractAllTo(target, true)).to.throw(/file in the way/);
            expect(fs.existsSync(pth.join(outside, "sub"))).to.be.false;
        });

        it("refuses to overwrite a file through a symlink at the entry path", function () {
            const secret = pth.join(outside, "secret.txt");
            fs.writeFileSync(secret, "original");
            if (!tryLinkFile(secret, pth.join(target, "victim.txt"))) this.skip();
            const zip = makeZip([{ name: "victim.txt", content: "pwned" }]);

            expect(() => zip.extractAllTo(target, true)).to.throw(/file in the way/);
            expect(fs.readFileSync(secret, "utf8")).to.equal("original");
        });

        it("still extracts into a target that is itself reached through a symlink", () => {
            const realRoot = pth.join(base, "real");
            const linkRoot = pth.join(base, "rootlink");
            fs.mkdirSync(realRoot);
            linkDir(realRoot, linkRoot);
            const zip = makeZip([{ name: "a/" }, { name: "a/b.txt", content: "hello" }, { name: "c.txt", content: "world" }]);

            zip.extractAllTo(linkRoot, true);
            expect(fs.readFileSync(pth.join(realRoot, "a", "b.txt"), "utf8")).to.equal("hello");
            expect(fs.readFileSync(pth.join(realRoot, "c.txt"), "utf8")).to.equal("world");
        });

        it("still extracts nested entries and overwrites regular files", () => {
            fs.mkdirSync(pth.join(target, "a"));
            fs.writeFileSync(pth.join(target, "a", "b.txt"), "old");
            const zip = makeZip([{ name: "a/b.txt", content: "new" }, { name: "x/y/z.txt", content: "deep" }]);

            zip.extractAllTo(target, true);
            expect(fs.readFileSync(pth.join(target, "a", "b.txt"), "utf8")).to.equal("new");
            expect(fs.readFileSync(pth.join(target, "x", "y", "z.txt"), "utf8")).to.equal("deep");
        });
    });

    describe("extractEntryTo", () => {
        it("refuses to write a file entry through a symlinked directory inside the target", () => {
            linkDir(outside, pth.join(target, "link"));
            const zip = makeZip([{ name: "link/evil.txt", content: "pwned" }]);

            expect(() => zip.extractEntryTo("link/evil.txt", target, true, true)).to.throw(/file in the way/);
            expect(fs.readdirSync(outside)).to.deep.equal([]);
        });

        it("refuses to write directory children through a symlinked directory inside the target", () => {
            linkDir(outside, pth.join(target, "dir"));
            const zip = makeZip([{ name: "dir/" }, { name: "dir/evil.txt", content: "pwned" }]);

            expect(() => zip.extractEntryTo("dir/", target, true, true)).to.throw(/file in the way/);
            expect(fs.readdirSync(outside)).to.deep.equal([]);
        });

        it("refuses to overwrite a file through a symlink at the entry path", function () {
            const secret = pth.join(outside, "secret.txt");
            fs.writeFileSync(secret, "original");
            if (!tryLinkFile(secret, pth.join(target, "victim.txt"))) this.skip();
            const zip = makeZip([{ name: "victim.txt", content: "pwned" }]);

            expect(() => zip.extractEntryTo("victim.txt", target, true, true)).to.throw(/file in the way/);
            expect(fs.readFileSync(secret, "utf8")).to.equal("original");
        });

        it("still extracts a regular entry", () => {
            const zip = makeZip([{ name: "a/b.txt", content: "hello" }]);

            expect(zip.extractEntryTo("a/b.txt", target, true, true)).to.be.true;
            expect(fs.readFileSync(pth.join(target, "a", "b.txt"), "utf8")).to.equal("hello");
        });
    });

    describe("extractAllToAsync", () => {
        it("refuses to write a file through a symlinked directory inside the target", async () => {
            linkDir(outside, pth.join(target, "link"));
            const zip = makeZip([{ name: "link/evil.txt", content: "pwned" }]);

            let error;
            try {
                await zip.extractAllToAsync(target, true);
            } catch (e) {
                error = e;
            }
            expect(error).to.be.an("error");
            expect(error.message).to.match(/file in the way/);
            expect(fs.readdirSync(outside)).to.deep.equal([]);
        });

        it("refuses to create a directory through a symlinked directory inside the target", async () => {
            linkDir(outside, pth.join(target, "link"));
            const zip = makeZip([{ name: "link/sub/" }]);

            let error;
            try {
                await zip.extractAllToAsync(target, true);
            } catch (e) {
                error = e;
            }
            expect(error).to.be.an("error");
            expect(fs.existsSync(pth.join(outside, "sub"))).to.be.false;
        });

        it("refuses to overwrite a file through a symlink at the entry path", async function () {
            const secret = pth.join(outside, "secret.txt");
            fs.writeFileSync(secret, "original");
            if (!tryLinkFile(secret, pth.join(target, "victim.txt"))) this.skip();
            const zip = makeZip([{ name: "victim.txt", content: "pwned" }]);

            let error;
            try {
                await zip.extractAllToAsync(target, true);
            } catch (e) {
                error = e;
            }
            expect(error).to.be.an("error");
            expect(fs.readFileSync(secret, "utf8")).to.equal("original");
        });

        it("still extracts regular entries", async () => {
            const zip = makeZip([{ name: "a/" }, { name: "a/b.txt", content: "hello" }]);

            await zip.extractAllToAsync(target, true);
            expect(fs.readFileSync(pth.join(target, "a", "b.txt"), "utf8")).to.equal("hello");
        });
    });

    describe("Utils.assertPathSafe", () => {
        it("rejects a symlinked component strictly below the root", () => {
            linkDir(outside, pth.join(target, "link"));
            const utils = new Utils();

            expect(() => utils.assertPathSafe(target, pth.join(target, "link", "evil.txt"))).to.throw(/file in the way/);
        });

        it("accepts missing components, the root itself, and paths outside the root", () => {
            const utils = new Utils();

            expect(() => utils.assertPathSafe(target, pth.join(target, "missing", "file.txt"))).to.not.throw();
            expect(() => utils.assertPathSafe(target, target)).to.not.throw();
            expect(() => utils.assertPathSafe(target, pth.join(outside, "file.txt"))).to.not.throw();
        });

        it("ignores a symlinked root", () => {
            const realRoot = pth.join(base, "real");
            const linkRoot = pth.join(base, "rootlink");
            fs.mkdirSync(realRoot);
            linkDir(realRoot, linkRoot);
            const utils = new Utils();

            expect(() => utils.assertPathSafe(linkRoot, pth.join(linkRoot, "a", "b.txt"))).to.not.throw();
        });

        it("is skipped when the file system has no lstatSync", () => {
            linkDir(outside, pth.join(target, "link"));
            const customFs = Object.assign({}, fs);
            delete customFs.lstatSync;
            const utils = new Utils({ fs: customFs });

            expect(() => utils.assertPathSafe(target, pth.join(target, "link", "evil.txt"))).to.not.throw();
        });
    });
});
