"use strict";

const { expect } = require("chai");
const Zip = require("../adm-zip");

// Regression test for CVE-2026-39244:
// adm-zip allocated the entry output buffer from the attacker-declared
// uncompressed size (central-directory / local-header size field) before any
// validation. A tiny crafted archive could declare a ~4 GB size and force a
// matching Buffer.alloc, OOM-killing the process. The allocation must be bound
// by the data actually present in the archive, not by the declared size.

const u16 = (n) => {
    const b = Buffer.alloc(2);
    b.writeUInt16LE(n >>> 0);
    return b;
};
const u32 = (n) => {
    const b = Buffer.alloc(4);
    b.writeUInt32LE(n >>> 0);
    return b;
};

// Build a single-entry zip that declares `declaredSize` uncompressed bytes while
// only carrying `content` bytes of (crc-invalid) payload.
function craftBomb(declaredSize, method, content) {
    const name = Buffer.from("a");
    const crc = 0; // deliberately wrong: alloc used to happen before the crc check
    const lfh = Buffer.concat([
        u32(0x04034b50),
        u16(20),
        u16(0),
        u16(method),
        u16(0),
        u16(0),
        u32(crc),
        u32(content.length),
        u32(declaredSize),
        u16(name.length),
        u16(0),
        name,
        content
    ]);
    const cd = Buffer.concat([
        u32(0x02014b50),
        u16(20),
        u16(20),
        u16(0),
        u16(method),
        u16(0),
        u16(0),
        u32(crc),
        u32(content.length),
        u32(declaredSize),
        u16(name.length),
        u16(0),
        u16(0),
        u16(0),
        u16(0),
        u32(0),
        u32(0),
        name
    ]);
    const eocd = Buffer.concat([u32(0x06054b50), u16(0), u16(0), u16(1), u16(1), u32(cd.length), u32(lfh.length), u16(0)]);
    return Buffer.concat([lfh, cd, eocd]);
}

describe("decompression bomb (declared size) - CVE-2026-39244", () => {
    const DECLARED = 3 * 1024 * 1024 * 1024; // ~3 GB, far above any plausible RSS budget

    it("does not allocate the declared size for a STORED entry", () => {
        const zip = new Zip(craftBomb(DECLARED, 0 /* STORED */, Buffer.from("A")));
        const before = process.memoryUsage().rss;
        // invalid crc -> must throw, but crucially without committing gigabytes
        expect(() => zip.getEntries()[0].getData()).to.throw(/CRC32/);
        const grewMB = (process.memoryUsage().rss - before) / (1024 * 1024);
        expect(grewMB, "RSS growth must stay bounded by real data, not declared size").to.be.below(256);
    });

    it("does not allocate the declared size for a DEFLATED entry", () => {
        const zip = new Zip(craftBomb(DECLARED, 8 /* DEFLATED */, Buffer.from([0x00])));
        const before = process.memoryUsage().rss;
        // bogus deflate stream / crc -> must throw without a huge eager allocation
        expect(() => zip.getEntries()[0].getData()).to.throw();
        const grewMB = (process.memoryUsage().rss - before) / (1024 * 1024);
        expect(grewMB, "RSS growth must stay bounded by real data, not declared size").to.be.below(256);
    });

    it("still reads a legitimate STORED entry", () => {
        const zip = new Zip();
        zip.addFile("s.bin", Buffer.from([1, 2, 3, 4, 5]));
        const round = new Zip(zip.toBuffer());
        expect([...round.readFile("s.bin")]).to.eql([1, 2, 3, 4, 5]);
    });

    it("still reads a legitimate DEFLATED entry", () => {
        const zip = new Zip();
        const payload = Buffer.from("hello world ".repeat(5000));
        zip.addFile("d.txt", payload);
        const round = new Zip(zip.toBuffer());
        expect(round.readFile("d.txt").equals(payload)).to.equal(true);
    });
});

// Regression test for GHSA-c6fg-446q-cg94:
// the synchronous getData() path caps inflation at the entry's declared
// uncompressed size (zlib maxOutputLength), but getDataAsync() streamed through
// zlib.createInflateRaw, which ignores that option, and returned the whole
// decompressed payload. A small, highly compressible entry whose declared size
// is falsified to a tiny value must be rejected on the async path as well.

// Build a real deflated single-entry zip of `payload`, then overwrite the
// declared uncompressed size in both the local and the central header.
function craftLyingSize(payload, declaredSize) {
    const zip = new Zip();
    zip.addFile("a.bin", payload);
    const buf = Buffer.from(zip.toBuffer());
    expect(zip.getEntries()[0].header.method, "payload must be DEFLATED").to.equal(8);
    const eocd = buf.length - 22; // no archive comment
    expect(buf.readUInt32LE(eocd)).to.equal(0x06054b50);
    const cen = buf.readUInt32LE(eocd + 16);
    expect(buf.readUInt32LE(cen)).to.equal(0x02014b50);
    expect(buf.readUInt32LE(0)).to.equal(0x04034b50);
    buf.writeUInt32LE(declaredSize >>> 0, 22); // local header uncompressed size
    buf.writeUInt32LE(declaredSize >>> 0, cen + 24); // central header uncompressed size
    return buf;
}

describe("decompression bomb (async size cap) - GHSA-c6fg-446q-cg94", () => {
    const PAYLOAD = Buffer.alloc(4 * 1024 * 1024, 0x41); // 4 MiB of "A", deflates to a few KB

    function expectCapped(declaredSize, done) {
        const entry = new Zip(craftLyingSize(PAYLOAD, declaredSize)).getEntries()[0];
        let calls = 0;
        entry.getDataAsync((data, err) => {
            calls++;
            try {
                expect(calls, "callback must fire exactly once").to.equal(1);
                expect(err, "async read must fail instead of returning the inflated payload").to.be.an("error");
                expect(err.message).to.match(/exceeds the declared uncompressed size/);
                expect(data.length).to.equal(0);
            } catch (e) {
                return done(e);
            }
            // give a stray second callback a chance to show up before finishing
            setImmediate(() => done(calls === 1 ? undefined : new Error("callback fired " + calls + " times")));
        });
    }

    it("getDataAsync rejects an entry inflating past a small declared size", (done) => {
        expectCapped(1, done);
    });

    it("getDataAsync rejects an entry inflating past a declared size of 0", (done) => {
        expectCapped(0, done);
    });

    it("getDataAsync still reads a legitimate DEFLATED entry", (done) => {
        const zip = new Zip();
        const payload = Buffer.from("hello world ".repeat(5000));
        zip.addFile("d.txt", payload);
        const entry = new Zip(zip.toBuffer()).getEntry("d.txt");
        entry.getDataAsync((data, err) => {
            try {
                expect(err).to.equal(undefined);
                expect(data.equals(payload)).to.equal(true);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("still reads a genuinely empty DEFLATED entry declaring size 0", (done) => {
        // empty raw-deflate stream (final fixed block, end-of-block); crc32("") === 0
        const zip = new Zip(craftBomb(0, 8 /* DEFLATED */, Buffer.from([0x03, 0x00])));
        const entry = zip.getEntries()[0];
        expect(entry.getData().length).to.equal(0);
        entry.getDataAsync((data, err) => {
            try {
                expect(err).to.equal(undefined);
                expect(data.length).to.equal(0);
                done();
            } catch (e) {
                done(e);
            }
        });
    });
});
