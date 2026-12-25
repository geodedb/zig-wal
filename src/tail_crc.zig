// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros

//! CRC of any byte range of a file, in time that does not depend on its
//! length.
//!
//! A search for valid records meets a possible header at about one offset in
//! 256 of random data, and each may claim megabytes. The CRC of a range
//! follows from the CRCs of the two prefixes that end at its borders:
//! crc(B) = crc(A ++ B) ^ shift(crc(A), len(B)). This keeps the CRC of a
//! prefix for every block, so a check reads less than two blocks.

const std = @import("std");

const Crc = std.hash.crc.Crc32IsoHdlc;
const POLY: u32 = 0xEDB88320;
const BLOCK = 1024;

pub const TailCrc = struct {
    file: std.Io.File,
    base: u64,
    /// CRC of `[base, base + i * BLOCK)`.
    prefixes: []u32,

    fn io() std.Io {
        return std.Io.Threaded.global_single_threaded.io();
    }

    /// Read `[base, end)` once.
    pub fn init(allocator: std.mem.Allocator, file: std.Io.File, base: u64, end: u64) !TailCrc {
        const blocks: usize = @intCast((end - base) / BLOCK);
        const prefixes = try allocator.alloc(u32, blocks + 1);
        errdefer allocator.free(prefixes);
        prefixes[0] = Crc.init().final();
        var crc = Crc.init();
        var buf: [64 * BLOCK]u8 = undefined;
        var done: usize = 0;
        while (done < blocks) {
            const n: usize = @min(blocks - done, buf.len / BLOCK);
            const bytes = buf[0 .. n * BLOCK];
            if (try file.readPositionalAll(io(), bytes, base + done * BLOCK) != bytes.len) return error.UnexpectedEndOfFile;
            for (0..n) |i| {
                crc.update(bytes[i * BLOCK ..][0..BLOCK]);
                var here = crc;
                prefixes[done + i + 1] = here.final();
            }
            done += n;
        }
        return .{ .file = file, .base = base, .prefixes = prefixes };
    }

    pub fn deinit(self: *TailCrc, allocator: std.mem.Allocator) void {
        allocator.free(self.prefixes);
    }

    /// Whether `[off, off + size)` ends in the CRC of the bytes before it.
    pub fn matches(self: *const TailCrc, off: u64, size: u64) !bool {
        const len = size - @sizeOf(u32);
        const before = try self.prefix(off, null);
        var stored: [4]u8 = undefined;
        const both = try self.prefix(off + len, &stored);
        return both ^ shift(before, len) == std.mem.readInt(u32, &stored, .little);
    }

    /// CRC of `[base, off)`. Also reads the bytes that follow into `after`.
    fn prefix(self: *const TailCrc, off: u64, after: ?*[4]u8) !u32 {
        const block = (off - self.base) / BLOCK;
        const rest: usize = @intCast((off - self.base) % BLOCK);
        var buf: [BLOCK + 4]u8 = undefined;
        const want = rest + @as(usize, if (after != null) 4 else 0);
        if (try self.file.readPositionalAll(io(), buf[0..want], self.base + block * BLOCK) != want) return error.UnexpectedEndOfFile;
        if (after) |a| a.* = buf[rest..][0..4].*;
        return combine(self.prefixes[@intCast(block)], Crc.hash(buf[0..rest]), rest);
    }
};

/// CRC of `A ++ B` from the CRCs of both and the length of `B`.
fn combine(a: u32, b: u32, b_len: u64) u32 {
    return shift(a, b_len) ^ b;
}

/// Multiply by x^(8 * bytes) modulo the CRC polynomial.
fn shift(crc: u32, bytes: u64) u32 {
    var result = crc;
    var n = bytes;
    var k: usize = 0;
    while (n != 0) : (n >>= 1) {
        if (n & 1 != 0) result = multiply(POWERS[k], result);
        k += 1;
    }
    return result;
}

/// x^(8 * 2^k) modulo the CRC polynomial. Records are shorter than 2^32.
const POWERS: [32]u32 = blk: {
    @setEvalBranchQuota(100_000);
    var table: [32]u32 = undefined;
    table[0] = 1 << (31 - 8); // x^8; bit 31 stands for x^0
    for (1..table.len) |i| table[i] = multiply(table[i - 1], table[i - 1]);
    break :blk table;
};

/// Product of two polynomials modulo the CRC polynomial, bit 31 being x^0.
fn multiply(a: u32, b: u32) u32 {
    var product: u32 = 0;
    var factor = b;
    var bit: u32 = 1 << 31;
    while (bit != 0) : (bit >>= 1) {
        if (a & bit != 0) product ^= factor;
        factor = (factor >> 1) ^ (if (factor & 1 != 0) POLY else 0);
    }
    return product;
}

test "TailCrc: finds the CRC of every range" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const file = try tmp.dir.createFile(TailCrc.io(), "f", .{ .read = true });
    defer file.close(TailCrc.io());
    var data: [200_000]u8 = undefined;
    var prng = std.Random.DefaultPrng.init(8476);
    const random = prng.random();
    random.bytes(&data);
    try file.writePositionalAll(TailCrc.io(), &data, 0);

    const sizes = [_]usize{ 4, 5, 16, BLOCK, BLOCK + 1, BLOCK + 4, 70_001, 190_000 };
    for (sizes) |size| for (0..20) |round| {
        const base = random.uintLessThan(usize, 1000);
        const last = data.len - size;
        const off = if (round == 0) last else random.intRangeAtMost(usize, @min(base, last), last);
        const start = @min(base, off);
        const crc = Crc.hash(data[off..][0 .. size - 4]);
        var stored: [4]u8 = undefined;
        std.mem.writeInt(u32, &stored, crc, .little);
        const old = data[off + size - 4 ..][0..4].*;
        try file.writePositionalAll(TailCrc.io(), &stored, off + size - 4);

        var tail = try TailCrc.init(std.testing.allocator, file, start, data.len);
        defer tail.deinit(std.testing.allocator);
        try std.testing.expect(try tail.matches(off, size));
        if (size > 4 and off + size < data.len) try std.testing.expect(!try tail.matches(off + 1, size));
        try file.writePositionalAll(TailCrc.io(), &old, off + size - 4);
    };
}
