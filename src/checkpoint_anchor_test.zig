// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros

//! When a checkpoint may stand in for the log (SONNY-8476).
//!
//! A checkpoint of an emptied log holds a sequence number and nothing that
//! ties it to the bytes of the file, so the file decides whether it applies.

const std = @import("std");
const wal_mod = @import("wal.zig");

const WriteAheadLog = wal_mod.WriteAheadLog;
const Options = wal_mod.Options;
const testing = std.testing;
const NAME = "wal.log";
const KEY: [32]u8 = @splat(0x5A);
const KEYS = [_]?[32]u8{ null, KEY };

fn testIo() std.Io {
    return std.Io.Threaded.global_single_threaded.io();
}

fn open(dir: std.Io.Dir, options: Options) !WriteAheadLog {
    return WriteAheadLog.init(testing.allocator, dir, NAME, options);
}

/// End without `deinit`'s checkpoint, as a stopped process does.
fn crash(wal: *WriteAheadLog) void {
    wal.options.checkpoint = false;
    wal.deinit();
}

fn expectLsns(wal: *WriteAheadLog, expected: []const u64) !void {
    var it = try wal.iterator(0);
    defer it.deinit();
    for (expected) |lsn| {
        var entry = (try it.next()) orelse return error.MissingRecord;
        defer entry.deinit();
        try testing.expectEqual(lsn, entry.lsn);
    }
    try testing.expect(try it.next() == null);
}

test "anchor: a checkpoint of an emptied log does not apply to records with lower LSNs" {
    for (KEYS) |key| for ([_]usize{ 1, 5 }) |n| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        {
            var wal = try open(tmp.dir, .{ .encryption_key = key, .checkpoint = true });
            defer wal.deinit();
            for (0..100) |_| _ = try wal.append("old");
            try wal.compact(100);
        }
        // A session without checkpoints does not know the sequence number.
        {
            var wal = try open(tmp.dir, .{ .encryption_key = key });
            defer wal.deinit();
            for (0..n) |i| try testing.expectEqual(i + 1, try wal.append("new"));
        }
        var wal = try open(tmp.dir, .{ .encryption_key = key, .checkpoint = true });
        defer wal.deinit();
        const all = [_]u64{ 1, 2, 3, 4, 5 };
        try testing.expectEqual(n, wal.currentLsn());
        try expectLsns(&wal, all[0..n]);
    };
}

test "anchor: a valid record at the stop point is not a torn tail" {
    for (KEYS) |key| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        const options: Options = .{ .encryption_key = key };
        for ([_][]const u8{ "one", "two" }) |name| {
            var wal = try WriteAheadLog.init(testing.allocator, tmp.dir, name, options);
            defer wal.deinit();
            _ = try wal.append("x");
        }
        // LSN 1 follows LSN 1.
        const one = try tmp.dir.readFileAlloc(testIo(), "one", testing.allocator, .unlimited);
        defer testing.allocator.free(one);
        const two = try tmp.dir.readFileAlloc(testIo(), "two", testing.allocator, .unlimited);
        defer testing.allocator.free(two);
        const both = try std.mem.concat(testing.allocator, u8, &.{ one, two });
        defer testing.allocator.free(both);
        try tmp.dir.writeFile(testIo(), .{ .sub_path = NAME, .data = both });

        try testing.expectError(error.WalCorrupted, open(tmp.dir, options));
        const after = try tmp.dir.readFileAlloc(testIo(), NAME, testing.allocator, .unlimited);
        defer testing.allocator.free(after);
        try testing.expectEqualSlices(u8, both, after);

        // Salvage was asked for, so it may drop the record.
        var wal = try open(tmp.dir, .{ .encryption_key = key, .salvage_corrupt_records = true });
        defer wal.deinit();
        try expectLsns(&wal, &.{1});
    }
}

test "anchor: a torn first record does not take the sequence number with it" {
    for (KEYS) |key| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        const options: Options = .{ .encryption_key = key, .checkpoint = true };
        {
            var wal = try open(tmp.dir, options);
            defer crash(&wal);
            for (0..3) |_| _ = try wal.append("old");
            try wal.compact(3);
            _ = try wal.append("torn");
            try wal.file.setLength(testIo(), wal.file_end - 1);
        }
        var wal = try open(tmp.dir, options);
        defer wal.deinit();
        try testing.expectEqual(@as(u64, 4), try wal.append("next"));
        try expectLsns(&wal, &.{4});
    }
}
