// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros

//! What the iterator reports for a file that is not as the log left it
//! (SONNY-8476): `null` stands for the end of the log and nothing else.

const std = @import("std");
const builtin = @import("builtin");
const record = @import("record.zig");
const recovery = @import("recovery.zig");
const wal_mod = @import("wal.zig");

const WriteAheadLog = wal_mod.WriteAheadLog;
const Iterator = WriteAheadLog.Iterator;
const testing = std.testing;
const NAME = "wal.log";
const KEY: [32]u8 = @splat(0x5A);
const KEYS = [_]?[32]u8{ null, KEY };

fn testIo() std.Io {
    return std.Io.Threaded.global_single_threaded.io();
}

fn openThree(dir: std.Io.Dir, key: ?[32]u8) !WriteAheadLog {
    var wal = try WriteAheadLog.init(testing.allocator, dir, NAME, .{ .encryption_key = key });
    errdefer wal.deinit();
    for ([_][]const u8{ "one", "two", "three" }) |p| _ = try wal.append(p);
    return wal;
}

fn expectNext(it: *Iterator, lsn: u64) !void {
    var entry = (try it.next()) orelse return error.MissingRecord;
    defer entry.deinit();
    try testing.expectEqual(lsn, entry.lsn);
}

/// The error comes again on every call; it never turns into the end.
fn expectDamage(it: *Iterator) !void {
    for (0..2) |_| try testing.expectError(error.WalCorrupted, it.next());
}

test "iterator: a changed byte is an error in every record, skipped or not" {
    for (KEYS) |key| for ([_]u64{ 0, 2 }) |from| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        var wal = try openThree(tmp.dir, key);
        defer wal.deinit();
        // The last byte of the second record.
        const last_size = wal.file_end - wal.last_record_start;
        const second_end = wal.last_record_start;
        try testing.expect(last_size > 0);
        var byte: [1]u8 = undefined;
        _ = try wal.file.readPositionalAll(testIo(), &byte, second_end - 1);
        byte[0] ^= 1;
        try wal.file.writePositionalAll(testIo(), &byte, second_end - 1);

        var it = try wal.iterator(from);
        defer it.deinit();
        if (from == 0) try expectNext(&it, 1);
        try expectDamage(&it);
    };
}

test "iterator: a missing tail is an error" {
    for (KEYS) |key| for ([_]bool{ false, true }) |at_boundary| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        var wal = try openThree(tmp.dir, key);
        defer wal.deinit();
        try wal.file.setLength(testIo(), if (at_boundary) wal.last_record_start else wal.file_end - 1);
        var it = try wal.iterator(0);
        defer it.deinit();
        try expectNext(&it, 1);
        try expectNext(&it, 2);
        try expectDamage(&it);
    };
}

test "iterator: records out of order are an error" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const wf = try tmp.dir.createFile(testIo(), NAME, .{});
    for ([_]u64{ 1, 2, 2 }) |lsn| _ = try record.writeToFile(testing.allocator, wf, lsn, "x");
    wf.close(testIo());
    for ([_]u64{ 0, 1 }) |from| {
        var it = try Iterator.init(testing.allocator, try tmp.dir.openFile(testIo(), NAME, .{}), from, null);
        defer it.deinit();
        if (from == 0) try expectNext(&it, 1);
        try expectNext(&it, 2);
        try expectDamage(&it);
    }
}

test "iterator: ends where the log ended when it was opened" {
    for (KEYS) |key| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        var wal = try openThree(tmp.dir, key);
        defer wal.deinit();
        // A record that is being written, before and after the open.
        const end = wal.file_end;
        try wal.file.writePositionalAll(testIo(), "half of a rec", end);
        var it = try wal.iterator(0);
        defer it.deinit();
        try wal.file.writePositionalAll(testIo(), "half of a record", end + 13);
        for (1..4) |lsn| try expectNext(&it, lsn);
        for (0..2) |_| try testing.expect(try it.next() == null);
        try wal.file.setLength(testIo(), end);
    }
}

test "iterator: reads while records are appended" {
    for (KEYS) |key| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        var wal = try WriteAheadLog.init(testing.allocator, tmp.dir, NAME, .{ .encryption_key = key, .manual_sync = true });
        defer wal.deinit();
        const Writer = struct {
            fn run(w: *WriteAheadLog, stop: *std.atomic.Value(bool), result: *anyerror!void) void {
                const payload: [3000]u8 = @splat('p');
                for (0..5000) |_| {
                    if (stop.load(.acquire)) return;
                    _ = w.append(&payload) catch |err| {
                        result.* = err;
                        return;
                    };
                }
            }
        };
        var stop: std.atomic.Value(bool) = .init(false);
        var result: anyerror!void = {};
        const t = try std.Thread.spawn(.{}, Writer.run, .{ &wal, &stop, &result });
        defer t.join();
        defer stop.store(true, .release);
        for (0..50) |_| {
            const at_least = wal.currentLsn();
            var it = try wal.iterator(at_least -| 20);
            defer it.deinit();
            var last: u64 = 0;
            while (try it.next()) |e| {
                var entry = e;
                defer entry.deinit();
                last = entry.lsn;
            }
            try testing.expect(last >= at_least);
        }
        try result;
    }
}

test "iterator: goes on after memory ran out" {
    for (KEYS) |key| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        var wal = try openThree(tmp.dir, key);
        defer wal.deinit();
        var failing = testing.FailingAllocator.init(testing.allocator, .{});
        var it = try Iterator.init(failing.allocator(), try tmp.dir.openFile(testIo(), NAME, .{}), 0, key);
        defer it.deinit();
        try expectNext(&it, 1);
        failing.fail_index = failing.alloc_index;
        try testing.expectError(error.OutOfMemory, it.next());
        failing.fail_index = std.math.maxInt(usize);
        try expectNext(&it, 2);
        try expectNext(&it, 3);
        try testing.expect(try it.next() == null);
    }
}

fn scanAndIterate(allocator: std.mem.Allocator, dir: std.Io.Dir) !void {
    const file = try dir.openFile(testIo(), NAME, .{});
    var it = blk: {
        errdefer file.close(testIo());
        const info = try recovery.recoverWithKey(allocator, file, &KEY);
        try testing.expectEqual(@as(u64, 3), info.last_lsn);
        break :blk try Iterator.init(allocator, file, 0, KEY);
    };
    defer it.deinit();
    while (try it.next()) |e| {
        var entry = e;
        entry.deinit();
    }
}

test "iterator: memory runs out while encrypted records grow" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        var wal = try WriteAheadLog.init(testing.allocator, tmp.dir, NAME, .{ .encryption_key = KEY });
        defer wal.deinit();
        const payload: [40_000]u8 = @splat('p');
        for ([_]usize{ 10, 1_000, 40_000 }) |len| _ = try wal.append(payload[0..len]);
    }
    try testing.checkAllAllocationFailures(testing.allocator, scanAndIterate, .{tmp.dir});
}

fn openFiles() !usize {
    var dir = try std.Io.Dir.cwd().openDir(testIo(), "/proc/self/fd", .{ .iterate = true });
    defer dir.close(testIo());
    var n: usize = 0;
    var it = dir.iterate();
    while (try it.next(testIo())) |_| n += 1;
    return n;
}

test "iterator: a failed open closes its file" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var wal = try openThree(tmp.dir, null);
    defer wal.deinit();
    const before = try openFiles();
    wal.allocator = testing.failing_allocator;
    defer wal.allocator = testing.allocator;
    try testing.expectError(error.OutOfMemory, wal.iterator(0));
    try testing.expectEqual(before, try openFiles());
}
