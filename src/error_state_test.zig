// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros

//! State of the WAL after a failed write, sync, truncation or rename
//! (SONNY-8476).
//!
//! Failures come from the kernel, so production code has no test hook: a
//! file size limit gives a real partial write, and a seccomp filter on a
//! helper thread makes chosen system calls fail on that thread only.

const std = @import("std");
const builtin = @import("builtin");
const tp = @import("thread_pool");
const WriteAheadLog = @import("wal.zig").WriteAheadLog;
const Options = @import("wal.zig").Options;
const atomic = @import("atomic.zig");

const testing = std.testing;
const linux = std.os.linux;
const NAME = "wal.log";
const KEY: [32]u8 = @splat(0x5A);

fn testIo() std.Io {
    return std.Io.Threaded.global_single_threaded.io();
}

/// A system call that fails with `err`, or does nothing and returns 0 for
/// `.SUCCESS`. With `flag`, only calls whose third argument has that bit.
const Fault = struct { nr: linux.SYS, flag: u32 = 0, err: linux.E = .IO };

/// Opening a directory for reading, as `atomic.syncDir` does.
const dir_open: Fault = .{ .nr = .openat, .flag = @bitCast(linux.O{ .DIRECTORY = true }) };

const SockFilter = extern struct { code: u16, jt: u8, jf: u8, k: u32 };
const SockFprog = extern struct { len: u16, filter: [*]const SockFilter };

fn installFault(fault: Fault) !void {
    const action: u32 = 0x0005_0000 | @as(u32, @intFromEnum(fault.err));
    const allow: u32 = 0x7FFF_0000;
    const nr: u32 = @intCast(@intFromEnum(fault.nr));
    const any = [_]SockFilter{
        .{ .code = 0x20, .jt = 0, .jf = 0, .k = 0 }, // load the call number
        .{ .code = 0x15, .jt = 0, .jf = 1, .k = nr },
        .{ .code = 0x06, .jt = 0, .jf = 0, .k = action },
        .{ .code = 0x06, .jt = 0, .jf = 0, .k = allow },
    };
    const flagged = [_]SockFilter{
        .{ .code = 0x20, .jt = 0, .jf = 0, .k = 0 },
        .{ .code = 0x15, .jt = 0, .jf = 3, .k = nr },
        .{ .code = 0x20, .jt = 0, .jf = 0, .k = 16 + 2 * 8 }, // third argument
        .{ .code = 0x45, .jt = 0, .jf = 1, .k = fault.flag },
        .{ .code = 0x06, .jt = 0, .jf = 0, .k = action },
        .{ .code = 0x06, .jt = 0, .jf = 0, .k = allow },
    };
    const prog: SockFprog = if (fault.flag == 0)
        .{ .len = any.len, .filter = &any }
    else
        .{ .len = flagged.len, .filter = &flagged };
    if (linux.errno(linux.prctl(38, 1, 0, 0, 0)) != .SUCCESS) return error.SkipZigTest; // PR_SET_NO_NEW_PRIVS
    if (linux.errno(linux.prctl(22, 2, @intFromPtr(&prog), 0, 0)) != .SUCCESS) return error.SkipZigTest; // PR_SET_SECCOMP
}

const Op = union(enum) {
    append: []const u8,
    batch: []const []const u8,
    sync,
    truncate_after: u64,
    compact: u64,
    deinit,

    fn run(op: Op, wal: *WriteAheadLog) anyerror!void {
        switch (op) {
            .append => |payload| _ = try wal.append(payload),
            .batch => |payloads| _ = try wal.appendBatch(payloads),
            .sync => try wal.sync(),
            .truncate_after => |lsn| try wal.truncateAfter(lsn),
            .compact => |lsn| try wal.compact(lsn),
            .deinit => wal.deinit(),
        }
    }
};

/// Run `op` while `fault` is in force and return its result.
fn runWithFault(fault: Fault, op: Op, wal: *WriteAheadLog) !anyerror!void {
    return runWithFaults(&.{fault}, op, wal);
}

fn runWithFaults(faults: []const Fault, op: Op, wal: *WriteAheadLog) !anyerror!void {
    const Worker = struct {
        fn run(list: []const Fault, o: Op, w: *WriteAheadLog, setup: *anyerror!void, result: *anyerror!void) void {
            for (list) |f| {
                setup.* = installFault(f);
                setup.* catch return;
            }
            result.* = o.run(w);
        }
    };
    var setup: anyerror!void = {};
    var result: anyerror!void = {};
    const t = try std.Thread.spawn(.{}, Worker.run, .{ faults, op, wal, &setup, &result });
    t.join();
    try setup;
    return result;
}

/// Limits the size of files this process writes; SIGXFSZ is ignored, so a
/// write past the limit is cut short and the next one fails with EFBIG.
const SizeLimit = struct {
    old: std.posix.rlimit,
    old_action: std.posix.Sigaction,

    fn set(bytes: u64) !SizeLimit {
        var self: SizeLimit = .{ .old = try std.posix.getrlimit(.FSIZE), .old_action = undefined };
        const ignore: std.posix.Sigaction = .{ .handler = .{ .handler = std.posix.SIG.IGN }, .mask = std.posix.sigemptyset(), .flags = 0 };
        std.posix.sigaction(.XFSZ, &ignore, &self.old_action);
        try std.posix.setrlimit(.FSIZE, .{ .cur = bytes, .max = self.old.max });
        return self;
    }

    fn restore(self: *const SizeLimit) void {
        std.posix.setrlimit(.FSIZE, self.old) catch @panic("cannot restore RLIMIT_FSIZE");
        std.posix.sigaction(.XFSZ, &self.old_action, null);
    }
};

fn expectRecords(dir: std.Io.Dir, options: Options, expected: []const []const u8) !void {
    var wal = try WriteAheadLog.init(testing.allocator, dir, NAME, options);
    defer wal.deinit();
    var it = try wal.iterator(0);
    defer it.deinit();
    for (expected) |payload| {
        var entry = (try it.next()) orelse return error.MissingRecord;
        defer entry.deinit();
        try testing.expectEqualSlices(u8, payload, entry.payload);
    }
    try testing.expect(try it.next() == null);
}

const big: [600]u8 = @splat('b');

test "error state: appends after a partial write stay readable" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const ops = [_]Op{ .{ .append = &big }, .{ .batch = &.{ "x", &big } } };
    for (ops) |op| for ([_]?[32]u8{ null, KEY }) |key| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        const options: Options = .{ .encryption_key = key };
        {
            var wal = try WriteAheadLog.init(testing.allocator, tmp.dir, NAME, options);
            defer wal.deinit();
            _ = try wal.append("first");
            {
                const limit = try SizeLimit.set(300);
                defer limit.restore();
                try testing.expectError(error.FileTooBig, op.run(&wal));
            }
            try testing.expectEqual(@as(u64, 2), try wal.append("second"));
            try wal.sync();
        }
        try expectRecords(tmp.dir, options, &.{ "first", "second" });
    };
}

test "error state: a log compacts and reopens after a partial write" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const ops = [_]Op{ .{ .append = &big }, .{ .batch = &.{ "x", &big } } };
    for (ops) |op| for ([_]?[32]u8{ null, KEY }) |key| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        const options: Options = .{ .encryption_key = key };
        {
            var wal = try WriteAheadLog.init(testing.allocator, tmp.dir, NAME, options);
            defer wal.deinit();
            _ = try wal.append("first");
            {
                const limit = try SizeLimit.set(300);
                defer limit.restore();
                try testing.expectError(error.FileTooBig, op.run(&wal));
            }
            const end = wal.file_end;
            try testing.expectEqual(end, try wal.file.length(testIo()));
            _ = try wal.append("second");
            // No bytes between the records.
            try testing.expectEqual(wal.file_end, try wal.file.length(testIo()));
            try wal.compact(1);
            _ = try wal.append("third");
        }
        try expectRecords(tmp.dir, options, &.{ "second", "third" });
    };
}

test "error state: a partial write that cannot be undone closes the log" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    for ([_]linux.SYS{ .ftruncate, .lseek }) |nr| {
        // Complete records of the batch before the partial one would stay.
        for ([_]Op{ .{ .append = &big }, .{ .batch = &.{ &big, "x" } } }) |op| {
            var tmp = testing.tmpDir(.{});
            defer tmp.cleanup();
            {
                var wal = try WriteAheadLog.init(testing.allocator, tmp.dir, NAME, .{});
                defer wal.deinit();
                _ = try wal.append("first");
                {
                    const limit = try SizeLimit.set(300);
                    defer limit.restore();
                    try testing.expectError(error.FileTooBig, try runWithFault(.{ .nr = nr }, op, &wal));
                }
                try testing.expectError(error.WalPoisoned, wal.append("second"));
            }
            try expectRecords(tmp.dir, .{}, &.{"first"});
        }
    }
}

test "error state: a failed sync closes the log" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    for ([_]Op{ .sync, .{ .append = "second" }, .{ .batch = &.{ "second", "third" } } }) |op| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        var wal = try WriteAheadLog.init(testing.allocator, tmp.dir, NAME, .{});
        defer wal.deinit();
        _ = try wal.append("first");
        try testing.expectError(error.InputOutput, try runWithFault(.{ .nr = .fdatasync }, op, &wal));
        // A second sync could succeed although the first one lost pages.
        try testing.expectError(error.WalPoisoned, wal.sync());
        try testing.expectError(error.WalPoisoned, wal.append("later"));
        try testing.expectError(error.WalPoisoned, wal.appendBatch(&.{"later"}));
        try testing.expectError(error.WalPoisoned, wal.truncateAfter(1));
        try testing.expectError(error.WalPoisoned, wal.compact(1));
        try testing.expectError(error.WalPoisoned, wal.iterator(0));
    }
}

test "error state: truncateAfter with a failed sync leaves a readable log" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const options: Options = .{ .checkpoint = true };
    {
        var wal = try WriteAheadLog.init(testing.allocator, tmp.dir, NAME, options);
        defer wal.deinit();
        for ([_][]const u8{ "a", "b", "c" }) |p| _ = try wal.append(p);
        try testing.expectError(error.InputOutput, try runWithFault(.{ .nr = .fdatasync }, .{ .truncate_after = 1 }, &wal));
        try testing.expectEqual(@as(u64, 1), wal.currentLsn());
        try testing.expectError(error.WalPoisoned, wal.append("later"));
    }
    try expectRecords(tmp.dir, options, &.{"a"});
}

test "error state: compaction syncs the directory after the rename" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    // Keep one record, and none.
    for ([_]u64{ 2, 3 }) |up_to| for ([_]bool{ false, true }) |checkpoint| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        const options: Options = .{ .checkpoint = checkpoint };
        {
            var wal = try WriteAheadLog.init(testing.allocator, tmp.dir, NAME, options);
            defer wal.deinit();
            for ([_][]const u8{ "a", "b", "c" }) |p| _ = try wal.append(p);
            const result = try runWithFault(dir_open, .{ .compact = up_to }, &wal);
            if (up_to == 3 and checkpoint) {
                // The checkpoint of an emptied log comes first, so the file
                // was not replaced and the log goes on.
                try testing.expect(std.meta.isError(result));
                _ = try wal.append("later");
                continue;
            }
            // Callers tell by this error that the file was replaced.
            try testing.expectError(error.WalPoisoned, result);
            // The old file could come back without what is appended now.
            try testing.expectError(error.WalPoisoned, wal.append("later"));
        }
        const all = [_][]const u8{"c"};
        try expectRecords(tmp.dir, options, if (up_to == 3) &.{} else &all);
    };
}

/// Open the log while `fault` is in force and close it again.
fn openWithFault(fault: Fault, dir: std.Io.Dir, options: Options) !anyerror!void {
    const Worker = struct {
        fn run(f: Fault, d: std.Io.Dir, o: Options, setup: *anyerror!void, result: *anyerror!void) void {
            setup.* = installFault(f);
            setup.* catch return;
            var wal = WriteAheadLog.init(testing.allocator, d, NAME, o) catch |err| {
                result.* = err;
                return;
            };
            wal.deinit();
        }
    };
    var setup: anyerror!void = {};
    var result: anyerror!void = {};
    const t = try std.Thread.spawn(.{}, Worker.run, .{ fault, dir, options, &setup, &result });
    t.join();
    try setup;
    return result;
}

test "error state: creating a log syncs the directory" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try testing.expect(std.meta.isError(try openWithFault(dir_open, tmp.dir, .{})));
}

test "error state: opening a log syncs what it found" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    for ([_]bool{ false, true }) |checkpoint| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        const options: Options = .{ .checkpoint = checkpoint, .manual_sync = true };
        {
            var wal = try WriteAheadLog.init(testing.allocator, tmp.dir, NAME, options);
            defer wal.deinit();
            for ([_][]const u8{ "a", "b" }) |p| _ = try wal.append(p);
        }
        // The records may exist only in memory, and so may the entry of the
        // file, if the process that wrote them stopped.
        try testing.expectError(error.InputOutput, try openWithFault(.{ .nr = .fdatasync }, tmp.dir, options));
        try testing.expect(std.meta.isError(try openWithFault(dir_open, tmp.dir, options)));
        try expectRecords(tmp.dir, options, &.{ "a", "b" });
    }
}

test "error state: a log in a directory without read permission opens" {
    if (builtin.os.tag != .linux or linux.geteuid() == 0) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(testIo(), "sub");
    var sub = try tmp.dir.openDir(testIo(), "sub", .{});
    defer sub.close(testIo());
    try tmp.dir.setFilePermissions(testIo(), "sub", .fromMode(0o300), .{});
    defer tmp.dir.setFilePermissions(testIo(), "sub", .fromMode(0o700), .{}) catch {};
    const options: Options = .{ .checkpoint = true };
    {
        var wal = try WriteAheadLog.init(testing.allocator, sub, NAME, options);
        defer wal.deinit();
        for ([_][]const u8{ "a", "b" }) |p| _ = try wal.append(p);
        try wal.compact(1);
    }
    try expectRecords(sub, options, &.{"b"});
}

test "error state: closing syncs the log before it writes the checkpoint" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    for ([_]bool{ false, true }) |fails| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        const options: Options = .{ .checkpoint = true, .manual_sync = true };
        var wal = try WriteAheadLog.init(testing.allocator, tmp.dir, NAME, options);
        _ = try wal.append("a");
        if (fails) try (try runWithFault(.{ .nr = .fdatasync }, .deinit, &wal)) else wal.deinit();
        const found = if (tmp.dir.access(testIo(), NAME ++ ".ckpt", .{})) |_| true else |_| false;
        try testing.expectEqual(!fails, found);
    }
}

test "error state: a failed sync removes what it did not write" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const ops = [_]Op{ .sync, .{ .append = "c" }, .{ .batch = &.{ "c", "d" } } };
    for (ops) |op| for ([_]?[32]u8{ null, KEY }) |key| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        const options: Options = .{ .encryption_key = key, .checkpoint = true, .sync_every_n = 2 };
        {
            var wal = try WriteAheadLog.init(testing.allocator, tmp.dir, NAME, options);
            defer wal.deinit();
            _ = try wal.append("a");
            try wal.sync();
            _ = try wal.append("b");
            try testing.expectError(error.InputOutput, try runWithFault(.{ .nr = .fdatasync }, op, &wal));
            try testing.expectEqual(@as(u64, 1), wal.currentLsn());
        }
        // The page cache still held them, the disk need not.
        try expectRecords(tmp.dir, options, &.{"a"});
    };
}

test "error state: a failed sync that cannot be undone closes the log" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var wal = try WriteAheadLog.init(testing.allocator, tmp.dir, NAME, .{ .checkpoint = true });
    defer wal.deinit();
    _ = try wal.append("a");
    const faults = [_]Fault{ .{ .nr = .fdatasync }, .{ .nr = .ftruncate } };
    try testing.expectError(error.InputOutput, try runWithFaults(&faults, .{ .append = "b" }, &wal));
    try testing.expectError(error.WalPoisoned, wal.append("c"));
}

test "error state: every error of a sync is returned" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    for ([_]linux.E{ .ROFS, .INVAL, .NOSPC }) |err| {
        for ([_]Fault{ .{ .nr = .fdatasync, .err = err }, .{ .nr = .fsync, .err = err } }) |fault| {
            var tmp = testing.tmpDir(.{});
            defer tmp.cleanup();
            {
                var wal = try WriteAheadLog.init(testing.allocator, tmp.dir, NAME, .{ .manual_sync = true });
                defer wal.deinit();
                for ([_][]const u8{ "a", "b" }) |p| _ = try wal.append(p);
                try wal.sync();
                const op: Op = if (fault.nr == .fsync) .{ .compact = 1 } else .sync;
                try testing.expect(std.meta.isError(try runWithFault(fault, op, &wal)));
            }
            try expectRecords(tmp.dir, .{}, &.{ "a", "b" });
        }
    }
}

test "error state: compaction copies every record when the kernel stops early" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        var wal = try WriteAheadLog.init(testing.allocator, tmp.dir, NAME, .{ .zero_copy_compaction = true });
        defer wal.deinit();
        for ([_][]const u8{ "a", "b", "c" }) |p| _ = try wal.append(p);
        try (try runWithFault(.{ .nr = .copy_file_range, .err = .SUCCESS }, .{ .compact = 1 }, &wal));
    }
    try expectRecords(tmp.dir, .{}, &.{ "b", "c" });
}

test "error state: a compaction without effect does not count as a sync" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var wal = try WriteAheadLog.init(testing.allocator, tmp.dir, NAME, .{ .sync_every_n = 3 });
    defer wal.deinit();
    for ([_][]const u8{ "a", "b" }) |p| _ = try wal.append(p);
    try wal.compact(0);
    _ = try wal.append("c");
    try testing.expectEqual(wal.file_end, wal.synced.end);
}

test "error state: the last LSN there is ends the log" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const max = std.math.maxInt(u64);
    {
        var wal = try WriteAheadLog.init(testing.allocator, tmp.dir, NAME, .{});
        defer wal.deinit();
        _ = try wal.appendWithLsn(max - 1, "a");
        try testing.expectError(error.InvalidLsn, wal.appendBatch(&.{ "b", "c" }));
        try testing.expectEqual(max, try wal.append("b"));
        try testing.expectError(error.InvalidLsn, wal.append("c"));
        try testing.expectError(error.InvalidLsn, wal.appendBatch(&.{"c"}));
    }
    try expectRecords(tmp.dir, .{}, &.{ "a", "b" });
}

test "error state: a temp file left by a stopped compaction is harmless" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        var wal = try WriteAheadLog.init(testing.allocator, tmp.dir, NAME, .{});
        defer wal.deinit();
        for ([_][]const u8{ "a", "b", "c" }) |p| _ = try wal.append(p);
    }
    try tmp.dir.writeFile(testIo(), .{ .sub_path = NAME ++ ".tmp", .data = "partial copy" });
    {
        var wal = try WriteAheadLog.init(testing.allocator, tmp.dir, NAME, .{});
        defer wal.deinit();
        try wal.compact(1);
    }
    try expectRecords(tmp.dir, .{}, &.{ "b", "c" });
}

test "error state: a batch is complete when the pool accepts only part of it" {
    var pool = try tp.ThreadPool.init(testing.allocator, .{ .max_threads = 1, .queue_capacity = 8 });
    defer pool.deinit();
    const Blocker = struct {
        started: std.atomic.Value(bool) = .init(false),
        release: std.atomic.Value(bool) = .init(false),

        fn task(ctx: *anyopaque, _: *tp.TaskContext) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.started.store(true, .release);
            while (!self.release.load(.acquire)) std.Thread.yield() catch {};
        }

        fn releaseSoon(self: *@This()) void {
            testIo().sleep(.fromMilliseconds(100), .awake) catch {};
            self.release.store(true, .release);
        }
    };
    var blocker: Blocker = .{};
    _ = try pool.submit(Blocker.task, &blocker, .{});
    while (!blocker.started.load(.acquire)) std.Thread.yield() catch {};

    var texts: [64][8]u8 = undefined;
    var payloads: [64][]const u8 = undefined;
    for (&texts, &payloads, 0..) |*text, *payload, i| payload.* = try std.fmt.bufPrint(text, "rec-{d}", .{i});

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        var wal = try WriteAheadLog.init(testing.allocator, tmp.dir, NAME, .{ .thread_pool = &pool });
        defer wal.deinit();
        const t = try std.Thread.spawn(.{}, Blocker.releaseSoon, .{&blocker});
        defer t.join();
        _ = try wal.appendBatch(&payloads);
    }
    try expectRecords(tmp.dir, .{}, &payloads);
}

const PoolBatch = struct {
    wal: *WriteAheadLog,
    result: anyerror!void = {},
    done: std.atomic.Value(bool) = .init(false),

    fn task(ctx: *anyopaque, _: *tp.TaskContext) void {
        const self: *PoolBatch = @ptrCast(@alignCast(ctx));
        const payloads: [64][]const u8 = @splat("record");
        if (self.wal.appendBatch(&payloads)) |_| {} else |err| self.result = err;
        self.done.store(true, .release);
    }
};

test "error state: tasks of the pool append batches" {
    for ([_]?[32]u8{ null, KEY }) |key| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        var pool = try tp.ThreadPool.init(testing.allocator, .{ .max_threads = 2 });
        defer pool.deinit();
        var wal = try WriteAheadLog.init(testing.allocator, tmp.dir, NAME, .{ .thread_pool = &pool, .encryption_key = key });
        defer wal.deinit();
        // Every thread of the pool is busy with a batch of its own.
        var batches: [8]PoolBatch = @splat(.{ .wal = &wal });
        for (&batches) |*b| _ = try pool.submit(PoolBatch.task, b, .{});
        for (&batches) |*b| {
            var waited: usize = 0;
            while (!b.done.load(.acquire)) : (waited += 1) {
                // The threads cannot be stopped, so no error can be returned.
                if (waited > 6000) @panic("the batches wait for each other");
                testIo().sleep(.fromMilliseconds(10), .awake) catch {};
            }
            try b.result;
        }
        try testing.expectEqual(@as(u64, 8 * 64), wal.currentLsn());
        var it = try wal.iterator(0);
        defer it.deinit();
        var n: usize = 0;
        while (try it.next()) |e| : (n += 1) {
            var entry = e;
            defer entry.deinit();
            try testing.expectEqualSlices(u8, "record", entry.payload);
        }
        try testing.expectEqual(@as(usize, 8 * 64), n);
    }
}

test "error state: a batch is written when the pool is shut down" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        var pool = try tp.ThreadPool.init(testing.allocator, .{ .max_threads = 1 });
        defer pool.deinit();
        var wal = try WriteAheadLog.init(testing.allocator, tmp.dir, NAME, .{ .thread_pool = &pool });
        defer wal.deinit();
        try pool.shutdown(.drain, null);
        _ = try wal.appendBatch(&.{ "a", "b", "c" });
    }
    try expectRecords(tmp.dir, .{}, &.{ "a", "b", "c" });
}
