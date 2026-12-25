// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros

//! Atomic file write utility using the temp+fsync+rename pattern.
//!
//! This ensures that a file is either fully written or not written at all,
//! preventing partial writes from leaving the file in a corrupt state.

const std = @import("std");
const builtin = @import("builtin");
const file_ops = @import("file_ops.zig");

/// Maximum buffer size for deriving temporary filenames ("{filename}.tmp").
/// Shared by atomic.zig and compaction.zig (QA-0056).
pub const TMP_NAME_BUF_SIZE = 256;

/// Atomically writes `data` to `filename` within `dir`.
///
/// The write is performed by:
///   1. Creating (or truncating) a temporary file "`filename`.tmp" in `dir`
///   2. Writing all `data` to the temporary file
///   3. fsync-ing the temporary file to flush OS buffers to disk
///   4. Renaming "`filename`.tmp" to `filename` (atomic on POSIX via renameat)
///      and closing the temporary file
///   5. fsync-ing `dir` so the rename itself is durable (`syncDir`)
///
/// The temp file is derived from `filename` by appending ".tmp", so two
/// concurrent `atomicWriteFile` calls for different filenames in the same
/// directory will not collide on the same temp file.
///
/// On any error the temporary file is closed and deleted before returning. If
/// only the last step fails, `filename` already has the new content, but the
/// old one could come back after a power failure.
///
/// Note: This function is NOT thread-safe. Callers must synchronize concurrent
/// calls that target the same directory and same filename.
///
/// Returns `error.FilenameTooLong` if `filename` is too long to derive a
/// temp name from (limit: 251 bytes for the base name).
pub fn atomicWriteFile(dir: std.Io.Dir, filename: []const u8, data: []const u8) !void {
    const io = std.Io.Threaded.global_single_threaded.io();
    var tmp_name_buf: [TMP_NAME_BUF_SIZE]u8 = undefined;
    const tmp_name = std.fmt.bufPrint(&tmp_name_buf, "{s}.tmp", .{filename}) catch return error.FilenameTooLong;

    // Remove any pre-existing temp file to prevent symlink attacks (SEC-0005).
    // Note: A narrow TOCTOU window exists between delete and create. A fully
    // race-free solution would require O_TMPFILE+linkat (Linux-specific),
    // which is not available in Zig's std.fs API (SEC-0011).
    dir.deleteFile(io, tmp_name) catch {};
    var tmp_file = try dir.createFile(io, tmp_name, .{ .truncate = true, .permissions = file_ops.private_permissions });
    // Closed once on every path (SEC-0035).
    defer tmp_file.close(io);
    {
        errdefer dir.deleteFile(io, tmp_name) catch {};
        try tmp_file.writeStreamingAll(io, data);
        try file_ops.syncAll(tmp_file);
        try dir.rename(tmp_name, dir, filename, io);
    }
    try syncDir(dir, tmp_file);
}

/// fsync `dir` so a rename into it is durable, not only the renamed file's
/// contents (SEC-0020, SONNY-6424). `dir` itself may be an O_PATH handle
/// (the std.Io.Dir default), on which fsync fails with EBADF, so open "."
/// beneath it with `.iterate = true` to get a real O_RDONLY|O_DIRECTORY fd.
/// Windows has no directory fsync; NTFS journals the rename.
///
/// A directory that may be written but not read cannot be opened for that. On
/// Linux the file system of `file`, an open file in `dir`, is synced instead.
pub fn syncDir(dir: std.Io.Dir, file: std.Io.File) !void {
    if (builtin.os.tag == .windows) return;
    const io = std.Io.Threaded.global_single_threaded.io();
    var real_dir = dir.openDir(io, ".", .{ .iterate = true }) catch |err| {
        if (err == error.AccessDenied and builtin.os.tag == .linux) return file_ops.syncFileSystem(file);
        return err;
    };
    defer real_dir.close(io);
    const dir_file = std.Io.File{ .handle = real_dir.handle, .flags = .{ .nonblocking = false } };
    try file_ops.syncAll(dir_file);
}

// ============================================================================
// Unit Tests
// ============================================================================

test "atomicWriteFile: creates file with correct contents" {
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();

    const content = "hello world";
    try atomicWriteFile(tmp_dir.dir, "test.dat", content);

    const read_back = try tmp_dir.dir.readFileAlloc(std.Io.Threaded.global_single_threaded.io(), "test.dat", std.testing.allocator, std.Io.Limit.limited(4096));
    defer std.testing.allocator.free(read_back);

    try std.testing.expectEqualStrings(content, read_back);
}

test "syncDir: fsyncs a directory opened with the default (O_PATH) handle (SEC-0020)" {
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();
    const io = std.Io.Threaded.global_single_threaded.io();

    try tmp_dir.dir.createDirPath(io, "sub");
    var sub = try tmp_dir.dir.openDir(io, "sub", .{});
    defer sub.close(io);
    try atomicWriteFile(sub, "f.dat", "x");
    const file = try sub.openFile(io, "f.dat", .{});
    defer file.close(io);
    try syncDir(sub, file);
}

test "atomicWriteFile: overwrites existing file" {
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();

    try atomicWriteFile(tmp_dir.dir, "test.dat", "version 1");
    try atomicWriteFile(tmp_dir.dir, "test.dat", "version 2");

    const read_back = try tmp_dir.dir.readFileAlloc(std.Io.Threaded.global_single_threaded.io(), "test.dat", std.testing.allocator, std.Io.Limit.limited(4096));
    defer std.testing.allocator.free(read_back);

    try std.testing.expectEqualStrings("version 2", read_back);
}

test "atomicWriteFile: empty data" {
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();

    try atomicWriteFile(tmp_dir.dir, "empty.dat", "");

    const read_back = try tmp_dir.dir.readFileAlloc(std.Io.Threaded.global_single_threaded.io(), "empty.dat", std.testing.allocator, std.Io.Limit.limited(4096));
    defer std.testing.allocator.free(read_back);

    try std.testing.expectEqualStrings("", read_back);
}
