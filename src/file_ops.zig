// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros

const std = @import("std");
const builtin = @import("builtin");

// POSIX mode bits and Windows file attributes are distinct APIs. On Windows,
// access control comes from the containing directory's inherited ACL.
pub const has_posix_permissions = @hasDecl(std.Io.File.Permissions, "fromMode");
pub const private_permissions: std.Io.File.Permissions = if (has_posix_permissions)
    .fromMode(0o600)
else
    .default_file;

/// Position the streaming write cursor at `offset`. Appends use streaming
/// writes, so a cursor left anywhere else would place the next record off the
/// record boundary (SONNY-6620). Portable: std's Io seek, not libc `lseek`,
/// which takes an fd and cannot address a Windows HANDLE.
pub fn seekTo(file: std.Io.File, offset: u64) std.Io.File.SeekError!void {
    const io = std.Io.Threaded.global_single_threaded.io();
    return io.vtable.fileSeekTo(io.userdata, file, offset);
}

const SyncError = error{ InputOutput, NoSpaceLeft, DiskQuota, ReadOnlyFileSystem, Unexpected };

/// Flush the data of `file`, and its length, to disk.
pub fn syncData(file: std.Io.File) !void {
    if (builtin.os.tag == .windows) return file.sync(std.Io.Threaded.global_single_threaded.io());
    return syncWith(std.posix.system.fdatasync, file);
}

/// Flush the data and metadata of `file` to disk. `file` may be a directory.
pub fn syncAll(file: std.Io.File) !void {
    if (builtin.os.tag == .windows) return file.sync(std.Io.Threaded.global_single_threaded.io());
    return syncWith(std.posix.system.fsync, file);
}

/// Sync the whole file system that holds `file` (Linux only).
pub fn syncFileSystem(file: std.Io.File) !void {
    return syncWith(std.os.linux.syncfs, file);
}

/// The std functions take EROFS and EINVAL for impossible. A file system that
/// went read-only after a disk error returns them (SONNY-8476).
fn syncWith(comptime call: anytype, file: std.Io.File) SyncError!void {
    while (true) switch (std.posix.errno(call(file.handle))) {
        .SUCCESS => return,
        .INTR => {},
        .IO => return error.InputOutput,
        .NOSPC => return error.NoSpaceLeft,
        .DQUOT => return error.DiskQuota,
        .ROFS => return error.ReadOnlyFileSystem,
        else => return error.Unexpected,
    };
}
