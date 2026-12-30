// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros

//! Crash recovery for the WAL.
//!
//! Scans a WAL file forward from byte 0, validates each record's CRC, and
//! returns the position and LSN of the last valid record. The file is NOT
//! modified by this module; truncation is the caller's responsibility.
//!
//! ## Algorithm
//!
//! ```
//! seek to 0
//! loop:
//!   read header (12 bytes) → if short, break (EOF or torn header)
//!   read payload + CRC footer (payload_len + 4 bytes)
//!   if short read, break (torn write in payload/CRC)
//!   verify CRC over header bytes + payload bytes
//!   if CRC mismatch, break (on-disk corruption)
//!   update last_lsn, valid_end, record_count
//! return info
//! ```

const std = @import("std");
const record = @import("record.zig");
const encryption = @import("encryption.zig");

// Guard: plaintext path reinterprets peek buffer as header (QA-0035).
comptime {
    std.debug.assert(encryption.DETECT_PEEK_SIZE == record.HEADER_SIZE);
}

// ============================================================================
// Constants
// ============================================================================

/// Stack buffer threshold for recovery payload reads (QA-0022: unified with
/// record.STACK_WRITE_THRESHOLD — both are 64 KiB for consistent stack usage).
const STACK_READ_THRESHOLD: usize = record.STACK_WRITE_THRESHOLD;

// ============================================================================
// Types
// ============================================================================

/// Summary of a WAL file scan produced by `recover`.
pub const RecoveryInfo = struct {
    /// Highest valid LSN found during the scan, or 0 if the file is empty
    /// or contains no valid records.
    last_lsn: u64,
    /// File offset immediately after the last valid record. This is the
    /// position at which the next append should write, and the position at
    /// which the file should be truncated to discard any trailing corruption.
    valid_end: u64,
    /// Number of valid records found during the scan.
    record_count: u64,
    /// File offset at which the last valid record begins (so the byte range
    /// `[last_record_start, valid_end)` is exactly that record's on-disk bytes).
    /// 0 when no records were found. Used by the checkpoint layer to re-validate
    /// the boundary on O(1) startup (SEC-0044/SEC-0046).
    last_record_start: u64 = 0,
    /// `recoverUpToWithKey` only: the scan stopped because it reached a
    /// fully valid record with LSN > `until_lsn`, so `valid_end` is a real
    /// record boundary. False when it stopped at end of file or at a record
    /// it could not accept (SONNY-6628).
    stopped_at_watermark: bool = false,
};

// ============================================================================
// Public API
// ============================================================================

/// Scan `file` from the beginning, validating each record's CRC.
///
/// Stops at the first incomplete read (torn write) or CRC mismatch and
/// returns information about the last fully-valid record boundary.
///
/// The file position is left at the end of the last valid record
/// (i.e., at `valid_end`). The file is NOT truncated or otherwise modified.
///
/// `allocator` is used only for payload reads that exceed `STACK_READ_THRESHOLD`
/// (64 KB). For typical small payloads no heap allocation occurs.
///
/// This function handles **plaintext records only**.  For WAL files that may
/// contain encrypted records, use `recoverWithKey`.
pub fn recover(allocator: std.mem.Allocator, file: std.Io.File) !RecoveryInfo {
    return recoverWithKey(allocator, file, null);
}

/// Incremental recovery: scan `file` starting from a checkpoint position
/// rather than from byte 0 (PERF-0013).
///
/// The checkpoint provides the known-good state up to `start.valid_end`.
/// This function seeks to that position and continues the forward scan,
/// using `start.last_lsn` as the monotonicity baseline.
///
/// If the file is shorter than `start.valid_end`, returns `error.CheckpointStale`
/// so the caller can fall back to a full scan.
pub fn recoverFrom(
    allocator: std.mem.Allocator,
    file: std.Io.File,
    start: RecoveryInfo,
) !RecoveryInfo {
    return recoverFromWithKey(allocator, file, start, null);
}

/// Incremental recovery with encryption key support (PERF-0013).
///
/// Returns `error.CheckpointStale` if the file is shorter than
/// `start.valid_end`, indicating the checkpoint is no longer valid.
pub fn recoverFromWithKey(
    allocator: std.mem.Allocator,
    file: std.Io.File,
    start: RecoveryInfo,
    key: ?*const [32]u8,
) !RecoveryInfo {
    // Verify the file is at least as large as the checkpoint claims.
    const stat = try file.stat(std.Io.Threaded.global_single_threaded.io());
    if (stat.size < start.valid_end) return error.CheckpointStale;

    // Seek to the checkpoint position and scan forward.
    // 0.16 uses FileSource with positional I/O offset tracking.
    var src = record.FileSource.initAt(file, start.valid_end);

    // Seed the scan state from the checkpoint.
    // If the checkpoint has a non-zero last_lsn, ensure record_count > 0
    // so the monotonicity guard is active from the first incremental record.
    // Without this, a crafted record with LSN <= last_lsn appended after the
    // checkpoint would be accepted (SEC audit NEW-1).
    var info = start;
    if (info.last_lsn > 0 and info.record_count == 0) {
        info.record_count = 1;
    }

    // Reusable buffer for encrypted record reads (PERF-0016).
    var reuse_buf: ?[]u8 = null;
    defer if (reuse_buf) |buf| {
        encryption.secureZero(buf); // SEC-0029
        allocator.free(buf);
    };

    while (true) {
        var peek_buf: [encryption.DETECT_PEEK_SIZE]u8 = undefined;
        const peek_n = try src.readPositionalAll(std.Io.Threaded.global_single_threaded.io(), &peek_buf, 0);
        if (peek_n < encryption.DETECT_PEEK_SIZE) break;

        if (key != null and encryption.isEncrypted(&peek_buf)) {
            const blob_result = try encryption.readEncryptedBlobReuse(allocator, &src, &peek_buf, &reuse_buf) orelse break;
            const plaintext = encryption.decryptRecordInPlace(key.?, blob_result.blob) catch break;
            const rec = record.deserialize(plaintext) catch break;

            if (info.record_count > 0 and rec.lsn <= info.last_lsn) break;
            info.last_record_start = info.valid_end;
            info.last_lsn = rec.lsn;
            info.record_count += 1;
            info.valid_end += blob_result.total_on_disk;
        } else if (key != null) {
            break; // SEC-0038
        } else {
            const header_buf: [record.HEADER_SIZE]u8 = peek_buf;
            const lsn = std.mem.readInt(u64, header_buf[0..8], .little);
            const payload_len = std.mem.readInt(u32, header_buf[8..12], .little);
            const tail_len = @as(usize, payload_len) + record.CRC_SIZE;

            if (record.HEADER_SIZE + tail_len > record.MAX_RECORD_SIZE) break;

            if (tail_len <= STACK_READ_THRESHOLD + record.CRC_SIZE) {
                var stack_buf: [STACK_READ_THRESHOLD + record.CRC_SIZE]u8 = undefined;
                const tail = stack_buf[0..tail_len];
                const n = try src.readPositionalAll(std.Io.Threaded.global_single_threaded.io(), tail, 0);
                if (n < tail_len) break;
                if (!record.verifyCrc(header_buf, tail[0..payload_len], tail[payload_len..])) break;
            } else {
                const heap_buf = try allocator.alloc(u8, tail_len);
                defer allocator.free(heap_buf);
                const n = try src.readPositionalAll(std.Io.Threaded.global_single_threaded.io(), heap_buf, 0);
                if (n < tail_len) break;
                if (!record.verifyCrc(header_buf, heap_buf[0..payload_len], heap_buf[payload_len..])) break;
            }

            if (info.record_count > 0 and lsn <= info.last_lsn) break;
            info.last_record_start = info.valid_end;
            info.last_lsn = lsn;
            info.record_count += 1;
            info.valid_end += @as(u64, record.HEADER_SIZE) + @as(u64, payload_len) + @as(u64, record.CRC_SIZE);
        }
    }

    // seekTo removed in 0.16 — using positional I/O
    return info;
}

/// Scan `file` from the beginning, handling both plaintext and encrypted
/// records.
///
/// When `key` is non-null, any record that begins with the encryption magic
/// bytes is decrypted so that the inner LSN can be extracted.  If `key` is
/// null the function behaves identically to `recover` (plaintext-only).
///
/// All other semantics (stopping at the first invalid record, not modifying
/// the file, etc.) are the same as `recover`.
pub fn recoverWithKey(
    allocator: std.mem.Allocator,
    file: std.Io.File,
    key: ?*const [32]u8,
) !RecoveryInfo {
    return scanForward(allocator, file, key, null, null);
}

/// Scan `file` from the beginning like `recoverWithKey`, but stop at the first
/// fully-valid record whose LSN is greater than `until_lsn`. The returned
/// `valid_end` is the byte offset immediately after the last record with
/// LSN <= `until_lsn`, and `last_lsn` is that record's LSN.
///
/// This is the validated boundary-finder used by `WriteAheadLog.truncateAfter`
/// (SEC-0041): it inherits the full CRC, AEAD, LSN-monotonicity, and
/// encrypted/plaintext detection of the recovery scan, so a corrupt or crafted
/// tail can never drive truncation past a valid record boundary, and encrypted
/// records are parsed correctly rather than misread as plaintext headers.
///
/// `until_lsn == 0` keeps no records (valid_end == 0).
pub fn recoverUpToWithKey(
    allocator: std.mem.Allocator,
    file: std.Io.File,
    key: ?*const [32]u8,
    until_lsn: u64,
) !RecoveryInfo {
    return scanForward(allocator, file, key, until_lsn, null);
}

/// Where a validated scan crosses an LSN watermark. Filled in by
/// `scanSplitWithKey` for compaction (SONNY-6620).
pub const Split = struct {
    /// Records with LSN <= `up_to_lsn` are below the watermark.
    up_to_lsn: u64,
    /// File offset of the first record with LSN > `up_to_lsn`, or null if
    /// no valid record is above the watermark.
    first_kept_offset: ?u64 = null,
    /// Number of valid records with LSN > `up_to_lsn`.
    records_kept: u64 = 0,
};

/// Check large plaintext logs in bounded windows. Compaction runs with the
/// WAL locked. A long serial walk otherwise stalls even unrelated readers
/// behind the graph checkpoint. The existing streaming scan still handles
/// encrypted logs, small files, large individual records and all partial or
/// invalid input. This fast path never reports a prefix.
const CompleteScan = struct {
    const max_lanes = 4;
    const window = 8 * 1024 * 1024;
    const min_file = 1024 * 1024;

    const Part = struct {
        bytes: []const u8,
        ok: bool = false,

        fn check(self: *Part) void {
            var rest = self.bytes;
            while (rest.len != 0) {
                // The caller has already bounded every frame. Deserialize
                // every complete record including its normal integrity check.
                const rec = record.deserialize(rest) catch return;
                rest = rest[record.MIN_RECORD_SIZE + rec.payload.len ..];
            }
            self.ok = true;
        }
    };

    fn verified(parts: []Part) bool {
        var threads: [max_lanes - 1]std.Thread = undefined;
        var n: usize = 0;
        while (n + 1 < parts.len) : (n += 1) {
            threads[n] = std.Thread.spawn(.{}, Part.check, .{&parts[n]}) catch break;
        }
        for (parts[n..]) |*part| part.check();
        for (threads[0..n]) |worker| worker.join();
        for (parts) |part| if (!part.ok) return false;
        return true;
    }

    fn run(allocator: std.mem.Allocator, file: std.Io.File, split: *Split) !?RecoveryInfo {
        if (@import("builtin").single_threaded) return null;
        const io = std.Io.Threaded.global_single_threaded.io();
        const size = file.length(io) catch return null;
        if (size < min_file) return null;
        const lanes = @min(max_lanes, std.Thread.getCpuCount() catch 1);
        if (lanes < 2) return null;
        const buf = allocator.alloc(u8, @intCast(@min(size, window))) catch return null;
        defer allocator.free(buf);

        var pending = split.*;
        var info = RecoveryInfo{ .last_lsn = 0, .record_count = 0, .valid_end = 0 };
        while (info.valid_end < size) {
            const want: usize = @intCast(@min(size - info.valid_end, buf.len));
            if (try file.readPositionalAll(io, buf[0..want], info.valid_end) != want) return null;
            var parts: [max_lanes]Part = undefined;
            var n: usize = 0;
            var start: usize = 0;
            var pos: usize = 0;
            // Partition only at record boundaries. Keep LSN validation and
            // watermark bookkeeping in file order. The split is published
            // only after every byte in every window has passed validation.
            while (want - pos >= record.MIN_RECORD_SIZE) {
                const len = std.mem.readInt(u32, buf[pos + 8 ..][0..4], .little);
                if (len > record.MAX_RECORD_SIZE - record.MIN_RECORD_SIZE) return null;
                const frame = record.MIN_RECORD_SIZE + len;
                if (frame > want - pos) break;
                const lsn = std.mem.readInt(u64, buf[pos..][0..8], .little);
                if (info.record_count > 0 and lsn <= info.last_lsn) return null;
                info.last_lsn = lsn;
                info.last_record_start = info.valid_end;
                info.valid_end += frame;
                info.record_count += 1;
                noteSplit(&pending, &info);
                pos += frame;
                if (n + 1 < lanes and pos >= want * (n + 1) / lanes) {
                    parts[n] = .{ .bytes = buf[start..pos] };
                    start = pos;
                    n += 1;
                }
            }
            if (pos == 0) return null;
            if (start < pos) {
                parts[n] = .{ .bytes = buf[start..pos] };
                n += 1;
            }
            if (!verified(parts[0..n])) return null;
            // At a window boundary, read the next partial record from its
            // beginning. A record larger than the window takes the serial path.
        }
        if (try file.length(io) != size) return null;
        split.* = pending;
        return info;
    }
};

/// Scan `file` from the beginning exactly like `recoverWithKey` (CRC, AEAD,
/// LSN monotonicity, SEC-0038 mode check) and record in `split` where the
/// valid records cross `split.up_to_lsn`. The caller compares the returned
/// `valid_end` with the file length to tell whether every byte was a valid
/// record.
pub fn scanSplitWithKey(
    allocator: std.mem.Allocator,
    file: std.Io.File,
    key: ?*const [32]u8,
    split: *Split,
) !RecoveryInfo {
    if (key == null) {
        if (try CompleteScan.run(allocator, file, split)) |complete| return complete;
    }
    return scanForward(allocator, file, key, null, split);
}

/// Shared forward scan for `recoverWithKey` (`until_lsn == null`, scan to EOF),
/// `recoverUpToWithKey` (stop after the last record with LSN <= until_lsn) and
/// `scanSplitWithKey` (scan to EOF, tracking the watermark crossing).
fn scanForward(
    allocator: std.mem.Allocator,
    file: std.Io.File,
    key: ?*const [32]u8,
    until_lsn: ?u64,
    split: ?*Split,
) !RecoveryInfo {
    // 0.16 uses FileSource with positional I/O offset tracking from byte 0.
    var src = record.FileSource.init(file);

    var info = RecoveryInfo{
        .last_lsn = 0,
        .valid_end = 0,
        .record_count = 0,
    };

    // Reusable buffer for encrypted record reads — avoids per-record
    // allocation churn during scan (PERF-0016).
    var reuse_buf: ?[]u8 = null;
    defer if (reuse_buf) |buf| {
        encryption.secureZero(buf); // SEC-0029
        allocator.free(buf);
    };

    // Allocate the plaintext scratch once per scan. A fresh 64 KiB scratch
    // inside the loop fills the whole array for every small record in
    // safety builds. A short tail always ends the scan before verification
    // or advancement, regardless of bytes left from the previous record.
    var stack_buf: [STACK_READ_THRESHOLD + record.CRC_SIZE]u8 = undefined;
    while (true) {
        // ── Peek: detect encrypted vs plaintext ──────────────────────────────
        // Read DETECT_PEEK_SIZE bytes (blob_len + magic) to decide which
        // parsing path to take (QA-0014).
        var peek_buf: [encryption.DETECT_PEEK_SIZE]u8 = undefined;
        const peek_n = try src.readPositionalAll(std.Io.Threaded.global_single_threaded.io(), &peek_buf, 0);
        if (peek_n < encryption.DETECT_PEEK_SIZE) {
            // EOF or torn write — stop scanning.
            break;
        }

        if (key != null and encryption.isEncrypted(&peek_buf)) {
            // ── Encrypted record path (QA-0002: shared reader, PERF-0016: reuse buffer) ──
            const blob_result = try encryption.readEncryptedBlobReuse(allocator, &src, &peek_buf, &reuse_buf) orelse break;

            // Decrypt in-place to get the inner plaintext record bytes (PERF-0003).
            const plaintext = encryption.decryptRecordInPlace(key.?, blob_result.blob) catch {
                break; // decryption failure — treat as end-of-valid-log
            };

            // Deserialize the inner record to extract the LSN and verify CRC.
            const rec = record.deserialize(plaintext) catch {
                break; // inner record corrupt
            };

            // ── Valid encrypted record — update scan state ─────────────────
            // Stop before including a record past the truncation watermark
            // (SEC-0041). The record is fully validated above, so the boundary
            // is real; we simply do not advance valid_end past it.
            if (until_lsn) |max| if (rec.lsn > max) {
                info.stopped_at_watermark = true;
                break;
            };
            // Reject non-monotonic LSNs as corruption (SEC-0022).
            if (info.record_count > 0 and rec.lsn <= info.last_lsn) break;
            info.last_record_start = info.valid_end;
            info.last_lsn = rec.lsn;
            info.record_count += 1;
            info.valid_end += blob_result.total_on_disk;
            if (split) |sp| noteSplit(sp, &info);
        } else if (key != null) {
            // SEC-0038: encryption key is configured but record lacks magic
            // bytes — reject to prevent plaintext record injection into an
            // encrypted WAL. Stop scanning; treat as end-of-valid-log.
            break;
        } else {
            // ── Plaintext record path (no encryption key) ───────────────────
            // The 12 bytes we just read are the standard header.
            const header_buf: [record.HEADER_SIZE]u8 = peek_buf;

            const lsn = std.mem.readInt(u64, header_buf[0..8], .little);
            const payload_len = std.mem.readInt(u32, header_buf[8..12], .little);
            const tail_len = @as(usize, payload_len) + record.CRC_SIZE;

            // Reject unreasonably large records to prevent OOM (SEC-0004).
            if (record.HEADER_SIZE + tail_len > record.MAX_RECORD_SIZE) break;

            if (tail_len <= STACK_READ_THRESHOLD + record.CRC_SIZE) {
                const tail = stack_buf[0..tail_len];

                const n = try src.readPositionalAll(std.Io.Threaded.global_single_threaded.io(), tail, 0);
                if (n < tail_len) break;

                if (!record.verifyCrc(header_buf, tail[0..payload_len], tail[payload_len..])) break;
            } else {
                const heap_buf = try allocator.alloc(u8, tail_len);
                defer allocator.free(heap_buf);

                const n = try src.readPositionalAll(std.Io.Threaded.global_single_threaded.io(), heap_buf, 0);
                if (n < tail_len) break;

                const payload_slice = heap_buf[0..payload_len];
                const crc_slice = heap_buf[payload_len..];
                if (!record.verifyCrc(header_buf, payload_slice, crc_slice)) break;
            }

            // Stop before including a record past the truncation watermark
            // (SEC-0041). CRC has been verified above, so the boundary is real.
            if (until_lsn) |max| if (lsn > max) {
                info.stopped_at_watermark = true;
                break;
            };
            // Reject non-monotonic LSNs as corruption (SEC-0022).
            if (info.record_count > 0 and lsn <= info.last_lsn) break;
            info.last_record_start = info.valid_end;
            info.last_lsn = lsn;
            info.record_count += 1;
            info.valid_end += @as(u64, record.HEADER_SIZE) + @as(u64, payload_len) + @as(u64, record.CRC_SIZE);
            if (split) |sp| noteSplit(sp, &info);
        }
    }

    // Explicitly position file at valid_end so callers can rely on the
    // documented guarantee without depending on scan-loop internals (QA-0027).
    // seekTo removed in 0.16 — using positional I/O

    return info;
}

/// Account the record just accepted into `info` against the watermark.
fn noteSplit(split: *Split, info: *const RecoveryInfo) void {
    if (info.last_lsn <= split.up_to_lsn) return;
    if (split.first_kept_offset == null) split.first_kept_offset = info.last_record_start;
    split.records_kept += 1;
}

/// Re-validate that a checkpoint's claimed boundary lands on a real, intact
/// record in `file` before the O(1) startup path trusts the unscanned prefix
/// (SEC-0044/SEC-0046). Reads exactly the last record
/// `[last_record_start, valid_end)` and confirms it is a well-formed record —
/// CRC-verified for plaintext, AEAD-verified for encrypted — whose LSN equals
/// `last_lsn` and that ends exactly at `valid_end`.
///
/// A stale, cross-WAL, or forged checkpoint will not line up with a real record
/// boundary in the current file, so this returns false and the caller falls
/// back to a full scan. The checkpoint's CRC-32 is not a MAC; this content
/// re-check is what makes trusting the prefix sound. For encrypted WALs the
/// AEAD tag additionally authenticates the boundary with the caller's key.
///
/// `allocator` is used only for last records larger than the stack threshold.
pub fn validateCheckpointBoundary(
    allocator: std.mem.Allocator,
    file: std.Io.File,
    key: ?*const [32]u8,
    last_lsn: u64,
    valid_end: u64,
    last_record_start: u64,
) bool {
    const io = std.Io.Threaded.global_single_threaded.io();

    // An empty WAL (valid_end == 0) has no record to anchor on. The checkpoint
    // still legitimately carries the high-water `last_lsn` (e.g. after compacting
    // every record away) as the monotonicity baseline, so we accept any last_lsn
    // here but require no bogus record anchor. A non-zero baseline only tightens
    // the monotonicity gate on the next append (the safe direction).
    if (valid_end == 0) return last_record_start == 0;
    // The last record must begin strictly before the boundary it ends at.
    if (last_record_start >= valid_end) return false;

    var src = record.FileSource.initAt(file, last_record_start);

    var peek_buf: [encryption.DETECT_PEEK_SIZE]u8 = undefined;
    const peek_n = src.readPositionalAll(io, &peek_buf, 0) catch return false;
    if (peek_n < encryption.DETECT_PEEK_SIZE) return false;

    if (key != null and encryption.isEncrypted(&peek_buf)) {
        var reuse: ?[]u8 = null;
        defer if (reuse) |b| {
            encryption.secureZero(b);
            allocator.free(b);
        };
        const blob_result = (encryption.readEncryptedBlobReuse(allocator, &src, &peek_buf, &reuse) catch return false) orelse return false;
        const plaintext = encryption.decryptRecordInPlace(key.?, blob_result.blob) catch return false;
        const rec = record.deserialize(plaintext) catch return false;
        if (rec.lsn != last_lsn) return false;
        if (last_record_start + blob_result.total_on_disk != valid_end) return false;
        return true;
    } else if (key != null) {
        // Encrypted WAL but the last record is not encrypted — reject (SEC-0038).
        return false;
    } else {
        const header_buf: [record.HEADER_SIZE]u8 = peek_buf;
        const lsn = std.mem.readInt(u64, header_buf[0..8], .little);
        const payload_len = std.mem.readInt(u32, header_buf[8..12], .little);
        const tail_len = @as(usize, payload_len) + record.CRC_SIZE;

        if (record.HEADER_SIZE + tail_len > record.MAX_RECORD_SIZE) return false;
        // The record must end exactly at the claimed boundary.
        if (last_record_start + record.HEADER_SIZE + tail_len != valid_end) return false;
        if (lsn != last_lsn) return false;

        if (tail_len <= STACK_READ_THRESHOLD + record.CRC_SIZE) {
            var stack_buf: [STACK_READ_THRESHOLD + record.CRC_SIZE]u8 = undefined;
            const tail = stack_buf[0..tail_len];
            const n = src.readPositionalAll(io, tail, 0) catch return false;
            if (n < tail_len) return false;
            return record.verifyCrc(header_buf, tail[0..payload_len], tail[payload_len..]);
        } else {
            const heap_buf = allocator.alloc(u8, tail_len) catch return false;
            defer allocator.free(heap_buf);
            const n = src.readPositionalAll(io, heap_buf, 0) catch return false;
            if (n < tail_len) return false;
            return record.verifyCrc(header_buf, heap_buf[0..payload_len], heap_buf[payload_len..]);
        }
    }
}

// verifyCrc moved to record.zig (QA-0015) — use record.verifyCrc.

// ============================================================================
// Tests
// ============================================================================

test "recover: empty file returns zero state" {
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const file = try tmp.dir.createFile(std.Io.Threaded.global_single_threaded.io(), "wal.log", .{ .read = true });
    defer file.close(std.Io.Threaded.global_single_threaded.io());

    const info = try recover(allocator, file);

    try std.testing.expectEqual(@as(u64, 0), info.last_lsn);
    try std.testing.expectEqual(@as(u64, 0), info.valid_end);
    try std.testing.expectEqual(@as(u64, 0), info.record_count);
}

test "recover: single valid record" {
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const file = try tmp.dir.createFile(std.Io.Threaded.global_single_threaded.io(), "wal.log", .{ .read = true });
    defer file.close(std.Io.Threaded.global_single_threaded.io());

    const payload = "hello, WAL!";
    const bytes_written = try record.writeToFile(allocator, file, 1, payload);

    const info = try recover(allocator, file);

    try std.testing.expectEqual(@as(u64, 1), info.last_lsn);
    try std.testing.expectEqual(@as(u64, bytes_written), info.valid_end);
    try std.testing.expectEqual(@as(u64, 1), info.record_count);
}

test "recover: multiple records" {
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const file = try tmp.dir.createFile(std.Io.Threaded.global_single_threaded.io(), "wal.log", .{ .read = true });
    defer file.close(std.Io.Threaded.global_single_threaded.io());

    var total_bytes: u64 = 0;
    total_bytes += try record.writeToFile(allocator, file, 1, "alpha");
    total_bytes += try record.writeToFile(allocator, file, 2, "beta");
    total_bytes += try record.writeToFile(allocator, file, 3, "gamma");

    const info = try recover(allocator, file);

    try std.testing.expectEqual(@as(u64, 3), info.last_lsn);
    try std.testing.expectEqual(total_bytes, info.valid_end);
    try std.testing.expectEqual(@as(u64, 3), info.record_count);
}

test "recover: torn write — incomplete header" {
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const file = try tmp.dir.createFile(std.Io.Threaded.global_single_threaded.io(), "wal.log", .{ .read = true });
    defer file.close(std.Io.Threaded.global_single_threaded.io());

    // Write one valid record, then append only 6 bytes of what would be a
    // second header (incomplete — the header is 12 bytes).
    const bytes_written = try record.writeToFile(allocator, file, 1, "good");
    try file.writeStreamingAll(std.Io.Threaded.global_single_threaded.io(), &[_]u8{ 0x02, 0x00, 0x00, 0x00, 0x00, 0x00 }); // partial header

    const info = try recover(allocator, file);

    // Only the first record is valid; the incomplete header is torn.
    try std.testing.expectEqual(@as(u64, 1), info.last_lsn);
    try std.testing.expectEqual(bytes_written, info.valid_end);
    try std.testing.expectEqual(@as(u64, 1), info.record_count);
}

test "recover: torn write — valid record then incomplete payload" {
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const file = try tmp.dir.createFile(std.Io.Threaded.global_single_threaded.io(), "wal.log", .{ .read = true });
    defer file.close(std.Io.Threaded.global_single_threaded.io());

    // Write one valid record.
    const bytes_written = try record.writeToFile(allocator, file, 1, "good");

    // Write a complete header for a second record (claiming 10 bytes of
    // payload), but provide only 4 bytes of that payload — torn write.
    var torn_header: [record.HEADER_SIZE]u8 = undefined;
    std.mem.writeInt(u64, torn_header[0..8], 2, .little);
    std.mem.writeInt(u32, torn_header[8..12], 10, .little);
    try file.writeStreamingAll(std.Io.Threaded.global_single_threaded.io(), &torn_header);
    try file.writeStreamingAll(std.Io.Threaded.global_single_threaded.io(), &[_]u8{ 0xDE, 0xAD, 0xBE, 0xEF }); // only 4 of 10 payload bytes

    const info = try recover(allocator, file);

    // Only the first record is valid.
    try std.testing.expectEqual(@as(u64, 1), info.last_lsn);
    try std.testing.expectEqual(bytes_written, info.valid_end);
    try std.testing.expectEqual(@as(u64, 1), info.record_count);
}

test "recover: corrupt CRC stops scan" {
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const file = try tmp.dir.createFile(std.Io.Threaded.global_single_threaded.io(), "wal.log", .{ .read = true });
    defer file.close(std.Io.Threaded.global_single_threaded.io());

    // Write one valid record.
    const bytes_written = try record.writeToFile(allocator, file, 1, "good");

    // Serialize a second record, corrupt its CRC, then write it.
    const payload = "corrupt";
    const second_buf = try record.serialize(allocator, 2, payload);
    defer allocator.free(second_buf);

    // Flip a bit in the CRC footer (last 4 bytes).
    var corrupt_buf = try allocator.dupe(u8, second_buf);
    defer allocator.free(corrupt_buf);
    corrupt_buf[corrupt_buf.len - 1] ^= 0xFF;

    try file.writeStreamingAll(std.Io.Threaded.global_single_threaded.io(), corrupt_buf);

    const info = try recover(allocator, file);

    // Only the first record is valid; the second has a bad CRC.
    try std.testing.expectEqual(@as(u64, 1), info.last_lsn);
    try std.testing.expectEqual(bytes_written, info.valid_end);
    try std.testing.expectEqual(@as(u64, 1), info.record_count);
}

test "recover: non-monotonic LSN stops scan (SEC-0022)" {
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const file = try tmp.dir.createFile(std.Io.Threaded.global_single_threaded.io(), "wal.log", .{ .read = true });
    defer file.close(std.Io.Threaded.global_single_threaded.io());

    // Write 3 records with monotonic LSNs: 1, 2, 3.
    const first_size = try record.writeToFile(allocator, file, 1, "one");
    const second_size = try record.writeToFile(allocator, file, 2, "two");
    _ = second_size;
    _ = try record.writeToFile(allocator, file, 3, "three");

    // Overwrite the second record's LSN with 1 (non-monotonic: 1 <= 1).
    // Write at the start of the second record using positional I/O.
    const io = std.Io.Threaded.global_single_threaded.io();
    var lsn_buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &lsn_buf, 1, .little);
    try file.writePositionalAll(io, &lsn_buf, first_size);

    // Now rewrite the CRC of the second record so it's valid for the modified LSN.
    // Read the full modified second record from its start offset.
    const payload_str = "two";
    const rec_size = record.HEADER_SIZE + payload_str.len + record.CRC_SIZE;
    var rec_buf: [record.HEADER_SIZE + 3 + record.CRC_SIZE]u8 = undefined;
    const n = try file.readPositionalAll(io, rec_buf[0..rec_size], first_size);
    if (n < rec_size) return error.Unexpected;

    // Recompute CRC over header + payload.
    // fips-exempt: non-security — CRC32 record framing checksum (test helper),
    // not an adversary-resistant integrity primitive.
    const crc = std.hash.crc.Crc32IsoHdlc.hash(rec_buf[0 .. record.HEADER_SIZE + payload_str.len]);
    std.mem.writeInt(u32, rec_buf[record.HEADER_SIZE + payload_str.len ..][0..4], crc, .little);

    // Write the fixed record back at the same position.
    try file.writePositionalAll(io, rec_buf[0..rec_size], first_size);

    // Recovery should stop at the non-monotonic record (LSN 1 <= 1).
    const info = try recover(allocator, file);

    try std.testing.expectEqual(@as(u64, 1), info.last_lsn);
    try std.testing.expectEqual(@as(u64, first_size), info.valid_end);
    try std.testing.expectEqual(@as(u64, 1), info.record_count);
}

test "recover: oversized payload_len stops scan (SEC-0004/QA-0024)" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const file = try tmp.dir.createFile(std.Io.Threaded.global_single_threaded.io(), "wal.log", .{ .read = true });
    defer file.close(std.Io.Threaded.global_single_threaded.io());

    // Write one valid record.
    const bytes_written = try record.writeToFile(allocator, file, 1, "good");

    // Write a crafted header claiming a payload larger than MAX_RECORD_SIZE.
    var bad_header: [record.HEADER_SIZE]u8 = undefined;
    std.mem.writeInt(u64, bad_header[0..8], 2, .little); // LSN 2
    // payload_len that makes total > MAX_RECORD_SIZE:
    // MAX_RECORD_SIZE = 16 * 1024 * 1024, minus HEADER_SIZE(12) minus CRC_SIZE(4) + 1
    const huge_len: u32 = @intCast(record.MAX_RECORD_SIZE - record.HEADER_SIZE - record.CRC_SIZE + 1);
    std.mem.writeInt(u32, bad_header[8..12], huge_len, .little);
    try file.writeStreamingAll(std.Io.Threaded.global_single_threaded.io(), &bad_header);

    const info = try recover(allocator, file);

    // Only the first record is valid; the oversized one is rejected.
    try std.testing.expectEqual(@as(u64, 1), info.last_lsn);
    try std.testing.expectEqual(@as(u64, bytes_written), info.valid_end);
    try std.testing.expectEqual(@as(u64, 1), info.record_count);
}

// ============================================================================
// Encrypted recovery tests (QA-0018)
// ============================================================================

/// Deterministic test key for encrypted recovery tests.
const test_key = encryption.test_key;

test "recoverWithKey: empty file returns zero state (QA-0018)" {
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const file = try tmp.dir.createFile(std.Io.Threaded.global_single_threaded.io(), "wal.log", .{ .read = true });
    defer file.close(std.Io.Threaded.global_single_threaded.io());

    const key = test_key;
    const info = try recoverWithKey(allocator, file, &key);

    try std.testing.expectEqual(@as(u64, 0), info.last_lsn);
    try std.testing.expectEqual(@as(u64, 0), info.valid_end);
    try std.testing.expectEqual(@as(u64, 0), info.record_count);
}

test "recoverWithKey: single encrypted record (QA-0018)" {
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const file = try tmp.dir.createFile(std.Io.Threaded.global_single_threaded.io(), "wal.log", .{ .read = true });
    defer file.close(std.Io.Threaded.global_single_threaded.io());

    const key = test_key;
    const bytes_written = try encryption.encryptAndWriteToFile(allocator, file, &key, 1, "hello encrypted");

    const info = try recoverWithKey(allocator, file, &key);

    try std.testing.expectEqual(@as(u64, 1), info.last_lsn);
    try std.testing.expectEqual(@as(u64, bytes_written), info.valid_end);
    try std.testing.expectEqual(@as(u64, 1), info.record_count);
}

test "recoverWithKey: multiple encrypted records (QA-0018)" {
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const file = try tmp.dir.createFile(std.Io.Threaded.global_single_threaded.io(), "wal.log", .{ .read = true });
    defer file.close(std.Io.Threaded.global_single_threaded.io());

    const key = test_key;
    var total_bytes: u64 = 0;
    total_bytes += try encryption.encryptAndWriteToFile(allocator, file, &key, 1, "alpha");
    total_bytes += try encryption.encryptAndWriteToFile(allocator, file, &key, 2, "beta");
    total_bytes += try encryption.encryptAndWriteToFile(allocator, file, &key, 3, "gamma");

    const info = try recoverWithKey(allocator, file, &key);

    try std.testing.expectEqual(@as(u64, 3), info.last_lsn);
    try std.testing.expectEqual(total_bytes, info.valid_end);
    try std.testing.expectEqual(@as(u64, 3), info.record_count);
}

test "recoverWithKey: torn write — incomplete header (QA-0018)" {
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const file = try tmp.dir.createFile(std.Io.Threaded.global_single_threaded.io(), "wal.log", .{ .read = true });
    defer file.close(std.Io.Threaded.global_single_threaded.io());

    const key = test_key;
    // Write one valid encrypted record, then append only 6 bytes of what
    // would be a second record (incomplete — the peek/header is 12 bytes).
    const bytes_written = try encryption.encryptAndWriteToFile(allocator, file, &key, 1, "good");
    try file.writeStreamingAll(std.Io.Threaded.global_single_threaded.io(), &[_]u8{ 0x02, 0x00, 0x00, 0x00, 0x00, 0x00 }); // partial header

    const info = try recoverWithKey(allocator, file, &key);

    // Only the first record is valid; the incomplete header is torn.
    try std.testing.expectEqual(@as(u64, 1), info.last_lsn);
    try std.testing.expectEqual(@as(u64, bytes_written), info.valid_end);
    try std.testing.expectEqual(@as(u64, 1), info.record_count);
}

test "recoverWithKey: torn write — valid record then incomplete payload (QA-0018)" {
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const file = try tmp.dir.createFile(std.Io.Threaded.global_single_threaded.io(), "wal.log", .{ .read = true });
    defer file.close(std.Io.Threaded.global_single_threaded.io());

    const key = test_key;
    // Write one valid encrypted record.
    const bytes_written = try encryption.encryptAndWriteToFile(allocator, file, &key, 1, "good");

    // Write a fake encrypted record header that claims a large blob_len but
    // only provide a few bytes of data — simulating a torn write mid-record.
    var torn_header: [encryption.DETECT_PEEK_SIZE]u8 = undefined;
    // blob_len = 100 (claiming 100 bytes of content after blob_len field)
    std.mem.writeInt(u32, torn_header[0..4], 100, .little);
    // Write the encryption magic so it's recognised as an encrypted record.
    @memcpy(torn_header[4..12], &encryption.MAGIC);
    try file.writeStreamingAll(std.Io.Threaded.global_single_threaded.io(), &torn_header);
    // Only 4 bytes of the remaining 100 — torn write.
    try file.writeStreamingAll(std.Io.Threaded.global_single_threaded.io(), &[_]u8{ 0xDE, 0xAD, 0xBE, 0xEF });

    const info = try recoverWithKey(allocator, file, &key);

    // Only the first record is valid.
    try std.testing.expectEqual(@as(u64, 1), info.last_lsn);
    try std.testing.expectEqual(@as(u64, bytes_written), info.valid_end);
    try std.testing.expectEqual(@as(u64, 1), info.record_count);
}

test "recoverWithKey: decryption failure stops scan (QA-0018)" {
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const file = try tmp.dir.createFile(std.Io.Threaded.global_single_threaded.io(), "wal.log", .{ .read = true });
    defer file.close(std.Io.Threaded.global_single_threaded.io());

    const key = test_key;
    // Write one valid encrypted record.
    const bytes_written = try encryption.encryptAndWriteToFile(allocator, file, &key, 1, "good");

    // Write garbage bytes that look like an encrypted record (valid blob_len
    // and magic) but contain random ciphertext that will fail decryption.
    const garbage_payload_len = 20;
    const garbage_blob_len: u32 = @intCast(encryption.MAGIC_SIZE + encryption.NONCE_SIZE + encryption.TAG_SIZE + garbage_payload_len);
    var garbage: [encryption.BLOB_LEN_SIZE + encryption.MAGIC_SIZE + encryption.NONCE_SIZE + encryption.TAG_SIZE + garbage_payload_len]u8 = undefined;
    // Fill with deterministic garbage.
    for (&garbage, 0..) |*b, i| {
        b.* = @intCast(i % 256);
    }
    // Set valid blob_len and magic so isEncrypted returns true.
    std.mem.writeInt(u32, garbage[0..4], garbage_blob_len, .little);
    @memcpy(garbage[4..12], &encryption.MAGIC);
    try file.writeStreamingAll(std.Io.Threaded.global_single_threaded.io(), &garbage);

    const info = try recoverWithKey(allocator, file, &key);

    // Only the first record is valid; the second fails decryption.
    try std.testing.expectEqual(@as(u64, 1), info.last_lsn);
    try std.testing.expectEqual(@as(u64, bytes_written), info.valid_end);
    try std.testing.expectEqual(@as(u64, 1), info.record_count);
}

test "recoverWithKey: non-monotonic LSN stops scan (SEC-0022, QA-0018)" {
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const file = try tmp.dir.createFile(std.Io.Threaded.global_single_threaded.io(), "wal.log", .{ .read = true });
    defer file.close(std.Io.Threaded.global_single_threaded.io());

    const key = test_key;
    // Write two encrypted records with monotonic LSNs: 1, 2.
    const first_size = try encryption.encryptAndWriteToFile(allocator, file, &key, 1, "one");
    const second_size = try encryption.encryptAndWriteToFile(allocator, file, &key, 2, "two");

    // Write a third encrypted record with LSN 1 (non-monotonic: 1 <= 2).
    // encryptAndWriteToFile embeds the LSN inside the encrypted payload,
    // so recovery will decrypt and find the regressed LSN.
    _ = try encryption.encryptAndWriteToFile(allocator, file, &key, 1, "regression");

    const info = try recoverWithKey(allocator, file, &key);

    // Recovery should accept records 1 and 2, then stop at the third
    // because LSN 1 <= 2.
    try std.testing.expectEqual(@as(u64, 2), info.last_lsn);
    try std.testing.expectEqual(@as(u64, first_size + second_size), info.valid_end);
    try std.testing.expectEqual(@as(u64, 2), info.record_count);
}

test "recoverWithKey: plaintext records rejected when key is present (SEC-0038)" {
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const file = try tmp.dir.createFile(std.Io.Threaded.global_single_threaded.io(), "wal.log", .{ .read = true });
    defer file.close(std.Io.Threaded.global_single_threaded.io());

    // Write plaintext records (no encryption).
    _ = try record.writeToFile(allocator, file, 1, "plain-1");
    _ = try record.writeToFile(allocator, file, 2, "plain-2");

    // Recover with an encryption key — should reject all plaintext records.
    const key = test_key;
    const info = try recoverWithKey(allocator, file, &key);

    try std.testing.expectEqual(@as(u64, 0), info.last_lsn);
    try std.testing.expectEqual(@as(u64, 0), info.valid_end);
    try std.testing.expectEqual(@as(u64, 0), info.record_count);
}

test "recoverWithKey: encrypted then plaintext stops at boundary (SEC-0038)" {
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const file = try tmp.dir.createFile(std.Io.Threaded.global_single_threaded.io(), "wal.log", .{ .read = true });
    defer file.close(std.Io.Threaded.global_single_threaded.io());

    const key = test_key;

    // Write 2 encrypted records, then 1 plaintext record.
    const enc1 = try encryption.encryptAndWriteToFile(allocator, file, &key, 1, "enc-1");
    const enc2 = try encryption.encryptAndWriteToFile(allocator, file, &key, 2, "enc-2");
    _ = try record.writeToFile(allocator, file, 3, "plain-3");

    // Recovery should accept the 2 encrypted records, then stop at the
    // plaintext record because the key is present.
    const info = try recoverWithKey(allocator, file, &key);

    try std.testing.expectEqual(@as(u64, 2), info.last_lsn);
    try std.testing.expectEqual(@as(u64, enc1 + enc2), info.valid_end);
    try std.testing.expectEqual(@as(u64, 2), info.record_count);
}

// ============================================================================
// Incremental recovery tests (PERF-0013)
// ============================================================================

test "recoverFrom: exact checkpoint — no additional records" {
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const file = try tmp.dir.createFile(std.Io.Threaded.global_single_threaded.io(), "wal.log", .{ .read = true });
    defer file.close(std.Io.Threaded.global_single_threaded.io());

    _ = try record.writeToFile(allocator, file, 1, "one");
    _ = try record.writeToFile(allocator, file, 2, "two");

    // Get the full recovery state.
    const full_info = try recover(allocator, file);

    // Incremental from the same state — should return unchanged.
    const inc_info = try recoverFrom(allocator, file, full_info);
    try std.testing.expectEqual(full_info.last_lsn, inc_info.last_lsn);
    try std.testing.expectEqual(full_info.valid_end, inc_info.valid_end);
    try std.testing.expectEqual(full_info.record_count, inc_info.record_count);
}

test "recoverFrom: picks up new records after checkpoint" {
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const file = try tmp.dir.createFile(std.Io.Threaded.global_single_threaded.io(), "wal.log", .{ .read = true });
    defer file.close(std.Io.Threaded.global_single_threaded.io());

    _ = try record.writeToFile(allocator, file, 1, "one");
    _ = try record.writeToFile(allocator, file, 2, "two");

    // Snapshot after 2 records.
    const ckpt = try recover(allocator, file);

    // Seek to end and write 2 more records.
    // seekTo removed in 0.16 — using positional I/O
    _ = try record.writeToFile(allocator, file, 3, "three");
    _ = try record.writeToFile(allocator, file, 4, "four");

    // Incremental recovery should find the 2 new records.
    const inc_info = try recoverFrom(allocator, file, ckpt);
    try std.testing.expectEqual(@as(u64, 4), inc_info.last_lsn);
    try std.testing.expectEqual(@as(u64, 4), inc_info.record_count);
}

test "recoverFrom: stale checkpoint returns error" {
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const file = try tmp.dir.createFile(std.Io.Threaded.global_single_threaded.io(), "wal.log", .{ .read = true });
    defer file.close(std.Io.Threaded.global_single_threaded.io());

    _ = try record.writeToFile(allocator, file, 1, "one");

    // Create a checkpoint claiming more data than the file has.
    const stale_ckpt = RecoveryInfo{
        .last_lsn = 100,
        .valid_end = 99999,
        .record_count = 50,
    };

    const result = recoverFrom(allocator, file, stale_ckpt);
    try std.testing.expectError(error.CheckpointStale, result);
}

test "recoverFromWithKey: incremental encrypted recovery (PERF-0013)" {
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const file = try tmp.dir.createFile(std.Io.Threaded.global_single_threaded.io(), "wal.log", .{ .read = true });
    defer file.close(std.Io.Threaded.global_single_threaded.io());

    const key = test_key;
    _ = try encryption.encryptAndWriteToFile(allocator, file, &key, 1, "enc-one");
    _ = try encryption.encryptAndWriteToFile(allocator, file, &key, 2, "enc-two");

    // Checkpoint after 2 encrypted records.
    const ckpt = try recoverWithKey(allocator, file, &key);

    // Write 1 more encrypted record.
    // seekTo removed in 0.16 — using positional I/O
    _ = try encryption.encryptAndWriteToFile(allocator, file, &key, 3, "enc-three");

    // Incremental recovery should find the new record.
    const inc_info = try recoverFromWithKey(allocator, file, ckpt, &key);
    try std.testing.expectEqual(@as(u64, 3), inc_info.last_lsn);
    try std.testing.expectEqual(@as(u64, 3), inc_info.record_count);
}

test "recoverFrom: rejects non-monotonic LSN at checkpoint boundary (SEC NEW-1)" {
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const file = try tmp.dir.createFile(std.Io.Threaded.global_single_threaded.io(), "wal.log", .{ .read = true });
    defer file.close(std.Io.Threaded.global_single_threaded.io());

    // Write 3 records: LSNs 1, 2, 3.
    _ = try record.writeToFile(allocator, file, 1, "one");
    _ = try record.writeToFile(allocator, file, 2, "two");
    _ = try record.writeToFile(allocator, file, 3, "three");

    // Create a checkpoint at LSN 3 with record_count=0 (simulating the
    // original bug where deinit always wrote record_count=0).
    const ckpt = RecoveryInfo{
        .last_lsn = 3,
        .valid_end = try file.length(std.Io.Threaded.global_single_threaded.io()),
        .record_count = 0,
    };

    // Append a crafted record with LSN=1 (non-monotonic: 1 <= 3).
    _ = try record.writeToFile(allocator, file, 1, "regression");

    // Incremental recovery must reject the non-monotonic record.
    // Before the fix, record_count=0 would bypass the monotonicity guard.
    const inc_info = try recoverFrom(allocator, file, ckpt);
    try std.testing.expectEqual(@as(u64, 3), inc_info.last_lsn);
    try std.testing.expectEqual(ckpt.valid_end, inc_info.valid_end);
}

test "recovery and compaction preserve exact boundaries across reused scratch and short tails" {
    const allocator = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const file = try tmp.dir.createFile(io, "sizes.log", .{ .read = true });
    defer file.close(io);
    const payload = try allocator.alloc(u8, STACK_READ_THRESHOLD + 1);
    defer allocator.free(payload);
    const sizes = [_]usize{ STACK_READ_THRESHOLD, 1, 0, STACK_READ_THRESHOLD + 1, 3, STACK_READ_THRESHOLD - 1, 17 };
    var offsets: [sizes.len + 1]u64 = @splat(0);
    for (sizes, 0..) |n, i| {
        @memset(payload[0..n], @intCast(i + 1));
        const bytes = try record.serialize(allocator, i + 1, payload[0..n]);
        defer allocator.free(bytes);
        try file.writeStreamingAll(io, bytes);
        offsets[i + 1] = offsets[i] + bytes.len;
    }
    // A final short read must never consume bytes left by a prior record.
    const last = try record.serialize(allocator, sizes.len + 1, payload[0..17]);
    defer allocator.free(last);
    try file.writeStreamingAll(io, last[0 .. last.len - 1]);
    for (0..sizes.len + 1) |cut| {
        var split = Split{ .up_to_lsn = cut };
        const all = try scanSplitWithKey(allocator, file, null, &split);
        try std.testing.expectEqual(@as(u64, sizes.len), all.record_count);
        try std.testing.expectEqual(offsets[sizes.len], all.valid_end);
        try std.testing.expectEqual(offsets[sizes.len - 1], all.last_record_start);
        try std.testing.expectEqual(sizes.len - cut, split.records_kept);
        try std.testing.expectEqual(if (cut < sizes.len) @as(?u64, offsets[cut]) else null, split.first_kept_offset);
        const prefix = try recoverUpToWithKey(allocator, file, null, cut);
        try std.testing.expectEqual(offsets[cut], prefix.valid_end);
        try std.testing.expectEqual(cut, prefix.last_lsn);
        try std.testing.expectEqual(cut < sizes.len, prefix.stopped_at_watermark);
    }
}

test "compaction scan agrees with streaming recovery across windows and falls back on a torn tail" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const file = try tmp.dir.createFile(io, "windows.log", .{ .read = true });
    defer file.close(io);
    const payload = [_]u8{0x57} ** 4093;
    const len = record.MIN_RECORD_SIZE + payload.len;
    const crosses = CompleteScan.window / len;
    const total = crosses + 6;
    var buf: [len]u8 = undefined;
    for (1..total + 1) |lsn| {
        record.serializeInto(&buf, lsn, &payload);
        try file.writeStreamingAll(io, &buf);
    }
    try std.testing.expect(CompleteScan.window % len != 0);
    const original = Split{ .up_to_lsn = crosses };
    var expected = original;
    const reference = try scanForward(a, file, null, null, &expected);
    try std.testing.expectEqual(@as(u64, total * len), reference.valid_end);
    try std.testing.expectEqual(@as(u64, 6), expected.records_kept);
    try std.testing.expectEqual(@as(?u64, crosses * len), expected.first_kept_offset);
    var actual = original;
    const complete = try CompleteScan.run(a, file, &actual);
    if (!@import("builtin").single_threaded and (std.Thread.getCpuCount() catch 1) > 1) {
        try std.testing.expect(complete != null);
        try std.testing.expectEqualDeep(reference, complete.?);
        try std.testing.expectEqualDeep(expected, actual);
    }

    var storage: [1]u8 = undefined;
    var small = std.heap.FixedBufferAllocator.init(&storage);
    actual = original;
    const fallback = try scanSplitWithKey(small.allocator(), file, null, &actual);
    try std.testing.expectEqualDeep(reference, fallback);
    try std.testing.expectEqualDeep(expected, actual);

    try file.setLength(io, total * len - 1);
    actual = original;
    try std.testing.expect(try CompleteScan.run(a, file, &actual) == null);
    try std.testing.expectEqualDeep(original, actual);
    const partial = try scanSplitWithKey(a, file, null, &actual);
    try std.testing.expectEqual(@as(u64, (total - 1) * len), partial.valid_end);
    try std.testing.expectEqual(@as(u64, 5), actual.records_kept);
    try std.testing.expectEqual(expected.first_kept_offset, actual.first_kept_offset);
}

test "compaction scan never counts records beyond a failed check or repeated sequence" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const file = try tmp.dir.createFile(io, "boundary.log", .{ .read = true });
    defer file.close(io);
    const payload = [_]u8{0x57} ** 4096;
    const len = record.MIN_RECORD_SIZE + payload.len;
    const total = 512;
    const stop = 341;
    var buf: [len]u8 = undefined;
    for (1..total + 1) |lsn| {
        record.serializeInto(&buf, lsn, &payload);
        try file.writeStreamingAll(io, &buf);
    }
    for ([_]bool{ false, true }) |duplicate| {
        record.serializeInto(&buf, if (duplicate) stop else stop + 1, &payload);
        if (!duplicate) buf[record.HEADER_SIZE + 13] = 0;
        try file.writePositionalAll(io, &buf, stop * len);
        const initial = Split{ .up_to_lsn = stop - 2 };
        var split = initial;
        try std.testing.expect(try CompleteScan.run(a, file, &split) == null);
        try std.testing.expectEqualDeep(initial, split);
        const result = try scanSplitWithKey(a, file, null, &split);
        try std.testing.expectEqual(@as(u64, stop * len), result.valid_end);
        try std.testing.expectEqual(@as(u64, stop), result.last_lsn);
        try std.testing.expectEqual(@as(u64, 2), split.records_kept);
    }
}
