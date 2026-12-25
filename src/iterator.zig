// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros

//! Forward iterator over WAL records.
//!
//! Extracted from `wal.zig` to reduce file size (QA-0001).  The Iterator
//! opens an independent read-only file handle so it does not disturb the
//! write cursor.

const std = @import("std");
const record = @import("record.zig");
const encryption = @import("encryption.zig");

// The plaintext path reinterprets the DETECT_PEEK_SIZE-byte peek buffer as a
// record header. This only works because the two constants are numerically
// equal. Guard against silent breakage if either format changes (QA-0035).
comptime {
    std.debug.assert(encryption.DETECT_PEEK_SIZE == record.HEADER_SIZE);
}

/// Default I/O buffer size for the buffered reader (PERF-0021).
/// 64KB reduces syscalls from 2-3 per record to ~1 per ~5K records
/// for typical 64-byte payloads.
const IO_BUF_SIZE = 65536;

/// Wraps `std.Io.File.Reader` with a `readAll`-compatible interface so
/// `anytype` functions in `record.zig` and `encryption.zig` can accept
/// both `std.Io.File` (unbuffered) and this type (buffered) — PERF-0021.
const BufferedSource = struct {
    reader: *std.Io.Reader,

    pub fn readAll(self: BufferedSource, buf: []u8) !usize {
        return self.reader.readSliceShort(buf);
    }

    /// Positional-read shim: the buffered reader is sequential, so `_offset`
    /// is ignored (the underlying File.Reader already tracks position).
    pub fn readPositionalAll(self: BufferedSource, _: std.Io, buf: []u8, _: u64) !usize {
        return self.reader.readSliceShort(buf);
    }
};

/// A forward iterator over WAL records.
pub const Iterator = struct {
    /// Independent read-only file handle (does not share the write cursor).
    _file: std.Io.File,
    /// Allocator used for payload copies returned by `next`.
    allocator: std.mem.Allocator,
    /// Records with LSN <= this value are silently skipped.
    from_lsn: u64,
    /// Set to `true` at the end of the log; all subsequent `next` calls
    /// return `null`.
    _done: bool,
    /// Set when damage was found; all subsequent `next` calls report it.
    _damaged: bool = false,
    /// File offset of the next record, and the end of the log.
    _pos: u64 = 0,
    _end: u64,
    /// LSN of the record before `_pos`, or null before the first one.
    _last_lsn: ?u64 = null,
    /// The reader is not at `_pos` after an error; go back before reading on.
    _reseek: bool = false,
    /// Copy of the encryption key, or `null` for plaintext WALs.
    encryption_key: ?[32]u8,
    /// Reusable buffer for encrypted blob reads — avoids per-record
    /// alloc/free in the encrypted iteration path (PERF-0020).
    _reuse_buf: ?[]u8 = null,
    /// Heap-allocated I/O buffer backing `_file_reader` (PERF-0021).
    _io_buf: []u8,
    /// Buffered reader over the file — coalesces small reads into
    /// large buffer-fill syscalls (PERF-0021).
    _file_reader: std.Io.File.Reader,

    /// Create an iterator with a heap-allocated I/O buffer for buffered reads.
    /// The log ends where `file` ends now. `deinit` closes `file`; after an
    /// error it stays with the caller.
    pub fn init(allocator: std.mem.Allocator, file: std.Io.File, from_lsn: u64, encryption_key: ?[32]u8) !Iterator {
        const end = try file.length(std.Io.Threaded.global_single_threaded.io());
        const io_buf = try allocator.alloc(u8, IO_BUF_SIZE);
        return .{
            ._file = file,
            .allocator = allocator,
            .from_lsn = from_lsn,
            ._done = false,
            ._end = end,
            .encryption_key = encryption_key,
            ._io_buf = io_buf,
            ._file_reader = file.reader(std.Io.Threaded.global_single_threaded.io(), io_buf),
        };
    }

    /// A single WAL entry returned by the iterator.
    ///
    /// The caller must call `deinit` to release the heap-allocated payload.
    pub const Entry = struct {
        /// Log Sequence Number of this record.
        lsn: u64,
        /// Heap-allocated copy of the record payload. Caller must call
        /// `deinit` to free.
        payload: []const u8,
        /// Allocator used for the payload allocation (needed by `deinit`).
        allocator: std.mem.Allocator,

        /// Free the heap-allocated payload slice.
        pub fn deinit(self: *Entry) void {
            self.allocator.free(self.payload);
        }
    };

    /// Advance to the next record and return it, or `null` at the end of the
    /// log, which is where it ended when the iterator was created.
    ///
    /// Records with `lsn <= from_lsn` are checked like the others and skipped.
    ///
    /// - Returns `error.WalCorrupted`, now and on every later call, if the
    ///   bytes before the end are not a sequence of valid records with rising
    ///   LSNs (SONNY-8476). Entries returned before remain valid.
    /// - Any other error (out of memory, I/O) leaves the iterator in front of
    ///   the same record, so `next` may be called again.
    pub fn next(self: *Iterator) !?Entry {
        if (self._damaged) return error.WalCorrupted;
        if (self._done) return null;

        while (self._pos < self._end) {
            if (self._reseek) {
                try self._file_reader.seekTo(self._pos);
                self._reseek = false;
            }
            const entry = self.readRecord() catch |err| {
                if (err == error.WalCorrupted) self._damaged = true;
                self._reseek = true;
                return err;
            };
            if (entry) |e| return e;
        }
        self._done = true;
        return null;
    }

    /// Read the record at `_pos` and move past it. Returns null if its LSN is
    /// not above `from_lsn`.
    fn readRecord(self: *Iterator) !?Entry {
        // All reads go through the buffered source (PERF-0021).
        const source = BufferedSource{ .reader = &self._file_reader.interface };

        // Peek at DETECT_PEEK_SIZE bytes to detect encrypted vs plaintext (QA-0014).
        var peek_buf: [encryption.DETECT_PEEK_SIZE]u8 = undefined;
        if (try source.readAll(&peek_buf) < peek_buf.len) return error.WalCorrupted;

        if (self.encryption_key != null) {
            // SEC-0038: a record without the magic bytes is refused, to
            // prevent plaintext record injection.
            if (!encryption.isEncrypted(&peek_buf)) return error.WalCorrupted;
            return self.readEncryptedEntry(source, &peek_buf) catch |err| switch (err) {
                error.InvalidEncryptedRecord,
                error.DecryptionFailed,
                error.InvalidRecord,
                error.CrcMismatch,
                => error.WalCorrupted,
                else => err,
            };
        }

        // The peek bytes are the standard record header.
        const header = record.HeaderInfo{
            .lsn = std.mem.readInt(u64, peek_buf[0..8], .little),
            .payload_len = std.mem.readInt(u32, peek_buf[8..12], .little),
        };
        const size = @as(u64, header.payload_len) + record.HEADER_SIZE + record.CRC_SIZE;
        // Reject unreasonably large records to prevent issues (SEC-0004).
        if (size > record.MAX_RECORD_SIZE) return error.WalCorrupted;

        // Skipped records are checked in the read buffer, without a copy
        // (PERF-0007/PERF-0021).
        if (header.lsn <= self.from_lsn) {
            try self.checkSkipped(&peek_buf, header.payload_len);
            try self.advance(header.lsn, size);
            return null;
        }

        if (size > self._end - self._pos) return error.WalCorrupted;
        const payload = (record.readPayloadAndVerify(self.allocator, source, header, peek_buf) catch |err| switch (err) {
            error.CrcMismatch => return error.WalCorrupted,
            else => return err,
        }) orelse return error.WalCorrupted;
        errdefer self.allocator.free(payload);
        try self.advance(header.lsn, size);
        return .{ .lsn = header.lsn, .payload = payload, .allocator = self.allocator };
    }

    /// Move past a valid record.
    fn advance(self: *Iterator, lsn: u64, size: u64) !void {
        if (size > self._end - self._pos) return error.WalCorrupted;
        if (self._last_lsn) |last| if (lsn <= last) return error.WalCorrupted;
        self._last_lsn = lsn;
        self._pos += size;
    }

    fn checkSkipped(self: *Iterator, header: *const [record.HEADER_SIZE]u8, payload_len: u32) !void {
        const reader = &self._file_reader.interface;
        var crc = std.hash.crc.Crc32IsoHdlc.init();
        crc.update(header);
        var left: usize = payload_len;
        while (left > 0) {
            const chunk = reader.peekGreedy(1) catch |err| return skipError(err);
            const n = @min(left, chunk.len);
            crc.update(chunk[0..n]);
            reader.toss(n);
            left -= n;
        }
        const stored = reader.takeArray(record.CRC_SIZE) catch |err| return skipError(err);
        if (std.mem.readInt(u32, stored, .little) != crc.final()) return error.WalCorrupted;
    }

    fn skipError(err: std.Io.Reader.Error) error{ WalCorrupted, ReadFailed } {
        return switch (err) {
            error.EndOfStream => error.WalCorrupted,
            error.ReadFailed => error.ReadFailed,
        };
    }

    /// Read a single encrypted record, given the DETECT_PEEK_SIZE-byte peek
    /// that was already consumed from the file. Returns null if it is skipped.
    ///
    /// Uses shared readEncryptedBlob (QA-0002) + in-place decryption (PERF-0004).
    fn readEncryptedEntry(self: *Iterator, source: BufferedSource, peek_buf: *const [encryption.DETECT_PEEK_SIZE]u8) !?Entry {
        // Read full encrypted blob using the reusable-buffer reader (PERF-0020).
        // The buffer is grown only when a larger blob is encountered; it is
        // freed once in `deinit`, not per-record.
        const blob_result = try encryption.readEncryptedBlobReuse(self.allocator, source, peek_buf, &self._reuse_buf) orelse return error.WalCorrupted;

        // Decrypt in-place — plaintext overwrites ciphertext region of the blob.
        const plaintext = try encryption.decryptRecordInPlace(&self.encryption_key.?, blob_result.blob);

        // Deserialize the inner record from the in-place plaintext.
        const rec = try record.deserialize(plaintext);

        // Check LSN before duping payload to avoid unnecessary alloc+free
        // for records that will be skipped (PERF-0012).
        const payload: ?[]u8 = if (rec.lsn <= self.from_lsn) null else try self.allocator.dupe(u8, rec.payload);
        errdefer if (payload) |p| self.allocator.free(p);
        try self.advance(rec.lsn, blob_result.total_on_disk);

        // Only the payload is copied; reuse_buf stays alive for the next record.
        return .{ .lsn = rec.lsn, .payload = payload orelse return null, .allocator = self.allocator };
    }

    /// Close the read-only file handle, free the reusable blob buffer and
    /// I/O buffer, and zeroize any key material (SEC-0002).
    pub fn deinit(self: *Iterator) void {
        // SecureZero + free the reusable encrypted-blob buffer (PERF-0020).
        if (self._reuse_buf) |buf| {
            encryption.secureZero(buf);
            self.allocator.free(buf);
            self._reuse_buf = null;
        }
        if (self.encryption_key) |*key| {
            encryption.secureZero(key);
        }
        self.allocator.free(self._io_buf); // PERF-0021
        self._file.close(std.Io.Threaded.global_single_threaded.io());
    }
};

// ============================================================================
// Tests (QA-0016)
// ============================================================================

test "iterator: EOF on empty file returns null" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // Create an empty file.
    const wf = try tmp.dir.createFile(std.Io.Threaded.global_single_threaded.io(), "empty.wal", .{ .truncate = true });
    wf.close(std.Io.Threaded.global_single_threaded.io());

    // Open read-only for iteration.
    const rf = try tmp.dir.openFile(std.Io.Threaded.global_single_threaded.io(), "empty.wal", .{ .mode = .read_only });

    var iter = try Iterator.init(allocator, rf, 0, null);
    defer iter.deinit();

    // First call must return null (EOF).
    try std.testing.expect(try iter.next() == null);
    // done flag must be set.
    try std.testing.expect(iter._done);
    // Subsequent calls must also return null.
    try std.testing.expect(try iter.next() == null);
}

test "iterator: single plaintext record iteration" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // Write one record.
    const wf = try tmp.dir.createFile(std.Io.Threaded.global_single_threaded.io(), "single.wal", .{ .truncate = true });
    _ = try record.writeToFile(allocator, wf, 1, "hello");
    wf.close(std.Io.Threaded.global_single_threaded.io());

    // Open read-only.
    const rf = try tmp.dir.openFile(std.Io.Threaded.global_single_threaded.io(), "single.wal", .{ .mode = .read_only });

    var iter = try Iterator.init(allocator, rf, 0, null);
    defer iter.deinit();

    // Read the single entry.
    var entry = (try iter.next()) orelse return error.Unexpected;
    defer entry.deinit();
    try std.testing.expectEqual(@as(u64, 1), entry.lsn);
    try std.testing.expectEqualSlices(u8, "hello", entry.payload);

    // Next call must be EOF.
    try std.testing.expect(try iter.next() == null);
    try std.testing.expect(iter._done);
}

test "iterator: multiple records iteration verifies all LSNs" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // Write three records with distinct payloads.
    const wf = try tmp.dir.createFile(std.Io.Threaded.global_single_threaded.io(), "multi.wal", .{ .truncate = true });
    _ = try record.writeToFile(allocator, wf, 10, "alpha");
    _ = try record.writeToFile(allocator, wf, 20, "beta");
    _ = try record.writeToFile(allocator, wf, 30, "gamma");
    wf.close(std.Io.Threaded.global_single_threaded.io());

    // Open read-only.
    const rf = try tmp.dir.openFile(std.Io.Threaded.global_single_threaded.io(), "multi.wal", .{ .mode = .read_only });

    var iter = try Iterator.init(allocator, rf, 0, null);
    defer iter.deinit();

    const expected_lsns = [_]u64{ 10, 20, 30 };
    const expected_payloads = [_][]const u8{ "alpha", "beta", "gamma" };

    for (expected_lsns, expected_payloads) |expected_lsn, expected_payload| {
        var entry = (try iter.next()) orelse return error.Unexpected;
        defer entry.deinit();
        try std.testing.expectEqual(expected_lsn, entry.lsn);
        try std.testing.expectEqualSlices(u8, expected_payload, entry.payload);
    }

    // After the last record, must return null.
    try std.testing.expect(try iter.next() == null);
    try std.testing.expect(iter._done);
}

test "iterator: from_lsn filtering skips records at or below threshold" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // Write five records with LSNs 1..5.
    const wf = try tmp.dir.createFile(std.Io.Threaded.global_single_threaded.io(), "filter.wal", .{ .truncate = true });
    _ = try record.writeToFile(allocator, wf, 1, "one");
    _ = try record.writeToFile(allocator, wf, 2, "two");
    _ = try record.writeToFile(allocator, wf, 3, "three");
    _ = try record.writeToFile(allocator, wf, 4, "four");
    _ = try record.writeToFile(allocator, wf, 5, "five");
    wf.close(std.Io.Threaded.global_single_threaded.io());

    // Open read-only with from_lsn = 3 (skip LSNs 1, 2, 3).
    const rf = try tmp.dir.openFile(std.Io.Threaded.global_single_threaded.io(), "filter.wal", .{ .mode = .read_only });

    var iter = try Iterator.init(allocator, rf, 3, null);
    defer iter.deinit();

    // First returned entry must be LSN 4.
    var e1 = (try iter.next()) orelse return error.Unexpected;
    defer e1.deinit();
    try std.testing.expectEqual(@as(u64, 4), e1.lsn);
    try std.testing.expectEqualSlices(u8, "four", e1.payload);

    // Second returned entry must be LSN 5.
    var e2 = (try iter.next()) orelse return error.Unexpected;
    defer e2.deinit();
    try std.testing.expectEqual(@as(u64, 5), e2.lsn);
    try std.testing.expectEqualSlices(u8, "five", e2.payload);

    // EOF.
    try std.testing.expect(try iter.next() == null);
    try std.testing.expect(iter._done);
}

test "iterator: corrupt CRC is an error" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // Write a valid record first, then a corrupt record.
    const wf = try tmp.dir.createFile(std.Io.Threaded.global_single_threaded.io(), "corrupt.wal", .{ .truncate = true });

    // First record: valid.
    _ = try record.writeToFile(allocator, wf, 1, "good");

    // Second record: serialize manually and corrupt the CRC.
    const corrupt_buf = try record.serialize(allocator, 2, "bad");
    defer allocator.free(corrupt_buf);
    // Flip a byte in the CRC footer (last byte of the serialized record).
    corrupt_buf[corrupt_buf.len - 1] ^= 0xFF;
    try wf.writeStreamingAll(std.Io.Threaded.global_single_threaded.io(), corrupt_buf);

    // Third record: valid (should never be reached).
    _ = try record.writeToFile(allocator, wf, 3, "unreachable");
    wf.close(std.Io.Threaded.global_single_threaded.io());

    // Open read-only.
    const rf = try tmp.dir.openFile(std.Io.Threaded.global_single_threaded.io(), "corrupt.wal", .{ .mode = .read_only });

    var iter = try Iterator.init(allocator, rf, 0, null);
    defer iter.deinit();

    // First entry should succeed.
    var entry = (try iter.next()) orelse return error.Unexpected;
    defer entry.deinit();
    try std.testing.expectEqual(@as(u64, 1), entry.lsn);
    try std.testing.expectEqualSlices(u8, "good", entry.payload);

    // Second entry hits the corrupt CRC, on every call.
    try std.testing.expectError(error.WalCorrupted, iter.next());
    try std.testing.expectError(error.WalCorrupted, iter.next());
}

test "iterator: oversized payload_len is an error (SEC-0004/QA-0024)" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const wf = try tmp.dir.createFile(std.Io.Threaded.global_single_threaded.io(), "test.wal", .{ .truncate = true });
    _ = try record.writeToFile(allocator, wf, 1, "valid");

    // Craft oversized header
    var bad_header: [record.HEADER_SIZE]u8 = undefined;
    std.mem.writeInt(u64, bad_header[0..8], 2, .little);
    const huge_len: u32 = @intCast(record.MAX_RECORD_SIZE - record.HEADER_SIZE - record.CRC_SIZE + 1);
    std.mem.writeInt(u32, bad_header[8..12], huge_len, .little);
    try wf.writeStreamingAll(std.Io.Threaded.global_single_threaded.io(), &bad_header);
    wf.close(std.Io.Threaded.global_single_threaded.io());

    const rf = try tmp.dir.openFile(std.Io.Threaded.global_single_threaded.io(), "test.wal", .{ .mode = .read_only });

    var iter = try Iterator.init(allocator, rf, 0, null);
    defer iter.deinit();

    // First record should be valid
    var entry = (try iter.next()) orelse return error.Unexpected;
    defer entry.deinit();
    try std.testing.expectEqual(@as(u64, 1), entry.lsn);

    // Second "record" has an oversized payload.
    try std.testing.expectError(error.WalCorrupted, iter.next());
}

test "iterator: plaintext record rejected when encryption key is set (SEC-0038)" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // Write plaintext records.
    const wf = try tmp.dir.createFile(std.Io.Threaded.global_single_threaded.io(), "test.wal", .{ .truncate = true });
    _ = try record.writeToFile(allocator, wf, 1, "plain-1");
    _ = try record.writeToFile(allocator, wf, 2, "plain-2");
    wf.close(std.Io.Threaded.global_single_threaded.io());

    // Open with an encryption key — iterator should reject plaintext records.
    const rf = try tmp.dir.openFile(std.Io.Threaded.global_single_threaded.io(), "test.wal", .{ .mode = .read_only });
    const key: [32]u8 = .{
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
        0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
    };

    var iter = try Iterator.init(allocator, rf, 0, key);
    defer iter.deinit();

    try std.testing.expectError(error.WalCorrupted, iter.next());
}
