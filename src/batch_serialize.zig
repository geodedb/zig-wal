// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros

//! Serializes the records of a batch into one buffer, with the help of a
//! thread pool if there is one (PAR-0002).
//!
//! The caller works too and waits only for records that a pool thread has
//! begun. It holds the lock of the log meanwhile, so it must not depend on a
//! free pool thread: all of them may be waiting for that lock (SONNY-8476).

const std = @import("std");
const tp = @import("thread_pool");
const record = @import("record.zig");
const encryption = @import("encryption.zig");

const MAX_CHUNKS = 64;
const MAX_HELPERS = 16;

/// What to serialize. `offsets[i]` is where record `i` begins in `buf`.
pub const Batch = struct {
    buf: []u8,
    offsets: []const usize,
    lsns: []const u64,
    payloads: []const []const u8,
    key: ?*const [32]u8,

    fn serializeOne(self: *const Batch, i: usize) void {
        const payload = self.payloads[i];
        const size = record.HEADER_SIZE + payload.len + record.CRC_SIZE;
        const out = self.buf[self.offsets[i]..];
        const key = self.key orelse return record.serializeInto(out[0..size], self.lsns[i], payload);
        // Encrypted in place: the plaintext is written exactly where the
        // ciphertext goes.
        const plaintext = out[encryption.ENCRYPTION_OVERHEAD..][0..size];
        record.serializeInto(plaintext, self.lsns[i], payload);
        encryption.encryptInto(out[0 .. encryption.ENCRYPTION_OVERHEAD + size], key, plaintext);
    }

    fn serializeRange(self: *const Batch, start: usize, end: usize) void {
        for (start..end) |i| self.serializeOne(i);
    }
};

/// On the heap, because a queued task can start after the caller returned. It
/// then finds no chunk left and does not touch `batch`.
const Shared = struct {
    batch: *const Batch,
    chunk_size: usize,
    chunks: u32,
    next: std.atomic.Value(u32) = .init(0),
    refs: std.atomic.Value(u32) = .init(1),
    /// Counts chunks, not tasks.
    unfinished: tp.WaitGroup = .{},

    const allocator = if (@import("builtin").single_threaded) std.heap.page_allocator else std.heap.smp_allocator;

    fn work(self: *Shared) void {
        while (true) {
            const i = self.next.fetchAdd(1, .acq_rel);
            if (i >= self.chunks) return;
            const start = i * self.chunk_size;
            self.batch.serializeRange(start, @min(start + self.chunk_size, self.batch.payloads.len));
            self.unfinished.done();
        }
    }

    fn release(self: *Shared) void {
        if (self.refs.fetchSub(1, .acq_rel) == 1) allocator.destroy(self);
    }

    fn task(ctx: *anyopaque, _: *tp.TaskContext) void {
        const self: *Shared = @ptrCast(@alignCast(ctx));
        defer self.release();
        self.work();
    }
};

/// Serialize every record of `batch`. Works in every state of the pool.
pub fn serialize(batch: *const Batch, thread_pool: ?*tp.ThreadPool) void {
    const count = batch.payloads.len;
    const pool = thread_pool orelse return batch.serializeRange(0, count);
    if (count < 2) return batch.serializeRange(0, count);
    const shared = Shared.allocator.create(Shared) catch return batch.serializeRange(0, count);

    const chunk_size = std.math.divCeil(usize, count, @min(count, MAX_CHUNKS)) catch unreachable;
    shared.* = .{
        .batch = batch,
        .chunk_size = chunk_size,
        .chunks = @intCast(std.math.divCeil(usize, count, chunk_size) catch unreachable),
    };
    defer shared.release();
    shared.unfinished.add(shared.chunks);

    for (0..@min(shared.chunks - 1, MAX_HELPERS)) |_| {
        _ = shared.refs.fetchAdd(1, .monotonic);
        _ = pool.trySubmit(Shared.task, shared, .{}) catch {
            // Queue full or shutting down: go on without more help.
            shared.release();
            break;
        };
    }
    shared.work();
    shared.unfinished.wait();
}
