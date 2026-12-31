# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- After a failed sync, or a failed write that cannot be undone, the log returns `WalPoisoned` until it is opened again (SONNY-8476).
- A valid record whose LSN is not above the one before it is reported as `WalCorrupted` at the end of the log too, instead of being removed as a torn tail (SONNY-8476).
- With `checkpoint`, `compact` and `truncateAfter` return an error and leave the file as it is when they would empty the log and cannot record its last LSN (SONNY-8476).
- A failed sync removes the records since the last successful one where possible, and `currentLsn` returns the LSN of that sync (SONNY-8476).
- `init` syncs the recovered file and its directory and returns an error if that fails; `deinit` with `checkpoint` syncs the log first and writes no checkpoint if that fails (SONNY-8476).
- `Iterator.next` returns `WalCorrupted` for damage, also in skipped records, and `null` only at the end the log had when the iterator was opened; `iterator` returns `WalPoisoned` after a failed sync (SONNY-8476).

### Fixed

- The write position and log state match the file after a failed write, sync, truncation or compaction; new and compacted logs sync their directory; a batch is complete when the thread pool accepts only part of it (SONNY-8476).
- The checkpoint of an emptied log applies only if the file is empty or starts with a higher LSN; otherwise the file is scanned (SONNY-8476).
- A log emptied by `truncateAfter` continues after the given LSN instead of at 1; with `checkpoint`, an emptied log keeps its last LSN across a restart at any point (SONNY-8476).
- Atomic file writes close their temporary file once when the directory cannot be synced (SONNY-8476).
- A log works in a directory that may be written but not read (SONNY-8476).
- Every error code of a sync is returned as an error, and an interrupted sync is repeated (SONNY-8476).
- Reading encrypted records of growing size handles a failed allocation (SONNY-8476).
- Compaction checks that it copied every byte before it replaces the file, and one without effect no longer counts as a sync for `sync_every_n` (SONNY-8476).
- Appending after LSN 2^64-1 returns `InvalidLsn` (SONNY-8476).
- Tasks of the thread pool may append batches to the log that uses the same pool, and batches work after the pool is shut down (SONNY-8476).
- Recovery finds valid records after a damaged one at any LSN distance; if there is too much to check, it returns `WalCorrupted` (SONNY-8476).
## [0.1.31] - 2026-12-30

### Fixed

- Run the release signature check with the CI catalog's updated signing
  image. No change to WAL recovery or checkpoint behavior since 0.1.30
  (SONNY-738).

## [0.1.30] - 2026-12-30

### Changed

- Reduce pauses during large plaintext checkpoints by scanning complete
  records in bounded windows with up to four workers. Keep the original
  validation rules and fall back to streaming recovery if needed.
- Reuse scratch storage for short records during recovery (SONNY-738).

## [0.1.29] - 2026-12-21

### Changed

- Align thread-pool v0.2.12, otel v0.1.32 for Geode (SONNY-6477).

### Added

- Core WAL library: append, iterate, compact, recover
- AES-256-GCM per-record encryption with AAD binding
- Atomic file writes (temp+fsync+rename)
- Unit and integration test suites
- Performance benchmarks
- CI/CD pipeline with multi-optimization-level testing
- Documentation and examples

[Unreleased]: https://gitlab.devnw.com/zig/wal/-/commits/main
[0.1.31]: https://gitlab.devnw.com/zig/wal/-/compare/v0.1.30...v0.1.31
[0.1.30]: https://gitlab.devnw.com/zig/wal/-/compare/v0.1.29...v0.1.30

## [0.1.28] - 2026-12-14

### Changed

- Converge the OTel dependency on v0.1.31 for SONNY-6477.

## [0.1.27] - 2026-11-17

### Changed

- otel v0.1.29 -> v0.1.30, whose tree (slog, json, config, yaml, metrics, tls, grpc-zig v0.1.16) is on thread-pool v0.2.11, so this library and its consumers resolve a single otel and thread-pool (SONNY-6630).

## [0.1.26] - 2026-11-16

### Changed

- otel v0.1.28 -> v0.1.29, whose slog, json, config and yaml pins now carry
  thread-pool v0.2.11, so wal and its consumers resolve a single thread-pool
  (SONNY-6630).

## [0.1.25] - 2026-11-15

### Fixed

- `truncateAfter` no longer cuts away records it is asked to keep
  (SONNY-6628). It truncated wherever its validated scan stopped, so a
  damaged record before the last record with LSN <= `after_lsn` made it
  silently drop the valid records after the damage. Damage anywhere mid-log
  also turned a no-op request into a cut. It now cuts only at a proven
  boundary and otherwise fails closed, leaving the file and the WAL's state
  untouched, with the same errors as `init` and `compact`:
  `error.WalEncryptionMismatch`, `error.WalAuthFailed` or
  `error.WalCorrupted`. Damage lying entirely past the cut point, and a torn
  tail, are still removed.

### Changed

- `truncateAfter` can now return the three `wal.RecoveryError` errors.

## [0.1.24] - 2026-11-15

### Fixed

- Recovery no longer destroys data it cannot read (SONNY-6620).
  `WriteAheadLog.init` used to truncate the file at the end of the last
  record it could decode, so a key-mode mismatch or a wrong key wiped the
  whole WAL and a corrupt record mid-log silently dropped every valid record
  after it. `init` now classifies the stop point read-only and fails closed,
  leaving the file untouched, with `error.WalEncryptionMismatch`,
  `error.WalAuthFailed` or `error.WalCorrupted`. Only a genuine torn tail,
  with no valid record after the first bad one, is still truncated. The
  search for valid records past a bad one also finds records after
  caller-assigned LSN jumps.
- Compaction no longer destroys records it cannot read (SONNY-6620). Its scan
  stopped at the first undecodable record and, when no record above the
  watermark had been seen yet, rewrote the WAL as empty, dropping every valid
  record after the bad one. The plaintext scan also skipped CRCs (SEC-0027),
  carrying corrupt records into the new log. `compact` now validates every
  record with the recovery scan and, if any byte is not part of a valid
  record, fails closed with the same errors as `init` and leaves the file
  untouched.
- `init`, compaction's file reopen and `truncateAfter` ignored the result of
  the seek that positions the write cursor, and libc `lseek` cannot address
  a Windows handle. They now seek through `std.Io`; `init` returns the
  error, the other two poison the WAL.

### Added

- `Options.salvage_corrupt_records` (default `false`): opt-in point-in-time
  recovery that opens a `WalCorrupted` WAL up to the last valid record
  before the corrupt one. It needs a valid prefix and never applies to a
  key-mode mismatch or a wrong key.
- `wal.RecoveryError`, the error set above.

### Changed

- `init` and `compact` fail on inputs they used to accept by truncating or
  dropping them. `compact` also refuses a log with a torn tail; reopening the
  WAL truncates the tail. Callers that opened a plaintext WAL with a key
  to start an empty encrypted WAL now get `error.WalEncryptionMismatch`;
  move or delete the old file first.
- `init` tightens file permissions (SEC-0021) only after recovery accepts
  the file, so a refused open changes nothing on disk.
- thread-pool v0.2.11, aligning with geode.

## [0.1.19] - 2026-10-11

### Changed

- fips v0.1.3, otel v0.1.25 and thread-pool v0.2.8, so every package
  appears at one version in the graph.
- CI: create GitLab Releases with the job token. The gitleaks exception for
  the public OpenSSL signing-key fingerprints is scoped to the vendored
  installer (SONNY-4789), which turns security-gitleaks on main green again.

## [0.1.14] - 2026-09-12

### Changed

- Converge thread_pool v0.2.7, fips v0.1.1, protobuf v0.1.5, config v0.1.13 (GAP-0838 diamond sync).

## [0.1.13] - 2026-09-12

### Changed

- Converge thread_pool v0.2.7, fips v0.1.1, protobuf v0.1.5 (GAP-0838 diamond sync).
