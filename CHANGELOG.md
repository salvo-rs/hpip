# Changelog

## Unreleased

- Escape HTML directory-listing paths, row identifiers, and `&`/control/angle-bracket characters in listing links, prevent `//` and `/\` open redirects on directory normalization, and attach `X-Content-Type-Options: nosniff` to served file responses. (#170)
- Remove remaining `unsafe` UTF-8 and zero-initialized `Instant` code paths, sanitize control characters in logged values, and tighten Windows device-name, alternate-data-stream, and trailing dot/space path checks. (#169)

## 0.3.0

- Require Rust 1.100 or newer.
- Use Salvo 2.0.0-rc.5 for the server and tests and mime-infer 6.0.2 for file responses.
- Generate TLS certificates in memory, expose server metrics and reduce lock contention during WebDAV COPY. (#166)
- Improve archive streaming, file response validation and temporary file cleanup. (#161, #162, #167)

## 0.2.4

- Update `salvo` to `2.0.0-rc.4` for both the server and tests.
- Preserve negotiated media types, isolate upload batches, and shorten directory listing locks. (#159)
- Keep query parameters on index redirects and clarify compression options. (#160)
- Update `windows-sys` to 0.101 and `zip` to 9.10.0. (#157, #158)

Previous release: [0.2.3](https://github.com/salvo-rs/hpip/releases/tag/v0.2.3).

## 0.2.3

### Dependencies and HTTP behavior

- Update `salvo` to `2.0.0-rc.2`.
- Build method routes and `Allow` headers from one unified capability table. (#154)
- Share finite-depth `PROPFIND` traversal and separate missing properties. (#153)
- Update `zip` (`9.4.2`), `mime` (`0.3.18`), and zlib compression dependencies. (#149, #150, #151)

Previous release: [0.2.2](https://github.com/salvo-rs/hpip/releases/tag/v0.2.2).

## 0.2.2

### Reliability and HTTP behavior

- Recheck request cancellation when a read or metadata snapshot receives the
  namespace lock, before synchronous source work begins.
- Use one cancellation-aware transaction runner for PUT preparation and
  publication, DELETE, MKCOL, PROPPATCH, COPY, and MOVE. Queued transactions
  stop on cancellation or shutdown and release their worker capacity without
  applying delayed filesystem changes.
- Preserve namespace ownership and worker capacity until an already started
  synchronous transaction finishes, including when its request is cancelled.
- Return 403 instead of 507 for directly retained InvalidInput and
  PermissionDenied COPY/MOVE failures. Existing 412 precondition responses and
  the fallback for other filesystem errors remain unchanged.

### Build and distribution

- Support recovery of an existing release tag from the current workflow while
  pinning every validation, build, package, and release to the tagged source.
- Verify published versions against the official Cargo sparse index, rejecting
  malformed responses and network failures before attempting publication.
- Keep Rust 1.99 as the minimum supported version; dependencies are unchanged.

### Compatibility notes

- Cancelling an already started synchronous transaction does not promise
  rollback or interruption of OS filesystem calls.
- Recursive copy errors aggregated into a generic error retain the existing
  507 fallback; the new 403 classification covers directly retained error kinds.

Previous release: [0.2.1](https://github.com/salvo-rs/hpip/releases/tag/v0.2.1).

## 0.2.1

### Reliability and security

- Revalidate path and collection authorization inside filesystem transactions,
  including derived index files, aliases, and dangling symlink targets.
- Preserve atomic conditional uploads, copies, and moves, with stable file
  identity validators on Windows and cleanup of unpublished staging files.
- Bind file, metadata, and archive reads to authorized source snapshots.
  Compression and response streaming release the namespace lock first.
- Track admitted requests and background workers through shutdown. Cancelled
  queued upload preparation and expired read waits release capacity without starting
  filesystem work; started write transactions retain ownership until complete.
- Recheck archive cancellation and expiry after a namespace lock is granted.
- Correct directory navigation and JSON root detection for repeated slashes and
  nested directory URLs with trailing slashes.

### HTTP and resource handling

- Improve GET/HEAD consistency, byte ranges, conditional requests, repeated
  header handling, authentication parsing, and content-encoding negotiation.
- Stream files and archives with bounded buffers and separate archive capacity.
  Bound metadata output, cache admission, upload bodies, and control-body waits.
- Preserve complete old or new file versions during concurrent publication,
  with representation-specific entity tags for compressed responses.

### Build and distribution

- Require Rust 1.99 or newer and update the server to Salvo 1.
- Gate releases on native Linux x64/ARM64, macOS Intel/ARM64, and Windows x64
  checks, plus a dependency audit and crate packaging verification.
- Provide archives for those five targets and a SHA256SUMS manifest.

### Compatibility notes

- Clients may need to refresh cached entity tags after upgrading.
- Archive members that cannot map to an exact UTF-8 authorization path, including
  ambiguous backslash names, are rejected.
- Cancelling an already started synchronous write transaction does not promise
  rollback. Shutdown waits for owned filesystem work to finish safely; its
  graceful connection interval is not a hard deadline for OS storage calls.

Previous release: [0.2.0](https://github.com/salvo-rs/hpip/releases/tag/v0.2.0).
