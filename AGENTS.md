# PQPN Development Rules

All contributors and automated agents working in this repository must follow these rules.

## 1. Typestate Pattern (Mandatory)

Make invalid protocol, lifecycle, and authorization states **unrepresentable at compile time**:

- **Protocol and lifecycle phases** must use zero-cost typestates (a generic marker `PhantomData<S>` bounded by a sealed state trait, or disjoint phase enums whose transitions consume `self` and return the next phase) rather than parallel `bool` flags, `Option<T>` fields that are "always `Some` after step X", or runtime `debug_assert!` guards.
- **Examples in this codebase:**
  - `pqpn_proto::Session<Role, State>` (`Init -> AwaitingServerHello -> Established`)
  - `pqpn_transport::Tunnel<State>` (`Disconnected -> H2Ready -> Active -> Closed`)
  - `pqpn_screenshare::E2eChannel<Role, State>` (`AwaitingHandoff -> AwaitingConfirm -> Ready`)
  - `pqpn_screenshare::ActiveFileTransferPolicy` (only constructible when policy is non-`Disabled`)
  - `pqpn_cli::screenshare_cli::PipeWriter<State>` (`AwaitingHello -> Streaming`)
  - `pqpn_crypto::kdf::Sha256Hasher::finish(self)` and `StagedFileWriter::commit(self)` (consuming finalizers that prevent use-after-finalize)
- **Validated domain newtypes** must enforce invariants once at construction (`PeerId`, `SealId`, `FrameDimensions`, `LoopbackSocketAddr`, `ScreenshareSessionId`, `SanitizedFileName`, `NonZeroU32` transfer IDs) rather than re-checking raw strings or integers deep inside protocol handlers.
- **When reviewing any new code or PR**, audit all state machines (handshakes, brokers, transfer phases, viewer/host lifecycles, UI queues) for runtime flags that can be collapsed into typestate transitions or disjoint enums.

## 2. Fail-Closed Security & Memory Safety

- `#![forbid(unsafe_code)]` across all Rust crates.
- Never recover a poisoned `std::sync::Mutex` with `PoisonError::into_inner` when the guard protects coupled security/routing/broker state — fail closed instead.
- Capabilities (`view_only`, `clipboard`, `audio`, `file_transfer`, `max_file_bytes`, `max_session_secs`) must always take the strictest intersection of gateway policy, host ceiling, and client request; `view_only = true` and `--shadow` must never allow writes/uploads to the host.
- Never expose legacy MS-RDPDR or `CLIPRDR` file-transfer PDUs; in-session file transfer runs exclusively over `PQPN_FILE_TRANSFER` DVC (`pqpn-file-transfer/v1`).
- Never hold a `MutexGuard` across `.await` and never use unbounded channels (`mpsc::unbounded_channel`) on network-facing paths.

## 3. Code Quality & Tooling

- Rust Edition 2024, MSRV 1.89, zero unnecessary external dependencies (Fedora packaging compatibility).
- **Never** add `#[allow(clippy::...)]` or `#[expect(clippy::...)]` — refactor code so `cargo clippy --workspace --all-targets -- -D warnings` passes cleanly.
- Every bug fix or security fix must include a targeted regression test.

## 4. Commits & Workspace Hygiene

- Keep commits **minimal, atomic, and signed off (`git commit -s`)** — do not combine unrelated files or independent changes in a single commit.
- Never place large temporary files or test artifacts in `/tmp/` (tmpfs); use `~/tmp/` instead.
