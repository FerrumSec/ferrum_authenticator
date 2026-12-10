## What this changes and why

## Which part(s) of the repo

- [ ] `core/` (Rust — `otp`/`uri`/`vault`/`crypto`/`import`/`ffi`)
- [ ] `ios/`
- [ ] `android/`
- [ ] Docs/other

## Checks run locally

There is no CI for this project — these need to be run and passing before review (see
`CONTRIBUTING.md`):

- [ ] `cargo test --workspace` (if `core/` changed)
- [ ] `cargo clippy --workspace --all-targets` (if `core/` changed)
- [ ] `core/generate-bindings.sh` re-run and the diff committed (if `ffi`'s exported interface changed)
- [ ] `xcodebuild test` (if `ios/` changed)
- [ ] `./gradlew connectedDebugAndroidTest` (if `android/` changed)
- [ ] New/changed behavior has a real test in this PR, not a follow-up

## Invariants (I1–I9)

- [ ] This change doesn't add networking, telemetry, a new crypto primitive, or a shell-side
      parser of untrusted input (see `CONTRIBUTING.md` and the PRD's invariants section)
- [ ] If it touches the vault/export file format, it stays compatible with `FORMAT.md`
- [ ] If it's security-relevant (core crypto/parsing, vault format, or either shell's lock/
      clipboard/screenshot handling), I've walked through the PRD's threat-model checks

If this PR intentionally relaxes or reinterprets an invariant, say so explicitly here rather than
leaving it for review to discover.
