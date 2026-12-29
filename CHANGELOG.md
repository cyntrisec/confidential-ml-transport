# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.7.1] - 2026-12-29

### Fixed

- **`SecureChannel` gives the memory of a large message back as soon as it is sent.** Since 0.7.0 a channel keeps its write buffer between calls, so that a send that was interrupted can be completed. A buffer that had grown past 64 KiB was meant to be released once its content was written. The check looked at the buffer when it no longer showed its size, so the release came one send late: the memory of a large message stayed with the channel until its next send, and for good on a channel that sent nothing more. With the default limit that is up to 32 MiB. The buffer is now released when the last byte of such a message is written, also when the send was interrupted and a later call completed it. Buffers up to 64 KiB are kept and reused as before.
- **`AzureSevSnpProvider`: the certificate request has one time limit, and a size limit.** The 10 seconds applied to each step of the request to the Azure metadata service, and each piece of the answer counted as a step. An answer that kept arriving in small pieces was waited for without end, and nothing limited its size. The whole exchange (connecting, sending the request, receiving the answer to its end) now has to finish within 10 seconds, and an answer above 256 KiB is refused.

## [0.7.0] - 2026-12-27

**Upgrade both ends of a connection together.** The handshake version changed (see Changed below), so a peer on 0.6.2 or earlier and a peer on 0.7.0 cannot open a session with each other. The frame layout is the same.

### Security

- **Removed messages are now detected.** `SecureChannel` accepted any sequence number higher than the last one, so a party on the wire could remove whole encrypted messages from a session without the receiver noticing; repeated, reordered and altered messages were already rejected. Frames are now accepted only in consecutive order, starting from 0. A frame that arrives ahead of the expected number is rejected with the new `CryptoError::SequenceGap`. The receiver notices a removal when the next frame or the end of the connection arrives; if the last message is withheld and the connection stays open, it only sees silence, so keep a timeout on what you wait for. All earlier releases are affected. Reported by Lei Peng, National University of Singapore (NUS) ([90ICEDA](https://github.com/90ICEDA)).
- **The responder's attestation is now tied to this handshake.** Until now the responder attested a nonce of its own choice. The initiator could therefore not tell evidence made for this handshake from evidence recorded earlier, except by a signed time where the evidence carries one. The 0.6.1 entry on nonce binding claimed more than that. The secrecy of a session did not depend on it: completing a handshake still needed the private key that the evidence names. The change is the new handshake version under Changed below. Found in our own review.
- **Interrupted sends no longer damage the stream.** If a `send`, `send_tensor`, `heartbeat` or `shutdown` future was dropped before it finished, the frame could be left half-written, or its sequence number used up with nothing written. The frame now stays queued and is written, in order, before the next one.
- **The transparent proxy no longer turns a failed connection into a normal end of stream.** When the encrypted leg fails, is cut, or a frame is missing, both proxies now reset the plaintext connection instead of closing it, so the application behind the proxy sees an error.
- Updated the workspace lockfile to patched releases of `openssl`, `rustls`, `rustls-webpki`, `webpki-roots`, `webpki-root-certs` and `time`, and moved the `nitro-inference` example to Candle 0.11, which replaces `zip` 7 with `zip` 9. `cargo audit` reports no vulnerabilities for the workspace (23 before) or the fuzz harness. The published crate's own dependency requirements are unchanged, and dependencies of its default-feature build still support Rust 1.75.
- Refreshed the fuzz-harness lockfile to patched dependency releases and added RustSec audits for both the published crate and the fuzz harness.
- CI now enforces the checked-in dependency resolution for build, test, lint, documentation, and fuzz-lock validation jobs.

### Changed

- **Handshake protocol version: 4 -> 5.** Not compatible with earlier releases. The responder's attestation now carries the nonce from the initiator's hello, and the initiator compares it with the nonce it generated for this handshake. The responder's own nonce stays bound through the transcript. Message layout and transcript are unchanged. A peer that still speaks version 4 is refused at its first frame with `FrameError::UnsupportedVersion`.
- A responder hello that carries the initiator's own public key is now rejected.
- Code that calls `OpeningContext::open` directly must now present sequence numbers 0, 1, 2 and so on.
- `AttestationProvider::attest`: the documentation now states what the handshake relies on, namely that the nonce is bound as given. The built-in providers already do this. A custom provider that ignores the nonce or returns a stored document fails the handshake, as before.

### Fixed

- `SevSnpProvider`: its reports are accepted by `SevSnpVerifier` on Google Cloud. Until now handshakes with a Google Cloud SEV-SNP VM failed, for two reasons. The host adds an entry of its own to the certificate table of the report, an endorsement of its firmware, and the provider passed the whole table on where the verifier expects certificates; it now passes on the ARK, ASK, VCEK and VLEK entries only. And the reports were asked for at privilege level (VMPL) 1, the default of the `sev` crate, while the verifier's default policy accepts level 0; they are now asked for at the level the guest runs at, normally 0. **If you set `require_vmpl: Some(1)` to accept reports of this provider, go back to the default, `Some(0)`.**
- `AzureSevSnpProvider`: attestation requests now wait for each other. The vTPM of an Azure CVM serves one request at a time: a report keeps `/dev/tpm0` open for 3 to 4 seconds, and nobody else can open it meanwhile. Calls to `attest()` made at the same moment collided: with 2, 4 and 8 calls at once, one succeeded per round and the others ended with `failed to get HCL report via vTPM: tpm error`. Requests of one process now take turns, and `AzureSevSnpProvider::new()` no longer fails while one of them is running. A request that finds the vTPM in use by another program waits for it, and a report that comes back with another program's data (possible when that program goes through `/dev/tpmrm0`) is asked for again instead of being sent to the peer, both for up to 10 seconds. A handshake that waits for its turn longer than its `handshake_timeout` still fails.
- `AzureSevSnpProvider`: making a report no longer holds up an async thread for more than 3 seconds. The vTPM exchange and the certificate request run on tokio's blocking pool, and each step of the certificate request may take at most 10 seconds (it had no limit).
- `azure-sev-snp-smoke` example: no longer assumes a Milan host. Azure serves the same VM size on Milan and on Genoa, and on Genoa the example stopped with "F8 pinning broken" although nothing was wrong. It now pins each supported processor generation in turn, expects exactly one to accept the report, and fetches that generation's CRL.
- `nitro-inference` example: the builder image uses Rust 1.95. The pinned 1.93 could not compile `candle-core` 0.11.1 (needs 1.94), so the image had not been buildable since that dependency update.
- `nitro-inference` example: the server keeps serving after a client whose handshake fails. The error used to leave the accept loop and end the process, which in an enclave ends the enclave.

### Documentation

- Updated the all-features test count after the latest regression test addition.
- The README and the security design notes now say what the attestation of each side proves about time, and that it names the code and not the machine.
- The table of attestation implementations no longer names Azure for `SevSnpProvider` and `TdxProvider`: Azure confidential VMs do not offer the interfaces those two read. `AzureSevSnpProvider` covers Azure's AMD VMs; there is no provider for its Intel VMs.

## [0.6.2] - 2026-09-17

### Security

- Nitro COSE verification now requires an integrity-protected ES384 algorithm header and rejects unsupported critical headers in both protected and unprotected buckets.
- Nitro inference examples now launch production-mode enclaves by default and require PCR0/1/2 pins unless the operator explicitly selects the development-only unpinned mode.
- The standalone Nitro verifier now defaults to a five-minute freshness window and requires PCR0/1/2 pins unless an explicit development override is supplied.
- The standalone TDX verifier now requires an independently supplied Intel root CA, a PCK CRL, an expected MRTD, and expected REPORTDATA public-key/nonce bindings instead of deriving its trust anchor from the input PCK bundle.

### Added

- Real Nitro and TDX quote-verification examples for operator-supplied evidence and collateral.
- `SecureChannel` AEAD timing observations through `ChannelTiming`, `ChannelTimingOperation`, `set_timing_observer`, `last_timing`, and `take_last_timing`. Timing data is intended for local development and benchmarks and must not be exposed to untrusted callers.
- CI coverage for the core/default-feature Rust 1.75 MSRV.

### Changed

- Audited lockfile dependencies were updated to patched releases. The shared demo-workspace lockfile now requires Rust 1.88; the core/default-feature crate retains its Rust 1.75 MSRV with an MSRV-compatible resolution, with higher feature-specific floors documented in the README.
- `SECURITY.md` is now the canonical vulnerability-reporting policy; the implementation-focused design notes live in `docs/SECURITY_DESIGN.md`.

### Fixed

- SEV-SNP CRL fixture tests use an injected time inside each checked-in fixture's validity window while production verification continues to use wall-clock time; explicit stale and not-yet-valid CRL regressions remain covered.
- README and security-design documentation now reflect protocol v4, mutual-attestation hello layouts, current read-buffer bounds, AAD binding, current API signatures, current test counts, and TDX DCAP trust-anchoring requirements.
- Demo tooling no longer embeds an operator home path or account name in the current tree.

## [0.6.1] - 2026-05-01

### Security

- **TDX DCAP AK/PCK binding fixed** — verification now follows Intel DCAP's transitive binding model: the PCK leaf verifies the QE Report signature, and the QE Report `report_data` binds `SHA256(AK_pubkey || qe_auth_data)`. The previous direct `PCK_leaf == AK` check was wrong for real Intel TDX quotes.
- **Real Intel DCAP v4 QE Report layout supported** — QE Report parsing now detects the outer `QECertificationData` wrapper at signature-data offset 128 and parses real DCAP v4 reports at offset 134, while preserving legacy synthetic fixture compatibility.
- **Handshake nonce binding enforced** — peer attestation must bind the same nonce carried in the handshake hello. Missing or mismatched attestation nonces now fail the handshake instead of allowing stale attestation evidence into a fresh key exchange.

### Fixed

- Strict TDX verification now accepts real Google Confidential Space TDX quotes with complete Intel PCS collateral when the quote, CS token, and nonce binding are valid.

## [0.6.0] - 2026-04-03

### Security

- **Transcript hashing hardened** — protocol version bumped from 3 to 4 so transcript derivation now uses explicit labeled framing instead of relying on implicit fixed-width concatenation.
- **TDX PCS signature verification hardened** — QE Identity and TCB Info signatures are now verified over the raw JSON bytes returned by Intel PCS, avoiding acceptance drift from JSON reserialization.
- **Sequence exhaustion rejected early** — channels now reject attempts to send frames past the 32-bit on-wire sequence limit before AEAD work starts.
- **Cipher state wipe matches intent** — sealing/opening contexts now scrub cipher state with volatile byte stores instead of non-volatile bulk writes.

### Changed

- Handshake protocol version: 3 -> 4 (labeled transcript framing; not backward compatible with 0.5.x peers).
- Handshake nonces now use `OsRng` consistently.
- Local development `.gitignore` now covers `.env`, key material, and `.target_codex*` build directories.

## [0.5.0] - 2026-03-15

### Security

- **Production defaults are now fail-closed** — `SecurityProfile::Production` (the default) requires measurement pinning. Sessions with `require_measurements: true` (the default in production profile) reject connections from enclaves with unknown measurements. Previously, measurement verification was opt-in.
- **TDX collateral key binding** — PCK leaf certificate public key is now bound to the quote's attestation key, preventing collateral substitution.
- **CRL validation hardened** — issuer match, CRL signature verification, `lastUpdate`/`nextUpdate` enforcement added before revocation checks.
- **Session key zeroization** — ephemeral keys and derived session material are now `Zeroize`-on-drop.
- **7 attestation verification vulnerabilities fixed** — TDX quote header validation, Nitro CBOR parsing bounds, certificate chain depth limits, nonce binding enforcement, and more.

### Added

- **Complete TDX DCAP verification** — QE Identity validation, TCB Info level evaluation, and FMSPC matching. Previously only PCK chain and CRL were verified; now the full Intel DCAP verification flow is implemented.
- **`CollateralIncomplete` error variant** — partial DCAP bundles (one of `qe_identity_json`/`tcb_info_json` present but not the other) are rejected early with a clear error instead of silently skipping verification.
- **`SecurityProfile` enum** — `Production` (fail-closed, measurement pinning required) and `Development` (permissive) profiles in session config.

### Changed

- `require_measurements` defaults to `true` in `Production` security profile (was `false`).
- Attestation backend count: 5 (unchanged).
- Test count: ~105 → ~167.

## [0.4.0] - 2026-03-01

### Security

- **Mutual attestation handshake (v3)** — both sides now attest during the handshake, not just the responder. Protocol version bumped from 2 to 3. V2 clients are rejected with a clear error.
- **`require_measurements` config option** — callers can enforce that the peer's attestation document contains expected measurements. When enabled, connections from enclaves with unknown or missing measurements are rejected.

### Changed

- Handshake protocol version: 2 → 3 (mutual attestation).
- `SessionConfig` gains `require_measurements: bool` and `expected_measurements: Vec<ExpectedMeasurement>`.
- Breaking: handshake wire format changed (not backward compatible with 0.3.x peers).

## [0.3.0] - 2026-02-12

### Added

- **`SecureChannel::peer_attestation()` accessor** — after a successful handshake, the initiator (client) can now retrieve the responder's `VerifiedAttestation` via `channel.peer_attestation()`. This allows callers to extract `user_data`, `public_key`, and `measurements` from the peer's attestation document without re-parsing. Returns `None` for the responder (one-way attestation).
- **Azure SEV-SNP attestation backend** — `AzureSevSnpProvider` and `AzureSevSnpVerifier` behind the `azure-sev-snp` feature flag. Uses `az-cvm-vtpm` for vTPM-based attestation on Azure Confidential VMs (DCesv5/ECesv5). Extracts SNP report, verifies VCEK/VLEK signatures, and maps runtime_data hash to measurements.
- Re-exported `AttestationDocument` and `VerifiedAttestation` from the crate root for convenience.

### Changed

- Attestation backend count: 4 → 5 (mock, nitro, sev-snp, tdx, azure-sev-snp).

## [0.2.1] - 2026-02-12

### Fixed

- **Double-SHA256 bug in TDX ECDSA signature verification** — `verify_ecdsa_signature()` pre-hashed the quote data with SHA-256 before passing it to OpenSSL's `verify_oneshot()`, which hashes again internally. Real TDX hardware signs `SHA256(header+body)` once, so verification always failed on real quotes. Synthetic tests masked the bug because `build_synthetic_tdx_quote()` had the same double-hash in the signing path. Both paths now pass raw data and let OpenSSL hash once.
- **configfs-tsm entry name collision** — concurrent handshakes from the same process (e.g., control + data channels) used the same configfs-tsm entry name (`cmt_{pid}`), causing `EEXIST` on `create_dir`. Fixed with an `AtomicU64` counter for unique entry names (`cmt_{pid}_{counter}`).
- Benchmark scripts now pass `--features mock` so they work on fresh clones.

### Added

- **3-cloud transport benchmark comparison** — benchmarked on AWS m6i.xlarge (Intel Xeon, non-confidential), Azure DC4ads_v5 (AMD EPYC Milan, SEV-SNP), and GCP c3-standard-4 (Intel Sapphire Rapids, TDX). Transport crypto overhead is <0.3% of inference time on all platforms including real confidential VMs.

| Metric | AWS m6i (none) | Azure DC4ads_v5 (SEV-SNP) | GCP c3-standard-4 (TDX) |
|---|---|---|---|
| Handshake p50 | 139 us | 168 us | 143 us |
| 1536B RTT p50 | 33 us | 124 us | 108 us |
| 384KB throughput | 825 MB/s | 725 MB/s | 918 MB/s |
| Overhead vs inference | <0.17% | <0.29% | <0.25% |

- Hostile-host relay capture demo example.

## [0.2.0] - 2026-02-09

### Added

- **AMD SEV-SNP attestation backend** — `SevSnpProvider` and `SevSnpVerifier` behind the `sev-snp` feature flag. `SevSnpProvider` issues `/dev/sev-guest` attestation requests. `SevSnpVerifier` parses SEV-SNP attestation reports, verifies VCEK/VLEK ECDSA-P384 signatures via openssl, and extracts launch measurement + REPORTDATA. Depends on the `sev` crate (v7, snp + openssl features).
- **Intel TDX attestation backend** — `TdxProvider` and `TdxVerifier` behind the `tdx` feature flag. `TdxProvider` uses the Linux configfs-tsm ABI (`/sys/kernel/config/tsm/report/`, kernel 6.7+). `TdxVerifier` parses TDX v4/v5 quotes, verifies ECDSA-P256 attestation signatures, and extracts MRTD + RTMR0-3 measurements. No new dependencies (reuses existing optional `openssl`).
- SEV-SNP integration tests: handshake, measurement verification, measurement rejection, field extraction.
- TDX integration tests: handshake, measurement verification, measurement rejection, field extraction.
- TDX added to CI feature matrix.
- SEV-SNP added to CI feature matrix.
- Dependabot configuration for Cargo and GitHub Actions dependencies.
- `CODE_OF_CONDUCT.md` and expanded `SECURITY.md` disclosure policy.
- `TensorNameTooLong` error variant for tensor names exceeding 65535 bytes.

### Fixed

- Tensor encode now validates dimension count (≤32) and name length (≤65535 bytes) before u16 cast, preventing silent truncation.

### Changed

- Attestation backend count: 2 → 4 (mock, nitro, sev-snp, tdx).
- CI feature combinations: 5 → 7.

## [0.1.3] - 2026-02-08

Identical to 0.1.2 with a rustfmt fix (no API or behavior changes).
Re-released because crates.io does not allow republishing the same version.

## [0.1.2] - 2026-02-08

### Security

- **Constant-time confirmation hash comparison** — replaced `!=` with `subtle::ConstantTimeEq::ct_eq()` in the handshake confirmation step to prevent timing side-channel attacks where an attacker could incrementally learn correct hash bytes by measuring response latency.
- **Semaphore permit panic safety** — changed proxy connection handlers to bind the semaphore permit at task start (`let _permit = permit;`) instead of explicit `drop(permit)` at the end, ensuring the permit is released even if the handler panics. Prevents connection slot exhaustion under the 256-connection limit.
- **Example client hardening** — added PCR verification and input validation to the nitro-inference example client.

### Added

- `#[non_exhaustive]` on all public error enums (`Error`, `FrameError`, `CryptoError`, `AttestError`, `SessionError`) to allow adding variants in future minor versions without breaking downstream matches.
- Transport API tests (`transport::tcp::connect`, `listen`, `accept`, nodelay verification, error paths).
- Proxy error-path tests (backend unreachable, concurrent connections).
- Initiator-side handshake fuzz target (`fuzz_handshake_init`) with seed corpus.
- CI feature flag matrix testing 5 feature combinations (`--all-features`, `--no-default-features`, `mock`, `tcp`, `tcp+mock`).
- CI fuzz smoke job running all 5 fuzz targets for 30s each.
- Real Nitro Enclave benchmarks (m5.xlarge, production mode) in README and benchmark results.
- `CHANGELOG.md`.

### Fixed

- Proxy integration test now correctly gated on both `mock` and `tcp` features (was `mock`-only, failed to compile without `tcp`).
- README benchmark numbers updated to use consistent AWS criterion p50 values with cross-environment breakdown.
- `echo_server` example command corrected in documentation.
- Dockerfile Rust version bumped to 1.93 for `zip@7.4.0` compatibility.

### Changed

- `subtle` added as direct dependency (was already transitive via `x25519-dalek`, `sha2`, `chacha20poly1305`).
- Test count: 89 → 93.
- Fuzz targets: 4 → 5.

## [0.1.1] - 2026-02-07

### Added

- Doc comments on all public API items.
- Quickstart section with runnable example in README.
- Mock feature gate warning on all mock examples.

### Fixed

- Removed internal references from benchmark files.
- CONTRIBUTING.md test command corrected.

## [0.1.0] - 2026-02-07

Initial release.

### Features

- 3-message attestation-bound handshake (X25519 + HKDF-SHA256).
- ChaCha20-Poly1305 AEAD encryption with AAD binding (version, msg_type, flags, session_id, sequence).
- Binary tensor framing with zero-copy decode.
- Pluggable attestation traits (`AttestationProvider`, `AttestationVerifier`).
- Mock and Nitro attestation implementations.
- TCP and VSock transport backends.
- Transparent encryption proxy (client + server).
- Monotonic sequence enforcement with replay rejection.
- Session retry with exponential backoff.
- Measurement/PCR verification.

[0.7.1]: https://github.com/cyntrisec/confidential-ml-transport/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/cyntrisec/confidential-ml-transport/compare/v0.6.2...v0.7.0
[0.6.2]: https://github.com/cyntrisec/confidential-ml-transport/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/cyntrisec/confidential-ml-transport/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/cyntrisec/confidential-ml-transport/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/cyntrisec/confidential-ml-transport/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/cyntrisec/confidential-ml-transport/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/cyntrisec/confidential-ml-transport/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/cyntrisec/confidential-ml-transport/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/cyntrisec/confidential-ml-transport/compare/v0.1.3...v0.2.0
[0.1.3]: https://github.com/cyntrisec/confidential-ml-transport/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/cyntrisec/confidential-ml-transport/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/cyntrisec/confidential-ml-transport/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/cyntrisec/confidential-ml-transport/releases/tag/v0.1.0
