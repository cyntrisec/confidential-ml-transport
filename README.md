# confidential-ml-transport

[![Crates.io](https://img.shields.io/crates/v/confidential-ml-transport.svg)](https://crates.io/crates/confidential-ml-transport)
[![docs.rs](https://docs.rs/confidential-ml-transport/badge.svg)](https://docs.rs/confidential-ml-transport)
[![CI](https://github.com/cyntrisec/confidential-ml-transport/actions/workflows/ci.yml/badge.svg)](https://github.com/cyntrisec/confidential-ml-transport/actions/workflows/ci.yml)
[![License: MIT/Apache-2.0](https://img.shields.io/crates/l/confidential-ml-transport.svg)](LICENSE-MIT)

Attestation-bound encrypted tensor transport for confidential ML inference over VSock and TCP.

> **Disclaimer:** This project is under development. All source code and features are not production ready.

## Quickstart

Try it in 60 seconds — no project setup needed:

```bash
git clone https://github.com/cyntrisec/confidential-ml-transport.git
cd confidential-ml-transport
cargo run --example echo_server --features mock
```

This runs an encrypted echo server and client over TCP with a full attested handshake (mock attestation). You should see:

```
echo server listening on 127.0.0.1:9876
accepted connection from 127.0.0.1:...
[client] connected and handshake complete
[client] sending: echo request #0
[server] handshake complete
[server] echoing: echo request #0
[client] received: echo request #0
...
done!
```

To use in your own project:

```bash
cargo add confidential-ml-transport --features mock
```

```rust
use confidential_ml_transport::{
    MockProvider, MockVerifier, SecureChannel, SessionConfig,
};
use bytes::Bytes;

// Server: accept an attested encrypted connection
let (stream, _) = listener.accept().await?;
let server_provider = MockProvider::new();
let server_verifier = MockVerifier::new();
let mut server = SecureChannel::accept_with_attestation(
    stream,
    &server_provider,
    &server_verifier,
    SessionConfig::development(),
).await?;

// Client: connect with attestation verification
let stream = tokio::net::TcpStream::connect("127.0.0.1:9876").await?;
let client_provider = MockProvider::new();
let client_verifier = MockVerifier::new();
let mut client = SecureChannel::connect_with_attestation(
    stream,
    &client_provider,
    &client_verifier,
    SessionConfig::development(),
).await?;

client.send(Bytes::from("hello")).await?;
```

> **Note:** `MockProvider`/`MockVerifier` perform no real attestation and are for **testing and development only**. For production, use `NitroProvider`/`NitroVerifier` (feature `nitro`), `SevSnpProvider`/`SevSnpVerifier` (feature `sev-snp`), `TdxProvider`/`TdxVerifier` (feature `tdx`), or implement the `AttestationProvider`/`AttestationVerifier` traits for your TEE platform.

## Overview

`confidential-ml-transport` is a Rust library that provides secure, binary-framed communication between TEE (Trusted Execution Environment) enclaves and clients. It combines a compact wire protocol with X25519+ChaCha20Poly1305 encryption and a 3-message attested handshake, designed for streaming tensor data in confidential AI inference pipelines.

**Key properties:**

- **Binary framing** — 13-byte fixed header, compact tensor sub-headers with 8-byte-aligned data, 32 MiB max payload
- **Attestation-bound sessions** — session keys are derived from attestation documents, binding the cryptographic channel to a verified TEE identity
- **Full channel encryption** — all post-handshake frames (data, tensor, heartbeat, shutdown, error) are encrypted and authenticated via AEAD
- **Key material protection** — symmetric keys zeroized on drop, contributory DH check, domain-separated session ID
- **Pluggable transports** — TCP and VSock backends via feature flags
- **Pluggable attestation** — trait-based attestation provider/verifier, with mock, Nitro, SEV-SNP, Azure SEV-SNP, and TDX implementations
- **Strict in-order delivery** — every frame must carry exactly the next sequence number, so a repeated, reordered or removed message is detected
- **Hardened handshake** — configurable timeout, mandatory public key binding, sequence validation, confirmation binds both keys
- **Measurement verification** — verify PCR/measurement registers against expected values during handshake
- **Connection retry** — exponential backoff with jitter for resilient connection establishment
- **Transparent proxy** — encrypt-on-the-wire proxy pair for wrapping existing TCP services without code changes

## Wire Protocol

```
13-byte frame header (big-endian):

 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|         magic (0xCF4D)        |  version (5)  |   msg_type    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|    flags      |                  sequence                     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|               |                payload_len                    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|               |
+-+-+-+-+-+-+-+-+
```

| Message Type | Value | Description |
|---|---|---|
| Hello | `0x01` | Handshake messages |
| Data | `0x02` | Application data |
| Error | `0x03` | Error from peer |
| Heartbeat | `0x04` | Keep-alive |
| Shutdown | `0x05` | Graceful close |
| Tensor | `0x06` | Tensor payload with sub-header |

Tensor frames include a sub-header with dtype, shape, name, and 8-byte-aligned raw data. Supported dtypes: F32, F64, F16, BF16, I32, I64, U8, U32.

## Handshake

A 3-message protocol establishes an encrypted session:

```
  Initiator (client)                         Responder (server/enclave)
       |                                            |
       |--- Hello { pubkey_c, nonce_c, att_doc_c } ->|
       |                                            |
       |<-- Hello { pubkey_s, nonce_s, att_doc_s } --|
       |                                            |
       |--- Hello { confirmation_hash } ----------->|
       |                                            |
     [session established, encrypted data flows]
```

1. Client sends its ephemeral X25519 public key, nonce, and attestation document binding both
2. Server verifies the client attestation, then responds with its public key, nonce, and an attestation document binding its key and the client's nonce
3. Client verifies the server attestation, both sides derive session keys, and the client sends a confirmation hash proving key agreement

Session keys are derived via HKDF-SHA256 from the X25519 shared secret, salted with a transcript hash that binds both attestation hashes, both ephemeral public keys, both nonces, and the protocol version using explicit labeled framing.

The client accepts only an attestation that carries the nonce it has just sent, so the server's evidence was produced for this handshake. The client speaks first and has no nonce of the server to attest: its own evidence shows which code holds its key, not when that evidence was produced.

## Usage

### Basic encrypted echo (TCP + mock attestation)

> **Requires feature `mock`:** `cargo add confidential-ml-transport --features mock`
>
> `MockProvider`/`MockVerifier` skip real attestation and are for **testing only**. For production, use `NitroProvider`/`NitroVerifier` or implement your own `AttestationProvider`/`AttestationVerifier`.

```rust
use bytes::Bytes;
use confidential_ml_transport::{
    MockProvider, MockVerifier, SecureChannel, SessionConfig,
    session::channel::Message,
};

// Server side
let listener = tokio::net::TcpListener::bind("127.0.0.1:9876").await?;
let (stream, _) = listener.accept().await?;
let server_provider = MockProvider::new();
let server_verifier = MockVerifier::new();
let mut server = SecureChannel::accept_with_attestation(
    stream,
    &server_provider,
    &server_verifier,
    SessionConfig::development(),
).await?;

match server.recv().await? {
    Message::Data(data) => server.send(data).await?,
    _ => {}
}

// Client side
let stream = tokio::net::TcpStream::connect("127.0.0.1:9876").await?;
let client_provider = MockProvider::new();
let client_verifier = MockVerifier::new();
let mut client = SecureChannel::connect_with_attestation(
    stream,
    &client_provider,
    &client_verifier,
    SessionConfig::development(),
).await?;

client.send(Bytes::from("hello")).await?;
let response = client.recv().await?; // Message::Data("hello")
client.shutdown().await?;
```

### SessionConfig builder

Use the builder pattern to customize session configuration:

```rust
use std::time::Duration;
use std::collections::BTreeMap;
use confidential_ml_transport::{
    SessionConfig, RetryPolicy, ExpectedMeasurements,
};

let config = SessionConfig::builder()
    .handshake_timeout(Duration::from_secs(10))
    .retry_policy(RetryPolicy {
        max_retries: 5,
        initial_delay: Duration::from_millis(100),
        max_delay: Duration::from_secs(10),
        backoff_multiplier: 2.0,
    })
    .expected_measurements(ExpectedMeasurements::new({
        let mut m = BTreeMap::new();
        m.insert(0, vec![0xAA; 48]); // expected PCR0
        m
    }))
    .build()?;
```

### Connection retry with backoff

Use `connect_with_retry` to automatically retry failed connections with exponential backoff:

```rust
use confidential_ml_transport::{MockProvider, MockVerifier, SecureChannel, SessionConfig, RetryPolicy};
use std::time::Duration;

let config = SessionConfig::builder()
    .retry_policy(RetryPolicy::default()) // 3 retries, 1s initial, 2x backoff
    .allow_empty_measurements() // mock/dev only
    .build()?;
let provider = MockProvider::new();
let verifier = MockVerifier::new();

let mut channel = SecureChannel::connect_with_retry(
    || async { tokio::net::TcpStream::connect("enclave:5000").await },
    &provider,
    &verifier,
    config,
).await?;
```

### Measurement verification

Verify PCR/measurement registers against expected values during the handshake. If any measurement mismatches, the connection is rejected before any application data flows:

```rust
use std::collections::BTreeMap;
use confidential_ml_transport::{
    ExpectedMeasurements, SecureChannel, SessionConfig,
};

let mut expected = BTreeMap::new();
expected.insert(0, pcr0_bytes.to_vec());  // PCR0: enclave image hash
expected.insert(1, pcr1_bytes.to_vec());  // PCR1: kernel hash

let config = SessionConfig::builder()
    .expected_measurements(ExpectedMeasurements::new(expected))
    .build()?;

// Handshake will fail if the enclave's measurements don't match
let mut channel = SecureChannel::connect_with_attestation(
    stream,
    &provider,
    &verifier,
    config,
).await?;
```

For testing, use `MockVerifierWithMeasurements` to simulate an enclave returning specific measurement values:

```rust
use confidential_ml_transport::MockVerifierWithMeasurements;

let verifier = MockVerifierWithMeasurements::new(vec![
    vec![0xAA; 48],  // measurement[0]
    vec![0xBB; 48],  // measurement[1]
]);
```

### Transparent proxy

Wrap any existing TCP service with encryption, without modifying the service code. The server proxy runs inside the enclave and forwards decrypted traffic to a local backend; the client proxy runs on the host and accepts plaintext TCP connections.

```rust
use std::sync::Arc;
use confidential_ml_transport::proxy::server::{run_server_proxy, ServerProxyConfig};
use confidential_ml_transport::proxy::client::{run_client_proxy, ClientProxyConfig};
use confidential_ml_transport::{MockProvider, MockVerifier, SessionConfig};

// Inside the enclave: decrypt and forward to local inference server
let server_provider = Arc::new(MockProvider::new());
let server_verifier = Arc::new(MockVerifier::new());
let server_config = ServerProxyConfig {
    listen_addr: "0.0.0.0:5000".parse()?,
    backend_addr: "127.0.0.1:8080".parse()?,  // local inference server
    session_config: SessionConfig::development(),
    max_connections: 256,
};
tokio::spawn(run_server_proxy(server_config, server_provider, server_verifier));

// On the host: accept plaintext, encrypt and forward to enclave
let client_provider = Arc::new(MockProvider::new());
let client_verifier = Arc::new(MockVerifier::new());
let client_config = ClientProxyConfig {
    listen_addr: "127.0.0.1:9000".parse()?,
    enclave_addr: "enclave:5000".parse()?,
    session_config: SessionConfig::development(),
    max_connections: 256,
};
tokio::spawn(run_client_proxy(client_config, client_provider, client_verifier));

// Now any TCP client connecting to localhost:9000 gets transparent encryption
```

A relayed connection ends normally only after an authenticated shutdown frame from the other proxy. If the encrypted leg fails, is cut, or a frame is missing, each proxy resets its plaintext connection (TCP RST) instead of closing it, so the application sees an error instead of a normal end. Half-close is not supported: when either side finishes sending, the whole relayed connection is closed. An application that closes its own sending side and then waits for the reply is therefore not covered: it can see a normal end before the reply is complete.

### Sending tensors

```rust
use confidential_ml_transport::{TensorRef, DType};

let activations: Vec<f32> = vec![0.0; 128 * 768];
// Safe conversion: collect f32s into a byte vec via to_ne_bytes
let data: Vec<u8> = activations.iter().flat_map(|f| f.to_ne_bytes()).collect();

let tensor = TensorRef {
    name: "hidden_state",
    dtype: DType::F32,
    shape: &[128, 768],
    data: &data,
};

channel.send_tensor(tensor).await?;
```

### TDX attestation (Intel TDX)

> **Requires feature `tdx`:** `cargo add confidential-ml-transport --features tdx`
>
> `TdxProvider` uses the Linux configfs-tsm ABI (`/sys/kernel/config/tsm/report/`) available on kernel 6.7+. `TdxVerifier` parses TDX v4/v5 quotes. Production verification must use DCAP collateral (`require_collateral: true`) so the quote is anchored to Intel PCS collateral instead of only checking internal quote consistency. Tested on GCP `c3-standard-4` confidential VMs with real TDX hardware.

```rust
use std::collections::BTreeMap;
use confidential_ml_transport::{
    ExpectedMeasurements, SecureChannel, SessionConfig, TcbStatus, TdxCollateral,
    TdxProvider, TdxVerifier, TdxVerifyPolicy,
};

// Server (inside TDX TD): generate real TDX attestation
let provider = TdxProvider::new()?;
let verifier = /* verifier for the peer side, if the peer also attests */ ;
let mut server = SecureChannel::accept_with_attestation(
    stream,
    &provider,
    &verifier,
    SessionConfig::development(), // use pinned measurements for production
).await?;

// Client: verify TDX with full DCAP collateral and measurement pinning
let collateral = TdxCollateral {
    root_ca_der,
    pck_chain_der,
    crl_der,
    qe_identity_json: Some(qe_identity_json),
    tcb_info_json: Some(tcb_info_json),
    tcb_signing_chain_der: Some(tcb_signing_chain_der),
};
let verifier = TdxVerifier::with_policy(TdxVerifyPolicy {
    expected_mrtd: Some(expected_mrtd.to_vec()),
    collateral: Some(collateral),
    require_collateral: true,
    accepted_tcb_statuses: vec![TcbStatus::UpToDate, TcbStatus::SWHardeningNeeded],
    ..Default::default()
});
let mut expected = BTreeMap::new();
expected.insert(0, expected_mrtd.to_vec()); // measurement[0] is MRTD
let config = SessionConfig::builder()
    .expected_measurements(ExpectedMeasurements::new(expected))
    .build()?;
let mut client = SecureChannel::connect_with_attestation(
    stream,
    &client_provider,
    &verifier,
    config,
).await?;
```

`TdxVerifier::new(...)` is retained as a backward-compatible convenience constructor. It does not require DCAP collateral by default and should not be the sole production trust decision. `TdxVerifier` extracts measurements as: MRTD → `measurements[0]`, RTMR0-3 → `measurements[1..5]`.

### SEV-SNP attestation (AMD SEV-SNP)

> **Requires feature `sev-snp`:** `cargo add confidential-ml-transport --features sev-snp`

`SevSnpProvider` reads reports from `/dev/sev-guest`. Tested on GCP `n2d-standard-4` Confidential VMs (AMD Milan). It needs access to that device, which usually means root.

```rust
use std::collections::BTreeMap;
use confidential_ml_transport::{
    ExpectedMeasurements, SecureChannel, SessionConfig,
    SevSnpProvider, SevSnpVerifier,
};

// Server (inside SEV-SNP VM)
let provider = SevSnpProvider::new()?;
let verifier = /* verifier for the peer side, if the peer also attests */ ;
let mut server = SecureChannel::accept_with_attestation(
    stream,
    &provider,
    &verifier,
    SessionConfig::development(), // use pinned measurements for production
).await?;

// Client: verify SEV-SNP attestation and pin the launch measurement
let verifier = SevSnpVerifier::new(Some(expected_measurement.to_vec()));
let mut expected = BTreeMap::new();
expected.insert(0, expected_measurement.to_vec());
let config = SessionConfig::builder()
    .expected_measurements(ExpectedMeasurements::new(expected))
    .build()?;
let mut client = SecureChannel::connect_with_attestation(
    stream,
    &client_provider,
    &verifier,
    config,
).await?;
```

### Custom attestation provider

For TEE platforms without a built-in implementation, implement the `AttestationProvider` and `AttestationVerifier` traits:

```rust
use async_trait::async_trait;
use confidential_ml_transport::{
    AttestationProvider, AttestationVerifier,
    attestation::types::{AttestationDocument, VerifiedAttestation},
    error::AttestError,
};

struct MyProvider { /* platform-specific handle */ }

#[async_trait]
impl AttestationProvider for MyProvider {
    async fn attest(
        &self,
        user_data: Option<&[u8]>,
        nonce: Option<&[u8]>,
        public_key: Option<&[u8]>,
    ) -> Result<AttestationDocument, AttestError> {
        // Call platform API to generate attestation document
        todo!()
    }
}
```

Built-in attestation implementations:

| Provider/Verifier | Feature | TEE Platform |
|---|---|---|
| `NitroProvider` / `NitroVerifier` | `nitro` | AWS Nitro Enclaves |
| `SevSnpProvider` / `SevSnpVerifier` | `sev-snp` | AMD SEV-SNP with `/dev/sev-guest` (GCP) |
| `AzureSevSnpProvider` / `AzureSevSnpVerifier` | `azure-sev-snp` | Azure CVM HCL-backed SEV-SNP |
| `TdxProvider` / `TdxVerifier` | `tdx` | Intel TDX with configfs-tsm (GCP) |

Azure confidential VMs run under a paravisor and offer neither of these two
interfaces: they have no `/dev/sev-guest`, and configfs-tsm refuses to make a
TDX quote. On Azure's AMD VMs use `AzureSevSnpProvider`. For Azure's Intel VMs
there is no provider yet.

`AzureSevSnpProvider` produces one report at a time: the vTPM of an Azure CVM
serves a single request, and a report takes 3 to 4 seconds. Handshakes that
arrive together are completed one after another, so a handshake that waits
longer than `handshake_timeout` (30 seconds by default) fails. A request that
finds the vTPM in use by another program waits for it, up to 10 seconds.

## Features

| Feature | Default | Description |
|---|---|---|
| `mock` | No | Mock attestation provider/verifier for testing |
| `tcp` | Yes | TCP transport helpers and transparent proxy |
| `vsock` | No | VSock transport via `tokio-vsock` |
| `nitro` | No | AWS Nitro Enclave attestation (NitroProvider/NitroVerifier) |
| `sev-snp` | No | AMD SEV-SNP attestation (SevSnpProvider/SevSnpVerifier) |
| `azure-sev-snp` | No | Azure CVM SEV-SNP attestation through the vTPM/HCL report path |
| `tdx` | No | Intel TDX attestation (TdxProvider/TdxVerifier) |

```bash
# Default (tcp only)
cargo build

# With mock attestation for testing
cargo build --features mock

# With VSock support
cargo build --features vsock

# With Nitro attestation (requires libssl-dev)
cargo build --features nitro

# With SEV-SNP attestation (requires libssl-dev)
cargo build --features sev-snp

# With Azure CVM SEV-SNP attestation (requires libssl-dev and tss2 headers)
cargo build --features azure-sev-snp

# With TDX attestation (requires libssl-dev)
cargo build --features tdx

# All features
cargo build --all-features
```

The core/default-feature crate has an MSRV of Rust 1.75 when resolved with
MSRV-compatible dependencies. Current optional dependencies raise the floor to
Rust 1.81 for `nitro` and Rust 1.85 for `sev-snp` / `azure-sev-snp`; `tdx` and
`vsock` remain compatible with Rust 1.75. This Git checkout also contains the
Candle-based Nitro inference demo, whose shared lockfile currently requires
Rust 1.88. Downstream library users resolve from `Cargo.toml`, not that workspace
lockfile; users staying on an older toolchain should retain a compatible lock.

## Testing

Test counts depend on features and environment:

| Command | Tests | Notes |
|---------|-------|-------|
| `cargo test --features "mock,tcp,tdx"` | ~209 | Full suite without platform packages (115 lib + 93 integration + 1 doc-test). Proxy tests need socket permissions. |
| `cargo test --features "mock,tcp"` | ~125 | Without TDX, Nitro, or SEV-SNP attestation tests |
| `cargo test --all-features` | 361 passed + 6 ignored doc-tests | Requires system TSS2 headers for `azure-sev-snp` / `tss-esapi` |

Some integration tests (proxy, session) bind TCP ports and may fail in sandboxed
environments that restrict `SO_REUSEADDR` or ephemeral port binding. CI is the
authoritative source for full-suite pass/fail.

```bash
# Recommended: full suite without system dependencies
cargo test --features "mock,tcp,tdx"

# All tests (requires tss2-sys headers for azure-sev-snp / tss-esapi)
cargo test --all-features

# Property-based tests only
cargo test --test frame_roundtrip

# Retry and measurement tests
cargo test --test session_retry

# Proxy integration tests
cargo test --test proxy_integration

# SEV-SNP attestation tests
cargo test --features sev-snp

# TDX attestation tests
cargo test --features tdx

# Benchmarks
cargo bench --bench frame_codec

# Fuzz targets (requires nightly): frame_decode, tensor_decode, handshake_resp, aead_open, handshake_init
cargo +nightly fuzz run fuzz_frame_decode fuzz/seed_corpus/fuzz_frame_decode -- -max_total_time=60
cargo +nightly fuzz run fuzz_handshake_resp fuzz/seed_corpus/fuzz_handshake_resp -- -max_total_time=60

# Run the echo server example (requires mock feature)
cargo run --example echo_server --features mock
```

## Examples

| Example | Description | Command |
|---------|-------------|---------|
| `echo_server` | Encrypted echo over TCP with mock attestation | `cargo run --example echo_server --features mock` |
| [`hostile-host-demo`](examples/hostile-host-demo/) | A/B proof that SecureChannel stops a hostile relay from reading tensors ([threat model](examples/hostile-host-demo/README.md#threat-model)) | `cargo run --release -p hostile-host-demo` |
| [`nitro-inference`](examples/nitro-inference/) | End-to-end confidential MiniLM-L6-v2 inference over SecureChannel | See [README](examples/nitro-inference/README.md) |

## Benchmarks

### Cross-Provider Comparison

Benchmarked on 3 cloud platforms — including 2 real confidential VMs with hardware memory encryption. Transport crypto overhead is **<0.3% of inference time on all platforms**.

| Metric | AWS m6i.xlarge | Azure DC4ads_v5 | GCP c3-standard-4 |
|--------|----------------|-----------------|---------------------|
| **CPU** | Intel Xeon 8375C | AMD EPYC 7763 (Milan) | Intel Sapphire Rapids |
| **Security** | Standard VM | SEV-SNP | TDX |
| Handshake p50 | **139 µs** | 168 µs | 143 µs |
| 1536B RTT p50 | **33 µs** | 124 µs | 108 µs |
| 4KB throughput | **751 MB/s** | 618 MB/s | 604 MB/s |
| 384KB throughput | 825 MB/s | 725 MB/s | **918 MB/s** |
| Overhead vs 100ms inference | <0.17% | <0.29% | <0.25% |

See [`benchmark_results/cross_provider_comparison.md`](benchmark_results/cross_provider_comparison.md) for detailed analysis.

### Primitives

| Metric | Value | Environment |
|--------|-------|-------------|
| Frame codec roundtrip (4 KB) | **320 ns** (12 GiB/s) | Local |
| ChaCha20-Poly1305 seal (4 KB) | **6.2 µs** (630 MB/s) | Local |

```bash
# Run all benchmarks
bash scripts/bench_transport_performance.sh

# Quick smoke test
bash scripts/bench_transport_performance.sh --quick

# Individual: handshake, overhead, throughput, reconnect, frame_codec
cargo bench --bench reconnect
```

## Performance (Real Nitro Enclave)

Measured on m5.xlarge (Intel Xeon 8175M, 2 vCPU enclave, 2 GiB) with real Nitro attestation in **production mode** (`Flags: "NONE"`, no debug).

| Phase | p50 | p95 | n |
|-------|-----|-----|---|
| Connect + handshake (NSM + COSE + X25519) | 5.699 ms | 5.822 ms | 50 |
| Encrypted transport RTT (64 B echo) | 0.263 ms | 0.286 ms | 200 |
| Inference RTT (MiniLM-L6-v2, 384-dim F32) | 98.332 ms | 99.102 ms | 50 |

Transport overhead is 0.27% of inference time — encryption is not the bottleneck. No measurable performance difference between debug and production enclave modes.

Baseline: [`bench-baseline-v0.1.1`](https://github.com/cyntrisec/confidential-ml-transport/tree/bench-baseline-v0.1.1).
See `benchmark_results/nitro_enclave/` for full data including raw measurements and debug vs production comparison.

## Crypto Design

| Component | Algorithm | Purpose |
|---|---|---|
| Key exchange | X25519 (Diffie-Hellman) | Ephemeral shared secret |
| Key derivation | HKDF-SHA256 | Derive send/recv keys from shared secret + transcript |
| Encryption | ChaCha20Poly1305 | Per-message AEAD with AAD = `version \|\| msg_type \|\| flags \|\| session_id \|\| sequence` |
| Transcript | SHA256 | Bind session to attestation + public keys + nonces |
| Ordering, replay and loss detection | Consecutive sequence numbers | Accept only the next number in order, starting from 0: a lower number is a replay, a higher one means frames are missing |

## Security Hardening

The following security measures have been applied based on a comprehensive audit:

### Key Material Protection
- **Key zeroization** — `SymmetricKey` uses `Zeroize + ZeroizeOnDrop` to clear key material from memory when no longer needed. `SealingContext` and `OpeningContext` implement `Drop` to zeroize session IDs and sequence counters.
- **Contributory key check** — `was_contributory()` rejects non-contributory DH results (small-subgroup or identity point attacks).
- **Domain-separated session ID** — Session ID is derived from the transcript hash via HKDF with label `"cmt-session-id"`, preventing reuse as HKDF salt.

### Channel Security
- **All post-handshake frames encrypted** — Heartbeat, shutdown, and error frames are encrypted via AEAD, preventing traffic analysis and injection of unauthenticated control messages. Unencrypted frames in an established session are rejected.
- **Unified sequence counters** — The AEAD sealer's internal sequence counter is used directly as the frame header sequence number, eliminating desynchronization between the wire format and cryptographic state.
- **Strict ordering** — The receiver accepts only the next sequence number in order, starting from 0. A repeated or reordered frame is rejected with `CryptoError::SequenceReplay`, and a frame that arrives ahead of the expected number, because earlier frames were lost or withheld, with `CryptoError::SequenceGap`. A removed frame is noticed when the next frame or the end of the stream arrives.
- **Authenticated end of stream** — The only orderly end of a stream is the encrypted shutdown frame (`Message::Shutdown`). A connection that ends without it is reported as `SessionError::Closed`, which callers should treat as an error, not as the end of the data.
- **Interrupted sends keep the stream intact** — A frame is queued in the same step that takes its sequence number and leaves the queue only by being written. If a send future is dropped half-way, the rest of the frame is written before the next one; it is never skipped or sent in part.
- **Bounded read buffer** — The read buffer enforces a maximum size to prevent memory exhaustion from oversized or malicious frames.

### Handshake Hardening
- **Handshake timeout** — Configurable via `SessionConfig::handshake_timeout` (default: 30 seconds). Prevents resource exhaustion from stalled or slow handshakes.
- **Mandatory public key binding** — Each peer's attestation document must include a public key that matches its handshake key exchange. Missing public keys are rejected.
- **Mandatory nonce binding** — The responder's attestation must carry the nonce the initiator generated for this handshake, and the initiator's attestation the nonce of its own hello. A missing or different nonce is rejected, and so is the initiator's own hello sent back to it.
- **Measurement verification** — Optional `ExpectedMeasurements` checked during the handshake, before any application data flows. Mismatched PCR/measurement values abort the connection.
- **Confirmation hash binds both keys** — The confirmation message includes both the send and receive keys, ensuring both parties derived identical key pairs.
- **Handshake sequence validation** — Frame sequence numbers are validated during the handshake (initiator hello=0, responder hello=0, confirmation=1).
- **Sanitized error messages** — Internal error details are logged via `tracing` but not exposed in protocol-level error messages.

### Connection Resilience
- **Exponential backoff with jitter** — `RetryPolicy` provides configurable retry with exponential delay (default: 3 retries, 1s initial, 2x multiplier, 30s cap) and random jitter in [0.5x, 1.0x] to avoid thundering herd.
- **Transport factory pattern** — `connect_with_retry` accepts a closure to create fresh transports per attempt, ensuring clean state on each retry.

### Operational Observability
- **Structured attestation logging** — `tracing::info` events emitted after successful attestation verification (document hash, measurement count) and measurement verification (expected count).
- **Debug-level measurement dumps** — Full hex-encoded measurement values logged at `tracing::debug` for forensic analysis.
- **PCR check logging** — Nitro verifier logs PCR check results at debug level.

### Frame & Tensor Validation
- **Tensor dimension cap** — `ndims` is capped at 32 in the decoder, preventing allocation amplification from maliciously crafted tensor headers.
- **Flags encapsulation** — The `Flags` inner field is `pub(crate)`, with `from_raw()` / `raw()` accessors for external use.

### Known Limitations
- **Mutual attestation depends on real providers on both sides** — The protocol carries and verifies attestation documents from both peers. Demo deployments may intentionally pair a real provider on one side with `MockVerifier` on the other side; those demos authenticate only the side backed by a real verifier and must not be described as full production mutual identity.
- **The initiator's evidence is not challenged** — The responder learns which code holds the initiator's key, but not that the initiator's attestation was produced for this handshake. If the responder needs that, have the initiator attest a value from the responder inside the established session.
- **Evidence names the code, not the machine** — An attestation shows which measured code holds the peer's key. When several machines run the same code, it does not say which of them answered. Pin a per-machine value (for example Nitro PCR4) or check identity in the application if that matters.
- **No transport binding** — The channel authenticates the data stream but does not bind to a specific transport address (IP, VSock CID). Perform a transport-level identity check separately if required.
- **Proxy is TCP-only** — The transparent proxy currently supports TCP backends. VSock proxy support can be added by implementing the same pattern with `tokio-vsock` listeners/streams.

## License

MIT OR Apache-2.0
