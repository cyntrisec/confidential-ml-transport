use std::collections::BTreeMap;
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

use async_trait::async_trait;
use sha2::{Digest, Sha256};

use super::sev_errors::check_report_invariants;
use super::sev_policy::{enforce_report_policy, SnpVerifyPolicy};
use super::types::{AttestationDocument, VerifiedAttestation};
use super::{AttestationProvider, AttestationVerifier};
use crate::error::AttestError;

/// Wire format marker for Azure SEV-SNP attestation documents.
const AZURE_SNP_MARKER: &[u8; 12] = b"AZ_SNP_V1\0\0\0";

/// Size of an SEV-SNP attestation report (fixed at 1184 bytes).
const REPORT_SIZE: usize = 1184;

/// Attestation provider for Azure Confidential VMs (SEV-SNP via vTPM).
///
/// Azure CVMs in vTOM mode do not expose `/dev/sev-guest`. Instead, the
/// HCL (Host Compatibility Layer) provides SNP attestation via the vTPM:
///
/// 1. Write custom data to TPM NV index `0x01400002`
/// 2. Wait for HCL to regenerate the report (~3 seconds)
/// 3. Read the HCL report from TPM NV index `0x01400001`
///
/// The HCL report wraps an SNP attestation report. The custom data (our
/// `pk || nonce`) appears in the VarData JSON as `"user-data":"<hex>"`.
/// The SNP report's REPORT_DATA is `SHA256(VarData)`, binding the user
/// data to the hardware report.
///
/// # REPORT_DATA layout (Azure-specific)
///
/// Unlike direct SNP, we do NOT place pk||nonce in REPORT_DATA directly.
/// Instead:
/// - `REPORT_DATA[0..32]` = SHA256(VarData JSON including user-data)
/// - `REPORT_DATA[32..64]` = zeros
/// - User data (pk||nonce) is in VarData `"user-data"` field as hex
///
/// The verifier recovers pk and nonce from the HCL report's VarData.
///
/// # One report at a time
///
/// The vTPM is one device for the whole machine, so the three steps above
/// cannot run for two requests at once. Calls to
/// [`attest`](AttestationProvider::attest) from one process therefore take
/// turns: each waits until the request before it has ended. A report takes 3
/// to 4 seconds, so a server that receives several new connections at once
/// completes about one handshake every 3 to 4 seconds; a handshake that waits
/// longer than its `handshake_timeout` (30 seconds by default) fails. The work
/// is done on tokio's blocking pool and does not hold up the async threads.
///
/// Other programs on the machine may use the vTPM as well. A request that
/// finds it in use waits for it, and a report that comes back with another
/// program's data is asked for again, both for up to 10 seconds.
#[cfg(target_os = "linux")]
pub struct AzureSevSnpProvider;

#[cfg(target_os = "linux")]
impl AzureSevSnpProvider {
    /// Create a new Azure SEV-SNP provider.
    ///
    /// Returns an error if the vTPM device is not available. If another program
    /// is using it, this blocks until it is free, up to 10 seconds.
    pub fn new() -> Result<Self, AttestError> {
        // Verify we can talk to the vTPM by doing a test read.
        unless_in_use(&vtpm_turns(), || {
            with_vtpm(|| az_cvm_vtpm::vtpm::get_report().map(Some)).map_err(|e| {
                AttestError::GenerationFailed(format!(
                    "failed to access vTPM — not running inside an Azure CVM? {e}"
                ))
            })
        })?;
        Ok(Self)
    }
}

/// The device `az-cvm-vtpm` keeps open for a whole exchange. The kernel gives it
/// to one opener at a time and answers the next one with `EBUSY`. Programs that
/// use `/dev/tpmrm0` instead reach the same vTPM and are not held back by this.
#[cfg(target_os = "linux")]
const VTPM_DEVICE: &str = "/dev/tpm0";

/// How long a request waits for a vTPM that another program is using.
#[cfg(target_os = "linux")]
const VTPM_WAIT: Duration = Duration::from_secs(10);

/// How long an exchange with the Azure metadata service may take in all:
/// connecting, sending the request and receiving the response to its end.
#[cfg(target_os = "linux")]
const IMDS_TIMEOUT: Duration = Duration::from_secs(10);

/// Largest response taken from the Azure metadata service. The certificates it
/// returns take a few kilobytes, and a handshake accepts no attestation
/// document above 64 KiB; this is four times that.
#[cfg(target_os = "linux")]
const IMDS_MAX_RESPONSE: usize = 256 * 1024;

/// The turn that every vTPM report request of this process has to hold.
#[cfg(target_os = "linux")]
fn vtpm_turns() -> std::sync::Arc<tokio::sync::Mutex<()>> {
    static TURNS: std::sync::OnceLock<std::sync::Arc<tokio::sync::Mutex<()>>> =
        std::sync::OnceLock::new();
    TURNS.get_or_init(Default::default).clone()
}

/// Runs a blocking vTPM exchange when it is its turn.
///
/// A report request keeps the vTPM open for its whole length, about 3 seconds
/// of which are spent waiting for the paravisor. A request that starts during
/// that time cannot open the device and fails at once.
///
/// The turn is given back when the exchange has ended, not when the caller
/// stops waiting for it: an abandoned exchange still occupies the vTPM. A
/// caller that gives up while it waits for its turn never starts.
#[cfg(target_os = "linux")]
async fn one_at_a_time<T, F>(
    turns: std::sync::Arc<tokio::sync::Mutex<()>>,
    exchange: F,
) -> Result<T, AttestError>
where
    F: FnOnce() -> Result<T, AttestError> + Send + 'static,
    T: Send + 'static,
{
    let turn = turns.lock_owned().await;
    off_the_async_threads(move || {
        let _turn = turn;
        exchange()
    })
    .await
}

/// Runs a test read of the vTPM, unless a request of this process is using the
/// vTPM right now: that request has it open, so the read would fail although
/// the vTPM is there.
#[cfg(target_os = "linux")]
fn unless_in_use<T>(
    turns: &tokio::sync::Mutex<()>,
    test_read: impl FnOnce() -> Result<T, AttestError>,
) -> Result<(), AttestError> {
    match turns.try_lock() {
        Ok(_turn) => test_read().map(|_| ()),
        Err(_) => Ok(()),
    }
}

/// Runs blocking work without holding up the async threads.
///
/// With a tokio runtime the work runs on the blocking pool. Without one it runs
/// in place, as it always did.
#[cfg(target_os = "linux")]
async fn off_the_async_threads<T, F>(work: F) -> Result<T, AttestError>
where
    F: FnOnce() -> Result<T, AttestError> + Send + 'static,
    T: Send + 'static,
{
    match tokio::runtime::Handle::try_current() {
        Ok(runtime) => runtime.spawn_blocking(work).await.map_err(|e| {
            AttestError::GenerationFailed(format!("attestation request did not complete: {e}"))
        })?,
        Err(_) => work(),
    }
}

/// Runs a vTPM exchange, giving way to other programs that use the vTPM.
#[cfg(target_os = "linux")]
fn with_vtpm<T, E: std::fmt::Display>(
    exchange: impl Fn() -> Result<Option<T>, E>,
) -> Result<T, String> {
    let in_use = || is_in_use(std::path::Path::new(VTPM_DEVICE));
    once_undisturbed(VTPM_WAIT, in_use, exchange)
}

/// Whether somebody else has this device open.
#[cfg(target_os = "linux")]
fn is_in_use(device: &std::path::Path) -> bool {
    const EBUSY: i32 = 16;
    let opened = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(device);
    matches!(opened, Err(e) if e.raw_os_error() == Some(EBUSY))
}

/// Repeats an exchange while another program is in its way, until `limit` has
/// passed: while the device is in use, or when the exchange brought another
/// program's data (`None`). A failure with the device free is tried once more,
/// because the other program may have let go of it just before the look, and
/// returned if it repeats: then it has another reason.
#[cfg(target_os = "linux")]
fn once_undisturbed<T, E: std::fmt::Display>(
    limit: Duration,
    in_use: impl Fn() -> bool,
    exchange: impl Fn() -> Result<Option<T>, E>,
) -> Result<T, String> {
    let begun = Instant::now();
    let mut was_free = false;
    loop {
        let (problem, free) = match exchange() {
            Ok(Some(done)) => return Ok(done),
            Ok(None) => (
                "the report carries another program's data".to_string(),
                false,
            ),
            Err(e) => (e.to_string(), !in_use()),
        };
        if free && was_free {
            return Err(problem);
        }
        if !free && begun.elapsed() >= limit {
            return Err(format!("another program is using the vTPM: {problem}"));
        }
        was_free = free;
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Whether this report was made for other data than `custom_data`. One that
/// cannot be read here is passed on as it is: judging it is up to the verifier.
#[cfg(target_os = "linux")]
fn is_for_other_data(hcl_report: &[u8], custom_data: &[u8]) -> bool {
    az_cvm_vtpm::hcl::HclReport::new(hcl_report.to_vec())
        .ok()
        .and_then(|report| extract_user_data_from_var_data(report.var_data()).ok())
        .is_some_and(|(public_key, nonce)| [public_key, nonce].concat() != custom_data)
}

#[cfg(target_os = "linux")]
#[async_trait]
impl AttestationProvider for AzureSevSnpProvider {
    async fn attest(
        &self,
        _user_data: Option<&[u8]>,
        nonce: Option<&[u8]>,
        public_key: Option<&[u8]>,
    ) -> Result<AttestationDocument, AttestError> {
        // Build 64-byte custom data: pk[0..32] || nonce[32..64]
        let mut custom_data = vec![0u8; 64];

        if let Some(pk) = public_key {
            if pk.len() != 32 {
                return Err(AttestError::GenerationFailed(format!(
                    "public key must be 32 bytes, got {}",
                    pk.len()
                )));
            }
            custom_data[..32].copy_from_slice(pk);
        }

        if let Some(n) = nonce {
            if n.len() != 32 {
                return Err(AttestError::GenerationFailed(format!(
                    "nonce must be 32 bytes, got {}",
                    n.len()
                )));
            }
            custom_data[32..64].copy_from_slice(n);
        }

        // Request HCL report with our custom data via vTPM.
        // This writes to NV 0x01400002, waits 3s, then reads from NV 0x01400001.
        // One request at a time: see `one_at_a_time`.
        let hcl_report_bytes = one_at_a_time(vtpm_turns(), move || {
            with_vtpm(|| {
                az_cvm_vtpm::vtpm::get_report_with_report_data(&custom_data)
                    .map(|report| (!is_for_other_data(&report, &custom_data)).then_some(report))
            })
            .map_err(|e| {
                AttestError::GenerationFailed(format!("failed to get HCL report via vTPM: {e}"))
            })
        })
        .await?;

        // Fetch certificate chain from Azure IMDS THIM endpoint.
        let cert_chain_bytes = off_the_async_threads(|| {
            fetch_imds_certificates().map_err(|e| {
                AttestError::GenerationFailed(format!(
                    "failed to fetch certificates from IMDS: {e}"
                ))
            })
        })
        .await?;

        // Build wire document: marker + hcl_report_size + hcl_report + cert_chain_size + cert_chain
        let raw = encode_azure_snp_document(&hcl_report_bytes, &cert_chain_bytes);
        Ok(AttestationDocument::new(raw))
    }
}

/// Verifier for Azure SEV-SNP attestation reports.
///
/// Validates by:
/// 1. Parsing the wire document (marker, HCL report, certificate chain)
/// 2. Extracting the SNP report from the HCL report
/// 3. Extracting `user-data` (pk || nonce) from VarData JSON
/// 4. Verifying `REPORT_DATA[0..32] == SHA256(VarData)` (binding check)
/// 5. Validating the certificate chain (ARK → ASK → VCEK) and report signature
/// 6. Optionally checking the MEASUREMENT against an expected value
pub struct AzureSevSnpVerifier {
    policy: SnpVerifyPolicy,
}

impl AzureSevSnpVerifier {
    /// Create a new verifier with production-default policy, optionally
    /// pinning a specific `MEASUREMENT`.
    ///
    /// Equivalent to:
    /// ```ignore
    /// AzureSevSnpVerifier::with_policy(SnpVerifyPolicy {
    ///     expected_measurement,
    ///     ..SnpVerifyPolicy::production()
    /// })
    /// ```
    pub fn new(expected_measurement: Option<Vec<u8>>) -> Self {
        Self::with_policy(SnpVerifyPolicy {
            expected_measurement,
            ..SnpVerifyPolicy::production()
        })
    }

    /// Create a verifier with a fully-specified policy.
    ///
    /// Prefer this over [`Self::new`] when pinning products, loosening checks
    /// for development, or providing a CRL.
    pub fn with_policy(policy: SnpVerifyPolicy) -> Self {
        Self { policy }
    }

    /// Borrow the active policy (read-only).
    pub fn policy(&self) -> &SnpVerifyPolicy {
        &self.policy
    }
}

#[async_trait]
impl AttestationVerifier for AzureSevSnpVerifier {
    async fn verify(&self, doc: &AttestationDocument) -> Result<VerifiedAttestation, AttestError> {
        // Step 1: Parse wire document.
        let (hcl_report_bytes, cert_chain_bytes) = decode_azure_snp_document(&doc.raw)?;

        // Step 2: Parse the HCL report.
        let hcl_report =
            az_cvm_vtpm::hcl::HclReport::new(hcl_report_bytes.clone()).map_err(|e| {
                AttestError::VerificationFailed(format!("failed to parse HCL report: {e}"))
            })?;

        // Verify this is an SNP report (not TDX).
        if hcl_report.report_type() != az_cvm_vtpm::hcl::ReportType::Snp {
            return Err(AttestError::VerificationFailed(format!(
                "expected SNP report type, got {:?}",
                hcl_report.report_type()
            )));
        }

        // Step 3: Extract the raw SNP report bytes.
        // The SNP report starts at offset 32 (after the AttestationHeader) and is 1184 bytes.
        let snp_offset = 32;
        if hcl_report_bytes.len() < snp_offset + REPORT_SIZE {
            return Err(AttestError::VerificationFailed(
                "HCL report too short to contain SNP report".into(),
            ));
        }
        let report_bytes = &hcl_report_bytes[snp_offset..snp_offset + REPORT_SIZE];

        // Step 4: Parse the SNP report.
        let report = parse_attestation_report(report_bytes)?;

        // Step 4a: Structural invariants (Phase 1 hardening — F9/F10/F11).
        // Rejects older report versions, unsupported signature algorithms,
        // and unsigned reports (MaskChipKey=1) with clear, specific errors
        // before we waste cycles on binding/chain validation.
        check_report_invariants(&report, self.policy.min_report_version)?;

        // Step 5: Verify REPORT_DATA binding.
        // On Azure, REPORT_DATA[0..32] = SHA256(VarData).
        let var_data = hcl_report.var_data();
        let var_data_hash: [u8; 32] = Sha256::digest(var_data).into();
        if report.report_data[..32] != var_data_hash[..] {
            return Err(AttestError::VerificationFailed(format!(
                "REPORT_DATA binding check failed: report_data[0..32] != SHA256(VarData). \
                 Expected {}, got {}",
                hex::encode(var_data_hash),
                hex::encode(&report.report_data[..32])
            )));
        }

        // Step 6: Extract pk || nonce from VarData JSON's "user-data" field.
        let (public_key, nonce) = extract_user_data_from_var_data(var_data)?;

        // Step 7: Validate certificate chain and verify report signature.
        if cert_chain_bytes.is_empty() {
            return Err(AttestError::VerificationFailed(
                "certificate chain is empty — cannot verify report signature. \
                 An attacker could forge attestation reports without a valid certificate chain."
                    .into(),
            ));
        }
        let vcek_ext = verify_report_with_certs(&report, report_bytes, &cert_chain_bytes)?;

        // Step 7a (Phase 5 — F1): bind VCEK-embedded TCB/chipID to the report.
        // Required by AMD SB-3019 / CVE-2024-56161 (BadRAM) remediation.
        if self.policy.check_tcb_binding {
            super::vcek_extensions::enforce_tcb_binding(&report, &vcek_ext)
                .map_err(AttestError::from)?;
        }

        // Step 7a-bis (Phase 6 — F5): CRL-based revocation check.
        // Caller must provide CRL DER via policy.crl_der (fetched by the
        // application from kdsintf.amd.com/vcek/v1/{product}/crl and refreshed
        // on whatever cadence the application wants — not fetched here).
        if let Some(crl_der) = self.policy.crl_der.as_deref() {
            // We need the VCEK and ARK DER — classify the chain again.
            // Azure's IMDS response has already been split at Step 4a (classify_certs_by_cn);
            // we re-classify here for clarity (one-shot handshake code path,
            // correctness over cycle count).
            let (_hcl_bytes2, cert_chain_bytes2) = decode_azure_snp_document(&doc.raw)?;
            let cert_str2 = std::str::from_utf8(&cert_chain_bytes2).map_err(|e| {
                AttestError::VerificationFailed(format!("cert chain not UTF-8: {e}"))
            })?;
            let pem_certs2 = parse_pem_certificates(cert_str2)?;
            let classified2 =
                super::sev_errors::classify_certs_by_cn(&pem_certs2).map_err(AttestError::from)?;
            super::sev_errors::enforce_crl_revocation(&classified2.vek, crl_der, &classified2.ark)
                .map_err(AttestError::from)?;
        }

        // Step 7b: Enforce policy (Phase 4 — F2/F3/F8). Only after signature
        // verification — we must not trust any field in the report until the
        // chip-signed chain validates.
        enforce_report_policy(&report, &self.policy)?;

        // Step 8: Check measurement if expected.
        let mut measurements = BTreeMap::new();
        measurements.insert(0, report.measurement.to_vec());

        if let Some(ref expected) = self.policy.expected_measurement {
            if expected.as_slice() != report.measurement.as_slice() {
                return Err(AttestError::VerificationFailed(format!(
                    "MEASUREMENT mismatch: expected {}, got {}",
                    hex::encode(expected),
                    hex::encode(report.measurement)
                )));
            }
        }

        let document_hash: [u8; 32] = Sha256::digest(&doc.raw).into();

        let pk_opt = if public_key.iter().all(|&b| b == 0) {
            None
        } else {
            Some(public_key)
        };
        let nonce_opt = if nonce.iter().all(|&b| b == 0) {
            None
        } else {
            Some(nonce)
        };

        Ok(VerifiedAttestation {
            document_hash,
            public_key: pk_opt,
            user_data: None,
            nonce: nonce_opt,
            measurements,
        })
    }
}

// -- Wire encoding/decoding --

/// Encode an Azure SEV-SNP attestation document for the wire.
///
/// Format:
/// ```text
/// [12 bytes] AZ_SNP_V1\0\0\0  (marker)
/// [4 bytes]  hcl_report_size   (u32 LE)
/// [N bytes]  hcl_report        (N = hcl_report_size, typically ~2600)
/// [4 bytes]  cert_chain_size   (u32 LE)
/// [M bytes]  cert_chain        (M = cert_chain_size, PEM-encoded)
/// ```
fn encode_azure_snp_document(hcl_report: &[u8], cert_chain: &[u8]) -> Vec<u8> {
    let mut raw = Vec::with_capacity(12 + 4 + hcl_report.len() + 4 + cert_chain.len());
    raw.extend_from_slice(AZURE_SNP_MARKER);
    raw.extend_from_slice(&(hcl_report.len() as u32).to_le_bytes());
    raw.extend_from_slice(hcl_report);
    raw.extend_from_slice(&(cert_chain.len() as u32).to_le_bytes());
    raw.extend_from_slice(cert_chain);
    raw
}

/// Decode an Azure SEV-SNP wire document into (hcl_report_bytes, cert_chain_bytes).
fn decode_azure_snp_document(raw: &[u8]) -> Result<(Vec<u8>, Vec<u8>), AttestError> {
    if raw.len() < 12 {
        return Err(AttestError::VerificationFailed(
            "document too short for Azure SNP marker".into(),
        ));
    }

    if &raw[..12] != AZURE_SNP_MARKER {
        return Err(AttestError::VerificationFailed(
            "not an Azure SEV-SNP attestation document".into(),
        ));
    }

    let mut offset = 12;

    // Read hcl_report_size.
    if offset + 4 > raw.len() {
        return Err(AttestError::VerificationFailed(
            "truncated Azure SNP document (hcl_report_size)".into(),
        ));
    }
    let hcl_size = u32::from_le_bytes([
        raw[offset],
        raw[offset + 1],
        raw[offset + 2],
        raw[offset + 3],
    ]) as usize;
    offset += 4;

    if offset + hcl_size > raw.len() {
        return Err(AttestError::VerificationFailed(
            "truncated Azure SNP document (hcl_report)".into(),
        ));
    }
    let hcl_report = raw[offset..offset + hcl_size].to_vec();
    offset += hcl_size;

    // Read cert_chain_size.
    if offset + 4 > raw.len() {
        return Err(AttestError::VerificationFailed(
            "truncated Azure SNP document (cert_chain_size)".into(),
        ));
    }
    let cert_size = u32::from_le_bytes([
        raw[offset],
        raw[offset + 1],
        raw[offset + 2],
        raw[offset + 3],
    ]) as usize;
    offset += 4;

    if offset + cert_size > raw.len() {
        return Err(AttestError::VerificationFailed(
            "truncated Azure SNP document (cert_chain)".into(),
        ));
    }
    let cert_chain = raw[offset..offset + cert_size].to_vec();

    Ok((hcl_report, cert_chain))
}

/// Extract pk and nonce from VarData JSON's "user-data" field.
///
/// VarData is a JSON object like:
/// ```json
/// {"keys":[...],"vm-configuration":{...},"user-data":"<hex-encoded pk||nonce>"}
/// ```
fn extract_user_data_from_var_data(var_data: &[u8]) -> Result<(Vec<u8>, Vec<u8>), AttestError> {
    let json: serde_json::Value = serde_json::from_slice(var_data).map_err(|e| {
        AttestError::VerificationFailed(format!("failed to parse VarData as JSON: {e}"))
    })?;

    let user_data_hex = json
        .get("user-data")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            AttestError::VerificationFailed("VarData JSON missing 'user-data' field".into())
        })?;

    let user_data_bytes = hex::decode(user_data_hex).map_err(|e| {
        AttestError::VerificationFailed(format!("failed to decode user-data hex: {e}"))
    })?;

    if user_data_bytes.len() < 64 {
        return Err(AttestError::VerificationFailed(format!(
            "user-data too short: expected 64 bytes, got {}",
            user_data_bytes.len()
        )));
    }

    let public_key = user_data_bytes[..32].to_vec();
    let nonce = user_data_bytes[32..64].to_vec();

    Ok((public_key, nonce))
}

/// Parse raw report bytes into an `AttestationReport`.
fn parse_attestation_report(
    report_bytes: &[u8],
) -> Result<sev::firmware::guest::AttestationReport, AttestError> {
    use sev::parser::ByteParser;

    if report_bytes.len() != REPORT_SIZE {
        return Err(AttestError::VerificationFailed(format!(
            "report size mismatch: expected {REPORT_SIZE}, got {}",
            report_bytes.len()
        )));
    }

    sev::firmware::guest::AttestationReport::from_bytes(report_bytes).map_err(|e| {
        AttestError::VerificationFailed(format!("failed to parse SEV-SNP attestation report: {e}"))
    })
}

/// Verify the report signature using the certificate chain.
///
/// The certificate chain from Azure IMDS is PEM-encoded. We parse the PEM
/// to extract DER certificates, then verify: ARK → ASK → VCEK → report.
///
/// Returns the parsed VCEK TCB extensions for the F1 binding check.
fn verify_report_with_certs(
    report: &sev::firmware::guest::AttestationReport,
    _report_bytes: &[u8],
    cert_chain_pem: &[u8],
) -> Result<super::vcek_extensions::VcekTcbExtensions, AttestError> {
    // Parse PEM certificates from the IMDS response.
    // The IMDS THIM response contains:
    // - vcekCert: VCEK certificate (PEM)
    // - certificateChain: ASK + ARK certificates (PEM, concatenated)
    //
    // We receive the raw cert chain bytes which may be JSON or concatenated PEM.
    let cert_str = std::str::from_utf8(cert_chain_pem).map_err(|e| {
        AttestError::VerificationFailed(format!("cert chain is not valid UTF-8: {e}"))
    })?;

    // Parse all PEM certificates.
    let pem_certs = parse_pem_certificates(cert_str)?;
    if pem_certs.len() < 3 {
        return Err(AttestError::VerificationFailed(format!(
            "expected at least 3 certificates (VCEK, ASK, ARK), got {}",
            pem_certs.len()
        )));
    }

    // Phase 2 (F7): classify certs by Subject CN instead of trusting positional
    // order from the Azure IMDS THIM response. Resilient to future-compatible
    // schema changes and robust against accidental reordering.
    let classified =
        super::sev_errors::classify_certs_by_cn(&pem_certs).map_err(AttestError::from)?;

    // Phase 2 (F4): validate cert validity windows BEFORE signature verification.
    super::sev_errors::check_cert_chain_validity(
        &classified.ark,
        &classified.ask,
        &classified.vek,
    )?;

    // Phase 5 (F1): parse VCEK TCB extensions. Enforcement gated by
    // policy.check_tcb_binding in verify().
    let vcek_extensions = super::vcek_extensions::parse_vcek_extensions(&classified.vek)
        .map_err(AttestError::from)?;

    // Build chain with correctly-classified DER bytes.
    let chain = sev::certs::snp::Chain::from_der(&classified.ark, &classified.ask, &classified.vek)
        .map_err(|e| {
            AttestError::VerificationFailed(format!("failed to build certificate chain: {e}"))
        })?;

    // Verify the certificate chain and report signature.
    use sev::certs::snp::Verifiable;
    (&chain, report).verify().map_err(|e| {
        AttestError::VerificationFailed(format!("report signature verification failed: {e}"))
    })?;

    // Verify the ARK is a known AMD root (Milan, Genoa, or Turin).
    // Without this check, an attacker could forge the entire chain with
    // a self-signed ARK of their own creation.
    verify_ark_is_known_amd_root(&classified.ark)?;

    Ok(vcek_extensions)
}

/// Verify that the ARK certificate matches a known AMD root.
///
/// Compares the provided ARK's DER-encoded public key against the built-in
/// AMD ARK certificates for Milan, Genoa, and Turin. Rejects chains rooted
/// at unknown (potentially attacker-generated) ARKs.
fn verify_ark_is_known_amd_root(ark_der: &[u8]) -> Result<(), AttestError> {
    use openssl::x509::X509;

    let peer_ark = X509::from_der(ark_der).map_err(|e| {
        AttestError::VerificationFailed(format!("failed to parse ARK certificate: {e}"))
    })?;
    let peer_ark_pubkey = peer_ark.public_key().map_err(|e| {
        AttestError::VerificationFailed(format!("failed to extract ARK public key: {e}"))
    })?;
    let peer_ark_pubkey_der = peer_ark_pubkey.public_key_to_der().map_err(|e| {
        AttestError::VerificationFailed(format!("failed to encode ARK public key to DER: {e}"))
    })?;

    let known_roots: &[(&str, &[u8])] = &[
        ("Milan", sev::certs::snp::builtin::milan::ARK),
        ("Genoa", sev::certs::snp::builtin::genoa::ARK),
        ("Turin", sev::certs::snp::builtin::turin::ARK),
    ];

    for (platform, ark_pem) in known_roots {
        let known_ark = X509::from_pem(ark_pem).map_err(|e| {
            AttestError::VerificationFailed(format!("failed to parse built-in {platform} ARK: {e}"))
        })?;
        let known_pubkey = known_ark.public_key().map_err(|e| {
            AttestError::VerificationFailed(format!(
                "failed to extract built-in {platform} ARK public key: {e}"
            ))
        })?;
        let known_pubkey_der = known_pubkey.public_key_to_der().map_err(|e| {
            AttestError::VerificationFailed(format!(
                "failed to encode built-in {platform} ARK public key: {e}"
            ))
        })?;

        if peer_ark_pubkey_der == known_pubkey_der {
            tracing::info!(platform, "ARK matches known AMD root");
            return Ok(());
        }
    }

    Err(AttestError::VerificationFailed(
        "ARK certificate does not match any known AMD root (Milan, Genoa, Turin). \
         The certificate chain may have been forged."
            .into(),
    ))
}

/// Parse PEM-encoded certificates into DER byte vectors.
fn parse_pem_certificates(pem_str: &str) -> Result<Vec<Vec<u8>>, AttestError> {
    use openssl::x509::X509;

    let mut certs = Vec::new();
    let mut remaining = pem_str;

    while let Some(begin_idx) = remaining.find("-----BEGIN CERTIFICATE-----") {
        let end_marker = "-----END CERTIFICATE-----";
        let end_idx = remaining[begin_idx..].find(end_marker).ok_or_else(|| {
            AttestError::VerificationFailed("malformed PEM: missing END CERTIFICATE marker".into())
        })? + begin_idx
            + end_marker.len();

        let pem_block = &remaining[begin_idx..end_idx];
        let x509 = X509::from_pem(pem_block.as_bytes()).map_err(|e| {
            AttestError::VerificationFailed(format!("failed to parse PEM certificate: {e}"))
        })?;

        certs.push(x509.to_der().map_err(|e| {
            AttestError::VerificationFailed(format!("failed to convert cert to DER: {e}"))
        })?);

        remaining = &remaining[end_idx..];
    }

    Ok(certs)
}

/// Fetch VCEK certificate and certificate chain from Azure IMDS THIM endpoint.
///
/// Returns concatenated PEM certificates (VCEK + ASK + ARK).
#[cfg(target_os = "linux")]
fn fetch_imds_certificates() -> Result<Vec<u8>, String> {
    // Azure IMDS THIM endpoint for AMD certification
    let response = imds_get(
        ([169, 254, 169, 254], 80).into(),
        IMDS_TIMEOUT,
        IMDS_MAX_RESPONSE,
        "/metadata/THIM/amd/certification",
    )?;

    // Parse JSON response to extract certificates.
    let json: serde_json::Value =
        serde_json::from_str(&response).map_err(|e| format!("IMDS JSON parse error: {e}"))?;

    let vcek_pem = json
        .get("vcekCert")
        .and_then(|v| v.as_str())
        .ok_or("IMDS response missing 'vcekCert'")?;

    let chain_pem = json
        .get("certificateChain")
        .and_then(|v| v.as_str())
        .ok_or("IMDS response missing 'certificateChain'")?;

    // Concatenate: VCEK + chain (ASK + ARK)
    let mut certs = String::new();
    certs.push_str(vcek_pem);
    certs.push('\n');
    certs.push_str(chain_pem);

    Ok(certs.into_bytes())
}

/// Make a GET request to Azure IMDS with the required Metadata header.
///
/// The whole exchange, from connecting to the end of the response, may take at
/// most `limit`, and the response at most `max_response` bytes. Both bounds are
/// kept here because nothing else can keep them: the request runs on a blocking
/// thread, which goes on when the caller gives up. A service that sends a
/// little at a time, or without end, would otherwise hold that thread and its
/// memory for as long as it likes.
#[cfg(target_os = "linux")]
fn imds_get(
    server: std::net::SocketAddr,
    limit: Duration,
    max_response: usize,
    path: &str,
) -> Result<String, String> {
    // Use a simple blocking HTTP client. We can't use reqwest (too heavy)
    // and we don't want async here. Use std::net directly.
    use std::io::{ErrorKind, Read, Write};
    use std::net::TcpStream;

    let deadline = Instant::now() + limit;
    // The time left for the exchange, or `None` once it has run out. Each
    // socket operation gets what is left as its own time limit.
    let time_left = || {
        deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
    };
    let out_of_time =
        |step: &str| format!("failed to {step}: the exchange did not end within {limit:?}");
    // A socket time limit that ran out is reported as one of these two.
    let timed_out =
        |e: &std::io::Error| matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut);

    let left = time_left().ok_or_else(|| out_of_time("connect to IMDS"))?;
    let mut stream = TcpStream::connect_timeout(&server, left).map_err(|e| {
        if timed_out(&e) {
            out_of_time("connect to IMDS")
        } else {
            format!("failed to connect to IMDS: {e}")
        }
    })?;

    let request = format!(
        "GET {} HTTP/1.1\r\nHost: 169.254.169.254\r\nMetadata: true\r\nConnection: close\r\n\r\n",
        path
    );

    let mut unsent = request.as_bytes();
    while !unsent.is_empty() {
        let left = time_left().ok_or_else(|| out_of_time("send IMDS request"))?;
        stream
            .set_write_timeout(Some(left))
            .map_err(|e| format!("failed to set the time limit for IMDS: {e}"))?;
        match stream.write(unsent) {
            Ok(0) => return Err("failed to send IMDS request: connection closed".to_string()),
            Ok(sent) => unsent = &unsent[sent..],
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) if timed_out(&e) => return Err(out_of_time("send IMDS request")),
            Err(e) => return Err(format!("failed to send IMDS request: {e}")),
        }
    }

    let mut response = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let left = time_left().ok_or_else(|| out_of_time("read IMDS response"))?;
        stream
            .set_read_timeout(Some(left))
            .map_err(|e| format!("failed to set the time limit for IMDS: {e}"))?;
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(received) => {
                if received > max_response - response.len() {
                    return Err(format!(
                        "failed to read IMDS response: it is larger than {max_response} bytes"
                    ));
                }
                response.extend_from_slice(&chunk[..received]);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) if timed_out(&e) => return Err(out_of_time("read IMDS response")),
            Err(e) => return Err(format!("failed to read IMDS response: {e}")),
        }
    }
    let response =
        String::from_utf8(response).map_err(|e| format!("failed to read IMDS response: {e}"))?;

    // Parse HTTP response — find the body after \r\n\r\n.
    let body_start = response
        .find("\r\n\r\n")
        .ok_or("malformed HTTP response from IMDS")?
        + 4;

    Ok(response[body_start..].to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The vTPM is stood in for by closures that record when they run.
    #[cfg(target_os = "linux")]
    mod vtpm_turns {
        use super::super::{
            is_for_other_data, is_in_use, off_the_async_threads, once_undisturbed, one_at_a_time,
            unless_in_use,
        };
        use crate::error::AttestError;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
        use std::sync::{mpsc, Arc};
        use std::time::{Duration, Instant};
        use tokio::sync::Mutex;

        fn turns() -> Arc<Mutex<()>> {
            Arc::new(Mutex::new(()))
        }

        /// An exchange that says when it has begun and then runs until it is
        /// told to end (at most 10 seconds, so that a mistake fails the test
        /// instead of hanging it). `active` counts it while it runs.
        fn held_exchange(
            active: Arc<AtomicUsize>,
        ) -> (
            impl FnOnce() -> Result<(), AttestError> + Send + 'static,
            mpsc::Receiver<()>,
            mpsc::Sender<()>,
        ) {
            let (begun_tx, begun_rx) = mpsc::channel();
            let (end_tx, end_rx) = mpsc::channel::<()>();
            let exchange = move || {
                active.fetch_add(1, SeqCst);
                begun_tx.send(()).unwrap();
                let _ = end_rx.recv_timeout(Duration::from_secs(10));
                active.fetch_sub(1, SeqCst);
                Ok(())
            };
            (exchange, begun_rx, end_tx)
        }

        /// Waits, without blocking an async thread, until `begun` fires.
        async fn wait_for(begun: mpsc::Receiver<()>) {
            tokio::task::spawn_blocking(move || {
                begun
                    .recv_timeout(Duration::from_secs(10))
                    .expect("the exchange should have begun")
            })
            .await
            .unwrap();
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn exchanges_made_at_once_never_overlap() {
            let turns = turns();
            let active = Arc::new(AtomicUsize::new(0));
            let most_at_once = Arc::new(AtomicUsize::new(0));

            let callers: Vec<_> = (0..8usize)
                .map(|i| {
                    let (turns, active, most_at_once) =
                        (turns.clone(), active.clone(), most_at_once.clone());
                    tokio::spawn(async move {
                        one_at_a_time(turns, move || {
                            let now = active.fetch_add(1, SeqCst) + 1;
                            most_at_once.fetch_max(now, SeqCst);
                            std::thread::sleep(Duration::from_millis(20));
                            active.fetch_sub(1, SeqCst);
                            Ok(i)
                        })
                        .await
                    })
                })
                .collect();

            for (i, caller) in callers.into_iter().enumerate() {
                assert_eq!(caller.await.unwrap().unwrap(), i, "every caller is served");
            }
            assert_eq!(most_at_once.load(SeqCst), 1);
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn an_abandoned_exchange_keeps_its_turn_until_it_ends() {
            let turns = turns();
            let active = Arc::new(AtomicUsize::new(0));
            let (exchange, begun, end) = held_exchange(active.clone());

            let first = tokio::spawn(one_at_a_time(turns.clone(), exchange));
            wait_for(begun).await;
            // The caller stops waiting; the exchange with the vTPM goes on.
            first.abort();
            assert!(first.await.unwrap_err().is_cancelled());

            let next_began = Arc::new(AtomicBool::new(false));
            let next = tokio::spawn(one_at_a_time(turns, {
                let (active, next_began) = (active.clone(), next_began.clone());
                move || {
                    next_began.store(true, SeqCst);
                    Ok(active.load(SeqCst))
                }
            }));
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(
                !next_began.load(SeqCst),
                "the next exchange began while the abandoned one was still running"
            );

            end.send(()).unwrap();
            assert_eq!(
                next.await.unwrap().unwrap(),
                0,
                "the next exchange begins once the abandoned one has ended"
            );
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn a_caller_that_gives_up_while_waiting_never_starts() {
            let turns = turns();
            let (exchange, begun, end) = held_exchange(Arc::new(AtomicUsize::new(0)));
            let second_ran = Arc::new(AtomicBool::new(false));

            let first = tokio::spawn(one_at_a_time(turns.clone(), exchange));
            wait_for(begun).await;

            let second = tokio::time::timeout(
                Duration::from_millis(50),
                one_at_a_time(turns.clone(), {
                    let second_ran = second_ran.clone();
                    move || {
                        second_ran.store(true, SeqCst);
                        Ok(())
                    }
                }),
            )
            .await;
            assert!(
                second.is_err(),
                "the second caller was still waiting for its turn"
            );

            end.send(()).unwrap();
            first.await.unwrap().unwrap();
            // The turn is free again, and the caller that gave up did not use it.
            one_at_a_time(turns, || Ok(())).await.unwrap();
            assert!(!second_ran.load(SeqCst));
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn a_failed_exchange_gives_its_turn_back() {
            let turns = turns();
            let failed: Result<(), AttestError> = one_at_a_time(turns.clone(), || {
                Err(AttestError::GenerationFailed("tpm error".into()))
            })
            .await;
            assert!(
                matches!(failed, Err(AttestError::GenerationFailed(ref m)) if m == "tpm error"),
                "the exchange's own error is returned as it is"
            );

            let panicked: Result<(), AttestError> =
                one_at_a_time(turns.clone(), || panic!("the exchange panics")).await;
            assert!(matches!(panicked, Err(AttestError::GenerationFailed(_))));

            let next =
                tokio::time::timeout(Duration::from_secs(10), one_at_a_time(turns, || Ok(7)))
                    .await
                    .expect("the turn should be free after a failed exchange");
            assert_eq!(next.unwrap(), 7);
        }

        /// One async thread: were it held up, the message could not be sent.
        #[tokio::test]
        async fn blocking_work_does_not_hold_up_the_async_thread() {
            let (tx, rx) = mpsc::channel();
            tokio::spawn(async move { tx.send(()).unwrap() });
            off_the_async_threads(move || {
                rx.recv_timeout(Duration::from_secs(10))
                    .map_err(|e| AttestError::GenerationFailed(e.to_string()))
            })
            .await
            .expect("the async thread should have gone on meanwhile");
        }

        #[test]
        fn a_new_provider_leaves_a_running_exchange_alone() {
            let turns = turns();
            let running = turns.clone().try_lock_owned().unwrap();
            unless_in_use(&turns, || -> Result<(), AttestError> {
                panic!("the vTPM is in use, a test read would fail")
            })
            .unwrap();
            drop(running);

            // Otherwise the read decides, and nobody else gets the vTPM meanwhile.
            unless_in_use(&turns, || {
                assert!(turns.try_lock().is_err());
                Ok(())
            })
            .unwrap();
            let absent = unless_in_use(&turns, || -> Result<(), AttestError> {
                Err(AttestError::GenerationFailed("no vTPM".into()))
            });
            assert!(matches!(absent, Err(AttestError::GenerationFailed(m)) if m == "no vTPM"));
        }

        #[test]
        fn an_exchange_waits_for_another_program() {
            let tries = AtomicUsize::new(0);
            let result = once_undisturbed(
                Duration::from_secs(10),
                || true,
                || match tries.fetch_add(1, SeqCst) {
                    0 | 1 => Err("tpm error"),
                    _ => Ok(Some(7)),
                },
            );
            assert_eq!((result, tries.into_inner()), (Ok(7), 3));
        }

        #[test]
        fn a_report_with_another_programs_data_is_asked_for_again() {
            let tries = AtomicUsize::new(0);
            let result: Result<i32, String> = once_undisturbed(
                Duration::from_secs(10),
                || false,
                || match tries.fetch_add(1, SeqCst) {
                    0 => Ok::<_, String>(None),
                    _ => Ok(Some(7)),
                },
            );
            assert_eq!((result, tries.into_inner()), (Ok(7), 2));
        }

        #[test]
        fn another_program_is_not_waited_for_without_end() {
            let limit = Duration::from_millis(250);
            for (disturbed, reason) in [
                (Err("tpm error"), "tpm error"),
                (Ok(None), "the report carries another program's data"),
            ] {
                let begun = Instant::now();
                let result: Result<(), String> = once_undisturbed(
                    limit,
                    || true,
                    || {
                        assert!(begun.elapsed() < Duration::from_secs(10), "still waiting");
                        disturbed
                    },
                );
                assert_eq!(
                    result.unwrap_err(),
                    format!("another program is using the vTPM: {reason}")
                );
                assert!(begun.elapsed() >= limit);
            }
        }

        #[test]
        fn a_device_that_was_let_go_of_just_now_is_tried_again() {
            let tries = AtomicUsize::new(0);
            let result = once_undisturbed(
                Duration::from_secs(10),
                || false,
                || match tries.fetch_add(1, SeqCst) {
                    0 => Err("tpm error"),
                    _ => Ok(Some(7)),
                },
            );
            assert_eq!((result, tries.into_inner()), (Ok(7), 2));
        }

        #[test]
        fn a_failure_of_another_kind_is_returned_after_one_more_try() {
            let tries = AtomicUsize::new(0);
            let result: Result<(), String> = once_undisturbed(
                Duration::from_secs(10),
                || false,
                || {
                    assert!(tries.fetch_add(1, SeqCst) < 10, "still trying");
                    Err("tpm error")
                },
            );
            assert_eq!(
                (result, tries.into_inner()),
                (Err("tpm error".to_string()), 2)
            );
        }

        #[test]
        fn a_report_made_for_other_data_is_recognized() {
            // Header (32 bytes), SNP report (1184), five numbers of which the third
            // says "SNP" and the fifth is the length of the JSON that follows.
            let report_with = |user_data: &[u8]| {
                let json = format!(r#"{{"keys":[],"user-data":"{}"}}"#, hex::encode(user_data));
                let mut report = vec![0u8; 32 + 1184];
                for number in [0, 1, 2, 1, json.len() as u32] {
                    report.extend_from_slice(&number.to_le_bytes());
                }
                report.extend_from_slice(json.as_bytes());
                report
            };
            let (ours, theirs) = ([0x42u8; 64], [0x37u8; 64]);
            assert!(!is_for_other_data(&report_with(&ours), &ours));
            assert!(is_for_other_data(&report_with(&theirs), &ours));
            // Not readable here: left to the verifier.
            assert!(!is_for_other_data(b"not a report", &ours));
        }

        #[test]
        fn a_missing_or_free_device_is_not_in_use() {
            assert!(!is_in_use(std::path::Path::new("/nonexistent/tpm0")));
            assert!(!is_in_use(std::path::Path::new("/dev/null")));
        }

        #[test]
        fn works_without_a_tokio_runtime() {
            let turns = turns();
            let first = futures::executor::block_on(one_at_a_time(turns.clone(), || Ok(1)));
            let second = futures::executor::block_on(one_at_a_time(turns, || Ok(2)));
            assert_eq!((first.unwrap(), second.unwrap()), (1, 2));
        }
    }

    /// Stand-ins for the metadata service, and requests to them that cannot
    /// hang the test run.
    #[cfg(target_os = "linux")]
    mod metadata_request {
        use super::super::imds_get;
        use std::io::{Read, Write};
        use std::net::{SocketAddr, TcpListener, TcpStream};
        use std::time::{Duration, Instant};

        /// Start of every response of the stand-in services.
        const HEAD: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n";

        /// A service on a free local port. `answer` gets the connection once
        /// the request has arrived in full.
        fn service(answer: impl FnOnce(TcpStream) + Send + 'static) -> SocketAddr {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            std::thread::spawn(move || {
                let (mut connection, _) = listener.accept().unwrap();
                let mut request = Vec::new();
                let mut byte = [0u8; 1];
                while !request.ends_with(b"\r\n\r\n") {
                    match connection.read(&mut byte) {
                        Ok(1) => request.push(byte[0]),
                        _ => return,
                    }
                }
                answer(connection);
            });
            address
        }

        /// The result of a request and how long it took. The request runs in a
        /// thread of its own, so that a mistake fails the test instead of
        /// hanging it.
        fn get(
            server: SocketAddr,
            limit: Duration,
            max_response: usize,
        ) -> (Result<String, String>, Duration) {
            let begun = Instant::now();
            let (ended_tx, ended_rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || ended_tx.send(imds_get(server, limit, max_response, "/")));
            let result = ended_rx
                .recv_timeout(Duration::from_secs(10))
                .expect("the request should end by itself");
            (result, begun.elapsed())
        }

        /// A metadata service that takes the request and never answers.
        #[test]
        fn an_unanswered_certificate_request_ends() {
            let silent = TcpListener::bind("127.0.0.1:0").unwrap();
            let limit = Duration::from_millis(200);
            let (result, took) = get(silent.local_addr().unwrap(), limit, 64 * 1024);
            let error = result.unwrap_err();
            assert!(error.contains("failed to read IMDS response"), "{error}");
            assert!(error.contains("did not end within 200ms"), "{error}");
            assert!(took >= limit);
        }

        /// A metadata service that answers a few bytes at a time. Each byte
        /// comes well within the time limit, the whole answer does not.
        #[test]
        fn a_certificate_response_that_trickles_in_ends_at_the_time_limit() {
            let server = service(|mut connection| {
                // A complete, valid response, spread over three seconds.
                let mut response = HEAD.to_vec();
                response.extend_from_slice(b"{\"vcekCert\":\"slow\"}");
                let pause = Duration::from_secs(3) / response.len() as u32;
                for byte in response {
                    if connection.write_all(&[byte]).is_err() {
                        return;
                    }
                    std::thread::sleep(pause);
                }
            });
            let limit = Duration::from_millis(300);
            let (result, took) = get(server, limit, 64 * 1024);
            let error = result.expect_err("the answer took three seconds");
            assert!(error.contains("failed to read IMDS response"), "{error}");
            assert!(error.contains("did not end within 300ms"), "{error}");
            assert!(took >= limit, "ended after {took:?}");
            assert!(took < Duration::from_millis(1500), "ended after {took:?}");
        }

        /// A metadata service whose answer is far larger than any certificate.
        #[test]
        fn a_certificate_response_that_is_too_large_is_cut_off() {
            const SENT: usize = 8 * 1024 * 1024;
            let server = service(|mut connection| {
                let _ = connection.write_all(HEAD);
                let block = [b'a'; 64 * 1024];
                for _ in 0..SENT / block.len() {
                    if connection.write_all(&block).is_err() {
                        return;
                    }
                }
            });
            let (result, took) = get(server, Duration::from_secs(5), 64 * 1024);
            // Only the length: a failure here must not print megabytes.
            let error = result
                .map(|body| body.len())
                .expect_err("the answer is 8 MiB");
            assert!(error.contains("larger than 65536 bytes"), "{error}");
            assert!(took < Duration::from_secs(4), "ended after {took:?}");
        }

        /// An answer within both limits comes back as it was sent, also when
        /// it arrives in parts and fills the size limit to the last byte.
        #[test]
        fn a_certificate_response_within_the_limits_is_returned() {
            let body = "{\"vcekCert\":\"-----BEGIN CERTIFICATE-----\\nMIIB\\n\"}";
            let limit = Duration::from_secs(5);
            let in_parts = move || {
                service(move |mut connection| {
                    // The second request hangs up early: a failed write is its business.
                    let (first, second) = body.as_bytes().split_at(10);
                    let _ = connection.write_all(HEAD);
                    let _ = connection.write_all(first);
                    std::thread::sleep(Duration::from_millis(50));
                    let _ = connection.write_all(second);
                })
            };
            let exact = HEAD.len() + body.len();

            let (result, _) = get(in_parts(), limit, exact);
            assert_eq!(result.as_deref(), Ok(body));

            let (result, _) = get(in_parts(), limit, exact - 1);
            let error = result.unwrap_err();
            assert!(
                error.contains(&format!("larger than {} bytes", exact - 1)),
                "{error}"
            );
        }
    }

    #[test]
    fn document_roundtrip() {
        let hcl_report = vec![0xAA; 2600];
        let certs = b"-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----\n";

        let encoded = encode_azure_snp_document(&hcl_report, certs);
        let (dec_hcl, dec_certs) = decode_azure_snp_document(&encoded).unwrap();

        assert_eq!(dec_hcl, hcl_report);
        assert_eq!(dec_certs, certs);
    }

    #[test]
    fn document_roundtrip_empty_certs() {
        let hcl_report = vec![0xCC; 1500];
        let certs = vec![];

        let encoded = encode_azure_snp_document(&hcl_report, &certs);
        let (dec_hcl, dec_certs) = decode_azure_snp_document(&encoded).unwrap();

        assert_eq!(dec_hcl, hcl_report);
        assert!(dec_certs.is_empty());
    }

    #[test]
    fn reject_invalid_marker() {
        let mut raw = vec![0u8; 100];
        raw[..7].copy_from_slice(b"INVALID");
        let result = decode_azure_snp_document(&raw);
        assert!(result.is_err());
        let err = format!("{}", result.unwrap_err());
        assert!(err.contains("not an Azure"), "error: {err}");
    }

    #[test]
    fn reject_truncated_document() {
        let hcl_report = vec![0xAA; 2600];
        let certs = vec![0xBB; 256];
        let encoded = encode_azure_snp_document(&hcl_report, &certs);

        // Truncate in the middle of the report.
        let truncated = &encoded[..20];
        let result = decode_azure_snp_document(truncated);
        assert!(result.is_err());
    }

    #[test]
    fn extract_user_data_valid() {
        let var_data = br#"{"keys":[],"user-data":"4242424242424242424242424242424242424242424242424242424242424242373737373737373737373737373737373737373737373737373737373737373737"}"#;
        let (pk, nonce) = extract_user_data_from_var_data(var_data).unwrap();
        assert_eq!(pk, vec![0x42; 32]);
        assert_eq!(nonce, vec![0x37; 32]);
    }

    #[test]
    fn extract_user_data_missing_field() {
        let var_data = br#"{"keys":[]}"#;
        let result = extract_user_data_from_var_data(var_data);
        assert!(result.is_err());
        let err = format!("{}", result.unwrap_err());
        assert!(err.contains("user-data"), "error: {err}");
    }

    #[test]
    fn extract_user_data_too_short() {
        let var_data = br#"{"keys":[],"user-data":"4242"}"#;
        let result = extract_user_data_from_var_data(var_data);
        assert!(result.is_err());
        let err = format!("{}", result.unwrap_err());
        assert!(err.contains("too short"), "error: {err}");
    }

    // -- Phase 3 verifier-API tests --

    #[test]
    fn new_with_none_measurement_uses_production_policy() {
        let v = AzureSevSnpVerifier::new(None);
        let policy = v.policy();
        assert!(policy.expected_measurement.is_none());
        assert!(policy.reject_debug);
        assert_eq!(policy.require_vmpl, Some(0));
    }

    #[test]
    fn with_policy_preserves_expected_measurement() {
        let m = vec![0xBEu8; 48];
        let v = AzureSevSnpVerifier::with_policy(SnpVerifyPolicy {
            expected_measurement: Some(m.clone()),
            ..SnpVerifyPolicy::production()
        });
        assert_eq!(
            v.policy().expected_measurement.as_deref(),
            Some(m.as_slice())
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn provider_fails_outside_azure() {
        // Skip if we're actually running on Azure.
        if std::path::Path::new("/dev/tpm0").exists() {
            return;
        }
        let result = AzureSevSnpProvider::new();
        assert!(
            result.is_err(),
            "AzureSevSnpProvider::new() should fail without vTPM"
        );
    }
}
