//! Azure SEV-SNP self-loopback smoke test.
//!
//! Must be run inside a Standard_DC4ads_v5 (or similar SEV-SNP ConfidentialVM
//! on Azure). Generates a real HCL-wrapped SNP attestation report via the
//! vTPM, then verifies it locally against Phase 4 production defaults.
//!
//! # Purpose
//!
//! Validates that real-world Azure HCL reports pass the verifier under the
//! production-default `SnpVerifyPolicy` shipped in Phase 4:
//!
//! - VMPL == 0 (Azure paravisor quirk: CVM + paravisor both run at VMPL 0)
//! - POLICY.DEBUG == 0
//! - POLICY.MIGRATE_MA == 0
//! - Valid cert chain (ARK → ASK → VCEK of the host's processor generation)
//! - REPORT_DATA[0..32] == SHA256(VarData) binding
//!
//! # Build / run (on the CVM)
//!
//! ```sh
//! cargo run --example azure-sev-snp-smoke --features "mock tcp azure-sev-snp"
//! ```
//!
//! Exits 0 on success, non-zero on first failure.
//!
//! The processor generation is read from the report, not assumed: Azure has
//! served the same VM size (DC4ads_v5) on Milan and on Genoa hosts.

use confidential_ml_transport::attestation::azure_sev::{AzureSevSnpProvider, AzureSevSnpVerifier};
use confidential_ml_transport::attestation::sev_errors::SnpProduct;
use confidential_ml_transport::attestation::sev_policy::SnpVerifyPolicy;
use confidential_ml_transport::{AttestationProvider, AttestationVerifier};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("=== Azure SEV-SNP Phase 4 smoke test ===");

    // ---- 1) Sanity: prove we're on a Confidential VM. ----
    let provider = match AzureSevSnpProvider::new() {
        Ok(p) => {
            println!("  [ok] AzureSevSnpProvider created (vTPM accessible)");
            p
        }
        Err(e) => {
            eprintln!("  [fail] not running on Azure CVM: {e}");
            std::process::exit(2);
        }
    };

    // ---- 2) Generate an attestation document binding a test pubkey + nonce. ----
    let pk = [0x42u8; 32];
    let nonce = [0x37u8; 32];
    let doc = provider.attest(None, Some(&nonce), Some(&pk)).await?;
    println!(
        "  [ok] attest() returned {} bytes (HCL report + cert chain)",
        doc.raw.len()
    );

    // ---- 3) Verify under PRODUCTION defaults (Phase 4 enforcement). ----
    let prod_verifier = AzureSevSnpVerifier::with_policy(SnpVerifyPolicy::production());
    match prod_verifier.verify(&doc).await {
        Ok(verified) => {
            println!("  [ok] production-policy verify() succeeded");
            println!(
                "       public_key matches: {}",
                verified.public_key.as_deref() == Some(&pk[..])
            );
            println!(
                "       nonce matches: {}",
                verified.nonce.as_deref() == Some(&nonce[..])
            );
            println!(
                "       measurement (48B): {}",
                hex::encode(
                    verified
                        .measurements
                        .get(&0)
                        .expect("measurement")
                        .as_slice()
                )
            );
        }
        Err(e) => {
            eprintln!("  [FAIL] production-policy verify() rejected a real Azure report: {e}");
            eprintln!();
            eprintln!(
                "  This is the Phase 4 validation that needed real hardware. \
                 Re-check which policy bit tripped and whether Azure's posture \
                 genuinely differs from our defaults."
            );
            std::process::exit(1);
        }
    }

    // ---- 4) Cross-check: development policy should also accept (sanity). ----
    let dev_verifier = AzureSevSnpVerifier::with_policy(SnpVerifyPolicy::development());
    match dev_verifier.verify(&doc).await {
        Ok(_) => println!("  [ok] development-policy verify() succeeded"),
        Err(e) => {
            eprintln!("  [FAIL] development-policy verify() failed: {e}");
            std::process::exit(1);
        }
    }

    // ---- 5) Product pinning: exactly one single-product policy accepts. ----
    //
    // A policy pinned to one processor generation must accept the report only
    // for the generation of this host: a wrong pin fails either at the ARK
    // allowlist or at product binding, and either error is acceptable
    // evidence. The generation that is accepted is the host's.
    let mut accepting = Vec::new();
    for &product in SnpProduct::all() {
        let pinned = SnpVerifyPolicy {
            accepted_products: vec![product],
            ..SnpVerifyPolicy::production()
        };
        match AzureSevSnpVerifier::with_policy(pinned).verify(&doc).await {
            Ok(_) => {
                println!("  [ok] {}-only policy accepts the report", product.name());
                accepting.push(product);
            }
            Err(e) => println!(
                "  [ok] {}-only policy rejects the report: {e}",
                product.name()
            ),
        }
    }
    let host_product = match accepting.as_slice() {
        [product] => *product,
        [] => {
            eprintln!(
                "  [FAIL] no single-product policy accepts a report that the \
                 all-products production policy accepted"
            );
            std::process::exit(1);
        }
        several => {
            let names: Vec<&str> = several.iter().map(|p| p.name()).collect();
            eprintln!(
                "  [FAIL] policies pinned to different products accept the same report \
                 ({}) — product pinning broken",
                names.join(", ")
            );
            std::process::exit(1);
        }
    };
    println!("  [ok] host processor generation: {}", host_product.name());

    // ---- 6) Phase 5 F1: explicit TCB-binding on/off comparison. ----
    //
    // The production policy default has check_tcb_binding=true. Confirm:
    //   (a) production (binding on) accepts a real Azure report — proves the
    //       real VCEK's TCB extensions match report.reported_tcb.
    //   (b) explicitly-off (binding disabled) also accepts.
    //
    // If (a) fails but (b) passes, we've got a TCB-mismatch — either our
    // parse logic has a bug, or Azure's VCEK is genuinely out of sync with
    // report.reported_tcb. Either way, actionable.
    let no_tcb = SnpVerifyPolicy {
        check_tcb_binding: false,
        ..SnpVerifyPolicy::production()
    };
    let no_tcb_verifier = AzureSevSnpVerifier::with_policy(no_tcb);
    match no_tcb_verifier.verify(&doc).await {
        Ok(_) => println!("  [ok] check_tcb_binding=false accepts real Azure report"),
        Err(e) => {
            eprintln!("  [FAIL] even with TCB binding off, verify failed: {e}");
            std::process::exit(1);
        }
    }
    // Production already verified at step 3 — re-run explicitly to make the
    // TCB-binding validation explicit in the log.
    let prod_verifier_recheck = AzureSevSnpVerifier::with_policy(SnpVerifyPolicy::production());
    match prod_verifier_recheck.verify(&doc).await {
        Ok(_) => println!(
            "  [ok] check_tcb_binding=true (production default) ALSO accepts — \
             VCEK extensions match report.reported_tcb"
        ),
        Err(e) => {
            eprintln!("  [FAIL] TCB binding rejected a real Azure report: {e}");
            eprintln!();
            eprintln!(
                "  This is the Phase 5 validation that needed real hardware. \
                 Either our VCEK parse logic has a bug OR Azure's VCEK is out \
                 of sync with its own reported_tcb. Re-check parse_vcek_extensions \
                 against the actual IMDS-returned VCEK."
            );
            std::process::exit(1);
        }
    }

    // ---- 7) Phase 6 F5: CRL-based revocation check. ----
    //
    // Fetch the live CRL of the host's generation from AMD KDS and feed it via
    // policy.crl_der. A VCEK in service is not on it, so verify must still pass.
    // Exercises: CRL sig verify against ARK, time-window check, serial lookup.
    let crl_url = format!(
        "https://kdsintf.amd.com/vcek/v1/{}/crl",
        host_product.name()
    );
    let crl_path = std::env::temp_dir().join(format!("{}.crl", host_product.name().to_lowercase()));
    let resp = match std::process::Command::new("curl")
        .args(["-sSfL", crl_url.as_str(), "-o"])
        .arg(&crl_path)
        .status()
    {
        Ok(s) if s.success() => std::fs::read(&crl_path).ok(),
        _ => None,
    };
    if let Some(crl_der) = resp {
        println!(
            "  [ok] fetched {} CRL from KDS ({} bytes)",
            host_product.name(),
            crl_der.len()
        );
        let with_crl = SnpVerifyPolicy {
            crl_der: Some(crl_der),
            ..SnpVerifyPolicy::production()
        };
        let crl_verifier = AzureSevSnpVerifier::with_policy(with_crl);
        match crl_verifier.verify(&doc).await {
            Ok(_) => println!(
                "  [ok] CRL-enabled verify succeeded — real {} VCEK not in revoked list",
                host_product.name()
            ),
            Err(e) => {
                eprintln!("  [FAIL] CRL-enabled verify rejected real Azure report: {e}");
                std::process::exit(1);
            }
        }
    } else {
        eprintln!("  [warn] could not fetch live CRL from KDS (network?); skipping F5 smoke");
    }

    println!();
    println!("=== Phases 4 + 5 + 6 + 7 smoke PASSED ===");
    Ok(())
}
