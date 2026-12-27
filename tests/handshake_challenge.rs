#![cfg(feature = "mock")]
//! Which nonce each side's attestation carries, seen from the wire.
//!
//! The responder attests the nonce the initiator sent, and the initiator accepts
//! no other one. The tests play the network by hand: they relay, record, change
//! and replay the raw handshake frames.

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::task::JoinHandle;

use confidential_ml_transport::attestation::types::AttestationDocument;
use confidential_ml_transport::error::{Error, FrameError};
use confidential_ml_transport::frame::HEADER_SIZE;
use confidential_ml_transport::session::channel::SecureChannel;
use confidential_ml_transport::{
    AttestationProvider, AttestationVerifier, MockProvider, MockVerifier, SessionConfig,
};

const LIMIT: Duration = Duration::from_secs(10);

/// Offset of the version byte in a frame: it follows the two magic bytes.
const VERSION_BYTE: usize = 2;

type Outcome = Result<SecureChannel<DuplexStream>, Error>;

fn start_initiator() -> (DuplexStream, JoinHandle<Outcome>) {
    let (wire, io) = tokio::io::duplex(256 * 1024);
    let task = tokio::spawn(async move {
        SecureChannel::connect_with_attestation(
            io,
            &MockProvider::new(),
            &MockVerifier::new(),
            SessionConfig::development(),
        )
        .await
    });
    (wire, task)
}

fn start_responder() -> (DuplexStream, JoinHandle<Outcome>) {
    let (wire, io) = tokio::io::duplex(256 * 1024);
    let task = tokio::spawn(async move {
        SecureChannel::accept_with_attestation(
            io,
            &MockProvider::new(),
            &MockVerifier::new(),
            SessionConfig::development(),
        )
        .await
    });
    (wire, task)
}

async fn finish(task: JoinHandle<Outcome>) -> Outcome {
    tokio::time::timeout(LIMIT, task)
        .await
        .expect("the handshake must end")
        .expect("the handshake must not panic")
}

/// Read one raw frame (header and payload) from the wire.
async fn read_raw_frame<R: AsyncRead + Unpin>(wire: &mut R) -> Vec<u8> {
    let read = async {
        let mut frame = vec![0u8; HEADER_SIZE];
        wire.read_exact(&mut frame).await.unwrap();
        let len = u32::from_be_bytes(frame[HEADER_SIZE - 4..].try_into().unwrap()) as usize;
        frame.resize(HEADER_SIZE + len, 0);
        wire.read_exact(&mut frame[HEADER_SIZE..]).await.unwrap();
        frame
    };
    tokio::time::timeout(LIMIT, read)
        .await
        .expect("a frame must arrive")
}

/// The fields of a hello frame: `[type:1 | public key:32 | nonce:32 | length:4 | document]`.
struct Hello {
    public_key: Vec<u8>,
    nonce: Vec<u8>,
    document: AttestationDocument,
}

fn parse_hello(frame: &[u8]) -> Hello {
    let payload = &frame[HEADER_SIZE..];
    Hello {
        public_key: payload[1..33].to_vec(),
        nonce: payload[33..65].to_vec(),
        document: AttestationDocument::new(payload[69..].to_vec()),
    }
}

/// Build a hello frame whose document attests `attested_nonce` and `public_key`.
async fn build_hello(
    version: u8,
    message: u8,
    public_key: [u8; 32],
    nonce: [u8; 32],
    attested_nonce: [u8; 32],
) -> Vec<u8> {
    let document = MockProvider::new()
        .attest(None, Some(&attested_nonce), Some(&public_key))
        .await
        .unwrap();
    let mut payload = vec![message];
    payload.extend_from_slice(&public_key);
    payload.extend_from_slice(&nonce);
    payload.extend_from_slice(&(document.raw.len() as u32).to_be_bytes());
    payload.extend_from_slice(&document.raw);

    let mut frame = vec![0xCF, 0x4D, version, 0x01, 0x00];
    frame.extend_from_slice(&0u32.to_be_bytes());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(&payload);
    frame
}

/// The version byte this build puts on the wire.
async fn current_version() -> u8 {
    let (mut wire, task) = start_initiator();
    let hello = read_raw_frame(&mut wire).await;
    drop(wire);
    let _ = finish(task).await;
    hello[VERSION_BYTE]
}

/// Run one complete, unmodified handshake and return both hellos as they were sent.
async fn record_genuine_hellos() -> (Vec<u8>, Vec<u8>) {
    let (mut initiator_wire, initiator) = start_initiator();
    let (mut responder_wire, responder) = start_responder();

    let first = read_raw_frame(&mut initiator_wire).await;
    responder_wire.write_all(&first).await.unwrap();
    let second = read_raw_frame(&mut responder_wire).await;
    initiator_wire.write_all(&second).await.unwrap();
    let third = read_raw_frame(&mut initiator_wire).await;
    responder_wire.write_all(&third).await.unwrap();

    assert!(finish(initiator).await.is_ok(), "genuine initiator");
    assert!(finish(responder).await.is_ok(), "genuine responder");
    (first, second)
}

#[tokio::test]
async fn the_responder_attests_the_nonce_the_initiator_sent() {
    let (first, second) = record_genuine_hellos().await;
    let initiator_hello = parse_hello(&first);
    let responder_hello = parse_hello(&second);
    assert_ne!(initiator_hello.nonce, responder_hello.nonce);

    let responder = MockVerifier::new()
        .verify(&responder_hello.document)
        .await
        .unwrap();
    assert_eq!(responder.nonce, Some(initiator_hello.nonce.clone()));
    assert_eq!(responder.public_key, Some(responder_hello.public_key));

    // The initiator speaks first and has no nonce of the responder yet: its own
    // attestation carries its own nonce.
    let initiator = MockVerifier::new()
        .verify(&initiator_hello.document)
        .await
        .unwrap();
    assert_eq!(initiator.nonce, Some(initiator_hello.nonce));
    assert_eq!(initiator.public_key, Some(initiator_hello.public_key));
}

#[tokio::test]
async fn a_responder_hello_from_another_session_is_refused() {
    let (_, recorded) = record_genuine_hellos().await;

    let (mut wire, initiator) = start_initiator();
    let _new_hello = read_raw_frame(&mut wire).await;
    wire.write_all(&recorded).await.unwrap();

    let error = finish(initiator)
        .await
        .err()
        .expect("a hello made for another initiator must be refused");
    assert!(error.to_string().contains("nonce mismatch"), "{error}");
}

#[tokio::test]
async fn a_responder_that_attests_a_nonce_of_its_own_is_refused() {
    let version = current_version().await;
    let (mut wire, initiator) = start_initiator();
    let _hello = read_raw_frame(&mut wire).await;
    let reply = build_hello(version, 2, [0x11; 32], [0x22; 32], [0x22; 32]).await;
    wire.write_all(&reply).await.unwrap();

    let error = finish(initiator)
        .await
        .err()
        .expect("only the nonce the initiator sent is acceptable");
    assert!(error.to_string().contains("nonce mismatch"), "{error}");
}

/// The initiator's own attestation carries the nonce it is looking for, so its hello
/// must not be accepted when it comes back as the answer.
#[tokio::test]
async fn the_initiators_own_hello_sent_back_is_refused() {
    let (mut wire, initiator) = start_initiator();
    let mut mirrored = read_raw_frame(&mut wire).await;
    mirrored[HEADER_SIZE] = 2; // the only difference between the two hellos
    wire.write_all(&mirrored).await.unwrap();

    let error = finish(initiator)
        .await
        .err()
        .expect("a mirrored hello must be refused");
    assert!(error.to_string().contains("our own public key"), "{error}");
}

/// Whatever happens to the two nonces on the way, no session comes up. Changing both
/// by the same bits keeps their combination, so that case is covered separately.
#[tokio::test]
async fn nonces_changed_on_the_way_never_give_a_session() {
    for (change_first, change_second) in [(true, false), (false, true), (true, true)] {
        let case = format!("first changed: {change_first}, second changed: {change_second}");
        let (mut initiator_wire, initiator) = start_initiator();
        let (mut responder_wire, responder) = start_responder();

        let mut first = read_raw_frame(&mut initiator_wire).await;
        if change_first {
            // An initiator outside a TEE sends a document nobody signed, so assume
            // that the document can be made to agree with the changed nonce.
            let hello = parse_hello(&first);
            let mut nonce: [u8; 32] = hello.nonce.try_into().unwrap();
            nonce[0] ^= 1;
            let key: [u8; 32] = hello.public_key.try_into().unwrap();
            first = build_hello(first[VERSION_BYTE], 1, key, nonce, nonce).await;
        }
        responder_wire.write_all(&first).await.unwrap();

        let mut second = read_raw_frame(&mut responder_wire).await;
        if change_second {
            second[HEADER_SIZE + 33] ^= 1;
        }
        initiator_wire.write_all(&second).await.unwrap();

        // From here on the wire only passes bytes along, until either side hangs up.
        let relay = tokio::spawn(async move {
            let _ = tokio::io::copy_bidirectional(&mut initiator_wire, &mut responder_wire).await;
        });

        assert!(finish(responder).await.is_err(), "responder, {case}");
        if let Ok(mut channel) = finish(initiator).await {
            // The initiator learns it from the first answer at the latest.
            let answer = tokio::time::timeout(LIMIT, channel.recv())
                .await
                .expect("the initiator must not wait forever");
            assert!(answer.is_err(), "initiator, {case}");
        }
        relay.abort();
    }
}

/// Protocol version 4 attested other nonces, so its peers are turned away by the
/// version number, before anything else is looked at.
#[tokio::test]
async fn a_peer_on_protocol_version_4_is_refused_by_its_version() {
    let (mut wire, initiator) = start_initiator();
    let _hello = read_raw_frame(&mut wire).await;
    let reply = build_hello(4, 2, [0x11; 32], [0x22; 32], [0x22; 32]).await;
    wire.write_all(&reply).await.unwrap();
    let error = finish(initiator).await.err().expect("version 4 responder");
    assert!(
        matches!(error, Error::Frame(FrameError::UnsupportedVersion(4))),
        "{error}"
    );

    let (mut wire, responder) = start_responder();
    let hello = build_hello(4, 1, [0x33; 32], [0x44; 32], [0x44; 32]).await;
    wire.write_all(&hello).await.unwrap();
    let error = tokio::time::timeout(Duration::from_secs(2), responder)
        .await
        .expect("the first frame is enough to refuse version 4")
        .unwrap()
        .err()
        .expect("version 4 initiator");
    assert!(
        matches!(error, Error::Frame(FrameError::UnsupportedVersion(4))),
        "{error}"
    );
}
