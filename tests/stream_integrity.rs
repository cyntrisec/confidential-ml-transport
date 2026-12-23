#![cfg(feature = "mock")]
//! A middleman without keys must not be able to remove, repeat or reorder
//! messages unnoticed, and an interrupted send must not damage the stream.

mod common;

use std::time::Duration;

use bytes::Bytes;

use confidential_ml_transport::error::{CryptoError, SessionError};
use confidential_ml_transport::frame::tensor::{DType, TensorRef};
use confidential_ml_transport::frame::HEADER_SIZE;
use confidential_ml_transport::session::channel::{Message, SecureChannel};
use confidential_ml_transport::{Error, MockProvider, MockVerifier, SessionConfig};

use common::{channel_pair_through_middleman, Tamper};

/// Length of the ChaCha20-Poly1305 authentication tag appended to each payload.
const TAG_LEN: usize = 16;

/// Longest a test waits for one message. A message that never arrives must
/// fail the test, not hang it.
const PATIENCE: Duration = Duration::from_secs(5);

/// Receive one message, or panic if none arrives in time.
async fn recv<T>(channel: &mut SecureChannel<T>) -> Result<Message, Error>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    tokio::time::timeout(PATIENCE, channel.recv())
        .await
        .expect("no message arrived in time")
}

fn data(result: Result<Message, Error>) -> Bytes {
    match result {
        Ok(Message::Data(bytes)) => bytes,
        other => panic!("expected a data message, got {other:?}"),
    }
}

fn assert_gap(result: Result<Message, Error>, received: u64, expected: u64) {
    match result {
        Err(Error::Crypto(CryptoError::SequenceGap {
            received: r,
            expected: e,
        })) => assert_eq!((r, e), (received, expected)),
        other => {
            panic!("expected a sequence gap ({received} instead of {expected}), got {other:?}")
        }
    }
}

fn tensor(name: &str) -> (String, Vec<u8>) {
    (name.to_string(), vec![0x5Au8; 16])
}

async fn send_tensor<T>(channel: &mut SecureChannel<T>, tensor: &(String, Vec<u8>))
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    channel
        .send_tensor(TensorRef {
            name: &tensor.0,
            dtype: DType::F32,
            shape: &[4],
            data: &tensor.1,
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn untouched_stream_arrives_complete_and_ends_with_shutdown() {
    let (mut client, mut server) = channel_pair_through_middleman(vec![], vec![]).await;

    for text in ["one", "two", "three"] {
        client.send(Bytes::from(text)).await.unwrap();
    }
    client.shutdown().await.unwrap();

    assert_eq!(&data(recv(&mut server).await)[..], b"one");
    assert_eq!(&data(recv(&mut server).await)[..], b"two");
    assert_eq!(&data(recv(&mut server).await)[..], b"three");
    assert!(matches!(recv(&mut server).await, Ok(Message::Shutdown)));
}

#[tokio::test]
async fn removed_first_message_is_detected() {
    let (mut client, mut server) =
        channel_pair_through_middleman(vec![(0, Tamper::Drop)], vec![]).await;

    client.send(Bytes::from_static(b"one")).await.unwrap();
    client.send(Bytes::from_static(b"two")).await.unwrap();

    assert_gap(recv(&mut server).await, 1, 0);
}

#[tokio::test]
async fn removed_middle_message_is_detected() {
    let (mut client, mut server) =
        channel_pair_through_middleman(vec![(1, Tamper::Drop)], vec![]).await;

    for text in ["one", "two", "three"] {
        client.send(Bytes::from(text)).await.unwrap();
    }

    assert_eq!(&data(recv(&mut server).await)[..], b"one");
    assert_gap(recv(&mut server).await, 2, 1);
}

#[tokio::test]
async fn two_removed_messages_are_detected() {
    let (mut client, mut server) =
        channel_pair_through_middleman(vec![(1, Tamper::Drop), (2, Tamper::Drop)], vec![]).await;

    for text in ["one", "two", "three", "four"] {
        client.send(Bytes::from(text)).await.unwrap();
    }

    assert_eq!(&data(recv(&mut server).await)[..], b"one");
    assert_gap(recv(&mut server).await, 3, 1);
}

/// The last message is removed and the shutdown frame is let through: the end
/// of the stream must not look orderly.
#[tokio::test]
async fn removed_last_message_before_shutdown_is_detected() {
    let (mut client, mut server) =
        channel_pair_through_middleman(vec![(1, Tamper::Drop)], vec![]).await;

    client.send(Bytes::from_static(b"one")).await.unwrap();
    client.send(Bytes::from_static(b"two")).await.unwrap();
    client.shutdown().await.unwrap();

    assert_eq!(&data(recv(&mut server).await)[..], b"one");
    assert_gap(recv(&mut server).await, 2, 1);
}

/// The connection is cut before the last message and the shutdown frame: the
/// receiver gets an error, never a normal end.
#[tokio::test]
async fn cut_connection_is_not_an_orderly_end() {
    let (mut client, mut server) =
        channel_pair_through_middleman(vec![(1, Tamper::Cut)], vec![]).await;

    client.send(Bytes::from_static(b"one")).await.unwrap();
    client.send(Bytes::from_static(b"two")).await.unwrap();
    client.shutdown().await.unwrap();

    assert_eq!(&data(recv(&mut server).await)[..], b"one");
    assert!(matches!(
        recv(&mut server).await,
        Err(Error::Session(SessionError::Closed))
    ));
}

#[tokio::test]
async fn removed_message_towards_the_client_is_detected() {
    let (mut client, mut server) =
        channel_pair_through_middleman(vec![], vec![(1, Tamper::Drop)]).await;

    for text in ["one", "two", "three"] {
        server.send(Bytes::from(text)).await.unwrap();
    }

    assert_eq!(&data(recv(&mut client).await)[..], b"one");
    assert_gap(recv(&mut client).await, 2, 1);
}

#[tokio::test]
async fn removed_tensor_is_detected() {
    let (mut client, mut server) =
        channel_pair_through_middleman(vec![(1, Tamper::Drop)], vec![]).await;

    for name in ["layer0", "layer1", "layer2"] {
        send_tensor(&mut client, &tensor(name)).await;
    }
    client.send(Bytes::from_static(b"END")).await.unwrap();

    match recv(&mut server).await {
        Ok(Message::Tensor(first)) => assert_eq!(first.name, "layer0"),
        other => panic!("expected the first tensor, got {other:?}"),
    }
    assert_gap(recv(&mut server).await, 2, 1);
}

#[tokio::test]
async fn repeated_message_is_rejected() {
    let (mut client, mut server) =
        channel_pair_through_middleman(vec![(0, Tamper::Repeat)], vec![]).await;

    client.send(Bytes::from_static(b"one")).await.unwrap();
    client.send(Bytes::from_static(b"two")).await.unwrap();

    assert_eq!(&data(recv(&mut server).await)[..], b"one");
    assert!(matches!(
        recv(&mut server).await,
        Err(Error::Crypto(CryptoError::SequenceReplay {
            received: 0,
            expected: 0
        }))
    ));
    // The repeat was discarded; the stream itself is intact.
    assert_eq!(&data(recv(&mut server).await)[..], b"two");
}

#[tokio::test]
async fn swapped_messages_are_not_delivered_out_of_order() {
    let (mut client, mut server) =
        channel_pair_through_middleman(vec![(0, Tamper::SwapWithNext)], vec![]).await;

    client.send(Bytes::from_static(b"one")).await.unwrap();
    client.send(Bytes::from_static(b"two")).await.unwrap();

    // "two" arrives first and is refused; it is never handed to the caller
    // ahead of "one".
    assert_gap(recv(&mut server).await, 1, 0);
    assert_eq!(&data(recv(&mut server).await)[..], b"one");
}

async fn connected_pair(
    pipe: usize,
) -> (
    SecureChannel<tokio::io::DuplexStream>,
    SecureChannel<tokio::io::DuplexStream>,
) {
    let (client_io, server_io) = tokio::io::duplex(pipe);
    let provider = MockProvider::new();
    let verifier = MockVerifier::new();
    tokio::try_join!(
        SecureChannel::connect_with_attestation(
            client_io,
            &provider,
            &verifier,
            SessionConfig::development(),
        ),
        SecureChannel::accept_with_attestation(
            server_io,
            &provider,
            &verifier,
            SessionConfig::development(),
        ),
    )
    .expect("handshake should succeed")
}

/// A send is abandoned while its frame is partly written. The rest of the
/// frame must still go out before anything else, or the peer reads garbage.
#[tokio::test]
async fn interrupted_send_is_finished_before_the_next_frame() {
    // A pipe far smaller than the frame: the send cannot finish until the peer reads.
    let (mut client, mut server) = connected_pair(64).await;

    let large = Bytes::from(vec![0xA5u8; 4096]);
    let abandoned =
        tokio::time::timeout(Duration::from_millis(50), client.send(large.clone())).await;
    assert!(
        abandoned.is_err(),
        "the send should still be waiting for the peer"
    );

    // Only now does the peer start to read.
    let reader = tokio::spawn(async move {
        let first = recv(&mut server).await;
        let second = recv(&mut server).await;
        (first, second)
    });
    client.send(Bytes::from_static(b"after")).await.unwrap();

    let (first, second) = reader.await.unwrap();
    assert_eq!(data(first), large);
    assert_eq!(&data(second)[..], b"after");
}

/// A send is abandoned before a single byte of its frame is written. Its
/// sequence number is already used, so the frame must still be sent: otherwise
/// the next frame would arrive with a gap in front of it.
#[tokio::test]
async fn abandoned_send_does_not_leave_a_gap() {
    // The first frame fills the pipe exactly: header, payload and tag.
    const PIPE: usize = 64;
    let (mut client, mut server) = connected_pair(PIPE).await;

    let first = Bytes::from(vec![1u8; PIPE - HEADER_SIZE - TAG_LEN]);
    client.send(first.clone()).await.unwrap();

    // The pipe is full, so this send cannot write anything yet.
    let abandoned = tokio::time::timeout(
        Duration::from_millis(50),
        client.send(Bytes::from_static(b"second")),
    )
    .await;
    assert!(
        abandoned.is_err(),
        "the send should still be waiting for the peer"
    );

    let reader = tokio::spawn(async move {
        let mut seen = Vec::new();
        for _ in 0..3 {
            seen.push(recv(&mut server).await);
        }
        seen
    });
    client.send(Bytes::from_static(b"third")).await.unwrap();

    let mut seen = reader.await.unwrap().into_iter();
    assert_eq!(data(seen.next().unwrap()), first);
    assert_eq!(&data(seen.next().unwrap())[..], b"second");
    assert_eq!(&data(seen.next().unwrap())[..], b"third");
}
