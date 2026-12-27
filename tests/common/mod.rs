//! Shared test helper: a middleman on the wire between two peers.
//!
//! It holds no keys. It only finds frame boundaries in the byte stream and
//! then forwards, withholds, repeats or reorders whole frames, or cuts the
//! connection. That is everything a hostile host or network can do to an
//! encrypted session without breaking the cryptography.
#![allow(dead_code)]

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::codec::{Decoder, Encoder};

use confidential_ml_transport::frame::codec::FrameCodec;
use confidential_ml_transport::frame::{Frame, FrameType};
use confidential_ml_transport::session::channel::SecureChannel;
use confidential_ml_transport::{MockProvider, MockVerifier, SessionConfig};

/// What the middleman does to one post-handshake frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tamper {
    /// Do not forward the frame.
    Drop,
    /// Forward the frame twice.
    Repeat,
    /// Forward the following frame first, then this one.
    SwapWithNext,
    /// Forward nothing more in this direction and close it.
    Cut,
}

/// Rules for one direction: `(index of the post-handshake frame, action)`.
/// Frames are counted from 0; handshake frames are not counted.
pub type Plan = Vec<(usize, Tamper)>;

async fn forward<W>(codec: &mut FrameCodec, to: &mut W, frame: Frame) -> bool
where
    W: AsyncWrite + Unpin,
{
    let mut out = BytesMut::new();
    if codec.encode(frame, &mut out).is_err() {
        return false;
    }
    to.write_all(&out).await.is_ok() && to.flush().await.is_ok()
}

/// Copy frames from `from` to `to`, applying `plan`. Handshake frames pass
/// untouched. When the source ends, or the plan says `Cut`, the write side is
/// closed.
pub async fn pump<R, W>(mut from: R, mut to: W, plan: Plan)
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut codec = FrameCodec::new();
    let mut inbuf = BytesMut::new();
    let mut index = 0usize;
    let mut held: Option<Frame> = None;

    'stream: loop {
        let frame = loop {
            match codec.decode(&mut inbuf) {
                Ok(Some(frame)) => break frame,
                Ok(None) => {}
                Err(_) => break 'stream,
            }
            match from.read_buf(&mut inbuf).await {
                Ok(0) | Err(_) => break 'stream,
                Ok(_) => {}
            }
        };

        if frame.header.msg_type == FrameType::Hello {
            if !forward(&mut codec, &mut to, frame).await {
                break;
            }
            continue;
        }

        let action = plan
            .iter()
            .find(|(at, _)| *at == index)
            .map(|(_, action)| *action);
        index += 1;

        let alive = match action {
            Some(Tamper::Drop) => true,
            Some(Tamper::Repeat) => {
                forward(&mut codec, &mut to, frame.clone()).await
                    && forward(&mut codec, &mut to, frame).await
            }
            Some(Tamper::SwapWithNext) => {
                held = Some(frame);
                true
            }
            Some(Tamper::Cut) => false,
            None => {
                let mut alive = forward(&mut codec, &mut to, frame).await;
                if let Some(earlier) = held.take() {
                    alive = alive && forward(&mut codec, &mut to, earlier).await;
                }
                alive
            }
        };
        if !alive {
            break;
        }
    }

    let _ = to.shutdown().await;
}

/// Two channel ends joined in memory through the middleman.
///
/// `to_server` is applied to frames travelling from the client to the server,
/// `to_client` to frames travelling back. Returns `(client, server)`.
pub async fn channel_pair_through_middleman(
    to_server: Plan,
    to_client: Plan,
) -> (SecureChannel<DuplexStream>, SecureChannel<DuplexStream>) {
    const PIPE: usize = 1 << 20;
    let (client_io, middle_client) = tokio::io::duplex(PIPE);
    let (middle_server, server_io) = tokio::io::duplex(PIPE);

    let (from_client, to_client_half) = tokio::io::split(middle_client);
    let (from_server, to_server_half) = tokio::io::split(middle_server);
    tokio::spawn(pump(from_client, to_server_half, to_server));
    tokio::spawn(pump(from_server, to_client_half, to_client));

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
    .expect("handshake through the middleman should succeed")
}

/// Start a TCP middleman in front of `upstream`. Every accepted connection is
/// forwarded there with the two plans applied. Returns the address to connect to.
#[cfg(feature = "tcp")]
pub async fn tcp_middleman(
    upstream: std::net::SocketAddr,
    to_upstream: Plan,
    to_downstream: Plan,
) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((downstream, _)) = listener.accept().await else {
                return;
            };
            let Ok(upstream) = TcpStream::connect(upstream).await else {
                continue;
            };
            downstream.set_nodelay(true).ok();
            upstream.set_nodelay(true).ok();
            let (from_down, to_down) = downstream.into_split();
            let (from_up, to_up) = upstream.into_split();
            tokio::spawn(pump(from_down, to_up, to_upstream.clone()));
            tokio::spawn(pump(from_up, to_down, to_downstream.clone()));
        }
    });
    addr
}
