use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_util::codec::{Decoder, Encoder};
use zeroize::Zeroize;

use std::future::Future;
use std::time::{Duration, Instant};

use crate::attestation::types::VerifiedAttestation;
use crate::attestation::{AttestationProvider, AttestationVerifier};
use crate::crypto::seal::{OpeningContext, SealingContext};
use crate::error::{Error, SessionError};
use crate::frame::codec::FrameCodec;
use crate::frame::tensor::{OwnedTensor, TensorRef};
use crate::frame::{Flags, Frame, FrameHeader, FrameType, HEADER_SIZE, PROTOCOL_VERSION};

use super::handshake;
use super::retry;
use super::SessionConfig;

/// Margin added to max_payload_size for the read buffer bound.
const READ_BUF_MARGIN: usize = HEADER_SIZE + 4096;

/// Capacity above which the write buffer is released once it has been drained,
/// so one large frame does not pin its allocation for the life of the channel.
const WRITE_BUF_RETAIN: usize = 64 * 1024;

/// A high-level message received from a secure channel.
#[derive(Debug)]
pub enum Message {
    /// Decrypted application data.
    Data(Bytes),
    /// Decrypted tensor data.
    Tensor(OwnedTensor),
    /// Heartbeat (no payload).
    Heartbeat,
    /// Peer-initiated shutdown.
    Shutdown,
    /// Error message from peer.
    Error(String),
}

/// Transport cryptographic operation measured by [`SecureChannel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelTimingOperation {
    /// AEAD seal/encrypt operation for an outbound post-handshake frame.
    Seal,
    /// AEAD open/decrypt operation for an inbound post-handshake frame.
    Open,
}

/// Development/benchmark timing for one SecureChannel cryptographic operation.
///
/// This intentionally measures only the local AEAD operation. It does not include
/// network I/O, frame codec work, JSON serialization, or model inference.
#[derive(Debug, Clone, Copy)]
pub struct ChannelTiming {
    pub operation: ChannelTimingOperation,
    pub frame_type: FrameType,
    pub sequence: u64,
    pub input_len: usize,
    pub output_len: usize,
    pub elapsed: Duration,
}

impl ChannelTiming {
    /// Elapsed time rounded down to microseconds, saturating at `u64::MAX`.
    pub fn elapsed_us(self) -> u64 {
        self.elapsed.as_micros().try_into().unwrap_or(u64::MAX)
    }
}

/// Bidirectional encrypted channel over any `AsyncRead + AsyncWrite` transport.
///
/// **Security notes:**
/// - All post-handshake frames are encrypted and authenticated via AEAD.
/// - The current handshake performs mutual attestation: both the initiator and
///   responder send attestation documents and verify each other's identity.
///   Both sides receive `peer_attestation: Some(verified)`.
/// - Frames are accepted strictly in order. A repeated, reordered or missing
///   frame makes [`recv`](Self::recv) fail; see [`recv`](Self::recv) for how
///   the end of a stream is told apart from a cut connection.
/// - This channel authenticates the data stream but does not bind to a specific
///   transport address (IP, VSock CID). A transport-level identity check should
///   be performed separately if required.
pub struct SecureChannel<T> {
    transport: T,
    sealer: SealingContext,
    opener: OpeningContext,
    read_buf: BytesMut,
    /// Sealed frames that are not yet fully written to the transport. A frame
    /// enters this buffer in the same step that consumes its sequence number
    /// and leaves it only by being written, so the numbers on the wire never
    /// skip and a frame is never sent in part, even when the caller drops a
    /// send future half-way.
    write_buf: BytesMut,
    /// How much of `write_buf` the transport has taken. The buffer itself is
    /// not advanced while it drains: an advanced `BytesMut` reports only the
    /// capacity behind its read position, so a large allocation would look
    /// small once it is drained and would stay until the next send.
    write_pos: usize,
    codec: FrameCodec,
    #[allow(dead_code)]
    config: SessionConfig,
    peer_attestation: Option<VerifiedAttestation>,
    last_timing: Option<ChannelTiming>,
    timing_observer: Option<Box<dyn FnMut(ChannelTiming) + Send + 'static>>,
}

impl<T: AsyncRead + AsyncWrite + Unpin> SecureChannel<T> {
    /// Establish a secure channel as the initiator (client).
    ///
    /// Performs the 3-message handshake with mutual attestation.
    /// The initiator provides its own attestation via `provider` and verifies
    /// the responder's attestation via `verifier`.
    /// Subject to the configured `handshake_timeout`.
    pub async fn connect_with_attestation(
        mut transport: T,
        provider: &dyn AttestationProvider,
        verifier: &dyn AttestationVerifier,
        config: SessionConfig,
    ) -> Result<Self, Error> {
        config.validate_measurements()?;
        let mut result = tokio::time::timeout(
            config.handshake_timeout,
            handshake::initiate(
                &mut transport,
                provider,
                verifier,
                config.expected_measurements.as_ref(),
            ),
        )
        .await
        .map_err(|_| Error::Session(SessionError::Timeout))??;

        let sealer = SealingContext::new(&result.send_key, result.session_id);
        let opener = OpeningContext::new(&result.recv_key, result.session_id);
        // Use std::mem::take to move fields out of the Drop-implementing
        // HandshakeResult. The remaining fields (send_key, recv_key, session_id)
        // will be zeroized when `result` is dropped.
        let peer_attestation = std::mem::take(&mut result.peer_attestation);
        let residual = std::mem::take(&mut result.residual);

        Ok(Self {
            transport,
            sealer,
            opener,
            read_buf: residual,
            write_buf: BytesMut::new(),
            write_pos: 0,
            codec: FrameCodec::with_max_payload_size(config.max_payload_size),
            config,
            peer_attestation,
            last_timing: None,
            timing_observer: None,
        })
    }

    /// Establish a secure channel as the initiator with automatic retry.
    ///
    /// Uses the `transport_factory` closure to create a fresh transport for each
    /// attempt. If `config.retry_policy` is `None`, behaves identically to
    /// [`connect_with_attestation`](Self::connect_with_attestation).
    pub async fn connect_with_retry<F, Fut>(
        transport_factory: F,
        provider: &dyn AttestationProvider,
        verifier: &dyn AttestationVerifier,
        config: SessionConfig,
    ) -> Result<Self, Error>
    where
        F: Fn() -> Fut,
        Fut: Future<Output = Result<T, std::io::Error>>,
    {
        match config.retry_policy.clone() {
            Some(policy) => {
                retry::with_retry(&policy, || async {
                    let transport = transport_factory().await.map_err(Error::Io)?;
                    Self::connect_with_attestation(transport, provider, verifier, config.clone())
                        .await
                })
                .await
            }
            None => {
                let transport = transport_factory().await.map_err(Error::Io)?;
                Self::connect_with_attestation(transport, provider, verifier, config).await
            }
        }
    }

    /// Establish a secure channel as the responder (server).
    ///
    /// Performs the 3-message handshake with mutual attestation.
    /// The responder provides its own attestation via `provider` and verifies
    /// the initiator's attestation via `verifier`.
    /// Subject to the configured `handshake_timeout`.
    pub async fn accept_with_attestation(
        mut transport: T,
        provider: &dyn AttestationProvider,
        verifier: &dyn AttestationVerifier,
        config: SessionConfig,
    ) -> Result<Self, Error> {
        config.validate_measurements()?;
        let mut result = tokio::time::timeout(
            config.handshake_timeout,
            handshake::respond(
                &mut transport,
                provider,
                verifier,
                config.expected_measurements.as_ref(),
            ),
        )
        .await
        .map_err(|_| Error::Session(SessionError::Timeout))??;

        let sealer = SealingContext::new(&result.send_key, result.session_id);
        let opener = OpeningContext::new(&result.recv_key, result.session_id);
        let peer_attestation = std::mem::take(&mut result.peer_attestation);
        let residual = std::mem::take(&mut result.residual);

        Ok(Self {
            transport,
            sealer,
            opener,
            read_buf: residual,
            write_buf: BytesMut::new(),
            write_pos: 0,
            codec: FrameCodec::with_max_payload_size(config.max_payload_size),
            config,
            peer_attestation,
            last_timing: None,
            timing_observer: None,
        })
    }

    /// Return the peer's verified attestation.
    ///
    /// With the current mutual-attestation handshake, both the initiator and responder receive
    /// the peer's verified attestation including `user_data`, `public_key`, and
    /// `measurements`.
    pub fn peer_attestation(&self) -> Option<&VerifiedAttestation> {
        self.peer_attestation.as_ref()
    }

    /// Register a development/benchmark observer for local AEAD seal/open timings.
    ///
    /// Production code should normally leave this unset. Per-frame timings can be
    /// a side channel if exposed to untrusted callers. The observer runs
    /// synchronously after the cryptographic operation and must not block or
    /// panic; a panic propagates after the channel's sequence state has advanced,
    /// so a caught observer panic makes the channel unsuitable for reuse.
    pub fn set_timing_observer<F>(&mut self, observer: F)
    where
        F: FnMut(ChannelTiming) + Send + 'static,
    {
        self.timing_observer = Some(Box::new(observer));
    }

    /// Remove any timing observer.
    pub fn clear_timing_observer(&mut self) {
        self.timing_observer = None;
    }

    /// Return the last local AEAD seal/open timing without clearing it.
    pub fn last_timing(&self) -> Option<ChannelTiming> {
        self.last_timing
    }

    /// Return and clear the last local AEAD seal/open timing.
    pub fn take_last_timing(&mut self) -> Option<ChannelTiming> {
        self.last_timing.take()
    }

    fn record_timing(&mut self, timing: ChannelTiming) {
        self.last_timing = Some(timing);
        if let Some(observer) = self.timing_observer.as_mut() {
            observer(timing);
        }
    }

    /// Encrypt plaintext and construct a frame. The sealer's internal sequence
    /// counter is used as the frame header sequence, keeping them unified.
    ///
    /// Note: post-handshake sequence numbers start at 0 independently of the
    /// handshake's Hello frame sequences. This is safe because Hello and Data
    /// frames use different `FrameType` values, and `msg_type` is bound into
    /// the AEAD associated data, so seq=0 for Hello and seq=0 for Data produce
    /// distinct nonces.
    fn seal_frame(
        &mut self,
        msg_type: FrameType,
        plaintext: &[u8],
        extra_flags: u8,
    ) -> Result<Frame, Error> {
        if self.sealer.sequence() > u32::MAX as u64 {
            return Err(crate::error::CryptoError::NonceOverflow.into());
        }

        let flags_byte = Flags::ENCRYPTED | extra_flags;
        let seal_start = Instant::now();
        let (ciphertext, seq) = self.sealer.seal(plaintext, msg_type as u8, flags_byte)?;
        let elapsed = seal_start.elapsed();
        debug_assert!(seq <= u32::MAX as u64);
        self.record_timing(ChannelTiming {
            operation: ChannelTimingOperation::Seal,
            frame_type: msg_type,
            sequence: seq,
            input_len: plaintext.len(),
            output_len: ciphertext.len(),
            elapsed,
        });
        Ok(Frame {
            header: FrameHeader {
                version: PROTOCOL_VERSION,
                msg_type,
                flags: Flags(flags_byte),
                sequence: seq as u32,
                payload_len: ciphertext.len() as u32,
            },
            payload: Bytes::from(ciphertext),
        })
    }

    /// Send an encrypted data payload.
    ///
    /// # Cancel safety
    ///
    /// If the returned future is dropped before it completes, the frame is not
    /// lost and not cut in half: it stays queued and is written, in order,
    /// ahead of whatever is sent next on this channel. The peer may therefore
    /// still receive a message whose send was abandoned. The same holds for
    /// [`send_tensor`](Self::send_tensor), [`heartbeat`](Self::heartbeat) and
    /// [`shutdown`](Self::shutdown).
    pub async fn send(&mut self, payload: Bytes) -> Result<(), Error> {
        self.flush_write_buf().await?;
        self.queue_frame(FrameType::Data, &payload, 0)?;
        self.flush_write_buf().await
    }

    /// Send an encrypted tensor.
    ///
    /// Cancel safety: see [`send`](Self::send).
    pub async fn send_tensor(&mut self, tensor: TensorRef<'_>) -> Result<(), Error> {
        self.flush_write_buf().await?;
        let mut tensor_buf = BytesMut::new();
        tensor.encode(&mut tensor_buf)?;
        let queued = self.queue_frame(FrameType::Tensor, &tensor_buf, Flags::TENSOR_PAYLOAD);
        // Zeroize the plaintext tensor buffer before it is dropped.
        tensor_buf.as_mut().zeroize();
        queued?;
        self.flush_write_buf().await
    }

    /// Receive a message from the channel.
    ///
    /// All post-handshake frames must be encrypted. Unencrypted frames are rejected.
    ///
    /// Frames are accepted strictly in order. If a frame was repeated,
    /// reordered or removed on the way, this returns
    /// [`CryptoError::SequenceReplay`](crate::error::CryptoError::SequenceReplay)
    /// or [`CryptoError::SequenceGap`](crate::error::CryptoError::SequenceGap)
    /// when the out-of-order frame arrives; that frame is discarded.
    ///
    /// The only authenticated end of a stream is [`Message::Shutdown`]. If the
    /// connection ends without it, this returns
    /// [`SessionError::Closed`]: the peer went away or the connection was cut,
    /// and frames sent last may be missing. Treat that as an error, not as a
    /// normal end of data.
    ///
    /// # Cancel safety
    ///
    /// This method is cancel safe: bytes already read stay buffered in the
    /// channel and are used by the next call.
    pub async fn recv(&mut self) -> Result<Message, Error> {
        let frame = self.recv_frame().await?;

        match frame.header.msg_type {
            FrameType::Hello => Err(SessionError::UnexpectedMessage {
                expected: "Data/Tensor/Heartbeat/Shutdown/Error",
                actual: "Hello".to_string(),
            }
            .into()),
            _ => {
                // All post-handshake frames must be encrypted.
                if !frame.header.flags.is_encrypted() {
                    return Err(SessionError::UnencryptedFrame.into());
                }
                let open_start = Instant::now();
                let plaintext = self.opener.open(
                    &frame.payload,
                    frame.header.sequence as u64,
                    frame.header.msg_type as u8,
                    frame.header.flags.raw(),
                )?;
                self.record_timing(ChannelTiming {
                    operation: ChannelTimingOperation::Open,
                    frame_type: frame.header.msg_type,
                    sequence: frame.header.sequence as u64,
                    input_len: frame.payload.len(),
                    output_len: plaintext.len(),
                    elapsed: open_start.elapsed(),
                });

                match frame.header.msg_type {
                    FrameType::Data => Ok(Message::Data(Bytes::from(plaintext))),
                    FrameType::Tensor => {
                        let tensor = OwnedTensor::decode(Bytes::from(plaintext))?;
                        Ok(Message::Tensor(tensor))
                    }
                    FrameType::Heartbeat => Ok(Message::Heartbeat),
                    FrameType::Shutdown => Ok(Message::Shutdown),
                    FrameType::Error => {
                        let msg = String::from_utf8_lossy(&plaintext).to_string();
                        Ok(Message::Error(msg))
                    }
                    FrameType::Hello => unreachable!(),
                }
            }
        }
    }

    /// Send an encrypted shutdown frame to the peer.
    ///
    /// Cancel safety: see [`send`](Self::send).
    pub async fn shutdown(&mut self) -> Result<(), Error> {
        self.flush_write_buf().await?;
        self.queue_frame(FrameType::Shutdown, &[], 0)?;
        self.flush_write_buf().await
    }

    /// Send an encrypted heartbeat frame.
    ///
    /// Cancel safety: see [`send`](Self::send).
    pub async fn heartbeat(&mut self) -> Result<(), Error> {
        self.flush_write_buf().await?;
        self.queue_frame(FrameType::Heartbeat, &[], 0)?;
        self.flush_write_buf().await
    }

    /// Seal a frame and append it to the write buffer.
    ///
    /// Deliberately not `async`: taking the next sequence number and queuing
    /// the frame that carries it happen in one step that cannot be interrupted.
    /// The receiver accepts only consecutive numbers, so a number that was
    /// used up without its frame reaching the wire would end the session.
    fn queue_frame(
        &mut self,
        msg_type: FrameType,
        plaintext: &[u8],
        extra_flags: u8,
    ) -> Result<(), Error> {
        let frame = self.seal_frame(msg_type, plaintext, extra_flags)?;
        // `FrameCodec::encode` only appends; it has no failure path.
        self.codec
            .encode(frame, &mut self.write_buf)
            .map_err(Error::Frame)
    }

    /// Write out everything in the write buffer, then flush the transport.
    ///
    /// Cancel safe: each `write` either hands some bytes to the transport, and
    /// exactly those are counted as written, or hands over nothing. A dropped
    /// future leaves the rest queued for the next call.
    async fn flush_write_buf(&mut self) -> Result<(), Error> {
        while self.write_pos < self.write_buf.len() {
            let n = self
                .transport
                .write(&self.write_buf[self.write_pos..])
                .await
                .map_err(Error::Io)?;
            if n == 0 {
                return Err(Error::Io(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "transport accepted no bytes",
                )));
            }
            self.write_pos += n;
        }
        // Drained. A small buffer is emptied and used again; a large one is
        // given back, so that one large frame costs its memory only while it
        // is on its way.
        self.write_pos = 0;
        if self.write_buf.capacity() > WRITE_BUF_RETAIN {
            self.write_buf = BytesMut::new();
        } else {
            self.write_buf.clear();
        }
        self.transport.flush().await.map_err(Error::Io)?;
        Ok(())
    }

    async fn recv_frame(&mut self) -> Result<Frame, Error> {
        loop {
            if let Some(frame) = self
                .codec
                .decode(&mut self.read_buf)
                .map_err(Error::Frame)?
            {
                return Ok(frame);
            }
            // Enforce read buffer bounds before reading more data.
            let max_read_buf = self.config.max_payload_size as usize + READ_BUF_MARGIN;
            if self.read_buf.len() > max_read_buf {
                return Err(SessionError::ReadBufferOverflow {
                    size: self.read_buf.len(),
                }
                .into());
            }
            let n = self
                .transport
                .read_buf(&mut self.read_buf)
                .await
                .map_err(Error::Io)?;
            if n == 0 {
                return Err(SessionError::Closed.into());
            }
        }
    }
}

impl<T> Drop for SecureChannel<T> {
    fn drop(&mut self) {
        self.read_buf.as_mut().zeroize();
    }
}

#[cfg(all(test, feature = "mock"))]
mod tests {
    use super::*;
    use crate::attestation::mock::{MockProvider, MockVerifier};

    /// Smoke test: establish a SecureChannel pair over duplex, exchange data,
    /// and drop both ends without panic (exercises the Drop impl).
    #[tokio::test]
    async fn secure_channel_drop_does_not_panic() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let provider = MockProvider::new();
        let verifier = MockVerifier::new();
        let config = SessionConfig::development();

        let (client, server) = tokio::try_join!(
            SecureChannel::connect_with_attestation(
                client_io,
                &provider,
                &verifier,
                config.clone(),
            ),
            SecureChannel::accept_with_attestation(server_io, &provider, &verifier, config),
        )
        .expect("handshake should succeed");

        // Drop both channels — the Drop impl must not panic.
        drop(client);
        drop(server);
    }

    /// Verify that the channel Drop impl zeroizes read_buf even after data exchange.
    #[tokio::test]
    async fn secure_channel_drop_after_data_exchange() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let provider = MockProvider::new();
        let verifier = MockVerifier::new();
        let config = SessionConfig::development();

        let (mut client, mut server) = tokio::try_join!(
            SecureChannel::connect_with_attestation(
                client_io,
                &provider,
                &verifier,
                config.clone(),
            ),
            SecureChannel::accept_with_attestation(server_io, &provider, &verifier, config),
        )
        .expect("handshake should succeed");

        // Send some data so the read_buf accumulates bytes.
        client
            .send(Bytes::from_static(b"hello confidential world"))
            .await
            .unwrap();
        let msg = server.recv().await.unwrap();
        assert!(matches!(msg, Message::Data(_)));

        // Drop — exercises the zeroization path with a non-empty read_buf history.
        drop(server);
        drop(client);
    }

    #[tokio::test]
    async fn secure_channel_records_aead_timings() {
        use std::sync::{Arc, Mutex};

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let provider = MockProvider::new();
        let verifier = MockVerifier::new();
        let config = SessionConfig::development();

        let (mut client, mut server) = tokio::try_join!(
            SecureChannel::connect_with_attestation(
                client_io,
                &provider,
                &verifier,
                config.clone(),
            ),
            SecureChannel::accept_with_attestation(server_io, &provider, &verifier, config),
        )
        .expect("handshake should succeed");

        let observed = Arc::new(Mutex::new(Vec::new()));
        let observed_for_callback = Arc::clone(&observed);
        server.set_timing_observer(move |timing| {
            observed_for_callback.lock().unwrap().push(timing);
        });

        client
            .send(Bytes::from_static(b"timed payload"))
            .await
            .unwrap();
        let msg = server.recv().await.unwrap();
        assert!(matches!(msg, Message::Data(_)));

        let timing = server
            .last_timing()
            .expect("recv should record an AEAD open timing");
        assert_eq!(timing.operation, ChannelTimingOperation::Open);
        assert_eq!(timing.frame_type, FrameType::Data);
        assert_eq!(timing.output_len, b"timed payload".len());
        assert!(timing.input_len >= timing.output_len);

        let callback_timings = observed.lock().unwrap();
        assert_eq!(callback_timings.len(), 1);
        assert_eq!(callback_timings[0].operation, ChannelTimingOperation::Open);

        let seal_timing = client
            .take_last_timing()
            .expect("send should record an AEAD seal timing");
        assert_eq!(seal_timing.operation, ChannelTimingOperation::Seal);
        assert_eq!(seal_timing.frame_type, FrameType::Data);
        assert_eq!(seal_timing.input_len, b"timed payload".len());
        assert!(client.last_timing().is_none());
    }

    type Duplex = tokio::io::DuplexStream;

    /// A connected pair over an in-memory pipe of the given size.
    async fn pair(pipe: usize) -> (SecureChannel<Duplex>, SecureChannel<Duplex>) {
        let (client_io, server_io) = tokio::io::duplex(pipe);
        let provider = MockProvider::new();
        let verifier = MockVerifier::new();
        let config = SessionConfig::development();
        tokio::try_join!(
            SecureChannel::connect_with_attestation(
                client_io,
                &provider,
                &verifier,
                config.clone(),
            ),
            SecureChannel::accept_with_attestation(server_io, &provider, &verifier, config),
        )
        .expect("handshake should succeed")
    }

    /// Whether the write buffer still owns more memory than it may keep.
    ///
    /// `capacity()` cannot answer that for a buffer that was advanced: it
    /// counts only what lies behind the read position. `try_reclaim` reports
    /// what the buffer could take without allocating, wherever that lies.
    fn keeps_a_large_allocation<T>(channel: &mut SecureChannel<T>) -> bool {
        channel.write_buf.try_reclaim(WRITE_BUF_RETAIN + 1)
    }

    async fn recv_data<T>(channel: &mut SecureChannel<T>) -> Bytes
    where
        T: AsyncRead + AsyncWrite + Unpin,
    {
        let message = tokio::time::timeout(std::time::Duration::from_secs(20), channel.recv())
            .await
            .expect("no message arrived in time")
            .expect("recv failed");
        match message {
            Message::Data(bytes) => bytes,
            other => panic!("expected a data message, got {other:?}"),
        }
    }

    /// One large frame must not keep its memory once it is sent.
    #[tokio::test]
    async fn large_frame_gives_its_memory_back_when_sent() {
        const LARGE: usize = 4 * 1024 * 1024;
        let (mut client, mut server) = pair(64 * 1024).await;

        let payload = Bytes::from(vec![0xA5u8; LARGE]);
        let reader = tokio::spawn(async move { recv_data(&mut server).await });
        client.send(payload.clone()).await.unwrap();
        assert_eq!(reader.await.unwrap(), payload);

        assert_eq!(client.write_pos, 0);
        assert!(client.write_buf.is_empty());
        assert!(
            !keeps_a_large_allocation(&mut client),
            "the write buffer still owns the allocation of the large frame"
        );
        assert_eq!(client.write_buf.capacity(), 0);
    }

    /// Small frames keep using one buffer: it is neither given back nor grown.
    #[tokio::test]
    async fn small_frames_keep_one_buffer() {
        const SMALL: usize = 1024;
        let (mut client, mut server) = pair(64 * 1024).await;

        let payload = Bytes::from(vec![0x3Cu8; SMALL]);
        client.send(payload.clone()).await.unwrap();
        assert_eq!(recv_data(&mut server).await, payload);
        let kept = client.write_buf.capacity();
        assert!(kept >= SMALL, "the buffer of a small frame was given back");
        assert!(kept <= WRITE_BUF_RETAIN);

        for _ in 0..16 {
            client.send(payload.clone()).await.unwrap();
            assert_eq!(recv_data(&mut server).await, payload);
            assert_eq!(client.write_pos, 0);
            assert!(client.write_buf.is_empty());
            assert_eq!(client.write_buf.capacity(), kept);
        }
        assert!(!keeps_a_large_allocation(&mut client));
    }

    /// A large send that is dropped half-way is finished by the next call. The
    /// frame arrives whole, and its memory is given back all the same.
    #[tokio::test]
    async fn abandoned_large_send_arrives_whole_and_gives_its_memory_back() {
        const LARGE: usize = 1024 * 1024;
        let (mut client, mut server) = pair(16 * 1024).await;

        // Nobody reads yet: the pipe fills and the send waits with most of the
        // frame still queued.
        let payload = Bytes::from((0..LARGE).map(|i| (i % 251) as u8).collect::<Vec<u8>>());
        let abandoned = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            client.send(payload.clone()),
        )
        .await;
        assert!(
            abandoned.is_err(),
            "the send should still be waiting for the peer"
        );
        assert!(client.write_pos > 0, "part of the frame should be written");
        assert!(client.write_pos < client.write_buf.len());

        let reader = tokio::spawn(async move {
            let first = recv_data(&mut server).await;
            let second = recv_data(&mut server).await;
            (first, second)
        });

        // What every send does first: write out what an earlier call left.
        client.flush_write_buf().await.unwrap();
        assert_eq!(client.write_pos, 0);
        assert!(client.write_buf.is_empty());
        assert!(
            !keeps_a_large_allocation(&mut client),
            "the write buffer still owns the allocation of the abandoned frame"
        );

        client.send(Bytes::from_static(b"after")).await.unwrap();
        let (first, second) = reader.await.unwrap();
        assert_eq!(first, payload);
        assert_eq!(&second[..], b"after");
    }
}
