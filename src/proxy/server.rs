use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

use crate::attestation::{AttestationProvider, AttestationVerifier};
use crate::error::Error;
use crate::session::channel::{Message, SecureChannel};
use crate::session::SessionConfig;

/// Default maximum number of concurrent connections.
const DEFAULT_MAX_CONNECTIONS: usize = 256;

/// Configuration for the server-side (enclave) transparent proxy.
#[derive(Debug, Clone)]
pub struct ServerProxyConfig {
    /// Address to listen on for incoming SecureChannel connections.
    pub listen_addr: SocketAddr,
    /// Address of the local backend service to relay traffic to.
    pub backend_addr: SocketAddr,
    /// Session configuration for the secure channel.
    pub session_config: SessionConfig,
    /// Maximum number of concurrent connections (default: 256).
    /// Excess connections are held at accept until a slot opens.
    pub max_connections: usize,
}

/// Run the server-side transparent proxy (inside the enclave).
///
/// Accepts encrypted SecureChannel connections, performs the handshake,
/// then relays decrypted traffic bidirectionally to a local backend TCP service.
/// Limits concurrency to `max_connections`.
pub async fn run_server_proxy(
    config: ServerProxyConfig,
    provider: Arc<dyn AttestationProvider>,
    verifier: Arc<dyn AttestationVerifier>,
) -> Result<(), Error> {
    let listener = TcpListener::bind(config.listen_addr)
        .await
        .map_err(Error::Io)?;

    let max_conns = if config.max_connections == 0 {
        DEFAULT_MAX_CONNECTIONS
    } else {
        config.max_connections
    };
    let semaphore = Arc::new(Semaphore::new(max_conns));

    tracing::info!(addr = %config.listen_addr, max_connections = max_conns, "server proxy listening");

    loop {
        let permit = Arc::clone(&semaphore)
            .acquire_owned()
            .await
            .map_err(|_| Error::Io(std::io::Error::other("semaphore closed")))?;

        let (stream, peer_addr) = listener.accept().await.map_err(Error::Io)?;
        stream.set_nodelay(true).ok();

        let provider = Arc::clone(&provider);
        let verifier = Arc::clone(&verifier);
        let backend_addr = config.backend_addr;
        let session_config = config.session_config.clone();

        tokio::spawn(async move {
            // Hold permit as `_permit` so it is released when this task exits,
            // including on panic (no explicit drop needed).
            let _permit = permit;
            tracing::debug!(%peer_addr, "accepted connection");
            if let Err(e) = handle_server_connection(
                stream,
                provider.as_ref(),
                verifier.as_ref(),
                backend_addr,
                session_config,
            )
            .await
            {
                tracing::warn!(%peer_addr, error = %e, "connection handler error");
            }
        });
    }
}

async fn handle_server_connection(
    stream: TcpStream,
    provider: &dyn AttestationProvider,
    verifier: &dyn AttestationVerifier,
    backend_addr: SocketAddr,
    config: SessionConfig,
) -> Result<(), Error> {
    // Perform handshake with the client (mutual attestation).
    let mut channel =
        SecureChannel::accept_with_attestation(stream, provider, verifier, config).await?;

    // Connect to the local backend.
    let mut backend = TcpStream::connect(backend_addr).await.map_err(Error::Io)?;
    backend.set_nodelay(true).ok();

    // Bidirectional relay. `Ok` only when the stream ended in an orderly way:
    // the client sent an authenticated shutdown frame, or the backend finished
    // and our shutdown frame went out.
    let relayed: Result<(), Error> = async {
        let (mut backend_read, mut backend_write) = backend.split();
        let mut buf = vec![0u8; 8192];
        loop {
            tokio::select! {
                // Data from encrypted channel → backend.
                msg = channel.recv() => {
                    match msg {
                        Ok(Message::Data(data)) => {
                            backend_write.write_all(&data).await.map_err(Error::Io)?;
                            backend_write.flush().await.map_err(Error::Io)?;
                        }
                        Ok(Message::Shutdown) => {
                            tracing::debug!("client sent shutdown");
                            return Ok(());
                        }
                        Ok(_) => {} // ignore heartbeats, etc.
                        Err(e) => {
                            tracing::debug!(error = %e, "channel recv error");
                            return Err(e);
                        }
                    }
                }
                // Data from backend → encrypted channel.
                n = backend_read.read(&mut buf) => {
                    match n {
                        Ok(0) => {
                            tracing::debug!("backend closed");
                            channel.shutdown().await?;
                            return Ok(());
                        }
                        Ok(n) => {
                            channel.send(Bytes::copy_from_slice(&buf[..n])).await?;
                        }
                        Err(e) => {
                            tracing::debug!(error = %e, "backend read error");
                            return Err(Error::Io(e));
                        }
                    }
                }
            }
        }
    }
    .await;

    if relayed.is_err() {
        // The encrypted side failed or was cut without an authenticated
        // shutdown. A normal close here would tell the backend that the client
        // finished sending; reset the connection instead.
        super::abort_plaintext(&backend);
    }

    relayed
}
