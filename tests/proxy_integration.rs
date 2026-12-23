#![cfg(all(feature = "mock", feature = "tcp"))]
//! End-to-end integration test for the transparent proxy.
//!
//! Test flow:
//! 1. Start a plain TCP echo backend
//! 2. Start the server proxy (connects encrypted clients to the echo backend)
//! 3. Start the client proxy (accepts plain TCP and establishes encrypted channel)
//! 4. Connect a plain TCP client to the client proxy
//! 5. Send data and verify the echo response

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use confidential_ml_transport::proxy::client::{run_client_proxy, ClientProxyConfig};
use confidential_ml_transport::proxy::server::{run_server_proxy, ServerProxyConfig};
use confidential_ml_transport::{MockProvider, MockVerifier, SessionConfig};

mod common;

use common::{tcp_middleman, Plan, Tamper};

/// Simple TCP echo server: reads data and writes it back.
async fn run_echo_backend(listener: TcpListener) {
    loop {
        let (mut stream, _) = listener.accept().await.unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                match stream.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        stream.write_all(&buf[..n]).await.ok();
                        stream.flush().await.ok();
                    }
                    Err(_) => break,
                }
            }
        });
    }
}

#[tokio::test]
async fn proxy_end_to_end_echo() {
    // 1. Start echo backend.
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(run_echo_backend(echo_listener));

    // 2. Start server proxy.
    let server_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_listener.local_addr().unwrap();
    drop(server_listener); // free the port for the proxy to bind

    let server_config = ServerProxyConfig {
        listen_addr: server_addr,
        backend_addr: echo_addr,
        session_config: SessionConfig::development(),
        max_connections: 0,
    };
    let provider: Arc<dyn confidential_ml_transport::AttestationProvider> =
        Arc::new(MockProvider::new());
    let server_verifier: Arc<dyn confidential_ml_transport::AttestationVerifier> =
        Arc::new(MockVerifier::new());
    tokio::spawn(run_server_proxy(server_config, provider, server_verifier));

    // Small delay for server proxy to start listening.
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 3. Start client proxy.
    let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client_proxy_addr = client_listener.local_addr().unwrap();
    drop(client_listener); // free the port for the proxy to bind

    let client_config = ClientProxyConfig {
        listen_addr: client_proxy_addr,
        enclave_addr: server_addr,
        session_config: SessionConfig::development(),
        max_connections: 0,
    };
    let client_provider: Arc<dyn confidential_ml_transport::AttestationProvider> =
        Arc::new(MockProvider::new());
    let verifier: Arc<dyn confidential_ml_transport::AttestationVerifier> =
        Arc::new(MockVerifier::new());
    tokio::spawn(run_client_proxy(client_config, client_provider, verifier));

    // Small delay for client proxy to start listening.
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 4. Connect a plain TCP client.
    let mut client = tokio::net::TcpStream::connect(client_proxy_addr)
        .await
        .unwrap();
    client.set_nodelay(true).unwrap();

    // 5. Send and receive.
    let test_data = b"hello from plain TCP through encrypted tunnel";
    client.write_all(test_data).await.unwrap();
    client.flush().await.unwrap();

    let mut buf = vec![0u8; 256];
    let n = tokio::time::timeout(Duration::from_secs(5), client.read(&mut buf))
        .await
        .expect("timed out waiting for echo response")
        .unwrap();

    assert_eq!(&buf[..n], test_data);
}

#[tokio::test]
async fn proxy_client_disconnect_is_clean() {
    // Same setup as above but disconnect the client early.
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(run_echo_backend(echo_listener));

    let server_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_listener.local_addr().unwrap();
    drop(server_listener);

    let server_config = ServerProxyConfig {
        listen_addr: server_addr,
        backend_addr: echo_addr,
        session_config: SessionConfig::development(),
        max_connections: 0,
    };
    let provider: Arc<dyn confidential_ml_transport::AttestationProvider> =
        Arc::new(MockProvider::new());
    let server_verifier: Arc<dyn confidential_ml_transport::AttestationVerifier> =
        Arc::new(MockVerifier::new());
    tokio::spawn(run_server_proxy(server_config, provider, server_verifier));

    tokio::time::sleep(Duration::from_millis(50)).await;

    let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client_proxy_addr = client_listener.local_addr().unwrap();
    drop(client_listener);

    let client_config = ClientProxyConfig {
        listen_addr: client_proxy_addr,
        enclave_addr: server_addr,
        session_config: SessionConfig::development(),
        max_connections: 0,
    };
    let client_provider: Arc<dyn confidential_ml_transport::AttestationProvider> =
        Arc::new(MockProvider::new());
    let verifier: Arc<dyn confidential_ml_transport::AttestationVerifier> =
        Arc::new(MockVerifier::new());
    tokio::spawn(run_client_proxy(client_config, client_provider, verifier));

    tokio::time::sleep(Duration::from_millis(50)).await;

    // Connect and immediately drop.
    {
        let mut client = tokio::net::TcpStream::connect(client_proxy_addr)
            .await
            .unwrap();
        client.write_all(b"hello").await.unwrap();
        // client dropped here
    }

    // Give the proxy time to handle disconnection without panicking.
    tokio::time::sleep(Duration::from_millis(200)).await;
}

/// When the backend is unreachable, the server proxy should log an error
/// and not crash. The client proxy should still accept the connection
/// (the handshake will succeed) but the relay will fail when the server
/// proxy cannot connect to the backend.
#[tokio::test]
async fn proxy_backend_unreachable_does_not_crash() {
    // Pick a port that nobody is listening on.
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);

    let server_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_listener.local_addr().unwrap();
    drop(server_listener);

    let server_config = ServerProxyConfig {
        listen_addr: server_addr,
        backend_addr: dead_addr, // unreachable
        session_config: SessionConfig::development(),
        max_connections: 0,
    };
    let provider: Arc<dyn confidential_ml_transport::AttestationProvider> =
        Arc::new(MockProvider::new());
    let server_verifier: Arc<dyn confidential_ml_transport::AttestationVerifier> =
        Arc::new(MockVerifier::new());
    tokio::spawn(run_server_proxy(server_config, provider, server_verifier));

    tokio::time::sleep(Duration::from_millis(50)).await;

    let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client_proxy_addr = client_listener.local_addr().unwrap();
    drop(client_listener);

    let client_config = ClientProxyConfig {
        listen_addr: client_proxy_addr,
        enclave_addr: server_addr,
        session_config: SessionConfig::development(),
        max_connections: 0,
    };
    let client_provider: Arc<dyn confidential_ml_transport::AttestationProvider> =
        Arc::new(MockProvider::new());
    let verifier: Arc<dyn confidential_ml_transport::AttestationVerifier> =
        Arc::new(MockVerifier::new());
    tokio::spawn(run_client_proxy(client_config, client_provider, verifier));

    tokio::time::sleep(Duration::from_millis(50)).await;

    // Connect — the handshake should succeed but the relay should fail
    // when the server proxy can't reach the backend. The client should
    // see the connection close or error, not hang.
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let mut client = tokio::net::TcpStream::connect(client_proxy_addr)
            .await
            .unwrap();
        client.write_all(b"data").await.unwrap();
        let mut buf = vec![0u8; 256];
        // Expect either 0 bytes (connection closed) or error.
        let n = client.read(&mut buf).await.unwrap_or(0);
        n
    })
    .await;

    // Should complete within the timeout (not hang forever).
    assert!(result.is_ok());
}

/// Multiple concurrent connections through the proxy should all succeed.
#[tokio::test]
async fn proxy_concurrent_connections() {
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(run_echo_backend(echo_listener));

    let server_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_listener.local_addr().unwrap();
    drop(server_listener);

    let server_config = ServerProxyConfig {
        listen_addr: server_addr,
        backend_addr: echo_addr,
        session_config: SessionConfig::development(),
        max_connections: 0,
    };
    let provider: Arc<dyn confidential_ml_transport::AttestationProvider> =
        Arc::new(MockProvider::new());
    let server_verifier: Arc<dyn confidential_ml_transport::AttestationVerifier> =
        Arc::new(MockVerifier::new());
    tokio::spawn(run_server_proxy(server_config, provider, server_verifier));

    tokio::time::sleep(Duration::from_millis(50)).await;

    let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client_proxy_addr = client_listener.local_addr().unwrap();
    drop(client_listener);

    let client_config = ClientProxyConfig {
        listen_addr: client_proxy_addr,
        enclave_addr: server_addr,
        session_config: SessionConfig::development(),
        max_connections: 0,
    };
    let client_provider: Arc<dyn confidential_ml_transport::AttestationProvider> =
        Arc::new(MockProvider::new());
    let verifier: Arc<dyn confidential_ml_transport::AttestationVerifier> =
        Arc::new(MockVerifier::new());
    tokio::spawn(run_client_proxy(client_config, client_provider, verifier));

    tokio::time::sleep(Duration::from_millis(50)).await;

    // Spawn 5 concurrent connections.
    let mut handles = vec![];
    for i in 0..5u8 {
        let addr = client_proxy_addr;
        handles.push(tokio::spawn(async move {
            let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
            client.set_nodelay(true).unwrap();
            let msg = format!("hello-{i}");
            client.write_all(msg.as_bytes()).await.unwrap();
            client.flush().await.unwrap();

            let mut buf = vec![0u8; 256];
            let n = tokio::time::timeout(Duration::from_secs(5), client.read(&mut buf))
                .await
                .expect("timed out")
                .unwrap();
            assert_eq!(&buf[..n], msg.as_bytes());
        }));
    }

    for handle in handles {
        handle.await.unwrap();
    }
}

/// How a plaintext connection looked to the application at its end.
#[derive(Debug, PartialEq, Eq)]
enum StreamEnd {
    /// Orderly end of stream.
    Eof,
    /// The connection failed.
    Error(std::io::ErrorKind),
}

/// Read until the stream ends; return what was read and how it ended.
async fn read_to_end_reporting(stream: &mut tokio::net::TcpStream) -> (Vec<u8>, StreamEnd) {
    let mut received = Vec::new();
    let mut buf = vec![0u8; 4096];
    loop {
        match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
            .await
            .expect("the stream neither ended nor failed in time")
        {
            Ok(0) => return (received, StreamEnd::Eof),
            Ok(n) => received.extend_from_slice(&buf[..n]),
            Err(e) => return (received, StreamEnd::Error(e.kind())),
        }
    }
}

/// A backend that echoes what it receives and, when its connection ends,
/// reports everything it received and how the stream ended.
fn spawn_reporting_backend(
    listener: TcpListener,
) -> tokio::sync::mpsc::UnboundedReceiver<(Vec<u8>, StreamEnd)> {
    let (report, reports) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let report = report.clone();
            tokio::spawn(async move {
                let mut received = Vec::new();
                let mut buf = vec![0u8; 4096];
                let end = loop {
                    match stream.read(&mut buf).await {
                        Ok(0) => break StreamEnd::Eof,
                        Ok(n) => {
                            received.extend_from_slice(&buf[..n]);
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break StreamEnd::Error(std::io::ErrorKind::BrokenPipe);
                            }
                        }
                        Err(e) => break StreamEnd::Error(e.kind()),
                    }
                };
                report.send((received, end)).ok();
            });
        }
    });
    reports
}

/// Start a reporting backend, the server proxy, a middleman on the encrypted
/// leg and the client proxy. Returns the address for the plaintext client and
/// the backend's reports.
async fn start_proxies_with_middleman(
    to_enclave: Plan,
    to_host: Plan,
) -> (
    std::net::SocketAddr,
    tokio::sync::mpsc::UnboundedReceiver<(Vec<u8>, StreamEnd)>,
) {
    let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend_listener.local_addr().unwrap();
    let reports = spawn_reporting_backend(backend_listener);

    let server_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_listener.local_addr().unwrap();
    drop(server_listener);
    let provider: Arc<dyn confidential_ml_transport::AttestationProvider> =
        Arc::new(MockProvider::new());
    let verifier: Arc<dyn confidential_ml_transport::AttestationVerifier> =
        Arc::new(MockVerifier::new());
    tokio::spawn(run_server_proxy(
        ServerProxyConfig {
            listen_addr: server_addr,
            backend_addr,
            session_config: SessionConfig::development(),
            max_connections: 0,
        },
        provider,
        verifier,
    ));
    tokio::time::sleep(Duration::from_millis(50)).await;

    // The untrusted leg: everything between the two proxies passes through here.
    let middleman_addr = tcp_middleman(server_addr, to_enclave, to_host).await;

    let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client_proxy_addr = client_listener.local_addr().unwrap();
    drop(client_listener);
    let provider: Arc<dyn confidential_ml_transport::AttestationProvider> =
        Arc::new(MockProvider::new());
    let verifier: Arc<dyn confidential_ml_transport::AttestationVerifier> =
        Arc::new(MockVerifier::new());
    tokio::spawn(run_client_proxy(
        ClientProxyConfig {
            listen_addr: client_proxy_addr,
            enclave_addr: middleman_addr,
            session_config: SessionConfig::development(),
            max_connections: 0,
        },
        provider,
        verifier,
    ));
    tokio::time::sleep(Duration::from_millis(50)).await;

    (client_proxy_addr, reports)
}

/// Send `data` and wait until the echo of exactly these bytes has come back,
/// so the next write travels in a frame of its own.
async fn send_and_await_echo(client: &mut tokio::net::TcpStream, data: &[u8]) {
    client.write_all(data).await.unwrap();
    client.flush().await.unwrap();
    let mut echoed = vec![0u8; data.len()];
    tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut echoed))
        .await
        .expect("timed out waiting for the echo")
        .unwrap();
    assert_eq!(echoed, data);
}

async fn backend_report(
    reports: &mut tokio::sync::mpsc::UnboundedReceiver<(Vec<u8>, StreamEnd)>,
) -> (Vec<u8>, StreamEnd) {
    tokio::time::timeout(Duration::from_secs(5), reports.recv())
        .await
        .expect("the backend connection did not end in time")
        .expect("backend report")
}

/// An orderly close by the application reaches the backend as an orderly end.
#[tokio::test]
async fn proxy_orderly_close_reaches_backend_as_end_of_stream() {
    let (addr, mut reports) = start_proxies_with_middleman(vec![], vec![]).await;

    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    client.set_nodelay(true).unwrap();
    send_and_await_echo(&mut client, b"complete request").await;
    drop(client);

    let (received, end) = backend_report(&mut reports).await;
    assert_eq!(received, b"complete request");
    assert_eq!(end, StreamEnd::Eof);
}

/// An orderly close by the backend reaches the application as an orderly end.
#[tokio::test]
async fn proxy_orderly_backend_close_reaches_client_as_end_of_stream() {
    // A backend that answers once and closes.
    let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = backend_listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 64];
                if stream.read(&mut buf).await.is_ok() {
                    stream.write_all(b"complete answer").await.ok();
                }
                // Dropped here: orderly close.
            });
        }
    });

    let server_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_listener.local_addr().unwrap();
    drop(server_listener);
    let provider: Arc<dyn confidential_ml_transport::AttestationProvider> =
        Arc::new(MockProvider::new());
    let verifier: Arc<dyn confidential_ml_transport::AttestationVerifier> =
        Arc::new(MockVerifier::new());
    tokio::spawn(run_server_proxy(
        ServerProxyConfig {
            listen_addr: server_addr,
            backend_addr,
            session_config: SessionConfig::development(),
            max_connections: 0,
        },
        provider,
        verifier,
    ));
    tokio::time::sleep(Duration::from_millis(50)).await;

    let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client_proxy_addr = client_listener.local_addr().unwrap();
    drop(client_listener);
    let provider: Arc<dyn confidential_ml_transport::AttestationProvider> =
        Arc::new(MockProvider::new());
    let verifier: Arc<dyn confidential_ml_transport::AttestationVerifier> =
        Arc::new(MockVerifier::new());
    tokio::spawn(run_client_proxy(
        ClientProxyConfig {
            listen_addr: client_proxy_addr,
            enclave_addr: server_addr,
            session_config: SessionConfig::development(),
            max_connections: 0,
        },
        provider,
        verifier,
    ));
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut client = tokio::net::TcpStream::connect(client_proxy_addr)
        .await
        .unwrap();
    client.write_all(b"request").await.unwrap();

    let (received, end) = read_to_end_reporting(&mut client).await;
    assert_eq!(received, b"complete answer");
    assert_eq!(end, StreamEnd::Eof);
}

/// The encrypted connection is cut on the way to the enclave. The backend must
/// see a failed connection, not the end of a complete request, and so must the
/// application on the other side.
#[tokio::test]
async fn proxy_cut_connection_is_not_an_orderly_end() {
    // The second frame towards the enclave never arrives: the line is cut there.
    let (addr, mut reports) = start_proxies_with_middleman(vec![(1, Tamper::Cut)], vec![]).await;

    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    client.set_nodelay(true).unwrap();
    send_and_await_echo(&mut client, b"first half, ").await;
    client.write_all(b"second half").await.unwrap();
    client.flush().await.unwrap();

    let (received, end) = backend_report(&mut reports).await;
    assert_eq!(received, b"first half, ");
    assert_eq!(end, StreamEnd::Error(std::io::ErrorKind::ConnectionReset));

    let (_, end) = read_to_end_reporting(&mut client).await;
    assert_eq!(end, StreamEnd::Error(std::io::ErrorKind::ConnectionReset));
}

/// One frame is removed on the way to the enclave and later traffic is let
/// through. The backend must not receive a stream with a hole in it.
#[tokio::test]
async fn proxy_removed_frame_is_not_delivered_as_a_complete_stream() {
    let (addr, mut reports) = start_proxies_with_middleman(vec![(1, Tamper::Drop)], vec![]).await;

    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    client.set_nodelay(true).unwrap();
    send_and_await_echo(&mut client, b"one,").await;
    // This write is removed by the middleman.
    client.write_all(b"two,").await.unwrap();
    client.flush().await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    // Later traffic, and the closing frame, are let through. The client may
    // already have been reset by now, so these writes are allowed to fail.
    client.write_all(b"three").await.ok();
    client.flush().await.ok();
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(client);

    let (received, end) = backend_report(&mut reports).await;
    assert_eq!(received, b"one,");
    assert_eq!(end, StreamEnd::Error(std::io::ErrorKind::ConnectionReset));
}

/// The encrypted connection is cut on the way back to the host. The
/// application must see a failed connection, not the end of a complete answer.
#[tokio::test]
async fn proxy_cut_answer_is_not_an_orderly_end() {
    // The second frame towards the host never arrives: the line is cut there.
    let (addr, _reports) = start_proxies_with_middleman(vec![], vec![(1, Tamper::Cut)]).await;

    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    client.set_nodelay(true).unwrap();
    send_and_await_echo(&mut client, b"first answer, ").await;
    client.write_all(b"second answer").await.unwrap();
    client.flush().await.unwrap();

    let (received, end) = read_to_end_reporting(&mut client).await;
    assert_eq!(received, b"");
    assert_eq!(end, StreamEnd::Error(std::io::ErrorKind::ConnectionReset));
}
