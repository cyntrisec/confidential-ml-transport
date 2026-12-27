/// Client-side transparent encryption proxy (runs on the host).
pub mod client;
/// Server-side transparent decryption proxy (runs inside the enclave).
pub mod server;

/// Close a plaintext connection so that its peer sees an error, not a normal end.
///
/// Used when the encrypted side of a relayed connection failed or ended without
/// an authenticated shutdown frame. With `SO_LINGER` set to zero the kernel
/// sends a reset when the socket is dropped, so the application behind the
/// proxy cannot take a stream that was cut short for one that finished.
pub(crate) fn abort_plaintext(stream: &tokio::net::TcpStream) {
    if let Err(e) = stream.set_zero_linger() {
        tracing::warn!(
            error = %e,
            "could not arm a connection reset; the plaintext peer will see a normal close"
        );
    }
}
