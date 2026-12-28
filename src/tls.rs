//! TLS configuration and stream abstraction built on `rustls` + `aws-lc-rs` +
//! `rustls-platform-verifier`.
//!
//! Every `rustls::ClientConfig` names the `aws-lc-rs` crypto provider explicitly so TLS setup never
//! depends on a process-global default provider.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use rustls::ClientConfig;
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls_platform_verifier::BuilderVerifierExt;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

/// A DER-encoded X.509 certificate for pinned TLS trust.
#[derive(Debug, Clone)]
pub struct Certificate(CertificateDer<'static>);

impl Certificate {
    pub fn from_der(der: &[u8]) -> Result<Self, String> {
        if der.is_empty() {
            return Err("empty DER certificate".into());
        }
        Ok(Self(CertificateDer::from(der.to_vec())))
    }

    pub fn into_der(self) -> CertificateDer<'static> {
        self.0
    }
}

/// Builds a `rustls::ClientConfig` trusting the operating system's native root store via
/// `rustls-platform-verifier`, pinned to the `aws-lc-rs` provider.
pub fn platform_client_config() -> Result<Arc<ClientConfig>, String> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS protocol setup failed: {e}"))?
        .with_platform_verifier()
        .map_err(|e| format!("platform TLS verifier setup failed: {e}"))?
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Builds a `rustls::ClientConfig` trusting only the supplied DER root certificates.
///
/// Fails closed: an empty iterator produces an empty root store that trusts nothing.
pub fn pinned_client_config(
    certs: impl IntoIterator<Item = Certificate>,
) -> Result<Arc<ClientConfig>, String> {
    let mut roots = RootCertStore::empty();
    for cert in certs {
        roots
            .add(cert.into_der())
            .map_err(|e| format!("invalid DER certificate: {e}"))?;
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS protocol setup failed: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Performs a TLS client handshake over `tcp` for `host` using `config`.
pub async fn connect_tls(
    tcp: TcpStream,
    host: &str,
    config: Arc<ClientConfig>,
) -> io::Result<TlsStream<TcpStream>> {
    let server_name = ServerName::try_from(host.to_owned()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid TLS host: {host}"),
        )
    })?;
    let connector = TlsConnector::from(config);
    connector.connect(server_name, tcp).await
}

/// Plain TCP or rustls TLS stream implementing `AsyncRead + AsyncWrite + Unpin`.
pub enum MaybeTlsStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for MaybeTlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            MaybeTlsStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            MaybeTlsStream::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for MaybeTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            MaybeTlsStream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            MaybeTlsStream::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            MaybeTlsStream::Plain(s) => Pin::new(s).poll_flush(cx),
            MaybeTlsStream::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            MaybeTlsStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            MaybeTlsStream::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_client_config_rejects_malformed_der() {
        let bad = Certificate::from_der(b"not a valid x509 der cert").unwrap();
        let err = pinned_client_config([bad]).unwrap_err();
        assert!(err.contains("invalid DER certificate"), "{err}");
    }
}
