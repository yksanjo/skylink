//! QUIC endpoint / TLS configuration tuned for a low-latency control link.

use crate::identity::{Fingerprint, Identity};
use crate::pinning::{PinSet, PinnedVerifier};
use anyhow::{Context, Result};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{Connection, TransportConfig};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::CertificateDer;
use std::{sync::Arc, time::Duration};

/// ALPN for the pilot <-> drone control link.
pub const ALPN_LINK: &[u8] = b"skylink/1";
/// ALPN for rendezvous / signalling.
pub const ALPN_RENDEZVOUS: &[u8] = b"skylink-rv/1";

/// Server name sent in the TLS handshake. Ignored by the pinning verifier.
pub const SNI: &str = "skylink.peer";

#[derive(Debug, Clone, Copy)]
pub enum Profile {
    /// Control link: short idle timeout so a dead path is noticed quickly,
    /// small datagram send buffer so stale stick input is dropped instead of
    /// queued (old commands are worse than no commands).
    Link,
    /// Rendezvous signalling: long-lived, infrequent keep-alives to hold the
    /// NAT mapping open without wasting a cellular data plan.
    Signaling,
}

pub fn crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

pub fn transport_config(profile: Profile) -> Arc<TransportConfig> {
    let mut t = TransportConfig::default();
    match profile {
        Profile::Link => {
            t.max_idle_timeout(Some(Duration::from_secs(10).try_into().unwrap()));
            t.keep_alive_interval(Some(Duration::from_millis(500)));
            t.initial_rtt(Duration::from_millis(100));
            t.datagram_receive_buffer_size(Some(64 * 1024));
            t.datagram_send_buffer_size(2 * 1024);
            // BBR copes far better than loss-based controllers with the random
            // (non-congestion) loss typical of radio / LTE links.
            t.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
        }
        Profile::Signaling => {
            t.max_idle_timeout(Some(Duration::from_secs(60).try_into().unwrap()));
            t.keep_alive_interval(Some(Duration::from_secs(10)));
        }
    }
    Arc::new(t)
}

pub fn client_config(
    id: &Identity,
    pins: PinSet,
    alpn: &[u8],
    profile: Profile,
) -> Result<quinn::ClientConfig> {
    let provider = crypto_provider();
    let mut tls = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedVerifier::new(pins, provider)))
        .with_client_auth_cert(vec![id.cert.clone()], id.key())
        .context("client TLS config")?;
    tls.alpn_protocols = vec![alpn.to_vec()];
    let quic = QuicClientConfig::try_from(tls).context("QUIC client config")?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(quic));
    cfg.transport_config(transport_config(profile));
    Ok(cfg)
}

pub fn server_config(
    id: &Identity,
    pins: PinSet,
    alpn: &[u8],
    profile: Profile,
) -> Result<quinn::ServerConfig> {
    let provider = crypto_provider();
    let mut tls = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(Arc::new(PinnedVerifier::new(pins, provider)))
        .with_single_cert(vec![id.cert.clone()], id.key())
        .context("server TLS config")?;
    tls.alpn_protocols = vec![alpn.to_vec()];
    let quic = QuicServerConfig::try_from(tls).context("QUIC server config")?;
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(quic));
    cfg.transport_config(transport_config(profile));
    Ok(cfg)
}

/// Fingerprint of the certificate the peer proved ownership of.
pub fn peer_fingerprint(conn: &Connection) -> Option<Fingerprint> {
    let any = conn.peer_identity()?;
    let certs = any.downcast::<Vec<CertificateDer<'static>>>().ok()?;
    certs.first().map(|c| Fingerprint::of_cert(c.as_ref()))
}
