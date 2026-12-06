//! Node identities: a self-signed certificate + private key per node.
//!
//! There is no certificate authority. A node is identified by the SHA-256
//! fingerprint of its certificate, and peers are "paired" by exchanging these
//! fingerprints out of band (QR code, config file, provisioning step …).

use anyhow::{anyhow, Context, Result};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{fmt, fs, path::Path, str::FromStr};

const CERT_FILE: &str = "cert.der";
const KEY_FILE: &str = "key.der";

/// SHA-256 fingerprint of a node certificate. This *is* the node's identity.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Fingerprint(pub [u8; 32]);

impl Fingerprint {
    pub fn of_cert(der: &[u8]) -> Self {
        Self(Sha256::digest(der).into())
    }

    /// Short form for logs (first 6 bytes).
    pub fn short(&self) -> String {
        hex::encode(&self.0[..6])
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fingerprint({})", self.short())
    }
}

impl FromStr for Fingerprint {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        let cleaned: String = s
            .chars()
            .filter(|c| !matches!(c, ':' | '-' | ' '))
            .collect();
        let bytes = hex::decode(&cleaned).context("fingerprint must be hex")?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow!("fingerprint must be 32 bytes (64 hex characters)"))?;
        Ok(Self(arr))
    }
}

/// A node's certificate and private key.
pub struct Identity {
    pub cert: CertificateDer<'static>,
    key_pkcs8: Vec<u8>,
    pub fingerprint: Fingerprint,
}

impl Identity {
    /// Generate a fresh ECDSA P-256 identity.
    pub fn generate() -> Result<Self> {
        let ck = rcgen::generate_simple_self_signed(vec!["skylink.local".to_string()])
            .context("generating certificate")?;
        Ok(Self::from_parts(
            ck.cert.der().clone(),
            ck.key_pair.serialize_der(),
        ))
    }

    fn from_parts(cert: CertificateDer<'static>, key_pkcs8: Vec<u8>) -> Self {
        let fingerprint = Fingerprint::of_cert(&cert);
        Self {
            cert,
            key_pkcs8,
            fingerprint,
        }
    }

    pub fn key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_pkcs8.clone()))
    }

    pub fn load(dir: &Path) -> Result<Self> {
        let cert = fs::read(dir.join(CERT_FILE))
            .with_context(|| format!("reading {}", dir.join(CERT_FILE).display()))?;
        let key = fs::read(dir.join(KEY_FILE))
            .with_context(|| format!("reading {}", dir.join(KEY_FILE).display()))?;
        Ok(Self::from_parts(CertificateDer::from(cert), key))
    }

    pub fn save(&self, dir: &Path) -> Result<()> {
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        fs::write(dir.join(CERT_FILE), self.cert.as_ref())?;
        write_private(&dir.join(KEY_FILE), &self.key_pkcs8)?;
        Ok(())
    }

    /// Load the identity in `dir`, creating one if it does not exist yet.
    /// Returns `(identity, created)`.
    pub fn load_or_generate(dir: &Path) -> Result<(Self, bool)> {
        if dir.join(CERT_FILE).exists() && dir.join(KEY_FILE).exists() {
            Ok((Self::load(dir)?, false))
        } else {
            let id = Self::generate()?;
            id.save(dir)?;
            Ok((id, true))
        }
    }
}

#[cfg(unix)]
fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("writing {}", path.display()))?;
    f.write_all(data)?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    fs::write(path, data).with_context(|| format!("writing {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_roundtrip_and_separators() {
        let id = Identity::generate().unwrap();
        let s = id.fingerprint.to_string();
        assert_eq!(s.len(), 64);
        assert_eq!(s.parse::<Fingerprint>().unwrap(), id.fingerprint);
        let with_colons: String = s
            .as_bytes()
            .chunks(2)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join(":");
        assert_eq!(with_colons.parse::<Fingerprint>().unwrap(), id.fingerprint);
        assert!("abcd".parse::<Fingerprint>().is_err());
    }

    #[test]
    fn save_and_load() {
        let dir = std::env::temp_dir().join(format!("skylink-id-{}", std::process::id()));
        let id = Identity::generate().unwrap();
        id.save(&dir).unwrap();
        let (loaded, created) = Identity::load_or_generate(&dir).unwrap();
        assert!(!created);
        assert_eq!(loaded.fingerprint, id.fingerprint);
        let _ = fs::remove_dir_all(dir);
    }
}
