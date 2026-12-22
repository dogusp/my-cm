//! Which certificate authorities a server's certificate must chain to, and the TLS settings.
//!
//! Two choices, as `vault` itself offers them (`VAULT_CACERT`):
//!
//! - [`Trust::system`]: the system's CA store, the bundle file the distribution's tools write
//!   (on Fedora `/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem`, which `update-ca-trust`
//!   writes, so a company CA installed on the system is trusted), found in a fixed list of
//!   places ([`SYSTEM_BUNDLES`]). `SSL_CERT_FILE` and `SSL_CERT_DIR` are not read: whoever can
//!   set this process's environment must not be able to choose whom it trusts (the vault-client
//!   helper starts with an empty environment anyway, ARCHITECTURE section 2.2);
//! - [`Trust::from_pem`]: only the authorities in a CA file the user chose, for a server with a
//!   private CA that the system does not trust.
//!
//! There is no way to accept any certificate: every handshake is verified by `rustls`'s WebPKI
//! verifier against one of these, for the host name of the address. TLS 1.3 and 1.2 (rustls's
//! safe defaults: forward-secret key exchange, AEAD ciphers only), with the aws-lc-rs provider,
//! which prefers the post-quantum hybrid key exchange `X25519MLKEM768` where the server offers
//! it. ALPN offers `http/1.1` only.
//!
//! In the vault-client helper, the system store is read before the helper confines itself (its
//! Landlock rules allow no file access afterwards); a chosen CA file is opened by the main process
//! and its bytes are handed over.

use std::fmt;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;

use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;

use crate::error::TlsError;

/// The largest CA file accepted, in bytes.
pub const MAX_CA_FILE: usize = 1 << 20;
/// The most certificates taken from a CA file.
pub const MAX_CA_CERTIFICATES: usize = 1024;
/// The largest system bundle read, in bytes (Fedora's holds about 150 authorities in 220 KiB).
pub const MAX_SYSTEM_BUNDLE: u64 = 8 << 20;
/// The most certificates taken from the system bundle.
pub const MAX_SYSTEM_CERTIFICATES: usize = 4096;
/// Where Linux distributions keep the bundle of every authority the system trusts, in the order
/// tried: Fedora, RHEL, CentOS and their kin; Debian, Ubuntu, Arch, Gentoo, NixOS, Void and
/// Alpine; openSUSE and SLES; the older Fedora and RHEL name; Alpine and others' `cert.pem`.
/// The first that exists is read; the directories of single certificates beside them hold the
/// same authorities.
pub const SYSTEM_BUNDLES: &[&str] = &[
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/cert.pem",
];

/// The authorities a server certificate must chain to.
#[derive(Clone)]
pub struct Trust {
    roots: Arc<RootCertStore>,
}

impl Trust {
    /// The system's CA store: the first of [`SYSTEM_BUNDLES`] that exists, whatever the
    /// environment says. Certificates in it that cannot be used are skipped, as the system's
    /// own TLS libraries do.
    ///
    /// # Errors
    /// [`TlsError::NoSystemRoots`] if no bundle was found, the first one found cannot be read
    /// (never falling back to a later path), it is larger than [`MAX_SYSTEM_BUNDLE`], or it
    /// holds no usable certificate.
    pub fn system() -> Result<Self, TlsError> {
        Self::from_bundles(SYSTEM_BUNDLES.iter().map(Path::new))
    }

    /// The first of `paths` that exists, read as a system bundle. Only a missing file moves on
    /// to the next path: one that exists but cannot be opened (permissions, an I/O error) fails,
    /// so the trust never silently falls back to another bundle than the system's own.
    pub(crate) fn from_bundles<'a>(
        paths: impl IntoIterator<Item = &'a Path>,
    ) -> Result<Self, TlsError> {
        let mut found = None;
        for path in paths {
            match std::fs::File::open(path) {
                Ok(file) => {
                    found = Some(file);
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(TlsError::NoSystemRoots),
            }
        }
        let Some(file) = found else {
            return Err(TlsError::NoSystemRoots);
        };
        let mut pem = Vec::new();
        file.take(MAX_SYSTEM_BUNDLE + 1)
            .read_to_end(&mut pem)
            .map_err(|_| TlsError::NoSystemRoots)?;
        if pem.len() as u64 > MAX_SYSTEM_BUNDLE {
            return Err(TlsError::NoSystemRoots);
        }
        let certificates = CertificateDer::pem_slice_iter(&pem)
            .filter_map(Result::ok)
            .take(MAX_SYSTEM_CERTIFICATES);
        Self::from_certificates(certificates).map_err(|_| TlsError::NoSystemRoots)
    }

    /// Only the authorities in a PEM file (`-----BEGIN CERTIFICATE-----` blocks; other blocks are
    /// skipped). At most [`MAX_CA_FILE`] bytes and [`MAX_CA_CERTIFICATES`] certificates.
    ///
    /// # Errors
    /// [`TlsError::CaFile`] if the file is too large, damaged, or holds no usable certificate.
    pub fn from_pem(pem: &[u8]) -> Result<Self, TlsError> {
        if pem.len() > MAX_CA_FILE {
            return Err(TlsError::CaFile);
        }
        let mut certificates = Vec::new();
        for certificate in CertificateDer::pem_slice_iter(pem) {
            let certificate = certificate.map_err(|_| TlsError::CaFile)?;
            if certificates.len() == MAX_CA_CERTIFICATES {
                return Err(TlsError::CaFile);
            }
            certificates.push(certificate);
        }
        Self::from_certificates(certificates)
    }

    /// Only the given DER certificates.
    ///
    /// # Errors
    /// [`TlsError::CaFile`] if none of them can be used as an authority.
    pub fn from_certificates(
        certificates: impl IntoIterator<Item = CertificateDer<'static>>,
    ) -> Result<Self, TlsError> {
        let mut roots = RootCertStore::empty();
        let (added, _ignored) = roots.add_parsable_certificates(certificates);
        if added == 0 {
            return Err(TlsError::CaFile);
        }
        Ok(Self {
            roots: Arc::new(roots),
        })
    }

    /// How many authorities are trusted.
    #[must_use]
    pub fn len(&self) -> usize {
        self.roots.len()
    }

    /// Whether no authority is trusted (never true for a value built by this type).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.roots.is_empty()
    }

    /// The client settings for one connection.
    pub(crate) fn client_config(&self) -> Result<Arc<ClientConfig>, TlsError> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| TlsError::Handshake)?
            .with_root_certificates(Arc::clone(&self.roots))
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Arc::new(config))
    }
}

impl fmt::Debug for Trust {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Trust({} authorities)", self.roots.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pem_file_needs_a_certificate() {
        assert_eq!(Trust::from_pem(b"").unwrap_err(), TlsError::CaFile);
        assert_eq!(
            Trust::from_pem(
                b"-----BEGIN CERTIFICATE-----\nnot base64!\n-----END CERTIFICATE-----\n"
            )
            .unwrap_err(),
            TlsError::CaFile
        );
        let huge = vec![b'a'; MAX_CA_FILE + 1];
        assert_eq!(Trust::from_pem(&huge).unwrap_err(), TlsError::CaFile);
    }

    fn generated_ca() -> String {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.self_signed(&key).unwrap().pem()
    }

    #[test]
    fn the_first_bundle_found_is_read() {
        let folder = tempfile::tempdir().unwrap();
        let missing = folder.path().join("missing.pem");
        let bundle = folder.path().join("bundle.pem");
        let second = folder.path().join("second.pem");
        let mut text = generated_ca();
        text.push_str("-----BEGIN CERTIFICATE-----\nnot base64!\n-----END CERTIFICATE-----\n");
        text.push_str(&generated_ca());
        std::fs::write(&bundle, &text).unwrap();
        std::fs::write(&second, generated_ca()).unwrap();
        // The damaged block between the two is skipped, as the system's TLS libraries do.
        let trust =
            Trust::from_bundles([missing.as_path(), bundle.as_path(), second.as_path()]).unwrap();
        assert_eq!(trust.len(), 2);
        assert_eq!(
            Trust::from_bundles([missing.as_path()]).unwrap_err(),
            TlsError::NoSystemRoots
        );
        std::fs::write(&bundle, b"no certificates here").unwrap();
        assert_eq!(
            Trust::from_bundles([bundle.as_path()]).unwrap_err(),
            TlsError::NoSystemRoots
        );
        // A bundle that exists but cannot be read stops the search: no fallback to the next.
        std::fs::write(&bundle, generated_ca()).unwrap();
        let mut permissions = std::fs::metadata(&bundle).unwrap().permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o000);
        std::fs::set_permissions(&bundle, permissions).unwrap();
        // Root opens any file whatever its mode (a CI container may run as root), so this part
        // can only be checked as another user; the symbolic-link loop below is checked always.
        if std::fs::File::open(&bundle).is_err() {
            assert_eq!(
                Trust::from_bundles([bundle.as_path(), second.as_path()]).unwrap_err(),
                TlsError::NoSystemRoots
            );
        }
        std::fs::remove_file(&bundle).unwrap();
        let looping = folder.path().join("loop.pem");
        std::os::unix::fs::symlink(&looping, &looping).unwrap();
        assert_eq!(
            Trust::from_bundles([missing.as_path(), looping.as_path(), second.as_path()])
                .unwrap_err(),
            TlsError::NoSystemRoots
        );
        let huge = std::fs::File::create(&bundle).unwrap();
        huge.set_len(MAX_SYSTEM_BUNDLE + 1).unwrap();
        assert_eq!(
            Trust::from_bundles([bundle.as_path()]).unwrap_err(),
            TlsError::NoSystemRoots
        );
    }

    #[test]
    fn this_system_has_a_bundle() {
        // Every supported distribution ships one of them; CI and the owner's machines do.
        assert!(Trust::system().unwrap().len() > 10);
    }

    #[test]
    fn a_generated_ca_is_accepted() {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = params.self_signed(&key).unwrap();
        let trust = Trust::from_pem(ca.pem().as_bytes()).unwrap();
        assert_eq!(trust.len(), 1);
        assert!(trust.client_config().is_ok());
        assert_eq!(format!("{trust:?}"), "Trust(1 authorities)");
    }
}
