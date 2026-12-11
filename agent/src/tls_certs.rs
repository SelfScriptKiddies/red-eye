use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use log::info;
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};

pub struct TlsCerts {
    pub ca_cert_path: PathBuf,
    pub ca_key_path: PathBuf,
}

/// Ensure CA certificate and key exist in data_dir. Generate if missing.
pub fn ensure_ca_certs(data_dir: &Path) -> Result<TlsCerts> {
    let cert_path = data_dir.join("ca.pem");
    let key_path = data_dir.join("ca-key.pem");

    if cert_path.exists() && key_path.exists() {
        tighten_key(&key_path)?;
        info!("Using existing CA certs from {}", data_dir.display());
        return Ok(TlsCerts {
            ca_cert_path: cert_path,
            ca_key_path: key_path,
        });
    }

    info!("Generating new CA certificate in {}", data_dir.display());
    fs::create_dir_all(data_dir).context("Failed to create data directory")?;

    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Red Eye Agent CA");
    params
        .distinguished_name
        .push(rcgen::DnType::OrganizationName, "Red Eye");

    let key = KeyPair::generate().context("Failed to generate CA key")?;
    let cert = params
        .self_signed(&key)
        .context("Failed to self-sign CA cert")?;

    fs::write(&cert_path, cert.pem()).context("Failed to write CA cert")?;
    write_private_key(&key_path, key.serialize_pem().as_bytes())?;

    info!("CA certificate generated");

    Ok(TlsCerts {
        ca_cert_path: cert_path,
        ca_key_path: key_path,
    })
}

#[cfg(unix)]
fn write_private_key(path: &Path, contents: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .context("Failed to write CA key")?;
    file.write_all(contents).context("Failed to write CA key")?;
    // The creation mode is filtered by the umask; the key must stay 0600
    // whatever the process umask is.
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .context("Failed to restrict CA key permissions")?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private_key(path: &Path, contents: &[u8]) -> Result<()> {
    fs::write(path, contents).context("Failed to write CA key")
}

#[cfg(unix)]
fn tighten_key(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let mode = fs::metadata(path)
        .context("Failed to stat CA key")?
        .permissions()
        .mode()
        & 0o777;
    if mode & 0o077 != 0 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .context("Failed to restrict CA key permissions")?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn tighten_key(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    extern "C" {
        fn umask(mask: u32) -> u32;
    }

    struct UmaskGuard(u32);

    impl UmaskGuard {
        fn new(mask: u32) -> Self {
            Self(unsafe { umask(mask) })
        }
    }

    impl Drop for UmaskGuard {
        fn drop(&mut self) {
            unsafe {
                umask(self.0);
            }
        }
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn the_ca_key_is_owner_only_despite_a_permissive_umask() {
        let dir =
            std::env::temp_dir().join(format!("red-eye-agent-ca-mode-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let guard = UmaskGuard::new(0o022);

        let certs = ensure_ca_certs(&dir).unwrap();
        assert_eq!(mode(&certs.ca_key_path), 0o600);

        fs::set_permissions(&certs.ca_key_path, fs::Permissions::from_mode(0o644)).unwrap();
        ensure_ca_certs(&dir).unwrap();
        assert_eq!(
            mode(&certs.ca_key_path),
            0o600,
            "an existing key is tightened"
        );

        drop(guard);
        fs::remove_dir_all(&dir).unwrap();
    }
}
