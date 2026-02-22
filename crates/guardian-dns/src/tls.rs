use guardian_core::config::TlsConfig;
use rustls::ServerConfig;
use std::io::BufReader;
use std::sync::Arc;
use tokio_rustls::TlsAcceptor;

/// Load TLS certificates and build a TlsAcceptor.
pub fn build_tls_acceptor(tls_config: &TlsConfig) -> anyhow::Result<TlsAcceptor> {
    let cert_file = std::fs::File::open(&tls_config.cert_path)
        .map_err(|e| anyhow::anyhow!("failed to open cert file {:?}: {}", tls_config.cert_path, e))?;
    let key_file = std::fs::File::open(&tls_config.key_path)
        .map_err(|e| anyhow::anyhow!("failed to open key file {:?}: {}", tls_config.key_path, e))?;

    let certs: Vec<_> = rustls_pemfile::certs(&mut BufReader::new(cert_file))
        .collect::<Result<_, _>>()?;
    if certs.is_empty() {
        anyhow::bail!("no certificates found in {:?}", tls_config.cert_path);
    }

    let key = rustls_pemfile::private_key(&mut BufReader::new(key_file))?
        .ok_or_else(|| anyhow::anyhow!("no private key found in {:?}", tls_config.key_path))?;

    let server_config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)?;

    Ok(TlsAcceptor::from(Arc::new(server_config)))
}
