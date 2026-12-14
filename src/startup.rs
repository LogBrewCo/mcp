//! Bounded startup files and explicit listener configuration.

use core::net::SocketAddr;
use std::{
    fs::{self, File},
    io::Read as _,
    os::unix::fs::MetadataExt as _,
    path::Path,
};

use rustls::pki_types::pem::PemObject as _;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::{
    Failure,
    admission::Admission,
    catalog::Catalog,
    error::Kind,
    json as strict_json, protocol,
    telemetry::Exporter,
    upstream::{MachineCredential, Upstream, UpstreamOptions},
    webhooks::Webhooks,
};

/// Versioned operator configuration contains secret-file references only.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Configuration format version.
    pub version: String,
    /// Numeric listener IP and port.
    pub listen: String,
    /// Protected resource URLs, the canonical one first. Each is served at its
    /// own host, and all share one path.
    pub resources: Vec<String>,
    /// Expected authorization issuer.
    pub issuer: String,
    /// Fixed introspection service URL.
    pub introspection_endpoint: String,
    /// Fixed execution service URL.
    pub execution_endpoint: String,
    /// Service login client identifier for introspection and execution.
    pub service_client_id: String,
    /// Service login secret file reference.
    pub service_secret_file: String,
    /// Trusted operation catalog path.
    pub catalog_file: String,
    /// Expected artifact SHA-256.
    pub catalog_sha256: String,
    /// TLS certificate chain path.
    pub certificate_file: String,
    /// TLS private key path.
    pub private_key_file: String,
    /// Per-client limits for requests without verified authority.
    pub admission: Admission,
    /// Optional `LogBrew` ingest URL for request telemetry; needs `telemetry_key_file`.
    #[serde(default)]
    pub telemetry_endpoint: Option<String>,
    /// Ingest key file reference for `telemetry_endpoint`.
    #[serde(default)]
    pub telemetry_key_file: Option<String>,
    /// Optional PEM certificate file trusted by upstream and telemetry clients.
    #[serde(default)]
    pub upstream_ca_file: Option<String>,
}

impl core::fmt::Debug for Config {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("startup configuration [redacted]")
    }
}

impl Config {
    /// Decode exact fields without reading referenced files or making requests.
    ///
    /// # Errors
    /// Rejects unknown, duplicate, missing, empty, or non-string fields other
    /// than the `admission` object and the `resources` array of nonempty
    /// strings, admission limits outside their ranges, a telemetry endpoint
    /// without its key file or the reverse, and any version other than 6.
    pub fn decode(bytes: &[u8]) -> Result<Self, Failure> {
        let document =
            strict_json::object(bytes, 16 << 10).map_err(Failure::redact(Kind::Configuration))?;
        if document
            .as_object()
            .is_none_or(|fields| fields.iter().any(invalid_field))
        {
            return Err(Kind::Configuration.into());
        }
        let config: Self =
            serde_json::from_value(document).map_err(Failure::redact(Kind::Configuration))?;
        if config.version != "6"
            || config.telemetry_endpoint.is_some() != config.telemetry_key_file.is_some()
        {
            return Err(Kind::Configuration.into());
        }
        let _validated: Admission = config.admission.validate()?;
        Ok(config)
    }

    /// Validate a numeric IP address, port, and trusted artifact digest.
    ///
    /// # Errors
    /// Rejects hostnames, scoped IPv6 addresses, zero ports, and malformed digests.
    pub fn address_digest(&self) -> Result<(SocketAddr, [u8; 32]), Failure> {
        let address: SocketAddr = self
            .listen
            .parse()
            .map_err(Failure::redact(Kind::Configuration))?;
        if address.port() == 0 || self.listen.contains('%') || self.catalog_sha256.len() != 64 {
            return Err(Kind::Configuration.into());
        }
        let mut digest = [0; 32];
        for (target, pair) in digest
            .iter_mut()
            .zip(self.catalog_sha256.as_bytes().as_chunks::<2>().0)
        {
            let text = core::str::from_utf8(pair).map_err(Failure::redact(Kind::Configuration))?;
            *target = u8::from_str_radix(text, 16).map_err(Failure::redact(Kind::Configuration))?;
        }
        Ok((address, digest))
    }
}

/// `resources` is a nonempty array of nonempty strings; every other field
/// except the `admission` object is a nonempty string.
fn invalid_field((name, value): (&String, &serde_json::Value)) -> bool {
    let invalid_text = |text: &serde_json::Value| text.as_str().is_none_or(str::is_empty);
    match name.as_str() {
        "admission" => false,
        "resources" => value
            .as_array()
            .is_none_or(|entries| entries.is_empty() || entries.iter().any(invalid_text)),
        _ => invalid_text(value),
    }
}

/// Read an absolute regular file without following its final symlink or waiting on a FIFO.
/// Parent directories must remain under the service operator's control.
///
/// # Errors
/// Rejects file identity, permission, type, size, open, or read failures.
pub fn read_file(path: &Path, limit: u64, allowed: u32) -> Result<Zeroizing<Vec<u8>>, Failure> {
    if !path.is_absolute() || limit == 0 || limit == u64::MAX {
        return Err(Kind::Configuration.into());
    }
    let original = fs::symlink_metadata(path).map_err(Failure::redact(Kind::Configuration))?;
    check_file(&original, limit, allowed)?;
    let fd = rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(Failure::redact(Kind::Configuration))?;
    let file = File::from(fd);
    let opened = file
        .metadata()
        .map_err(Failure::redact(Kind::Configuration))?;
    check_file(&opened, limit, allowed)?;
    if original.dev() != opened.dev() || original.ino() != opened.ino() {
        return Err(Kind::Configuration.into());
    }
    let mut bytes = Zeroizing::new(Vec::new());
    let _: usize = file
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(Failure::redact(Kind::Configuration))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > limit {
        return Err(Kind::Configuration.into());
    }
    Ok(bytes)
}

/// Check regular-file identity, size and permitted mode bits.
///
/// # Errors
/// Rejects nonregular files, excessive size and disallowed permissions.
fn check_file(metadata: &fs::Metadata, limit: u64, allowed: u32) -> Result<(), Failure> {
    if !metadata.is_file() || metadata.len() > limit || metadata.mode() & 0o7777 & !allowed != 0 {
        return Err(Kind::Configuration.into());
    }
    Ok(())
}

/// Load authority, catalog, and TLS material before a listener is opened.
pub struct Service {
    /// Validated listener address.
    pub address: SocketAddr,
    /// Authenticated stateless request router.
    pub router: axum::Router,
    /// Validated certificate and matching private key.
    pub tls: axum_server::tls_rustls::RustlsConfig,
    /// Request telemetry delivery, when configured.
    pub telemetry: Option<Exporter>,
}

impl Service {
    /// Assemble the service with no upstream requests.
    ///
    /// # Errors
    /// Reports configuration failures without filenames, contents, or credentials.
    pub fn load(path: &Path) -> Result<Self, Failure> {
        let config_bytes = read_file(path, 16 << 10, 0o600)?;
        let config = Config::decode(&config_bytes)?;
        let (address, digest) = config.address_digest()?;
        let catalog_bytes = read_file(Path::new(&config.catalog_file), 8 << 20, 0o644)?;
        let catalog = Catalog::load(&catalog_bytes, &digest)?;
        let service_credential =
            credential(&config.service_client_id, &config.service_secret_file)?;
        let upstream_ca = config
            .upstream_ca_file
            .as_deref()
            .map(upstream_certificate)
            .transpose()?;
        let upstream = Upstream::with_certificate(
            UpstreamOptions {
                introspection_endpoint: config.introspection_endpoint,
                execution_endpoint: config.execution_endpoint,
                issuer: config.issuer.clone(),
                service_credential,
            },
            upstream_ca.clone(),
        )?;
        let telemetry = match (
            config.telemetry_endpoint.as_ref(),
            config.telemetry_key_file.as_ref(),
        ) {
            (Some(endpoint), Some(key_file)) => Some(upstream.telemetry().export(
                endpoint,
                &read_file(Path::new(key_file), 8 << 10, 0o600)?,
                upstream_ca,
            )?),
            _ => None,
        };
        let router = protocol::router(
            catalog,
            upstream,
            Webhooks::new()?,
            config.resources,
            config.issuer,
            config.admission,
        )?;
        let certificate = read_file(Path::new(&config.certificate_file), 256 << 10, 0o644)?;
        let key = read_file(Path::new(&config.private_key_file), 64 << 10, 0o600)?;
        let certificates = rustls::pki_types::CertificateDer::pem_slice_iter(&certificate)
            .collect::<Result<Vec<_>, _>>()
            .map_err(Failure::redact(Kind::Configuration))?;
        let private_key = rustls::pki_types::PrivateKeyDer::from_pem_slice(&key)
            .map_err(Failure::redact(Kind::Configuration))?;
        let provider = alloc::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut configuration = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(Failure::redact(Kind::Configuration))?
            .with_no_client_auth()
            .with_single_cert(certificates, private_key)
            .map_err(Failure::redact(Kind::Configuration))?;
        configuration.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let tls = axum_server::tls_rustls::RustlsConfig::from_config(alloc::sync::Arc::new(
            configuration,
        ));
        Ok(Self {
            address,
            router,
            tls,
            telemetry,
        })
    }
}

/// Load bounded private credential bytes without trimming them.
///
/// # Errors
/// Rejects unsafe or unreadable files, invalid UTF-8 and invalid credentials.
fn credential(id: &str, path: &str) -> Result<MachineCredential, Failure> {
    let bytes = read_file(Path::new(path), 8 << 10, 0o600)?;
    let secret = core::str::from_utf8(&bytes).map_err(Failure::redact(Kind::Configuration))?;
    MachineCredential::new(id.to_owned(), Zeroizing::new(secret.to_owned()))
}

/// Load one PEM-encoded upstream CA certificate.
///
/// # Errors
/// Rejects unsafe, unreadable, empty, malformed, or multi-certificate files.
fn upstream_certificate(path: &str) -> Result<rustls::pki_types::CertificateDer<'static>, Failure> {
    let bytes = read_file(Path::new(path), 256 << 10, 0o644)?;
    let mut certificates = rustls::pki_types::CertificateDer::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(Failure::redact(Kind::Configuration))?;
    if certificates.len() != 1 {
        return Err(Kind::Configuration.into());
    }
    certificates.pop().ok_or_else(|| Kind::Configuration.into())
}
