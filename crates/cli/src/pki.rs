//! Minimal PKI tooling: create a certificate authority and issue node and
//! client certificates from it, so a deployment does not depend on hand-run
//! `openssl` incantations.
//!
//! Keys are ECDSA P-256. A `node` certificate carries both serverAuth and
//! clientAuth (a node is a server to clients and a client to its peers); a
//! `client` certificate carries clientAuth only. The node's authorization
//! policy names certificates by Common Name, by URI subject alternative name
//! (`--uri`, for example a SPIFFE ID), or by SHA-256 fingerprint (`pki
//! fingerprint`); see `middleware::authz` in the node.
//!
//! `pki crl` writes the certificate revocation list a node reads from
//! `crl_path` (phase 48): signed by the CA, cumulative, its number one higher
//! each time.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertKind {
    Node,
    Client,
}

fn validate_cn(cn: &str) -> anyhow::Result<()> {
    if cn.is_empty()
        || cn.len() > 64
        || !cn
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ' '))
    {
        bail!("invalid common name {cn:?}: use 1-64 letters, digits, space, '-', '_' or '.'");
    }
    Ok(())
}

fn file_stem(cn: &str) -> String {
    cn.replace(' ', "-")
}

fn validity(params: &mut CertificateParams, days: u32) {
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::days(1);
    params.not_after = now + time::Duration::days(days as i64);
}

pub(crate) fn write_new(path: &Path, contents: &str, private: bool) -> anyhow::Result<()> {
    if path.exists() {
        bail!("{} already exists; refusing to overwrite", path.display());
    }
    std::fs::write(path, contents).with_context(|| format!("writing {}", path.display()))?;
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    let _ = private;
    Ok(())
}

/// Creates `ca.crt` and `ca.key` in `out`.
pub fn create_ca(out: &Path, cn: &str, days: u32) -> anyhow::Result<(PathBuf, PathBuf)> {
    validate_cn(cn)?;
    std::fs::create_dir_all(out)?;
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    validity(&mut params, days);
    let cert = params.self_signed(&key)?;

    let (crt, k) = (out.join("ca.crt"), out.join("ca.key"));
    write_new(&crt, &cert.pem(), false)?;
    write_new(&k, &key.serialize_pem(), true)?;
    Ok((crt, k))
}

/// Issues `<cn>.crt` and `<cn>.key` in `out`, signed by the CA in `ca_dir`.
/// `sans` may mix DNS names and IP addresses (needed for node certificates,
/// which clients connect to by name or address).
#[cfg(test)]
pub fn issue(
    ca_dir: &Path,
    out: &Path,
    cn: &str,
    kind: CertKind,
    sans: &[String],
    days: u32,
) -> anyhow::Result<(PathBuf, PathBuf)> {
    issue_with_uris(ca_dir, out, cn, kind, sans, &[], days)
}

/// [`issue`], also writing `uris` as URI subject alternative names: an
/// identity the node's policy can name with a `uri:` entry.
pub fn issue_with_uris(
    ca_dir: &Path,
    out: &Path,
    cn: &str,
    kind: CertKind,
    sans: &[String],
    uris: &[String],
    days: u32,
) -> anyhow::Result<(PathBuf, PathBuf)> {
    validate_cn(cn)?;
    if kind == CertKind::Node && sans.is_empty() {
        bail!(
            "a node certificate needs at least one --san (DNS name or IP address) so clients can verify it"
        );
    }
    let ca_pem = std::fs::read_to_string(ca_dir.join("ca.crt"))
        .with_context(|| format!("reading {}/ca.crt", ca_dir.display()))?;
    let ca_key_pem = std::fs::read_to_string(ca_dir.join("ca.key"))
        .with_context(|| format!("reading {}/ca.key", ca_dir.display()))?;
    let ca_key = KeyPair::from_pem(&ca_key_pem).context("ca.key is not a valid private key")?;
    let ca_params = CertificateParams::from_ca_cert_pem(&ca_pem)
        .context("ca.crt is not a valid CA certificate")?;
    let ca_cert = ca_params.self_signed(&ca_key)?;

    let mut params = CertificateParams::new(Vec::<String>::new())?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    params.distinguished_name = dn;
    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = match kind {
        CertKind::Node => vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ],
        CertKind::Client => vec![ExtendedKeyUsagePurpose::ClientAuth],
    };
    for san in sans {
        match san.parse::<IpAddr>() {
            Ok(ip) => params.subject_alt_names.push(SanType::IpAddress(ip)),
            Err(_) => params.subject_alt_names.push(SanType::DnsName(
                san.clone()
                    .try_into()
                    .with_context(|| format!("invalid DNS name {san:?}"))?,
            )),
        }
    }
    for uri in uris {
        if !uri.contains(':') || uri.len() > 512 || uri.contains(char::is_whitespace) {
            bail!("invalid URI {uri:?}: expected something like spiffe://sentinel/app");
        }
        params.subject_alt_names.push(SanType::URI(
            uri.clone()
                .try_into()
                .with_context(|| format!("invalid URI {uri:?}"))?,
        ));
    }
    validity(&mut params, days);

    let key = KeyPair::generate()?;
    let cert = params.signed_by(&key, &ca_cert, &ca_key)?;

    std::fs::create_dir_all(out)?;
    let stem = file_stem(cn);
    let (crt, k) = (
        out.join(format!("{stem}.crt")),
        out.join(format!("{stem}.key")),
    );
    write_new(&crt, &cert.pem(), false)?;
    write_new(&k, &key.serialize_pem(), true)?;
    Ok((crt, k))
}

/// Normalizes a serial number given in hex (`0x` prefix and `:` separators
/// allowed) to its big-endian bytes without leading zeros.
fn serial_bytes(raw: &str) -> anyhow::Result<Vec<u8>> {
    let s = raw
        .trim()
        .trim_start_matches("0x")
        .trim_start_matches("0X")
        .replace(':', "");
    let n = x509_parser::num_bigint::BigUint::parse_bytes(s.as_bytes(), 16)
        .filter(|_| !s.is_empty())
        .with_context(|| format!("{raw:?} is not a serial number in hex"))?;
    Ok(n.to_bytes_be())
}

/// The CA in `ca_dir` as rcgen needs it to sign: its certificate and key.
fn load_ca(ca_dir: &Path) -> anyhow::Result<(rcgen::Certificate, KeyPair, Vec<u8>)> {
    let ca_pem = std::fs::read_to_string(ca_dir.join("ca.crt"))
        .with_context(|| format!("reading {}/ca.crt", ca_dir.display()))?;
    let ca_key_pem = std::fs::read_to_string(ca_dir.join("ca.key"))
        .with_context(|| format!("reading {}/ca.key", ca_dir.display()))?;
    let ca_key = KeyPair::from_pem(&ca_key_pem).context("ca.key is not a valid private key")?;
    let ca_params = CertificateParams::from_ca_cert_pem(&ca_pem)
        .context("ca.crt is not a valid CA certificate")?;
    let (_, original) = x509_parser::pem::parse_x509_pem(ca_pem.as_bytes())
        .map_err(|e| anyhow::anyhow!("ca.crt is not PEM: {e}"))?;
    Ok((ca_params.self_signed(&ca_key)?, ca_key, original.contents))
}

/// What [`crl`] wrote.
#[derive(Debug)]
pub struct CrlSummary {
    pub number: u64,
    pub revoked: usize,
    pub added: usize,
}

/// Writes the certificate revocation list `out`, signed by the CA in `ca_dir`.
/// If `out` already holds a CRL from this CA, every certificate it revokes
/// stays revoked (with its original date) and the new CRL's number is one
/// higher; nodes refuse a CRL whose number does not go up. `serials` (hex)
/// and the serials of the certificates in `certs` are added. The CRL is valid
/// for `days`; a node reports one past that date (and still enforces it).
/// The file is replaced in one rename, so a node never reads half of it.
pub fn crl(
    ca_dir: &Path,
    out: &Path,
    serials: &[String],
    certs: &[PathBuf],
    days: u32,
) -> anyhow::Result<CrlSummary> {
    use rcgen::{
        CertificateRevocationListParams, KeyIdMethod, RevocationReason, RevokedCertParams,
        SerialNumber,
    };
    use x509_parser::prelude::*;

    if days == 0 {
        bail!("--days must be at least 1");
    }
    let (ca_cert, ca_key, ca_der) = load_ca(ca_dir)?;
    let (_, ca_parsed) = parse_x509_certificate(&ca_der).context("ca.crt does not parse")?;
    let now = ::time::OffsetDateTime::now_utc();

    // What the existing CRL revokes, and its number.
    let mut revoked: Vec<(Vec<u8>, ::time::OffsetDateTime)> = Vec::new();
    let mut number = 0u64;
    if out.exists() {
        let bytes = std::fs::read(out).with_context(|| format!("reading {}", out.display()))?;
        let (_, pem) = x509_parser::pem::parse_x509_pem(&bytes)
            .map_err(|e| anyhow::anyhow!("{} is not a PEM CRL: {e}", out.display()))?;
        let (_, old) = parse_x509_crl(&pem.contents)
            .map_err(|e| anyhow::anyhow!("{} is not a CRL: {e}", out.display()))?;
        if old.issuer().as_raw() != ca_parsed.subject().as_raw()
            || old.verify_signature(ca_parsed.public_key()).is_err()
        {
            bail!(
                "{} is not a CRL signed by this CA; refusing to build on it (move it aside to start a new one)",
                out.display()
            );
        }
        number = match old.crl_number() {
            Some(n) => u64::try_from(n.clone()).context("the existing CRL number is too large")?,
            None => 0,
        };
        for r in old.iter_revoked_certificates() {
            let when = ::time::OffsetDateTime::from_unix_timestamp(r.revocation_date.timestamp())
                .unwrap_or(now);
            revoked.push((r.user_certificate.to_bytes_be(), when));
        }
    }
    let before = revoked.len();
    let mut add = |bytes: Vec<u8>| {
        if !revoked.iter().any(|(s, _)| *s == bytes) {
            revoked.push((bytes, now));
        }
    };
    for s in serials {
        add(serial_bytes(s)?);
    }
    for path in certs {
        let text = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let (_, pem) = x509_parser::pem::parse_x509_pem(&text)
            .map_err(|e| anyhow::anyhow!("{} is not a PEM certificate: {e}", path.display()))?;
        let (_, cert) = parse_x509_certificate(&pem.contents)
            .map_err(|e| anyhow::anyhow!("{} is not a certificate: {e}", path.display()))?;
        if cert.issuer().as_raw() != ca_parsed.subject().as_raw() {
            bail!("{} was not issued by this CA", path.display());
        }
        add(cert.tbs_certificate.serial.to_bytes_be());
    }
    let added = revoked.len() - before;
    number += 1;

    let params = CertificateRevocationListParams {
        this_update: now,
        next_update: now + ::time::Duration::days(i64::from(days)),
        crl_number: SerialNumber::from(number),
        issuing_distribution_point: None,
        revoked_certs: revoked
            .iter()
            .map(|(serial, when)| RevokedCertParams {
                serial_number: SerialNumber::from_slice(serial),
                revocation_time: *when,
                reason_code: Some(RevocationReason::Unspecified),
                invalidity_date: None,
            })
            .collect(),
        key_identifier_method: KeyIdMethod::Sha256,
    };
    let list = params.signed_by(&ca_cert, &ca_key)?;

    if let Some(dir) = out.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = out.with_extension("crl-new");
    std::fs::write(&tmp, list.pem()?).with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, out).with_context(|| format!("replacing {}", out.display()))?;
    Ok(CrlSummary {
        number,
        revoked: revoked.len(),
        added,
    })
}

/// The `sha256:<hex>` policy entry for the certificate in a PEM file: SHA-256
/// of its DER encoding, as the node computes it.
pub fn fingerprint(path: &Path) -> anyhow::Result<String> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    use sha2::{Digest, Sha256};
    let der = CertificateDer::from_pem_file(path)
        .map_err(|e| anyhow::anyhow!("{} is not a PEM certificate: {e}", path.display()))?;
    let hex: String = Sha256::digest(der.as_ref())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok(format!("sha256:{hex}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_parser::prelude::*;

    fn parse(pem_text: &str) -> Vec<u8> {
        let (_, pem) = x509_parser::pem::parse_x509_pem(pem_text.as_bytes()).unwrap();
        pem.contents
    }

    fn setup() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let ca = dir.path().join("ca");
        create_ca(&ca, "Sentinel Test CA", 30).unwrap();
        (dir, ca)
    }

    #[test]
    fn the_ca_is_a_ca_and_self_signed() {
        let (_d, ca) = setup();
        let der = parse(&std::fs::read_to_string(ca.join("ca.crt")).unwrap());
        let (_, cert) = X509Certificate::from_der(&der).unwrap();
        assert!(cert.is_ca());
        assert_eq!(
            cert.subject()
                .iter_common_name()
                .next()
                .unwrap()
                .as_str()
                .unwrap(),
            "Sentinel Test CA"
        );
        assert!(cert.verify_signature(None).is_ok(), "self-signed");
    }

    #[test]
    fn a_node_certificate_chains_to_the_ca_with_the_right_identity_and_usages() {
        let (d, ca) = setup();
        let out = d.path().join("pki");
        let (crt, _) = issue(
            &ca,
            &out,
            "node1",
            CertKind::Node,
            &["localhost".into(), "127.0.0.1".into()],
            30,
        )
        .unwrap();

        let ca_der = parse(&std::fs::read_to_string(ca.join("ca.crt")).unwrap());
        let (_, ca_cert) = X509Certificate::from_der(&ca_der).unwrap();
        let der = parse(&std::fs::read_to_string(crt).unwrap());
        let (_, cert) = X509Certificate::from_der(&der).unwrap();

        assert_eq!(
            cert.subject()
                .iter_common_name()
                .next()
                .unwrap()
                .as_str()
                .unwrap(),
            "node1"
        );
        assert_eq!(
            cert.issuer()
                .iter_common_name()
                .next()
                .unwrap()
                .as_str()
                .unwrap(),
            "Sentinel Test CA"
        );
        assert!(
            !cert.is_ca(),
            "a leaf must not be able to issue certificates"
        );
        assert!(
            cert.verify_signature(Some(ca_cert.public_key())).is_ok(),
            "signed by the CA"
        );

        let eku = cert.extended_key_usage().unwrap().unwrap().value;
        assert!(eku.server_auth && eku.client_auth);
        let names = &cert
            .subject_alternative_name()
            .unwrap()
            .unwrap()
            .value
            .general_names;
        assert!(
            names
                .iter()
                .any(|n| matches!(n, GeneralName::DNSName("localhost"))),
            "{names:?}"
        );
        assert!(
            names
                .iter()
                .any(|n| matches!(n, GeneralName::IPAddress(ip) if *ip == [127u8, 0, 0, 1])),
            "{names:?}"
        );
    }

    #[test]
    fn uri_sans_are_written_and_bad_ones_refused() {
        let (d, ca) = setup();
        let (crt, _) = issue_with_uris(
            &ca,
            &d.path().join("pki"),
            "app",
            CertKind::Client,
            &[],
            &["spiffe://sentinel/app".into()],
            30,
        )
        .unwrap();
        let der = parse(&std::fs::read_to_string(&crt).unwrap());
        let (_, cert) = X509Certificate::from_der(&der).unwrap();
        let names = cert
            .subject_alternative_name()
            .unwrap()
            .unwrap()
            .value
            .general_names
            .clone();
        assert!(
            names
                .iter()
                .any(|n| matches!(n, GeneralName::URI(u) if *u == "spiffe://sentinel/app")),
            "{names:?}"
        );
        for bad in ["no-scheme", "spiffe://has space"] {
            assert!(
                issue_with_uris(
                    &ca,
                    &d.path().join("pki2"),
                    "x",
                    CertKind::Client,
                    &[],
                    &[bad.into()],
                    30
                )
                .is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn the_fingerprint_is_sha256_of_the_der_and_differs_per_certificate() {
        use sha2::{Digest, Sha256};
        let (d, ca) = setup();
        let (a, _) = issue(&ca, &d.path().join("a"), "app", CertKind::Client, &[], 30).unwrap();
        let (b, _) = issue(&ca, &d.path().join("b"), "app", CertKind::Client, &[], 30).unwrap();
        let fa = fingerprint(&a).unwrap();
        let der = parse(&std::fs::read_to_string(&a).unwrap());
        let expected: String = Sha256::digest(&der)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(fa, format!("sha256:{expected}"));
        assert_ne!(
            fa,
            fingerprint(&b).unwrap(),
            "same CN, different certificate"
        );
        assert!(fingerprint(&d.path().join("missing.crt")).is_err());
        std::fs::write(d.path().join("junk.crt"), "not pem").unwrap();
        assert!(fingerprint(&d.path().join("junk.crt")).is_err());
    }

    #[test]
    fn a_client_certificate_is_client_auth_only() {
        let (d, ca) = setup();
        let (crt, _) = issue(
            &ca,
            &d.path().join("pki"),
            "app-writer",
            CertKind::Client,
            &[],
            30,
        )
        .unwrap();
        let der = parse(&std::fs::read_to_string(crt).unwrap());
        let (_, cert) = X509Certificate::from_der(&der).unwrap();
        let eku = cert.extended_key_usage().unwrap().unwrap().value;
        assert!(eku.client_auth && !eku.server_auth);
    }

    #[test]
    fn a_certificate_does_not_verify_against_a_different_ca() {
        let (d, ca) = setup();
        let other = d.path().join("other-ca");
        create_ca(&other, "Someone Else", 30).unwrap();
        let (crt, _) = issue(
            &ca,
            &d.path().join("pki"),
            "node1",
            CertKind::Node,
            &["localhost".into()],
            30,
        )
        .unwrap();

        let other_der = parse(&std::fs::read_to_string(other.join("ca.crt")).unwrap());
        let (_, other_cert) = X509Certificate::from_der(&other_der).unwrap();
        let der = parse(&std::fs::read_to_string(crt).unwrap());
        let (_, cert) = X509Certificate::from_der(&der).unwrap();
        assert!(
            cert.verify_signature(Some(other_cert.public_key()))
                .is_err()
        );
    }

    #[test]
    fn serial_numbers_are_unique_per_certificate() {
        let (d, ca) = setup();
        let serial = |cn: &str| {
            let (crt, _) =
                issue(&ca, &d.path().join("pki"), cn, CertKind::Client, &[], 30).unwrap();
            let der = parse(&std::fs::read_to_string(crt).unwrap());
            X509Certificate::from_der(&der)
                .unwrap()
                .1
                .tbs_certificate
                .serial
                .to_string()
        };
        assert_ne!(serial("a"), serial("b"));
    }

    #[test]
    fn bad_input_and_overwrites_are_refused() {
        let (d, ca) = setup();
        let out = d.path().join("pki");
        assert!(
            issue(&ca, &out, "node1", CertKind::Node, &[], 30).is_err(),
            "a node needs a SAN"
        );
        assert!(issue(&ca, &out, "bad/name", CertKind::Client, &[], 30).is_err());
        assert!(issue(&ca, &out, "", CertKind::Client, &[], 30).is_err());
        assert!(
            issue(
                &d.path().join("no-such-ca"),
                &out,
                "x",
                CertKind::Client,
                &[],
                30
            )
            .is_err()
        );

        issue(&ca, &out, "app", CertKind::Client, &[], 30).unwrap();
        assert!(
            issue(&ca, &out, "app", CertKind::Client, &[], 30).is_err(),
            "must not overwrite an existing key"
        );
        assert!(
            create_ca(&ca, "again", 30).is_err(),
            "must not overwrite an existing CA"
        );
    }

    fn read_crl(path: &Path) -> (u64, Vec<String>, Vec<u8>) {
        let bytes = std::fs::read(path).unwrap();
        let (_, pem) = x509_parser::pem::parse_x509_pem(&bytes).unwrap();
        assert_eq!(pem.label, "X509 CRL");
        let (_, crl) = parse_x509_crl(&pem.contents).unwrap();
        let number = u64::try_from(crl.crl_number().unwrap().clone()).unwrap();
        let mut serials: Vec<String> = crl
            .iter_revoked_certificates()
            .map(|r| r.user_certificate.to_str_radix(16))
            .collect();
        serials.sort();
        (number, serials, pem.contents)
    }

    fn serial_of(cert: &Path) -> String {
        let der = parse(&std::fs::read_to_string(cert).unwrap());
        let (_, c) = X509Certificate::from_der(&der).unwrap();
        c.tbs_certificate.serial.to_str_radix(16)
    }

    #[test]
    fn a_crl_is_signed_by_the_ca_cumulative_and_numbered_upwards() {
        let (d, ca) = setup();
        let (a, _) = issue(&ca, d.path(), "a", CertKind::Client, &[], 30).unwrap();
        let (b, _) = issue(&ca, d.path(), "b", CertKind::Client, &[], 30).unwrap();
        let out = d.path().join("crl.pem");

        // An empty list is a valid start (what a node is first given).
        let s = crl(&ca, &out, &[], &[], 7).unwrap();
        assert_eq!((s.number, s.revoked, s.added), (1, 0, 0));

        let s = crl(&ca, &out, &[], std::slice::from_ref(&a), 7).unwrap();
        assert_eq!((s.number, s.revoked, s.added), (2, 1, 1));
        // By serial, with the separators `openssl x509 -serial` prints.
        let sb = serial_of(&b);
        let spaced: Vec<String> = sb
            .as_bytes()
            .chunks(2)
            .map(|c| String::from_utf8(c.to_vec()).unwrap())
            .collect();
        let s = crl(&ca, &out, &[format!("0x{}", spaced.join(":"))], &[], 7).unwrap();
        assert_eq!((s.number, s.revoked, s.added), (3, 2, 1));
        // Revoking again adds nothing, but the number still goes up.
        let s = crl(&ca, &out, &[], std::slice::from_ref(&a), 7).unwrap();
        assert_eq!((s.number, s.revoked, s.added), (4, 2, 0));

        let (number, serials, der) = read_crl(&out);
        assert_eq!(number, 4);
        let mut want = vec![serial_of(&a), sb];
        want.sort();
        assert_eq!(serials, want);
        let (_, list) = parse_x509_crl(&der).unwrap();
        let ca_der = parse(&std::fs::read_to_string(ca.join("ca.crt")).unwrap());
        let (_, ca_cert) = X509Certificate::from_der(&ca_der).unwrap();
        assert_eq!(list.issuer().as_raw(), ca_cert.subject().as_raw());
        list.verify_signature(ca_cert.public_key())
            .expect("signed by the CA");
        assert!(
            list.next_update().unwrap().timestamp() > list.last_update().timestamp() + 6 * 86_400
        );
        assert!(
            !d.path().join("crl.crl-new").exists(),
            "no temporary file left behind"
        );
    }

    #[test]
    fn a_crl_refuses_another_cas_list_or_certificate_and_bad_input() {
        let (d, ca) = setup();
        let other = d.path().join("other");
        create_ca(&other, "Other CA", 30).unwrap();
        let (foreign, _) = issue(&other, d.path(), "x", CertKind::Client, &[], 30).unwrap();
        let out = d.path().join("crl.pem");
        assert!(
            crl(&ca, &out, &[], &[foreign], 7).is_err(),
            "not issued by this CA"
        );
        assert!(crl(&ca, &out, &["not hex".into()], &[], 7).is_err());
        assert!(crl(&ca, &out, &["".into()], &[], 7).is_err());
        assert!(crl(&ca, &out, &[], &[], 0).is_err());
        assert!(!out.exists(), "nothing written on a refusal");

        crl(&other, &out, &["1".into()], &[], 7).unwrap();
        let err = crl(&ca, &out, &["2".into()], &[], 7).unwrap_err();
        assert!(
            err.to_string().contains("not a CRL signed by this CA"),
            "{err}"
        );
        assert_eq!(read_crl(&out).1, vec!["1".to_string()], "left as it was");
    }
}
