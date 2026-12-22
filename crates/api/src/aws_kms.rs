//! A small AWS KMS client: `Encrypt` and `Decrypt`, nothing else (phase 55).
//!
//! Written here rather than taken from the AWS SDK, which would add well over
//! a hundred crates for two calls. Requests are signed with Signature
//! Version 4. Credentials come from `AWS_ACCESS_KEY_ID`,
//! `AWS_SECRET_ACCESS_KEY` and `AWS_SESSION_TOKEN`, or, on EC2, from the
//! instance's role through the metadata service (IMDSv2 only), refreshed
//! before they expire. The region comes from the configuration, then
//! `AWS_REGION` / `AWS_DEFAULT_REGION`, then the metadata service.

use std::collections::BTreeMap;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use hmac::{Hmac, Mac};
use sentinel_audit::Timestamp;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

const IMDS_DEFAULT: &str = "http://169.254.169.254";

#[derive(Clone)]
pub struct Credentials {
    pub access_key_id: String,
    pub secret_access_key: Zeroizing<String>,
    pub session_token: Option<String>,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("access_key_id", &self.access_key_id)
            .finish_non_exhaustive()
    }
}

impl Credentials {
    /// From the standard environment variables, if both keys are set.
    pub fn from_env() -> Option<Self> {
        let id = std::env::var("AWS_ACCESS_KEY_ID").ok()?;
        let secret = std::env::var("AWS_SECRET_ACCESS_KEY").ok()?;
        if id.is_empty() || secret.is_empty() {
            return None;
        }
        Some(Self {
            access_key_id: id,
            secret_access_key: Zeroizing::new(secret),
            session_token: std::env::var("AWS_SESSION_TOKEN")
                .ok()
                .filter(|t| !t.is_empty()),
        })
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes a key of any length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

/// `20150830T123600Z` for a time.
pub fn amz_date(t: &Timestamp) -> String {
    let s = t.to_rfc3339(); // 2015-08-30T12:36:00...+00:00, always UTC
    format!(
        "{}{}{}T{}{}{}Z",
        &s[0..4],
        &s[5..7],
        &s[8..10],
        &s[11..13],
        &s[14..16],
        &s[17..19]
    )
}

/// The `Authorization` header of a Signature Version 4 request. `headers`
/// are the ones to sign (names in any case; `host` and `x-amz-date` must be
/// among them), `query` is already canonical (empty for KMS).
#[allow(clippy::too_many_arguments)]
pub fn authorization(
    method: &str,
    path: &str,
    query: &str,
    headers: &[(&str, &str)],
    body: &[u8],
    creds: &Credentials,
    region: &str,
    service: &str,
    amz_date: &str,
) -> String {
    let mut canonical: Vec<(String, String)> = headers
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    canonical.sort();
    let canonical_headers: String = canonical
        .iter()
        .map(|(k, v)| format!("{k}:{v}\n"))
        .collect();
    let signed_headers = canonical
        .iter()
        .map(|(k, _)| k.as_str())
        .collect::<Vec<_>>()
        .join(";");
    let request = format!(
        "{method}\n{path}\n{query}\n{canonical_headers}\n{signed_headers}\n{}",
        hex(&Sha256::digest(body))
    );
    let date = &amz_date[..8];
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex(&Sha256::digest(request.as_bytes()))
    );
    let key = Zeroizing::new(format!("AWS4{}", creds.secret_access_key.as_str()));
    let k = hmac(key.as_bytes(), date.as_bytes());
    let k = hmac(&k, region.as_bytes());
    let k = hmac(&k, service.as_bytes());
    let k = hmac(&k, b"aws4_request");
    let signature = hex(&hmac(&k, to_sign.as_bytes()));
    format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        creds.access_key_id
    )
}

#[derive(Debug, thiserror::Error)]
pub enum KmsError {
    #[error(
        "no AWS credentials: set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY, or run on EC2 with an instance role ({0})"
    )]
    NoCredentials(String),
    #[error("no AWS region: set aws_region, or AWS_REGION ({0})")]
    NoRegion(String),
    #[error("KMS could not be reached: {0}")]
    Unreachable(String),
    #[error("KMS refused the request: {kind}: {message}")]
    Refused { kind: String, message: String },
    #[error("KMS gave an answer that could not be read: {0}")]
    BadAnswer(String),
    #[error("{0}")]
    Config(String),
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ImdsCredentials {
    access_key_id: String,
    secret_access_key: String,
    token: String,
    expiration: String,
}

/// Where credentials come from: the environment, read once, or the
/// instance's role, cached until shortly before they expire.
enum Source {
    Static(Credentials),
    Instance(Mutex<Option<(Credentials, i128)>>),
}

pub struct Kms {
    http: reqwest::Client,
    imds: reqwest::Client,
    imds_base: String,
    configured_region: Option<String>,
    configured_endpoint: Option<String>,
    source: Source,
    resolved: Mutex<Option<(String, String)>>,
}

impl std::fmt::Debug for Kms {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Kms")
            .field("region", &self.configured_region)
            .field("endpoint", &self.configured_endpoint)
            .finish_non_exhaustive()
    }
}

/// Refuses an endpoint that would carry the root key in the clear over a
/// network: `http://` is accepted only on a loopback address.
pub fn check_endpoint(endpoint: &str) -> Result<(), KmsError> {
    let url = reqwest::Url::parse(endpoint)
        .map_err(|e| KmsError::Config(format!("kms_endpoint {endpoint:?} is not a URL: {e}")))?;
    match url.scheme() {
        "https" => Ok(()),
        "http" => {
            let host = url.host_str().unwrap_or("");
            let loopback = host == "localhost"
                || host
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback());
            if loopback {
                Ok(())
            } else {
                Err(KmsError::Config(format!(
                    "kms_endpoint {endpoint:?} uses http:// on a non-loopback address; the root key would cross the network in the clear"
                )))
            }
        }
        other => Err(KmsError::Config(format!(
            "kms_endpoint {endpoint:?} has an unsupported scheme {other:?}"
        ))),
    }
}

impl Kms {
    pub fn new(region: Option<String>, endpoint: Option<String>) -> Result<Self, KmsError> {
        if let Some(e) = &endpoint {
            check_endpoint(e)?;
        }
        let http = reqwest::Client::builder()
            .use_rustls_tls()
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| KmsError::Config(e.to_string()))?;
        let imds = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(3))
            .build()
            .map_err(|e| KmsError::Config(e.to_string()))?;
        let source = match Credentials::from_env() {
            Some(c) => Source::Static(c),
            None => Source::Instance(Mutex::new(None)),
        };
        Ok(Self {
            http,
            imds,
            imds_base: std::env::var("AWS_EC2_METADATA_SERVICE_ENDPOINT")
                .unwrap_or_else(|_| IMDS_DEFAULT.into())
                .trim_end_matches('/')
                .to_string(),
            configured_region: region.or_else(|| {
                std::env::var("AWS_REGION")
                    .or_else(|_| std::env::var("AWS_DEFAULT_REGION"))
                    .ok()
                    .filter(|r| !r.is_empty())
            }),
            configured_endpoint: endpoint,
            source,
            resolved: Mutex::new(None),
        })
    }

    /// A client with these credentials, region and endpoint, whatever the
    /// environment says.
    #[cfg(test)]
    pub fn for_tests(creds: Credentials, region: &str, endpoint: &str) -> Self {
        let mut k = Self::new(Some(region.into()), Some(endpoint.into())).expect("a test endpoint");
        k.source = Source::Static(creds);
        k
    }

    async fn imds_token(&self) -> Result<String, String> {
        let resp = self
            .imds
            .put(format!("{}/latest/api/token", self.imds_base))
            .header("X-aws-ec2-metadata-token-ttl-seconds", "300")
            .send()
            .await
            .map_err(|e| format!("the instance metadata service did not answer: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!(
                "the instance metadata service refused a token: {}",
                resp.status()
            ));
        }
        resp.text().await.map_err(|e| e.to_string())
    }

    async fn imds_get(&self, token: &str, path: &str) -> Result<String, String> {
        let resp = self
            .imds
            .get(format!("{}{path}", self.imds_base))
            .header("X-aws-ec2-metadata-token", token)
            .send()
            .await
            .map_err(|e| format!("the instance metadata service did not answer: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("{path}: {}", resp.status()));
        }
        resp.text().await.map_err(|e| e.to_string())
    }

    async fn credentials(&self) -> Result<Credentials, KmsError> {
        let cache = match &self.source {
            Source::Static(c) => return Ok(c.clone()),
            Source::Instance(cache) => cache,
        };
        let mut cache = cache.lock().await;
        let now = Timestamp::now().unix_timestamp_nanos();
        let margin = 5 * 60 * 1_000_000_000i128;
        if let Some((c, expires)) = cache.as_ref()
            && *expires - margin > now
        {
            return Ok(c.clone());
        }
        let token = self.imds_token().await.map_err(KmsError::NoCredentials)?;
        let roles = self
            .imds_get(&token, "/latest/meta-data/iam/security-credentials/")
            .await
            .map_err(|e| KmsError::NoCredentials(format!("no instance role: {e}")))?;
        let role = roles
            .lines()
            .next()
            .filter(|r| !r.trim().is_empty())
            .ok_or_else(|| KmsError::NoCredentials("the instance has no role".into()))?
            .trim()
            .to_string();
        let body = self
            .imds_get(
                &token,
                &format!("/latest/meta-data/iam/security-credentials/{role}"),
            )
            .await
            .map_err(KmsError::NoCredentials)?;
        let got: ImdsCredentials = serde_json::from_str(&body)
            .map_err(|e| KmsError::NoCredentials(format!("unreadable role credentials: {e}")))?;
        let expires = got
            .expiration
            .parse::<Timestamp>()
            .map(|t| t.unix_timestamp_nanos())
            .unwrap_or(now + margin * 2);
        let c = Credentials {
            access_key_id: got.access_key_id,
            secret_access_key: Zeroizing::new(got.secret_access_key),
            session_token: Some(got.token),
        };
        *cache = Some((c.clone(), expires));
        Ok(c)
    }

    /// The region and the endpoint URL, found once.
    async fn target(&self) -> Result<(String, String), KmsError> {
        let mut resolved = self.resolved.lock().await;
        if let Some(t) = resolved.as_ref() {
            return Ok(t.clone());
        }
        let region = match &self.configured_region {
            Some(r) => r.clone(),
            None => {
                let token = self.imds_token().await.map_err(KmsError::NoRegion)?;
                self.imds_get(&token, "/latest/meta-data/placement/region")
                    .await
                    .map_err(KmsError::NoRegion)?
                    .trim()
                    .to_string()
            }
        };
        if region.is_empty()
            || !region
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            return Err(KmsError::Config(format!("{region:?} is not an AWS region")));
        }
        let endpoint = self
            .configured_endpoint
            .clone()
            .unwrap_or_else(|| format!("https://kms.{region}.amazonaws.com"));
        *resolved = Some((region, endpoint));
        Ok(resolved.clone().expect("just set"))
    }

    async fn call(
        &self,
        target: &str,
        body: serde_json::Value,
    ) -> Result<serde_json::Value, KmsError> {
        let (region, endpoint) = self.target().await?;
        let creds = self.credentials().await?;
        let url = reqwest::Url::parse(&endpoint).map_err(|e| KmsError::Config(e.to_string()))?;
        let host = match (url.host_str(), url.port()) {
            (Some(h), Some(p)) => format!("{h}:{p}"),
            (Some(h), None) => h.to_string(),
            _ => return Err(KmsError::Config(format!("{endpoint} has no host"))),
        };
        let path = if url.path().is_empty() {
            "/"
        } else {
            url.path()
        };
        let body = serde_json::to_vec(&body).expect("a request always serializes");
        let date = amz_date(&Timestamp::now());
        let target_header = format!("TrentService.{target}");
        let mut headers: Vec<(&str, &str)> = vec![
            ("content-type", "application/x-amz-json-1.1"),
            ("host", &host),
            ("x-amz-date", &date),
            ("x-amz-target", &target_header),
        ];
        if let Some(t) = &creds.session_token {
            headers.push(("x-amz-security-token", t));
        }
        let auth = authorization(
            "POST", path, "", &headers, &body, &creds, &region, "kms", &date,
        );
        let mut req = self.http.post(url.clone()).body(body);
        for (k, v) in &headers {
            if *k != "host" {
                req = req.header(*k, *v);
            }
        }
        let resp = req
            .header("authorization", auth)
            .send()
            .await
            .map_err(|e| KmsError::Unreachable(e.to_string()))?;
        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| KmsError::Unreachable(e.to_string()))?;
        let json: serde_json::Value =
            serde_json::from_str(&text).unwrap_or(serde_json::Value::Null);
        if !status.is_success() {
            let kind = json
                .get("__type")
                .and_then(|t| t.as_str())
                .map(|t| t.rsplit('#').next().unwrap_or(t).to_string())
                .unwrap_or_else(|| status.to_string());
            let message = json
                .get("message")
                .or_else(|| json.get("Message"))
                .and_then(|m| m.as_str())
                .unwrap_or("")
                .to_string();
            return Err(KmsError::Refused { kind, message });
        }
        Ok(json)
    }

    /// Encrypts `plaintext` under `key_id`, bound to `context`.
    pub async fn encrypt(
        &self,
        key_id: &str,
        plaintext: &[u8],
        context: &BTreeMap<String, String>,
    ) -> Result<Vec<u8>, KmsError> {
        let encoded = Zeroizing::new(B64.encode(plaintext));
        let answer = self
            .call(
                "Encrypt",
                serde_json::json!({
                    "KeyId": key_id,
                    "Plaintext": encoded.as_str(),
                    "EncryptionContext": context,
                }),
            )
            .await?;
        let blob = answer
            .get("CiphertextBlob")
            .and_then(|b| b.as_str())
            .ok_or_else(|| KmsError::BadAnswer("no CiphertextBlob".into()))?;
        B64.decode(blob)
            .map_err(|e| KmsError::BadAnswer(format!("CiphertextBlob: {e}")))
    }

    /// Decrypts `blob`, which must have been encrypted under `key_id` with
    /// exactly `context`.
    pub async fn decrypt(
        &self,
        key_id: &str,
        blob: &[u8],
        context: &BTreeMap<String, String>,
    ) -> Result<Zeroizing<Vec<u8>>, KmsError> {
        let mut answer = self
            .call(
                "Decrypt",
                serde_json::json!({
                    "KeyId": key_id,
                    "CiphertextBlob": B64.encode(blob),
                    "EncryptionContext": context,
                }),
            )
            .await?;
        let plain = answer
            .get_mut("Plaintext")
            .map(serde_json::Value::take)
            .and_then(|p| match p {
                serde_json::Value::String(s) => Some(Zeroizing::new(s)),
                _ => None,
            })
            .ok_or_else(|| KmsError::BadAnswer("no Plaintext".into()))?;
        B64.decode(plain.as_bytes())
            .map(Zeroizing::new)
            .map_err(|e| KmsError::BadAnswer(format!("Plaintext: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example_creds() -> Credentials {
        // The example credentials of AWS's own Signature Version 4 test suite.
        Credentials {
            access_key_id: "AKIDEXAMPLE".into(),
            secret_access_key: Zeroizing::new("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into()),
            session_token: None,
        }
    }

    /// Two requests from AWS's published Signature Version 4 test suite
    /// ("get-vanilla" and "post-vanilla"), with the signatures it gives.
    #[test]
    fn signatures_match_the_published_aws_test_suite() {
        let headers = [
            ("Host", "example.amazonaws.com"),
            ("X-Amz-Date", "20150830T123600Z"),
        ];
        for (method, signature) in [
            (
                "GET",
                "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31",
            ),
            (
                "POST",
                "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b",
            ),
        ] {
            let auth = authorization(
                method,
                "/",
                "",
                &headers,
                b"",
                &example_creds(),
                "us-east-1",
                "service",
                "20150830T123600Z",
            );
            assert_eq!(
                auth,
                format!(
                    "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature={signature}"
                ),
                "{method}"
            );
        }
    }

    #[test]
    fn the_date_is_in_the_form_aws_signs() {
        let t = "2015-08-30T12:36:00Z".parse::<Timestamp>().unwrap();
        assert_eq!(amz_date(&t), "20150830T123600Z");
    }

    #[test]
    fn plain_http_is_refused_off_loopback() {
        assert!(check_endpoint("https://kms.eu-west-1.amazonaws.com").is_ok());
        assert!(check_endpoint("http://127.0.0.1:9099").is_ok());
        assert!(check_endpoint("http://[::1]:9099").is_ok());
        assert!(check_endpoint("http://localhost:9099").is_ok());
        assert!(check_endpoint("http://10.0.0.5:9099").is_err());
        assert!(check_endpoint("http://kms.example.com").is_err());
        assert!(check_endpoint("ftp://127.0.0.1").is_err());
        assert!(check_endpoint("not a url").is_err());
    }
}
