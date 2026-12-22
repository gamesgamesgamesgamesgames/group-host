//! An S3 client: path-style requests signed with AWS Signature Version 4.

use crate::config::S3;
use crate::oauth_dpop::hmac;
use crate::time::iso;
use anyhow::{Result, bail};
use axum::body::Bytes;
use reqwest::Method;
use sha2::{Digest, Sha256};

pub struct Signing<'a> {
    pub key_id: &'a str,
    pub secret: &'a str,
    pub region: &'a str,
    pub service: &'a str,
    pub at: &'a AmzDate,
}

pub struct Request<'a> {
    pub method: &'a Method,
    pub path: &'a EncodedPath,
    pub headers: &'a [(&'a str, &'a str)],
    pub payload_sha256: &'a str,
}

pub struct AmzDate(String);

impl AmzDate {
    pub fn new(millis: i64) -> AmzDate {
        let iso = iso(millis);
        let digits: String = iso[..19].chars().filter(|c| !"-:".contains(*c)).collect();
        AmzDate(format!("{digits}Z"))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn day(&self) -> &str {
        &self.0[..8]
    }
}

pub struct EncodedPath(String);

impl EncodedPath {
    pub fn new<'a>(segments: impl IntoIterator<Item = &'a str>) -> EncodedPath {
        let segments: Vec<String> = segments.into_iter().map(encode).collect();
        EncodedPath(format!("/{}", segments.join("/")))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

pub fn authorization(signing: &Signing, request: &Request) -> String {
    let mut headers = request.headers.to_vec();
    headers.sort();
    let names: Vec<&str> = headers.iter().map(|(name, _)| *name).collect();
    let names = names.join(";");
    let canonical: String = headers
        .iter()
        .map(|(name, value)| format!("{name}:{}\n", value.trim()))
        .collect();
    let canonical = format!(
        "{}\n{}\n\n{canonical}\n{names}\n{}",
        request.method.as_str(),
        request.path.as_str(),
        request.payload_sha256
    );
    let day = signing.at.day();
    let scope = format!("{day}/{}/{}/aws4_request", signing.region, signing.service);
    let signed = format!(
        "AWS4-HMAC-SHA256\n{}\n{scope}\n{}",
        signing.at.as_str(),
        sha256(canonical.as_bytes())
    );
    let key = hmac(format!("AWS4{}", signing.secret).as_bytes(), day.as_bytes());
    let key = hmac(&key, signing.region.as_bytes());
    let key = hmac(&key, signing.service.as_bytes());
    let key = hmac(&key, b"aws4_request");
    let signature = hex(&hmac(&key, signed.as_bytes()));
    format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={names}, Signature={signature}",
        signing.key_id
    )
}

pub fn encode(segment: &str) -> String {
    segment
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                char::from(b).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

pub fn sha256(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Clone)]
pub struct Bucket {
    s3: S3,
    http: reqwest::Client,
}

impl Bucket {
    pub fn new(s3: S3, http: reqwest::Client) -> Bucket {
        Bucket { s3, http }
    }

    pub async fn put(&self, key: &str, bytes: Bytes) -> Result<()> {
        self.send(Method::PUT, key, bytes).await?;
        Ok(())
    }

    pub async fn get(&self, key: &str) -> Result<Vec<u8>> {
        let answer = self.send(Method::GET, key, Bytes::new()).await?;
        Ok(Vec::from(answer.bytes().await?))
    }

    pub async fn delete(&self, key: &str) -> Result<()> {
        self.send(Method::DELETE, key, Bytes::new()).await?;
        Ok(())
    }

    async fn send(&self, method: Method, key: &str, body: Bytes) -> Result<reqwest::Response> {
        let S3 { endpoint, .. } = &self.s3;
        let key = format!("{}{key}", self.s3.prefix);
        let segments = std::iter::once(self.s3.bucket.as_str()).chain(key.split('/'));
        let path = EncodedPath::new(segments);
        let host = endpoint.host_str().unwrap_or_default();
        let host = match endpoint.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_string(),
        };
        let at = AmzDate::new(crate::time::now_millis());
        let payload = sha256(&body);
        let signing = Signing {
            key_id: &self.s3.key_id,
            secret: &self.s3.secret.0,
            region: &self.s3.region,
            service: "s3",
            at: &at,
        };
        let headers = [
            ("host", host.as_str()),
            ("x-amz-content-sha256", &payload),
            ("x-amz-date", at.as_str()),
        ];
        let request = Request {
            method: &method,
            path: &path,
            headers: &headers,
            payload_sha256: &payload,
        };
        let signed = authorization(&signing, &request);
        let url = format!("{}://{host}{}", endpoint.scheme(), path.as_str());
        let sent = self
            .http
            .request(method.clone(), url)
            .header("x-amz-content-sha256", &payload)
            .header("x-amz-date", at.as_str())
            .header(reqwest::header::AUTHORIZATION, signed)
            .body(body)
            .send();
        let answer = sent.await?;
        let status = answer.status();
        if !status.is_success() {
            let said = answer.text().await.unwrap_or_default();
            let code = said
                .split_once("<Code>")
                .and_then(|(_, c)| c.split_once("</Code>"));
            let code = code.map_or(String::new(), |(code, _)| format!(": {code}"));
            bail!("S3 {method} {key} failed with {status}{code}");
        }
        Ok(answer)
    }
}
