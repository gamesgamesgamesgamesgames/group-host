//! Blobs kept in an S3-compatible bucket.

mod common;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use common::{Running, serve, start};
use group_host::Host;
use group_host::blobs::TEMPORARY_FOR;
use group_host::repo::Write;
use group_host::s3::{AmzDate, EncodedPath, Request, Signing, authorization, encode, sha256};
use group_host::time::{now_millis, parse};
use serde_json::{Value as Json, json};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

const RIDERS: &str = "riders.groups.test";
const KEY_ID: &str = "AKIDEXAMPLE";
const SECRET: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

fn suite(method: &Method, segment: &str, headers: &[(&str, &str)]) -> String {
    let signing = Signing {
        key_id: KEY_ID,
        secret: SECRET,
        region: "us-east-1",
        service: "service",
        at: &AmzDate::new(1_440_938_160_000),
    };
    let request = Request {
        method,
        path: &EncodedPath::new([segment]),
        headers,
        payload_sha256: EMPTY,
    };
    authorization(&signing, &request)
}

fn signed(names: &str, signature: &str) -> String {
    format!(
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders={names}, Signature={signature}"
    )
}

#[test]
fn signs_as_the_aws_test_suite_does() {
    let host = ("host", "example.amazonaws.com");
    let at = ("x-amz-date", "20150830T123600Z");
    assert_eq!(
        suite(&Method::GET, "", &[host, at]),
        signed(
            "host;x-amz-date",
            "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        )
    );
    // get-utf8
    assert_eq!(EncodedPath::new(["ሴ"]).as_str(), "/%E1%88%B4");
    assert_eq!(
        suite(&Method::GET, "ሴ", &[host, at]),
        signed(
            "host;x-amz-date",
            "8318018e0b0f223aa2bbf98705b62bb787dc9c0e678f255a891fd03141be5d85"
        )
    );
    // get-unreserved
    let unreserved = "-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    assert_eq!(encode(unreserved), unreserved);
    assert_eq!(
        suite(&Method::GET, unreserved, &[host, at]),
        signed(
            "host;x-amz-date",
            "07ef7494c76fa4850883e2b006601f940f8a34d404d0cfa977f52a65bbf5f24f"
        )
    );
    // post-header-key-sort
    assert_eq!(
        suite(&Method::POST, "", &[at, ("my-header1", "value1"), host]),
        signed(
            "host;my-header1;x-amz-date",
            "c5410059b04c1ee005303aed430f6e6645f61f4dc9e1461ec8f8916fdf18852c"
        )
    );
    assert_eq!(sha256(b""), EMPTY);
    assert_eq!(AmzDate::new(1_440_938_160_000).as_str(), "20150830T123600Z");
}

#[derive(Default)]
struct Bucket {
    objects: Mutex<HashMap<String, Vec<u8>>>,
    failing: AtomicBool,
    moved: AtomicBool,
}

fn s3_error(status: StatusCode, code: &str) -> Response {
    let said = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>{code}</Code><Message>no</Message></Error>"
    );
    (status, said).into_response()
}

impl Bucket {
    fn has(&self, path: &str) -> bool {
        self.objects.lock().unwrap().contains_key(path)
    }

    fn paths(&self) -> Vec<String> {
        self.objects.lock().unwrap().keys().cloned().collect()
    }
}

fn amz_date(header: &str) -> AmzDate {
    let (d, t) = header.split_once('T').unwrap();
    let iso = format!(
        "{}-{}-{}T{}:{}:{}",
        &d[..4],
        &d[4..6],
        &d[6..],
        &t[..2],
        &t[2..4],
        &t[4..]
    );
    AmzDate::new(parse(&iso).unwrap())
}

async fn object(
    State(bucket): State<Arc<Bucket>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = uri.path().to_string();
    let header = |name: &str| headers[name].to_str().unwrap().to_string();
    let (at, payload) = (header("x-amz-date"), header("x-amz-content-sha256"));
    let signing = Signing {
        key_id: KEY_ID,
        secret: SECRET,
        region: "auto",
        service: "s3",
        at: &amz_date(&at),
    };
    let request = Request {
        method: &method,
        path: &EncodedPath::new(path.split('/').skip(1)),
        headers: &[
            ("host", &header("host")),
            ("x-amz-content-sha256", &payload),
            ("x-amz-date", &at),
        ],
        payload_sha256: &payload,
    };
    if header("authorization") != authorization(&signing, &request) || sha256(&body) != payload {
        return s3_error(StatusCode::FORBIDDEN, "SignatureDoesNotMatch");
    }
    if bucket.failing.load(Ordering::Relaxed) {
        return s3_error(StatusCode::INTERNAL_SERVER_ERROR, "InternalError");
    }
    if bucket.moved.load(Ordering::Relaxed) {
        let elsewhere = [(header::LOCATION, "/elsewhere")];
        return (
            elsewhere,
            s3_error(StatusCode::MOVED_PERMANENTLY, "PermanentRedirect"),
        )
            .into_response();
    }
    let mut objects = bucket.objects.lock().unwrap();
    match method {
        Method::PUT => {
            objects.insert(path, body.to_vec());
            StatusCode::OK.into_response()
        }
        Method::DELETE => {
            objects.remove(&path);
            StatusCode::NO_CONTENT.into_response()
        }
        _ => match objects.get(&path) {
            Some(bytes) => bytes.clone().into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        },
    }
}

async fn start_bucket(secret: &str) -> (Running, Arc<Bucket>) {
    let bucket = Arc::new(Bucket::default());
    let router = Router::new().fallback(object).with_state(bucket.clone());
    let endpoint = serve(router).await;
    let vars = [
        ("BLOB_STORE", "s3"),
        ("S3_ENDPOINT", endpoint.as_str()),
        ("S3_BUCKET", "blobs"),
        ("S3_REGION", "auto"),
        ("S3_PREFIX", "/groups/"),
        ("S3_ACCESS_KEY_ID", KEY_ID),
        ("S3_SECRET_ACCESS_KEY", secret),
    ];
    (start(&vars, false).await, bucket)
}

fn about(avatar: &Json) -> Write {
    Write::Create {
        collection: "org.atgrp.about".into(),
        rkey: "self".into(),
        value: json!({"$type": "org.atgrp.about", "displayName": "Riders", "avatar": avatar}),
    }
}

fn link(r: &Json) -> String {
    r["ref"]["$link"].as_str().unwrap().to_string()
}

fn path_of(did: &str, cid: &str) -> String {
    format!("/blobs/groups/{}/{cid}", did.replace(':', "_"))
}

async fn get_blob(h: &Running, did: &str, cid: &str) -> (u16, Vec<u8>) {
    let url = format!(
        "{}/xrpc/com.atproto.sync.getBlob?did={did}&cid={cid}",
        h.url
    );
    let res = h.http.get(url).send().await.unwrap();
    (res.status().as_u16(), res.bytes().await.unwrap().to_vec())
}

fn unwritten() -> Write {
    Write::Delete {
        collection: "org.atgrp.about".into(),
        rkey: "self".into(),
    }
}

fn later() -> i64 {
    now_millis() + 2 * 60 * 60 * 1000
}

async fn let_go(h: &Running, did: &str) -> (String, Json) {
    let r = h
        .host
        .upload_blob(did, Bytes::from_static(b"a face"), "image/png")
        .await;
    let r = r.unwrap();
    h.host.write(did, &[about(&r)]).unwrap();
    h.host.write(did, &[unwritten()]).unwrap();
    (path_of(did, &link(&r)), r)
}

#[tokio::test]
async fn keeps_blobs_in_a_bucket() {
    let (h, bucket) = start_bucket(SECRET).await;
    let did = h.host.create_account(RIDERS).await.unwrap();
    let r = h
        .host
        .upload_blob(&did, Bytes::from_static(b"a face"), "image/png")
        .await;
    let r = r.unwrap();
    let cid = link(&r);
    let path = path_of(&did, &cid);
    assert_eq!(bucket.paths(), std::slice::from_ref(&path));
    assert!(!h.data.path().join("blobs").exists());

    h.host.write(&did, &[about(&r)]).unwrap();
    assert_eq!(get_blob(&h, &did, &cid).await, (200, b"a face".to_vec()));

    h.host.write(&did, &[unwritten()]).unwrap();
    assert!(bucket.has(&path));
    assert_eq!(h.host.delete_blobs(now_millis()).await.unwrap(), 1);
    assert!(!bucket.has(&path));
    assert!(h.host.store.blob_deletions(later()).unwrap().is_empty());
}

#[tokio::test]
async fn sweeps_uploads_no_record_took_from_the_bucket() {
    let (h, bucket) = start_bucket(SECRET).await;
    let did = h.host.create_account(RIDERS).await.unwrap();
    let left = h
        .host
        .upload_blob(&did, Bytes::from_static(b"left"), "image/png")
        .await;
    let path = path_of(&did, &link(&left.unwrap()));
    let swept = now_millis() + TEMPORARY_FOR + 1000;
    assert_eq!(h.host.sweep_blobs(swept).unwrap(), 1);
    assert_eq!(h.host.delete_blobs(now_millis()).await.unwrap(), 1);
    assert!(!bucket.has(&path));
}

#[tokio::test]
async fn fails_the_blob_when_the_bucket_fails() {
    let (h, bucket) = start_bucket(SECRET).await;
    let did = h.host.create_account(RIDERS).await.unwrap();
    let r = h
        .host
        .upload_blob(&did, Bytes::from_static(b"a face"), "image/png")
        .await;
    let r = r.unwrap();
    let cid = link(&r);
    h.host.write(&did, &[about(&r)]).unwrap();

    bucket.failing.store(true, Ordering::Relaxed);
    let (status, body) = get_blob(&h, &did, &cid).await;
    assert_eq!(status, 500);
    let said: Json = serde_json::from_slice(&body).unwrap();
    assert_eq!(said["error"], "InternalServerError");
    let refused = h
        .host
        .upload_blob(&did, Bytes::from_static(b"another"), "image/png")
        .await;
    let refused = refused.unwrap_err();
    assert_eq!(refused.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        refused
            .message
            .ends_with("with 500 Internal Server Error: InternalError")
    );
}

#[tokio::test]
async fn does_not_follow_a_redirect_from_the_bucket() {
    let (h, bucket) = start_bucket(SECRET).await;
    let did = h.host.create_account(RIDERS).await.unwrap();
    bucket.moved.store(true, Ordering::Relaxed);
    let refused = h
        .host
        .upload_blob(&did, Bytes::from_static(b"a face"), "image/png")
        .await;
    let said = refused.unwrap_err().message;
    assert!(
        said.ends_with("with 301 Moved Permanently: PermanentRedirect"),
        "{said}"
    );
}

#[tokio::test]
async fn retries_a_delete_the_bucket_fails() {
    let (h, bucket) = start_bucket(SECRET).await;
    let did = h.host.create_account(RIDERS).await.unwrap();
    let (path, _) = let_go(&h, &did).await;
    bucket.failing.store(true, Ordering::Relaxed);
    assert_eq!(h.host.delete_blobs(now_millis()).await.unwrap(), 0);
    assert!(bucket.has(&path));

    assert!(
        h.host
            .store
            .blob_deletions(now_millis())
            .unwrap()
            .is_empty()
    );
    let owed = h.host.store.blob_deletions(later()).unwrap();
    assert_eq!(owed[0].attempts, 1);
    assert_eq!(h.host.delete_blobs(later()).await.unwrap(), 0);
    let owed = h.host.store.blob_deletions(later() * 2).unwrap();
    assert_eq!(owed[0].attempts, 2);

    bucket.failing.store(false, Ordering::Relaxed);
    assert_eq!(h.host.delete_blobs(later() * 2).await.unwrap(), 1);
    assert!(!bucket.has(&path));
    assert!(h.host.store.blob_deletions(later() * 2).unwrap().is_empty());
}

#[tokio::test]
async fn a_blob_uploaded_again_is_not_deleted() {
    let (h, bucket) = start_bucket(SECRET).await;
    let did = h.host.create_account(RIDERS).await.unwrap();
    let (path, r) = let_go(&h, &did).await;
    let again = h
        .host
        .upload_blob(&did, Bytes::from_static(b"a face"), "image/png")
        .await;
    assert_eq!(again.unwrap(), r);
    assert_eq!(h.host.delete_blobs(now_millis()).await.unwrap(), 0);
    assert!(bucket.has(&path));
    assert!(h.host.store.blob_deletions(later()).unwrap().is_empty());
    h.host.write(&did, &[about(&r)]).unwrap();
    let cid = link(&r);
    assert_eq!(get_blob(&h, &did, &cid).await, (200, b"a face".to_vec()));
}

#[tokio::test]
async fn deletes_what_was_queued_before_a_restart() {
    let (h, bucket) = start_bucket(SECRET).await;
    let did = h.host.create_account(RIDERS).await.unwrap();
    let (path, _) = let_go(&h, &did).await;
    let again = Host::open(h.host.config.clone()).unwrap();
    again.delete_blobs_noted(now_millis()).await;
    assert!(!bucket.has(&path));
    assert!(again.store.blob_deletions(later()).unwrap().is_empty());
}

#[tokio::test]
async fn deletes_a_blob_uploaded_and_let_go_again() {
    let (h, bucket) = start_bucket(SECRET).await;
    let did = h.host.create_account(RIDERS).await.unwrap();
    let (path, r) = let_go(&h, &did).await;
    let again = h
        .host
        .upload_blob(&did, Bytes::from_static(b"a face"), "image/png")
        .await;
    assert_eq!(again.unwrap(), r);
    h.host.write(&did, &[about(&r)]).unwrap();
    h.host.write(&did, &[unwritten()]).unwrap();
    assert_eq!(h.host.delete_blobs(now_millis()).await.unwrap(), 1);
    assert!(!bucket.has(&path));
}

#[tokio::test]
async fn a_wrong_key_is_refused() {
    let (h, bucket) = start_bucket("not the secret").await;
    let did = h.host.create_account(RIDERS).await.unwrap();
    let refused = h
        .host
        .upload_blob(&did, Bytes::from_static(b"a face"), "image/png")
        .await;
    let refused = refused.unwrap_err();
    assert_eq!(refused.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        refused
            .message
            .ends_with("with 403 Forbidden: SignatureDoesNotMatch")
    );
    assert!(bucket.paths().is_empty());
}

#[tokio::test]
async fn fails_the_upload_when_the_bucket_is_unreachable() {
    let vars = [
        ("BLOB_STORE", "s3"),
        ("S3_ENDPOINT", "http://127.0.0.1"),
        ("S3_BUCKET", "blobs"),
        ("S3_ACCESS_KEY_ID", KEY_ID),
        ("S3_SECRET_ACCESS_KEY", SECRET),
    ];
    let h = start(&vars, false).await;
    let did = h.host.create_account(RIDERS).await.unwrap();
    let r = h
        .host
        .upload_blob(&did, Bytes::from_static(b"a face"), "image/png")
        .await;
    assert_eq!(r.unwrap_err().status, StatusCode::INTERNAL_SERVER_ERROR);
}
