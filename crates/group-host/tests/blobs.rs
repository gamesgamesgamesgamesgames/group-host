//! Blobs: uploaded, made permanent by a record that references them,
//! served and listed, and gone once nothing references them.

mod common;

use atproto::{Cid, Value, drisl};
use axum::body::Bytes;
use common::{Running, start};
use group_host::blobs::TEMPORARY_FOR;
use group_host::repo::Write;
use group_host::time::now_millis;
use serde_json::{Value as Json, json};

const RIDERS: &str = "riders.groups.test";

fn about(rkey: &str, avatar: &Json) -> Write {
    Write::Create {
        collection: "org.atgrp.about".into(),
        rkey: rkey.into(),
        value: json!({"$type": "org.atgrp.about", "displayName": "Riders", "avatar": avatar}),
    }
}

async fn blob(h: &Running, did: &str, cid: &str) -> (u16, reqwest::header::HeaderMap, Vec<u8>) {
    let url = format!(
        "{}/xrpc/com.atproto.sync.getBlob?did={did}&cid={cid}",
        h.url
    );
    let res = h.http.get(url).send().await.unwrap();
    (
        res.status().as_u16(),
        res.headers().clone(),
        res.bytes().await.unwrap().to_vec(),
    )
}

fn link(r: &Json) -> String {
    r["ref"]["$link"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn serves_a_blob_once_a_record_references_it() {
    let h = start(&[], false).await;
    let did = h.host.create_account(RIDERS).await.unwrap();
    let picture = b"\x89PNG not really".to_vec();
    let r = h
        .host
        .upload_blob(&did, picture.clone().into(), "image/png")
        .await
        .unwrap();
    assert_eq!(r["mimeType"], "image/png");
    assert_eq!(r["size"], picture.len());
    let cid = link(&r);
    assert_eq!(cid, Cid::of_raw(&picture).to_string());

    // Uploaded and not yet referenced: not served, not listed.
    let (status, _, body) = blob(&h, &did, &cid).await;
    assert_eq!(status, 400);
    assert_eq!(
        serde_json::from_slice::<Json>(&body).unwrap()["error"],
        "BlobNotFound"
    );

    h.host.write(&did, &[about("self", &r)]).unwrap();
    let (status, headers, body) = blob(&h, &did, &cid).await;
    assert_eq!(status, 200);
    assert_eq!(body, picture);
    assert_eq!(headers["content-type"], "image/png");
    assert_eq!(headers["x-content-type-options"], "nosniff");
    assert_eq!(
        headers["content-security-policy"],
        "default-src 'none'; sandbox"
    );
    let (_, listed) = h
        .get("com.atproto.sync.listBlobs", &format!("did={did}"))
        .await;
    assert_eq!(
        listed,
        json!({ "cids": [cid] }),
        "the last page names no cursor"
    );

    // The commit's event names the blob.
    let events = h.host.store.events_after(0, 100).unwrap();
    let body = drisl::decode(&events.last().unwrap().body)
        .unwrap()
        .into_map()
        .unwrap();
    assert_eq!(
        body["blobs"],
        Value::Array(vec![Value::Link(Cid::parse(&cid).unwrap())])
    );
}

/// A file kept with a type that is an extension, or none, as one copied
/// from another server may be, is served as the reference serves it: the
/// extension's type, or bytes of no known type.
#[tokio::test]
async fn serves_a_blob_kept_with_a_bare_type_as_the_reference_does() {
    let h = start(&[], false).await;
    // A type as a file copied from elsewhere may come with it: an
    // extension, read as one (`png` is `image/png`); and none at all, kept
    // as bytes of no known type. Each in a group of its own, which has
    // one about record.
    for (handle, sent, kept, served, bytes) in [
        (RIDERS, "png", "png", "image/png", &b"a picture"[..]),
        (
            "club.groups.test",
            "",
            "application/octet-stream",
            "application/octet-stream",
            &b"some bytes"[..],
        ),
    ] {
        let did = h.host.create_account(handle).await.unwrap();
        let r = h
            .host
            .upload_blob(&did, Bytes::from_static(bytes), sent)
            .await
            .unwrap();
        assert_eq!(r["mimeType"], kept);
        // The record names it as the records it came with do: a ref of
        // no type is no ref.
        let mut held = r.clone();
        held["mimeType"] = json!("image/png");
        h.host.write(&did, &[about("self", &held)]).unwrap();
        let (status, headers, body) = blob(&h, &did, &link(&r)).await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
        assert_eq!(body, bytes);
        assert_eq!(headers["content-type"], served, "{sent}");
        assert_eq!(headers["x-content-type-options"], "nosniff");
    }
}

#[tokio::test]
async fn keeps_a_blob_while_any_record_references_it() {
    let h = start(&[], false).await;
    let did = h.host.create_account(RIDERS).await.unwrap();
    let r = h
        .host
        .upload_blob(&did, Bytes::from_static(b"shared"), "image/png")
        .await
        .unwrap();
    let cid = link(&r);
    h.host
        .write(&did, &[about("a", &r), about("b", &r)])
        .unwrap();
    h.host
        .write(
            &did,
            &[Write::Delete {
                collection: "org.atgrp.about".into(),
                rkey: "a".into(),
            }],
        )
        .unwrap();
    assert_eq!(blob(&h, &did, &cid).await.0, 200);
    h.host
        .write(
            &did,
            &[Write::Delete {
                collection: "org.atgrp.about".into(),
                rkey: "b".into(),
            }],
        )
        .unwrap();
    assert_eq!(blob(&h, &did, &cid).await.0, 400);
    let file = h
        .data
        .path()
        .join("blobs")
        .join(did.replace(':', "_"))
        .join(&cid);
    assert!(file.exists());
    assert_eq!(h.host.delete_blobs(now_millis()).await.unwrap(), 1);
    assert!(!file.exists());
}

#[tokio::test]
async fn lists_blobs_a_page_at_a_time_and_since_a_rev() {
    let h = start(&[], false).await;
    let did = h.host.create_account(RIDERS).await.unwrap();
    let a = h
        .host
        .upload_blob(&did, Bytes::from_static(b"one"), "")
        .await
        .unwrap();
    assert_eq!(a["mimeType"], "application/octet-stream");
    let first = h.host.write(&did, &[about("a", &a)]).unwrap();
    let b = h
        .host
        .upload_blob(&did, Bytes::from_static(b"two"), "image/png")
        .await
        .unwrap();
    h.host.write(&did, &[about("b", &b)]).unwrap();
    let mut both = [link(&a), link(&b)];
    both.sort();

    let (_, page) = h
        .get("com.atproto.sync.listBlobs", &format!("did={did}&limit=1"))
        .await;
    assert_eq!(page["cids"], json!([both[0]]));
    let cursor = page["cursor"].as_str().unwrap();
    let (_, page) = h
        .get(
            "com.atproto.sync.listBlobs",
            &format!("did={did}&limit=1&cursor={cursor}"),
        )
        .await;
    assert_eq!(page["cids"], json!([both[1]]));
    // A page is up to 1000, as atproto's lexicon has it.
    let (_, page) = h
        .get(
            "com.atproto.sync.listBlobs",
            &format!("did={did}&limit=1000"),
        )
        .await;
    assert_eq!(page["cids"].as_array().unwrap().len(), 2);
    let (_, refused) = h
        .get(
            "com.atproto.sync.listBlobs",
            &format!("did={did}&limit=1001"),
        )
        .await;
    assert_eq!(
        refused["message"],
        "Error: limit can not be greater than 1000"
    );
    let (_, since) = h
        .get(
            "com.atproto.sync.listBlobs",
            &format!("did={did}&since={}", first.rev),
        )
        .await;
    assert_eq!(since["cids"], json!([link(&b)]));
}

#[tokio::test]
async fn refuses_what_it_cannot_keep_or_find() {
    let h = start(&[("BLOB_UPLOAD_LIMIT", "4")], false).await;
    let did = h.host.create_account(RIDERS).await.unwrap();
    assert_eq!(
        h.host
            .upload_blob(&did, Bytes::from_static(b"too big"), "image/png")
            .await
            .unwrap_err()
            .error,
        "BlobTooLarge"
    );
    assert_eq!(
        h.host
            .upload_blob("did:plc:nobody", Bytes::from_static(b"x"), "image/png")
            .await
            .unwrap_err()
            .error,
        "RepoNotFound"
    );
    let stranger = json!({"$type": "blob", "ref": {"$link": Cid::of_raw(b"elsewhere").to_string()}, "mimeType": "image/png", "size": 9});
    let refused = h.host.write(&did, &[about("self", &stranger)]).unwrap_err();
    assert!(
        refused.message.contains("was not uploaded to"),
        "{}",
        refused.message
    );

    for (nsid, query, error) in [
        (
            "com.atproto.sync.getBlob",
            // A CID of no blob, so the repo is what's asked after.
            "did=did:plc:nobody&cid=bafkreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm",
            "RepoNotFound",
        ),
        (
            "com.atproto.sync.getBlob",
            // A CID of version 0, which the lexicon's format takes and no
            // blob's is.
            &format!("did={did}&cid=QmbWqxBEKC3P8tqsKc98xmWNzrzDtRLMiMPL8wBuTGsMnR") as &str,
            "InvalidRequest",
        ),
        (
            "com.atproto.sync.listBlobs",
            "did=did:plc:nobody",
            "RepoNotFound",
        ),
    ] {
        let (_, body) = h.get(nsid, query).await;
        assert_eq!(body["error"], error, "{nsid}?{query}");
    }
}

#[tokio::test]
async fn sweeps_uploads_no_record_took() {
    let h = start(&[], false).await;
    let did = h.host.create_account(RIDERS).await.unwrap();
    let kept = h
        .host
        .upload_blob(&did, Bytes::from_static(b"kept"), "image/png")
        .await
        .unwrap();
    h.host.write(&did, &[about("self", &kept)]).unwrap();
    let left = h
        .host
        .upload_blob(&did, Bytes::from_static(b"left"), "image/png")
        .await
        .unwrap();
    assert_eq!(h.host.sweep_blobs(now_millis()).unwrap(), 0);
    assert_eq!(
        h.host
            .sweep_blobs(now_millis() + TEMPORARY_FOR + 1000)
            .unwrap(),
        1
    );
    let dir = h.data.path().join("blobs").join(did.replace(':', "_"));
    assert!(dir.join(link(&left)).exists());
    assert_eq!(h.host.delete_blobs(now_millis()).await.unwrap(), 1);
    assert!(!dir.join(link(&left)).exists());
    assert!(dir.join(link(&kept)).exists());
}

#[tokio::test]
async fn retries_a_failed_file_delete() {
    let h = start(&[], false).await;
    let did = h.host.create_account(RIDERS).await.unwrap();
    let r = h
        .host
        .upload_blob(&did, Bytes::from_static(b"face"), "image/png")
        .await;
    let r = r.unwrap();
    h.host.write(&did, &[about("self", &r)]).unwrap();
    let unwritten = Write::Delete {
        collection: "org.atgrp.about".into(),
        rkey: "self".into(),
    };
    h.host.write(&did, &[unwritten]).unwrap();

    // A directory in the file's place makes the delete fail.
    let file = h.data.path().join("blobs").join(did.replace(':', "_"));
    let file = file.join(link(&r));
    std::fs::remove_file(&file).unwrap();
    std::fs::create_dir_all(file.join("in the way")).unwrap();
    assert_eq!(h.host.delete_blobs(now_millis()).await.unwrap(), 0);
    let later = now_millis() + 2 * 60 * 60 * 1000;
    assert_eq!(h.host.store.blob_deletions(later).unwrap().len(), 1);

    std::fs::remove_dir_all(&file).unwrap();
    assert_eq!(h.host.delete_blobs(later).await.unwrap(), 1);
    assert!(h.host.store.blob_deletions(later).unwrap().is_empty());
}

#[tokio::test]
async fn warns_when_the_deletion_queue_cannot_be_read() {
    let h = start(&[], false).await;
    let conn = rusqlite::Connection::open(h.data.path().join("host.sqlite")).unwrap();
    conn.execute_batch("DROP TABLE blob_deletion").unwrap();
    assert!(h.host.delete_blobs(now_millis()).await.is_err());
    h.host.delete_blobs_noted(now_millis()).await;
}
