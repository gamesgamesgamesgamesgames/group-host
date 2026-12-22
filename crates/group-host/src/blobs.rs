//! Blobs: files under `DATA_DIR/blobs`, or objects in an S3-compatible
//! bucket (`BLOB_STORE`), named by CID under each account's own name. An
//! upload is temporary; a write whose record references it makes it
//! permanent, and one that drops the last reference deletes it. Temporary
//! blobs no record took within a day are swept. Deleting a blob drops its
//! row and queues its bytes in the same transaction, and the host deletes
//! the bytes later, retrying any that fail. Only a blob a record
//! references is served.
//!
//! An image of an account's is also served for a page to draw, at
//! `/img/{did}/{cid}`, to whoever may see a record that holds it: anyone,
//! for a record in its public repo; for one in a space, whoever signed in
//! to the console that space lets read, a group's listed about record being for
//! anyone signed in; but none a takedown of the group's takes out of the
//! space (`takedown.rs`), to anyone. Served as an image and nothing more,
//! and kept for good, as a CID names its bytes.

use crate::Host;
use crate::authority::Access;
use crate::authority::{jitter, retry_delay};
use crate::config::{Blobs, Config};
use crate::s3::Bucket;
use crate::store::{Blob, BlobDeletion, Store};
use crate::time::now_millis;
use crate::xrpc::internal;
use anyhow::Result;
use atproto::Cid;
use atproto::lex::Raw;
use atproto_server::Error;
use atproto_server::methods::Reply;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use rusqlite::OptionalExtension;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

/// How long an upload waits for a record to reference it.
pub const TEMPORARY_FOR: i64 = 24 * 60 * 60 * 1000;

/// Where blob bytes are kept. Disk and bucket use the same names.
pub enum BlobStore {
    Disk(PathBuf),
    S3(Bucket),
}

fn name(did: &str, cid: &Cid) -> String {
    format!("{}/{cid}", did.replace(':', "_"))
}

impl BlobStore {
    /// The store `config` names, using `http` for a bucket.
    pub fn new(config: &Config, http: reqwest::Client) -> BlobStore {
        match &config.blobs {
            Blobs::Disk => BlobStore::Disk(config.data_dir.join("blobs")),
            Blobs::S3(s3) => BlobStore::S3(Bucket::new(*s3.clone(), http)),
        }
    }

    async fn put(&self, name: &str, bytes: Bytes) -> anyhow::Result<()> {
        match self {
            BlobStore::Disk(dir) => Ok(write(&dir.join(name), &bytes).await?),
            BlobStore::S3(bucket) => bucket.put(name, bytes).await,
        }
    }

    async fn get(&self, name: &str) -> anyhow::Result<Vec<u8>> {
        match self {
            BlobStore::Disk(dir) => Ok(tokio::fs::read(dir.join(name)).await?),
            BlobStore::S3(bucket) => bucket.get(name).await,
        }
    }

    async fn delete(&self, name: &str) -> anyhow::Result<()> {
        let dir = match self {
            BlobStore::Disk(dir) => dir,
            BlobStore::S3(bucket) => return bucket.delete(name).await,
        };
        match tokio::fs::remove_file(dir.join(name)).await {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }
}

/// Writes the file whole or not at all: a reader never sees part of it.
async fn write(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    let dir = path.parent().expect("a blob's file is in a directory");
    tokio::fs::create_dir_all(dir).await?;
    let part = path.with_extension(format!("{}.part", std::process::id()));
    tokio::fs::write(&part, bytes).await?;
    tokio::fs::rename(&part, path).await
}

/// A lock per blob name, so a delete never removes bytes an upload is
/// putting back.
#[derive(Default)]
pub(crate) struct Turns(std::sync::Mutex<HashMap<String, Users>>);

#[derive(Default)]
struct Users {
    lock: Arc<tokio::sync::Mutex<()>>,
    count: usize,
}

struct Turn<'a> {
    turns: &'a Turns,
    name: String,
    held: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl Turns {
    async fn of(&self, name: &str) -> Turn<'_> {
        let lock = {
            let mut locks = self.0.lock().expect("not poisoned");
            let users = locks.entry(name.to_string()).or_default();
            users.count += 1;
            users.lock.clone()
        };
        let mut turn = Turn {
            turns: self,
            name: name.to_string(),
            held: None,
        };
        turn.held = Some(lock.lock_owned().await);
        turn
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        self.held = None;
        let mut locks = self.turns.0.lock().expect("not poisoned");
        let users = locks.get_mut(&self.name).expect("a turn's name is kept");
        users.count -= 1;
        if users.count == 0 {
            locks.remove(&self.name);
        }
    }
}

impl Host {
    /// Keeps `bytes` as a temporary blob of `did`'s, answering the
    /// reference a record holds it by.
    pub async fn upload_blob(
        &self,
        did: &str,
        bytes: Bytes,
        mime_type: &str,
    ) -> Result<Value, Error> {
        let account = self.store.account(did).map_err(internal)?;
        if account.is_none() {
            return Err(Error::new(
                StatusCode::BAD_REQUEST,
                "RepoNotFound",
                format!("no repo {did} here"),
            ));
        }
        let limit = self.config.blob_upload_limit;
        if bytes.len() as u64 > limit {
            let said = format!("a blob is {limit} bytes at most");
            return Err(Error::new(StatusCode::BAD_REQUEST, "BlobTooLarge", said));
        }
        let cid = Cid::of_raw(&bytes);
        let mime_type = if mime_type.is_empty() {
            "application/octet-stream"
        } else {
            mime_type
        };
        let name = name(did, &cid);
        let size = bytes.len();
        let _turn = self.blob_turns.of(&name).await;
        let written = self.blob_store.put(&name, bytes).await;
        written.map_err(internal)?;
        let kept = self
            .store
            .put_blob(did, &cid, mime_type, size as i64, now_millis());
        kept.map_err(internal)?;
        Ok(
            json!({"$type": "blob", "ref": {"$link": cid.to_string()}, "mimeType": mime_type, "size": size}),
        )
    }

    /// `did`'s blob `cid`, and its bytes, once a record references it.
    pub async fn read_blob(&self, did: &str, cid: &Cid) -> anyhow::Result<Option<(Blob, Vec<u8>)>> {
        let Some(blob) = self.store.blob(did, cid)?.filter(|b| !b.temporary) else {
            return Ok(None);
        };
        let bytes = self.blob_store.get(&name(did, cid)).await?;
        Ok(Some((blob, bytes)))
    }

    /// Wakes the blob deletion task.
    pub(crate) fn delete_let_go(&self) {
        self.let_go.notify_one();
    }

    /// Deletes the queued blob bytes due by `now`, returning how many. A
    /// failed delete is retried later, with backoff.
    pub async fn delete_blobs(&self, now: i64) -> anyhow::Result<usize> {
        let mut deleted = 0;
        for BlobDeletion { did, cid, attempts } in self.store.blob_deletions(now)? {
            let name = name(&did, &cid);
            let _turn = self.blob_turns.of(&name).await;
            if self.store.kept_again(&did, &cid)? || self.store.blob(&did, &cid)?.is_some() {
                continue;
            }
            let Err(e) = self.blob_store.delete(&name).await else {
                self.store.blob_deleted(&did, &cid)?;
                deleted += 1;
                continue;
            };
            let attempts = attempts + 1;
            tracing::warn!(blob = name, attempts, error = %e, "failed to delete a blob's bytes");
            let due = now + jitter(retry_delay(attempts)) * 1000;
            self.store.delete_blob_later(&did, &cid, attempts, due)?;
        }
        Ok(deleted)
    }

    /// [`Host::delete_blobs`], logging the result.
    pub async fn delete_blobs_noted(&self, now: i64) {
        match self.delete_blobs(now).await {
            Ok(deleted) => tracing::debug!(deleted, "deleted queued blobs"),
            Err(e) => tracing::warn!(error = %e, "failed to delete queued blobs"),
        }
    }

    /// Removes the uploads no record took before `now` less a day, saying
    /// how many.
    pub fn sweep_blobs(&self, now: i64) -> anyhow::Result<usize> {
        let swept = self.store.sweep_blobs(now - TEMPORARY_FOR)?;
        self.delete_let_go();
        Ok(swept)
    }
}

/// The kinds of image a page may be given.
pub(crate) const IMAGES: [&str; 5] = [
    "image/png",
    "image/jpeg",
    "image/webp",
    "image/gif",
    "image/avif",
];

/// The kinds of image a group's avatar may be.
pub(crate) const PROFILE_IMAGES: [&str; 3] = ["image/png", "image/jpeg", "image/webp"];

impl Store {
    /// Whether a record in `did`'s public repo holds the blob `cid`.
    pub fn held_publicly(&self, did: &str, cid: &Cid) -> anyhow::Result<bool> {
        let sql = "SELECT 1 FROM record_blob WHERE did = ?1 AND cid = ?2 LIMIT 1";
        let found = self
            .conn()
            .query_row(sql, [did, &cid.to_string()], |_| Ok(()));
        Ok(found.optional()?.is_some())
    }

    /// The spaces in which a record of `did`'s holds the blob `cid`.
    pub fn holding_spaces(&self, did: &str, cid: &Cid) -> anyhow::Result<Vec<String>> {
        let conn = self.conn();
        let sql = "SELECT DISTINCT space FROM space_record_blob WHERE did = ?1 AND cid = ?2";
        let mut q = conn.prepare(sql)?;
        let rows = q.query_map([did, &cid.to_string()], |r| r.get(0));
        let rows = rows?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}

impl Host {
    /// Whether `who` (none, for someone not signed in) may see `did`'s blob
    /// `cid`: a record holding it is one they may read. Someone not signed
    /// in sees only what the public repo holds, as of a group they learn
    /// no more than its DID and handle. In a space, none the group took
    /// down (`takedown.rs`), to anyone, as `getSpaceBlob` serves it.
    pub fn may_see(&self, did: &str, cid: &Cid, who: Option<&str>) -> Result<bool> {
        if self.store.deactivation(did)?.is_some() {
            return Ok(false);
        }
        if self.store.held_publicly(did, cid)? {
            return Ok(true);
        }
        let Some(who) = who else {
            return Ok(false);
        };
        for space in self.store.holding_spaces(did, cid)? {
            let hosted = self.store.space(&space)?;
            let may = hosted
                .as_ref()
                .map(|h| self.may(&space, h, Some(who), Access::Read));
            if !may.transpose()?.unwrap_or(false) {
                continue;
            }
            let group = &hosted.expect("a space they read is hosted").authority;
            let down = self.taken_down(group, &space)?;
            if !self.file_taken_down(&down, &space, did, cid)? {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// An image of `did`'s, `cid`, for whoever may see it: nothing for anyone
/// else, or for a blob that is not an image.
pub async fn image(
    State(host): State<Arc<Host>>,
    Path((did, cid)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let gone = || StatusCode::NOT_FOUND.into_response();
    let Ok(cid) = Cid::parse(&cid) else {
        return gone();
    };
    let who = host.console_caller(&headers).await.ok().flatten();
    if !host.may_see(&did, &cid, who.as_deref()).unwrap_or(false) {
        return gone();
    }
    let read = host.read_blob(&did, &cid).await.ok().flatten();
    let Some((blob, bytes)) = read.filter(|(b, _)| IMAGES.contains(&b.mime_type.as_str())) else {
        return gone();
    };
    let headers = [
        (header::CONTENT_TYPE, blob.mime_type),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff".into()),
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; sandbox".into(),
        ),
        // Whoever else may see it, a CID's bytes never change: kept in a
        // browser, not in a cache between.
        (
            header::CACHE_CONTROL,
            "private, max-age=31536000, immutable".into(),
        ),
    ];
    (headers, bytes).into_response()
}

/// `reply`, a blob, answered so a browser neither sniffs nor runs it.
pub(crate) fn sandboxed(reply: Reply<Raw>) -> Reply<Raw> {
    reply
        .header(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        )
        .header(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'; sandbox"),
        )
}

#[cfg(test)]
mod tests {
    use super::Turns;
    use std::time::Duration;

    #[tokio::test]
    async fn keeps_a_lock_while_anyone_holds_or_waits_for_it() {
        let turns = Turns::default();
        let first = turns.of("a").await;
        let gave_up = tokio::time::timeout(Duration::from_millis(10), turns.of("a")).await;
        assert!(gave_up.is_err());
        let let_go = async {
            tokio::task::yield_now().await;
            drop(first);
            assert_eq!(turns.0.lock().unwrap().len(), 1);
        };
        let (second, ()) = tokio::join!(turns.of("a"), let_go);
        drop(second);
        assert!(turns.0.lock().unwrap().is_empty());
    }
}
