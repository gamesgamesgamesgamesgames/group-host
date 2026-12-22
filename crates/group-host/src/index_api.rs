//! The space index, served: what is in one of a group's spaces, and the
//! pictures and files there, for whoever its policy lets read the
//! space, signed in, asked on every call. The index holds copies; it
//! never decides who sees them. What the group takes down with a
//! `!takedown` label (`takedown.rs`) it serves to nobody.

use crate::Host;
use crate::api::invalid;
use crate::authority::Access::Write;
use crate::blobs::sandboxed;
use crate::group_api::{Member, group_of};
use crate::schema::org::atgrp::internal::{get_space_blob, list_space_records};
use crate::store::Indexed;
use crate::xrpc::internal;
use atproto::format::Datetime;
use atproto::lex::{Raw, kept};
use atproto::space::SpaceRef;
use atproto::{Cid, drisl};
use atproto_client::identity;
use atproto_client::space;
use atproto_client::xrpc::Xrpc;
use atproto_server::Error;
use atproto_server::lexicon::Params;
use atproto_server::methods::Reply;
use axum::Extension;
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use serde_json::Value;
use std::sync::Arc;

/// How long a list waits on the index to read the space's writers.
pub(crate) const SYNC_AT_MOST: std::time::Duration = std::time::Duration::from_secs(5);

/// The most bytes a file is fetched from its writer's PDS for.
pub const FILE_AT_MOST: usize = 5 * 1024 * 1024;

fn not_found(message: &str) -> Error {
    Error::new(StatusCode::BAD_REQUEST, "NotFound", message)
}

/// The space a read names, once it is one of the group's and `me`, who
/// calls, may read it by its policy. Someone not signed in reads no
/// space, a public one included: who calls is found first (`Member`).
fn readable(host: &Host, me: &str, group: &str, space: &str) -> Result<(String, String), Error> {
    group_of(host, group).map_err(|_| not_found("unknown group"))?;
    host.active(group).map_err(|_| not_found("unknown group"))?;
    let named = SpaceRef::parse(space).ok().filter(|s| s.authority == group);
    let policy = match named {
        Some(_) => host.policy(space).map_err(internal)?,
        None => None,
    };
    let policy = policy.ok_or_else(|| not_found("not one of this group's spaces"))?;
    let roles = host.roles(group, me).map_err(internal)?;
    if !policy.can_read(&roles) {
        return Err(Error::new(
            StatusCode::UNAUTHORIZED,
            "NotAuthorized",
            "not readable by you",
        ));
    }
    Ok((group.to_string(), space.to_string()))
}

/// The value at a dotted path in a record, as text.
fn at_path<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.').try_fold(value, |v, key| v.get(key))
}

fn text_of(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Records in one of a group's spaces, from the index: one collection or
/// every one, newest first, a page at a time; only those whose `field`
/// equals `equals`, if it says; or the one at `uri`. None the group has
/// taken down (`takedown.rs`).
pub async fn list_space_records(
    State(host): State<Arc<Host>>,
    Extension(Member(me)): Extension<Member>,
    Params(p): Params<list_space_records::Params>,
) -> Result<list_space_records::Output, Error> {
    let (group, space) = readable(&host, &me, p.group.as_str(), &p.space)?;
    // A space with writes the index has not read yet is read first.
    // Read at most a few seconds: past that, the index as it is.
    let synced = tokio::time::timeout(SYNC_AT_MOST, host.sync_space(&space)).await;
    tracing::debug!(space, ?synced, "read before listing");
    // 1 to 100, as its lexicon holds it.
    let limit = p.limit as u32;
    let down = host.taken_down(&group, &space).map_err(internal)?;
    let uri_of = |r: &Indexed| format!("{space}/{}/{}/{}", r.did, r.collection, r.rkey);
    let hidden = |r: &Indexed| down.hides(&uri_of(r), &r.did, &r.cid.to_string());
    let view = |r: &Indexed| -> Result<list_space_records::SpaceRecord, Error> {
        let value = drisl::decode(&r.value)
            .expect("a record the host indexed")
            .to_json();
        let created = Datetime::from_millis(r.indexed_at);
        let (cid, repo) = (r.cid.into(), kept(&r.did)?);
        Ok(list_space_records::SpaceRecord::new(
            uri_of(r),
            cid,
            repo,
            value,
            created,
        ))
    };
    if let Some(uri) = &p.uri {
        let rest = uri.as_str().strip_prefix(&format!("{space}/"));
        let parts: Vec<&str> = rest.unwrap_or_default().splitn(3, '/').collect();
        let [did, collection, rkey] = parts[..] else {
            return Err(not_found("not a record in this space"));
        };
        let one = host
            .store
            .indexed_one(&space, did, &format!("{collection}/{rkey}"))
            .map_err(internal)?;
        let records = one.iter().filter(|r| !hidden(r)).map(view);
        let records = records.collect::<Result<_, _>>()?;
        return Ok(list_space_records::Output::new(records));
    }
    let collection = p.collection.as_ref().map(|c| c.as_str());
    let mut before = match &p.cursor {
        None => None,
        Some(c) => Some(
            c.parse::<i64>()
                .map_err(|_| invalid("a cursor this host gave"))?,
        ),
    };
    let wanted = p
        .field
        .as_deref()
        .map(|f| (f, p.equals.as_deref().unwrap_or_default()));
    let mut records = Vec::new();
    let mut cursor = None;
    // A page of what matches: read on through the index until it is full.
    loop {
        let batch = host
            .store
            .indexed(&space, collection, before, limit)
            .map_err(internal)?;
        let ended = batch.len() < limit as usize;
        for r in &batch {
            before = Some(r.seq);
            if hidden(r) {
                continue;
            }
            let shown = view(r)?;
            let matches = wanted.is_none_or(|(field, equals)| {
                at_path(&shown.value, field).is_some_and(|v| text_of(v) == equals)
            });
            if matches {
                records.push(shown);
                if records.len() == limit as usize {
                    cursor = Some(r.seq.to_string());
                    break;
                }
            }
        }
        if cursor.is_some() || ended {
            break;
        }
    }
    let mut out = list_space_records::Output::new(records);
    out.cursor = cursor;
    Ok(out)
}

/// A picture or file in one of the group's spaces, read from whoever wrote
/// it, as the space's authority: a page never reaches anyone's own
/// server for it. Served as a download.
/// Its CID, as the lexicon's check holds it, may be one atproto does not
/// bless (version 0, say): `InvalidRequest`.
pub async fn get_space_blob(
    State(host): State<Arc<Host>>,
    Extension(Member(me)): Extension<Member>,
    Params(p): Params<get_space_blob::Params>,
) -> Result<Reply<Raw>, Error> {
    let (group, space) = readable(&host, &me, p.group.as_str(), &p.space)?;
    let repo = p.repo.as_str();
    let cid = Cid::parse(p.cid.as_str()).map_err(|e| invalid(format!("cid: {e}")))?;
    // One the group has taken down is not served, as though not there.
    let down = host.taken_down(&group, &space).map_err(internal)?;
    let gone = host.file_taken_down(&down, &space, repo, &cid);
    if gone.map_err(internal)? {
        return Err(not_found("no such file in this space"));
    }
    let fetched = host.space_blob(&group, &space, repo, &cid).await;
    let (mime, bytes) = fetched.ok_or_else(|| not_found("no such file in this space"))?;
    Ok(served(mime, bytes))
}

/// A file of a space's, as the host serves it: its own type, and nothing
/// in it run, kept by the browser that asked and no cache between.
pub(crate) fn served(mime: String, bytes: Vec<u8>) -> Reply<Raw> {
    let reply = sandboxed(Reply::bytes(mime, bytes));
    let kept = HeaderValue::from_static("private, max-age=3600");
    reply.header(header::CACHE_CONTROL, kept)
}

impl Host {
    /// `repo`'s blob `cid` in `space`, a group's here: from the store for
    /// a repo here, else from the repo's PDS, with a credential the group
    /// issues itself. Its type and bytes.
    pub(crate) async fn space_blob(
        &self,
        group: &str,
        space: &str,
        repo: &str,
        cid: &Cid,
    ) -> Option<(String, Vec<u8>)> {
        // Only a writer of the space, and one it still lets write, as the
        // index keeps: any other DID would have the host ask a server of
        // the caller's choosing, with the group's credential, and one put
        // out has what they wrote there forgotten.
        let writers = self.store.writers(space, None, u32::MAX).ok()?;
        let hosted = self.store.space(space).ok()??;
        let writes = self.may(space, &hosted, Some(repo), Write).ok()?;
        if !writes || !writers.iter().any(|w| w.did == repo) {
            return None;
        }
        let here = self
            .store
            .account(repo)
            .ok()?
            .is_some_and(|a| a.did == repo);
        if here {
            if !self.store.space_has_blob(repo, space, cid).ok()? {
                return None;
            }
            let (blob, bytes) = self.read_blob(repo, cid).await.ok()??;
            return Some((blob.mime_type, bytes));
        }
        let doc = self.identity.document_now(repo).await.ok()?;
        let pds = identity::pds(repo, &doc, self.guarded.guard()).ok()?;
        let at = Xrpc::new(self.reading.clone(), &pds).at_most(FILE_AT_MOST);
        let credential = self.own_credential(group, space).ok()?;
        // What the writer sent must be the file asked for.
        let blob = space::get_blob(&at, &credential, repo, cid).await.ok()?;
        // A type its server sent empty is none, as the reference reads one.
        let mime = blob.mime_type.filter(|m| !m.is_empty());
        let mime = mime.unwrap_or("application/octet-stream".into());
        Some((mime, blob.bytes.to_vec()))
    }
}
