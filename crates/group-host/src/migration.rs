//! A group moved from one group host to another.
//!
//! The group's identity moves by a PLC operation the source signs with its
//! rotation key, and everything the group holds moves with it: its public
//! repo, its files, and in each of its spaces its own repo and what the
//! space's authority keeps (who writes there, and what they last wrote).
//! The destination pulls all of it from the source, checks it against the
//! group's key and against itself, before the directory changes, and keeps
//! the group switched off until it does. Members' repos in the group's
//! spaces are theirs, at their own PDSes, and stay there: the destination
//! keeps who writes, so it reads them on without waiting for them to write
//! again, and their PDSes find the new authority by the group's DID.
//!
//! The steps, each a method, which the `atgrp` command walks through:
//!
//! 1. `migratePrepare`, at the source: a service token the group signs, for
//!    the destination; the group's handle and spaces; and a token, good for
//!    an hour, to pull the rest with (`migrateExport`).
//! 2. `migrateReceive`, at the destination: the group pulled and kept,
//!    switched off; what the PLC operation should name.
//! 3. `migrateComplete`, at the source: the operation signed and sent, and
//!    the group switched off there.
//! 4. `migrateActivate`, at the destination: once the directory names it,
//!    the group switched on.
//!
//! A space's state moves as a space meta archive (`atproto-space-meta`):
//! its policy, `org.atgrp.policy`; each account's grant beside it, as
//! `com.atproto.memberspace.member` policy state; and its writers.

use crate::Host;
use crate::api::{ANSWER_AT_MOST, REPO_AT_MOST, invalid};
use crate::group::did_rkey;
use crate::group_api::Member;
use crate::repo::{Asked, Write};
use crate::schema::org::atgrp::internal::{
    migrate_activate, migrate_complete, migrate_export, migrate_prepare, migrate_receive,
};
use crate::space_policy::MEMBER_RECORD;
use crate::store::{Account, Space, Store};
use crate::time::now_millis;
use crate::xrpc::internal;
use anyhow::Result;
use atproto::lex::Raw;
use atproto::mst::{Blocks, Tree};
use atproto::service_auth::{self, Claims};
use atproto::space::{
    LtHash, SPACE_META, SPACE_META_VERSION, SpaceRef, element, read_space_meta, read_star, star,
    write_star,
};
use atproto::{Cid, Curve, Keypair, PublicKey, did, drisl, jose};
use atproto_client::sync;
use atproto_client::xrpc::Xrpc;
use atproto_server::Error;
use atproto_server::lexicon::Params;
use atproto_server::methods::{Reply, Sent};
use axum::Extension;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;

/// How long the destination may pull the group with its export token.
const EXPORT_FOR: i64 = 60 * 60_000;
/// The method the group's service token is for.
pub const RECEIVE: &str = "org.atgrp.internal.migrateReceive";
/// The method the group's export is pulled with.
const EXPORT: &str = "org.atgrp.internal.migrateExport";

fn refused(error: &'static str, message: impl Into<String>) -> Error {
    Error::new(StatusCode::BAD_REQUEST, error, message)
}

fn source(why: impl std::fmt::Display) -> Error {
    Error::new(
        StatusCode::BAD_GATEWAY,
        "SourceUnreadable",
        format!("the group's host: {why}"),
    )
}

impl Store {
    /// Keeps `group`'s export token, by its hash, until `until`.
    pub fn allow_export(&self, group: &str, hash: &str, until: i64) -> Result<()> {
        let sql = "INSERT INTO migration_export (did, token_hash, expires_at) VALUES (?1, ?2, ?3)
                   ON CONFLICT (did) DO UPDATE SET token_hash = ?2, expires_at = ?3";
        self.conn().execute(sql, params![group, hash, until])?;
        Ok(())
    }

    /// `group`'s export token, ended.
    pub fn end_export(&self, group: &str) -> Result<()> {
        let sql = "DELETE FROM migration_export WHERE did = ?1";
        self.conn().execute(sql, [group])?;
        Ok(())
    }

    /// Whether `hash` is `group`'s export token, unexpired at `now`.
    pub fn may_export(&self, group: &str, hash: &str, now: i64) -> Result<bool> {
        let sql =
            "SELECT 1 FROM migration_export WHERE did = ?1 AND token_hash = ?2 AND expires_at > ?3";
        let found = self
            .conn()
            .query_row(sql, params![group, hash, now], |r| r.get::<_, i64>(0))
            .optional();
        Ok(found?.is_some())
    }

    /// `did`'s files that records hold, and their types.
    pub fn held_blobs(&self, did: &str) -> Result<Vec<(String, String)>> {
        let conn = self.conn();
        let mut q = conn.prepare(
            "SELECT cid, mime_type FROM blob WHERE did = ?1 AND temporary = 0 ORDER BY cid",
        )?;
        let rows = q.query_map([did], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Who may read or write `space` beside what its policy says.
    pub fn grants(&self, space: &str) -> Result<Vec<(String, bool, bool)>> {
        let conn = self.conn();
        let mut q =
            conn.prepare("SELECT did, read, write FROM space_grant WHERE space = ?1 ORDER BY did")?;
        let rows = q.query_map([space], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}

impl Host {
    /// Refuses `me` unless they may configure `group`.
    fn mover(&self, group: &str, me: &str) -> Result<(), Error> {
        crate::group_api::group_of(self, group)?;
        if !self.may_do(group, me, "group.configure")? {
            return Err(Error::new(
                StatusCode::FORBIDDEN,
                "Forbidden",
                "missing group.configure",
            ));
        }
        Ok(())
    }
}

/// Step 1, at the source: what the destination needs to take the group.
pub async fn migrate_prepare(
    State(host): State<Arc<Host>>,
    Extension(Member(me)): Extension<Member>,
    Sent(input): Sent<migrate_prepare::Input>,
) -> Result<migrate_prepare::Output, Error> {
    let (group, dest) = (input.group.as_str(), input.dest_did.as_str());
    host.mover(group, &me)?;
    let last = host.plc.last_op(group).await.map_err(internal)?;
    let ours = host.secrets.rotation.public().did_key();
    let holds = matches!(&last, atproto::plc::Signed::Update { op, .. } if op.rotation_keys.contains(&ours));
    if !holds {
        return Err(refused(
            "NotController",
            "this host no longer holds a rotation key for the group",
        ));
    }
    let account = host
        .store
        .account(group)
        .map_err(internal)?
        .expect("a group here");
    let now = now_millis();
    let token = jose::random(32);
    host.store
        .allow_export(group, &jose::sha256(&token), now + EXPORT_FOR)
        .map_err(internal)?;
    let (secs, ttl) = ((now / 1000) as u64, (EXPORT_FOR / 1000) as u64);
    let claims = Claims::new(group, dest, Some(RECEIVE), secs, ttl);
    let jwt = service_auth::sign(&account.signing, &claims);
    let spaces = host.store.spaces_of(group).map_err(internal)?;
    let address = host.store.address(group).map_err(internal)?;
    let snapshot = json!({"handle": account.handle, "address": address, "spaces": spaces});
    Ok(migrate_prepare::Output::new(jwt, snapshot, token))
}

/// At the source, for the destination: a part of the group nothing public
/// serves whole, with the export token. Its output is any type: the list
/// of blobs is JSON, a blob its own type, a space's parts STAR archives.
pub async fn migrate_export(
    State(host): State<Arc<Host>>,
    Params(p): Params<migrate_export::Params>,
) -> Result<Reply<Raw>, Error> {
    let (group, token) = (p.group.as_str(), p.token.as_str());
    // The lexicon leaves `cid` and `space` optional, one part needing each.
    let required = |name: &str| invalid(format!("{name} is required"));
    let allowed = host
        .store
        .may_export(group, &jose::sha256(token), now_millis());
    if !allowed.map_err(internal)? {
        return Err(Error::new(
            StatusCode::UNAUTHORIZED,
            "InvalidToken",
            "not a token to export this group with",
        ));
    }
    match p.part.as_str() {
        "blobs" => {
            let held = host.store.held_blobs(group).map_err(internal)?;
            let blobs: Vec<Value> = held
                .iter()
                .map(|(cid, mime)| json!({"cid": cid, "mimeType": mime}))
                .collect();
            let listed = json!({ "blobs": blobs }).to_string();
            Ok(Reply::bytes("application/json", listed))
        }
        "blob" => {
            let cid = p.cid.as_ref().ok_or_else(|| required("cid"))?;
            let cid = Cid::parse(cid.as_str()).map_err(|e| invalid(format!("cid: {e}")))?;
            let read = host.read_blob(group, &cid).await.map_err(internal)?;
            let (blob, bytes) =
                read.ok_or_else(|| refused("BlobNotFound", "no such file of the group's"))?;
            Ok(Reply::bytes(blob.mime_type, bytes))
        }
        part => {
            let space = p.space.as_ref().ok_or_else(|| required("space"))?;
            let space = space.as_str();
            let hosted = host.store.space(space).map_err(internal)?;
            let hosted = hosted.filter(|s| s.authority == group);
            let hosted = hosted.ok_or_else(|| invalid("not one of the group's spaces"))?;
            if part == "meta" {
                let archive = space_meta(&host, space, &hosted, false)?;
                return Ok(star_answer(archive));
            }
            if part != "repo" {
                return Err(invalid(format!(
                    "part is meta, repo, blobs or blob, not {part}"
                )));
            }
            let head = host.store.space_head(group, space).map_err(internal)?;
            let records = host.store.space_records(group, space).map_err(internal)?;
            // A space of the group's always holds its published policy.
            let head = head.unwrap_or(crate::store::SpaceHead {
                rev: String::new(),
                state: LtHash::default().state(),
            });
            let data = LtHash::from_state(&head.state)
                .expect("a state the host wrote")
                .digest();
            let rev = head.rev;
            let commit = atproto::space::Commit {
                repo: group.into(),
                space: space.into(),
                rev,
                data,
            };
            Ok(star_answer(star(&commit, &records)))
        }
    }
}

/// A STAR archive, as an answer.
pub(crate) fn star_answer(archive: Vec<u8>) -> Reply<Raw> {
    Reply::bytes("application/vnd.dasl.star", archive)
}

/// The space at `uri`, `hosted` here, as a space meta archive
/// (`atproto-space-meta`): its policy; each account's grant beside it, as
/// a memberspace's member; and its writers, each at the space's revision
/// it was last heard of at, the authority among them if `whole`.
pub(crate) fn space_meta(
    host: &Host,
    uri: &str,
    hosted: &Space,
    whole: bool,
) -> Result<Vec<u8>, Error> {
    use atproto::Value as D;
    let map = |pairs: Vec<(&str, D)>| -> Vec<u8> {
        let map = pairs.into_iter().map(|(k, v)| (k.to_string(), v));
        drisl::encode(&D::Map(map.collect()))
    };
    let meta = BTreeMap::from([
        ("$type".to_string(), D::String(SPACE_META.into())),
        ("ver".to_string(), D::Integer(SPACE_META_VERSION)),
        ("space".to_string(), D::String(uri.into())),
    ]);
    let policy = D::from_json(&hosted.policy).expect("a policy the host kept");
    let mut pairs = vec![("policy".to_string(), drisl::encode(&policy))];
    let mut state = BTreeMap::new();
    for (did, read, write) in host.store.grants(uri).map_err(internal)? {
        let member = map(vec![
            ("$type", D::String(MEMBER_RECORD.into())),
            ("read", D::Bool(read)),
            ("write", D::Bool(write)),
        ]);
        state.insert(format!("{MEMBER_RECORD}/{}", did_rkey(&did)), member);
    }
    let writers = host.store.writers(uri, None, u32::MAX);
    let mut written = BTreeMap::new();
    for w in writers.map_err(internal)? {
        let writer = map(vec![
            ("repoRev", D::String(w.repo_rev)),
            ("data", D::Bytes(w.data)),
            ("spaceRev", D::String(w.space_rev)),
        ]);
        written.insert(format!("writer/{}", w.did), writer);
    }
    if !whole {
        written.remove(&format!("writer/{}", hosted.authority));
    }
    pairs.extend(state);
    pairs.extend(written);
    let pairs = pairs.iter().map(|(k, v)| (k.as_bytes(), v.as_slice()));
    Ok(write_star(&meta, pairs))
}

/// The record at `path`, `collection/rkey`, of `value`'s DRISL, to write.
pub(crate) fn create(path: &str, value: &[u8]) -> Option<Write> {
    let (collection, rkey) = path.split_once('/')?;
    let value = drisl::decode(value).ok()?.to_json();
    Some(Write::Create {
        collection: collection.into(),
        rkey: rkey.into(),
        value,
    })
}

/// The records of `did`'s repo, as the host `at` calls answers
/// `getRepo` (`atproto_client::sync`), once its commit is `did`'s, signed
/// by `key`, and its tree and records are whole: one that is not is
/// `sync::Error::Invalid`.
pub(crate) async fn repo_writes(
    at: &Xrpc,
    did: &str,
    key: &PublicKey,
) -> Result<Vec<Write>, sync::Error> {
    let export = sync::get_repo(at, did, key, Blocks::new()).await?;
    let (_, records) = export.records().await?;
    let writes = records.iter().map(|(path, value)| create(path, value));
    let not_drisl = sync::Error::Invalid("a record that is not DRISL".into());
    writes.collect::<Option<_>>().ok_or(not_drisl)
}

/// The records of `group`'s repo in `space`, from its STAR archive, once
/// they are what its commit's set hash says.
fn space_writes(bytes: &[u8], group: &str, space: &str) -> Option<Vec<Write>> {
    let (commit, held) = read_star(bytes).ok()?;
    let mut hash = LtHash::default();
    for (path, value) in &held {
        let (collection, rkey) = path.split_once('/')?;
        hash.add(&element(collection, rkey, &Cid::of_cbor(value)));
    }
    let whole = hash.digest() == commit.data && commit.repo == group && commit.space == space;
    whole.then_some(())?;
    held.iter()
        .map(|(path, value)| create(path, value))
        .collect()
}

/// The handle a group arriving with `handle` (and `address`, the handle
/// it had under the host it leaves) takes under `domain`, and its address
/// here: the same label under this host's domain, and a domain of its own
/// kept as its handle.
pub fn handle_here(handle: &str, address: Option<&str>, domain: &str) -> (String, String) {
    let label = address
        .unwrap_or(handle)
        .split('.')
        .next()
        .unwrap_or_default();
    let here = format!("{label}{domain}");
    let was = address.unwrap_or(handle);
    let own = handle != was;
    (
        if own {
            handle.to_string()
        } else {
            here.clone()
        },
        here,
    )
}

impl Host {
    /// `part` of the group's export from its host at `pds`, read up to
    /// `at_most` bytes: an answer other than a success is the host's to
    /// say, not read as one.
    async fn pull(
        &self,
        (pds, group, token): (&str, &str, &str),
        extra: &[(&str, &str)],
        at_most: usize,
    ) -> Result<Bytes, Error> {
        let mut query = vec![("group", group), ("token", token)];
        query.extend_from_slice(extra);
        let at = Xrpc::new(self.reading.clone(), pds).at_most(at_most);
        let read = at.query_raw(EXPORT, &query, None).await;
        read.map(|reply| reply.body)
            .map_err(|e| source(format!("{EXPORT}: {e}")))
    }
}

/// A new account here for `did`, at `address`, known by `handle`, with
/// keys of its own, as one arriving from another server is until the
/// directory names this host: its records follow it in.
pub(crate) async fn take_in(
    host: &Host,
    did: &str,
    handle: &str,
    address: &str,
) -> Result<Account, Error> {
    let account = Account {
        did: did.into(),
        handle: address.into(),
        signing: Keypair::generate(Curve::K256),
        kem: Keypair::generate(Curve::P256),
    };
    let empty = host.sign(&account, &Tree::build(&BTreeMap::new()));
    let made = host
        .store
        .create_account(&account, &empty, now_millis() / 1000, &[]);
    if !made.map_err(internal)? {
        return Err(refused(
            "HandleNotAvailable",
            format!("{address} is taken here"),
        ));
    }
    if handle != address {
        let named = host.store.set_handle(did, handle, &[]);
        if named.is_err() {
            host.forget(did);
            return Err(refused(
                "HandleNotAvailable",
                format!("{handle} is taken here"),
            ));
        }
    }
    Ok(Account {
        handle: handle.into(),
        ..account
    })
}

/// What an account's PLC operation should name for it to live here, as
/// com.atproto.identity.getRecommendedDidCredentials answers it.
pub(crate) fn creds(host: &Host, account: &Account) -> Value {
    json!({
        "rotationKeys": [host.secrets.rotation.public().did_key()],
        "alsoKnownAs": [format!("at://{}", account.handle)],
        "verificationMethods": {
            "atproto": account.signing.public().did_key(),
            "atproto_kem": account.kem.public().did_key(),
        },
        "services": {"atproto_pds": {"type": "AtprotoPersonalDataServer", "endpoint": host.config.public_url}},
    })
}

impl Host {
    /// Whether `handle` names `did` now, as the resolvers this host asks
    /// say.
    pub(crate) async fn names(&self, handle: &str, did: &str) -> bool {
        self.identity.forget(handle);
        let named = self.identity.resolve_handle(handle).await;
        named.ok().as_deref() == Some(did)
    }

    /// An account taken in part way, and its files, gone.
    pub(crate) fn forget(&self, did: &str) {
        let gone = self.store.delete_account(did, &[]);
        let forgotten = gone.is_ok();
        tracing::info!(did, forgotten, "an account taken in part way");
        self.delete_let_go();
    }
}

/// Step 2, at the destination: the group taken in, switched off; what
/// the PLC operation should name.
pub async fn migrate_receive(
    State(host): State<Arc<Host>>,
    Extension(Member(me)): Extension<Member>,
    Sent(input): Sent<migrate_receive::Input>,
) -> Result<migrate_receive::Output, Error> {
    host.founding(&me)?;
    let group = input.did.as_str();
    let (token, jwt) = (input.export_token.as_str(), input.service_jwt.as_str());
    if host.store.account(group).map_err(internal)?.is_some() {
        return Err(refused("AlreadyHere", "the group is on this host already"));
    }
    // The group itself says it is moving here, by its current key.
    let doc = host.identity.document_now(group).await.map_err(source)?;
    let (Ok(key), Some(pds)) = (did::signing_key(&doc), did::pds(&doc)) else {
        return Err(source("the group's DID names no key, or no host"));
    };
    let (aud, now) = (&host.config.service_did, (now_millis() / 1000) as u64);
    let checked = atproto_client::service_auth::verify(&host.identity, jwt, aud, RECEIVE, now);
    if checked.await.ok().as_deref() != Some(group) {
        return Err(refused(
            "BadServiceJwt",
            "not the group's token for moving here",
        ));
    }
    let snapshot = &input.snapshot;
    let handle = snapshot["handle"]
        .as_str()
        .ok_or_else(|| invalid("snapshot.handle is required"))?;
    let domain = &host.config.handle_domain;
    let (handle, here) = handle_here(handle, snapshot["address"].as_str(), domain);
    // An address the deployment uses for something else is no group's.
    if host.reserved_address(&here) {
        let why = format!("{here} is reserved on this host");
        return Err(refused("HandleNotAvailable", why));
    }
    // A domain of its own comes along only while it still names the group:
    // the snapshot's word for it is not enough.
    let handle = if handle == here || host.names(&handle, group).await {
        handle
    } else {
        here.clone()
    };

    // Its public repo, checked against the group's key.
    let at = Xrpc::new(host.reading.clone(), &pds).at_most(REPO_AT_MOST);
    let writes = match repo_writes(&at, group, &key).await {
        Ok(writes) => writes,
        Err(sync::Error::Invalid(why)) => {
            let why = format!("a repo that is not the group's, signed and whole: {why}");
            return Err(source(why));
        }
        Err(e) => return Err(source(format!("getRepo: {e}"))),
    };

    let account = take_in(&host, group, &handle, &here).await?;
    let received = receive(&host, group, &me, &pds, token, snapshot, writes).await;
    let counts = match received {
        Ok(counts) => counts,
        Err(e) => {
            // Nothing half taken in stays.
            host.forget(group);
            tracing::warn!(group, error = ?e, "a group not taken in");
            return Err(e);
        }
    };
    tracing::info!(group, from = pds, "a group taken in, switched off");
    let creds = creds(&host, &account);
    let mut out = migrate_receive::Output::new(creds);
    let count = |n: usize| Some(n as i64);
    (out.records, out.blobs, out.spaces) = (count(counts.0), count(counts.1), count(counts.2));
    Ok(out)
}

/// Takes the group's files, repo and spaces in, as `me`, who must be one
/// who configures it by its own records. How many records, files and
/// spaces.
async fn receive(
    host: &Host,
    group: &str,
    me: &str,
    pds: &str,
    token: &str,
    snapshot: &Value,
    writes: Vec<Write>,
) -> Result<(usize, usize, usize), Error> {
    host.store
        .deactivate(group, now_millis(), me, &[], &[])
        .map_err(internal)?;
    let off = Asked {
        off: true,
        ..Asked::default()
    };

    // Its files first: its records hold them.
    let from = (pds, group, token);
    let listed = host
        .pull(from, &[("part", "blobs")], ANSWER_AT_MOST)
        .await?;
    let listed: Value = serde_json::from_slice(&listed).map_err(source)?;
    let blobs = listed["blobs"].as_array().cloned().unwrap_or_default();
    for blob in &blobs {
        let cid = blob["cid"].as_str().unwrap_or_default();
        let most = host.config.blob_upload_limit as usize;
        let asked = [("part", "blob"), ("cid", cid)];
        let bytes = host.pull(from, &asked, most).await?;
        if Cid::of_raw(&bytes).to_string() != cid {
            return Err(source(format!("the file {cid} is not what it says")));
        }
        let mime = blob["mimeType"].as_str().unwrap_or_default();
        host.upload_blob(group, bytes, mime).await?;
    }

    let records = writes.len();
    host.write_asked(group, &writes, &off)?;

    // Each space: its authority's state, and the group's repo there,
    // checked against its own commit.
    let spaces: Vec<String> = snapshot["spaces"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|s| s.as_str().map(String::from))
        .collect();
    for uri in &spaces {
        let space = SpaceRef::parse(uri).map_err(|e| invalid(e.to_string()))?;
        if space.authority != group {
            return Err(invalid(format!("{uri} is not one of the group's spaces")));
        }
        let meta = [("part", "meta"), ("space", uri.as_str())];
        let bytes = host.pull(from, &meta, REPO_AT_MOST).await?;
        let meta = read_space_meta(&bytes).map_err(source)?;
        host.keep_space_meta(group, meta, false)?;
        let repo = [("part", "repo"), ("space", uri.as_str())];
        let bytes = host.pull(from, &repo, REPO_AT_MOST).await?;
        let writes = space_writes(&bytes, group, uri);
        let writes = writes.ok_or(source(format!(
            "the group's repo in {uri} is not what its commit says"
        )))?;
        host.space_write_asked(group, uri, &writes, &off).await?;
    }

    // Only one who may configure the group, by its own records, takes it.
    if !host.may_do(group, me, "group.configure")? {
        return Err(Error::new(
            StatusCode::FORBIDDEN,
            "Forbidden",
            "only one who configures the group may move it",
        ));
    }
    Ok((records, blobs.len(), spaces.len()))
}

/// Step 3, at the source: the operation naming the destination signed and
/// sent, its stewards' keys kept ahead, and the group switched off here.
pub async fn migrate_complete(
    State(host): State<Arc<Host>>,
    Extension(Member(me)): Extension<Member>,
    Sent(input): Sent<migrate_complete::Input>,
) -> Result<migrate_complete::Output, Error> {
    let group = input.group.as_str();
    host.mover(group, &me)?;
    let creds = &input.recommended_creds;
    let strings = |v: &Value| -> Vec<String> {
        v.as_array()
            .into_iter()
            .flatten()
            .filter_map(|s| s.as_str().map(String::from))
            .collect()
    };
    let endpoint = creds["services"]["atproto_pds"]["endpoint"].as_str();
    let endpoint = endpoint.ok_or_else(|| invalid("recommendedCreds names no host"))?;
    let signing = creds["verificationMethods"]["atproto"].as_str();
    let signing = signing.ok_or_else(|| invalid("recommendedCreds names no signing key"))?;
    let theirs = strings(&creds["rotationKeys"]);
    if theirs.is_empty() {
        return Err(invalid("recommendedCreds names no rotation key"));
    }
    let turn = host.plc.turn().await;
    let last = host.plc.last_op(group).await.map_err(internal)?;
    let ours = host.secrets.rotation.public().did_key();
    let atproto::plc::Signed::Update { op, .. } = &last else {
        return Err(refused("NotController", "the group's DID is ended"));
    };
    if !op.rotation_keys.contains(&ours) {
        return Err(refused(
            "NotController",
            "this host no longer holds a rotation key for the group",
        ));
    }
    let mut next = op.clone();
    // Its stewards keep their keys, ahead of the new host's.
    next.rotation_keys = op
        .rotation_keys
        .iter()
        .filter(|k| **k != ours)
        .cloned()
        .chain(theirs)
        .collect();
    next.verification_methods = creds["verificationMethods"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string())))
        .collect();
    next.verification_methods
        .insert("atproto".into(), signing.into());
    let aka = strings(&creds["alsoKnownAs"]);
    if !aka.is_empty() {
        next.also_known_as = aka;
    }
    next.services.insert(
        "atproto_pds".into(),
        atproto::plc::Service {
            kind: "AtprotoPersonalDataServer".into(),
            endpoint: endpoint.into(),
        },
    );
    let signed = next.sign(Some(last.cid()), &host.secrets.rotation);
    host.plc
        .publish(group, &signed)
        .await
        .map_err(crate::plc::not_published)?;
    drop(turn);
    let off = host.store.deactivate(group, now_millis(), &me, &[], &[]);
    off.map_err(internal)?;
    // Handed over, there is nothing more to pull.
    host.store.end_export(group).map_err(internal)?;
    host.record(group, &me, None, &format!("moved the group to {endpoint}"))
        .map_err(internal)?;
    let mut out = migrate_complete::Output::new();
    out.moved_to = Some(endpoint.into());
    Ok(out)
}

/// Step 4, at the destination: once the directory names this host, the
/// group switched on.
pub async fn migrate_activate(
    State(host): State<Arc<Host>>,
    Extension(Member(me)): Extension<Member>,
    Sent(input): Sent<migrate_activate::Input>,
) -> Result<migrate_activate::Output, Error> {
    let group = input.did.as_str();
    host.mover(group, &me)?;
    let doc = host.identity.document_now(group).await.map_err(source)?;
    let account = host
        .store
        .account(group)
        .map_err(internal)?
        .expect("a group here");
    let here = did::pds(&doc).as_deref() == Some(host.config.public_url.as_str());
    let signs = did::signing_key(&doc).is_ok_and(|k| k == account.signing.public());
    if !here || !signs {
        return Err(refused(
            "NotYet",
            "the directory does not name this host for the group yet",
        ));
    }
    let on = host.activate_arrived(group, &account.handle);
    on.map_err(internal)?;
    // Its repos in spaces were written while it was off, which no space
    // hears of: each is told now, as an account brought here is.
    host.tell_spaces(group).await?;
    host.open_spaces(group).await?;
    let spaces = host.store.spaces_of(group).map_err(internal)?;
    Ok(migrate_activate::Output::new(spaces.len() as i64))
}
