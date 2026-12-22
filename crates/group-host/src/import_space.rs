//! An account's spaces, brought with it as it moves here to become a
//! group (`import.rs`): while its move is pending, whoever started it
//! hands each over as the account's own server serves it, since only the
//! account, signed in there, may export them.
//!
//! - `meta`: a space it governs, as the space alpha's meta archive
//!   (`com.atproto.space.exportSpaceMeta`): its policy, its members, and
//!   who writes there. Before any repo in it.
//! - `repo`: its own repo in a space, its or another's, as a STAR archive
//!   (`com.atproto.space.getRepo`), checked against its commit's set hash.
//! - `blob`: one of its files in a space, before the repos that hold it.
//!
//! A space's policy is kept as it came: this host's own, as a group
//! moving between hosts brings it, with any account's grant beside it;
//! or one of atproto's (`space_policy`), a memberspace's members kept
//! beside it as each account's grant (reading, writing). Any other
//! refuses the space rather than quietly widening or narrowing who uses
//! it.
//!
//! Its repos tell their spaces' authorities nothing while the account is
//! switched off: an authority elsewhere would check the account's word
//! against the key the directory still names, the old server's. Once
//! `completeImport` switches it on here, each is told, by its key here.

use crate::Host;
use crate::api::invalid;
use crate::group::{members_space, meta_space, rkey_did};
use crate::group_api::Member;
use crate::group_spaces::archived_space;
use crate::migration::create;
use crate::rbac::POLICY;
use crate::repo::{Asked, Write, record_cid};
use crate::schema::lexicons;
use crate::schema::org::atgrp::internal::import_account_space;
use crate::space_policy;
use crate::store::{SpaceHead, Store};
use crate::xrpc::internal;
use crate::xrpc::read_body;
use anyhow::Result;
use atproto::Cid;
use atproto::space::{Commit, LtHash, SpaceMeta, SpaceRef, element, read_space_meta, read_star};
use atproto::{Value, syntax};
use atproto_client::space::Repo;
use atproto_server::Error;
use atproto_server::lexicon::Params;
use axum::Extension;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use rusqlite::params;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// The most an archive brought in may be, in bytes; a file is held to
/// `BLOB_UPLOAD_LIMIT`.
pub const ARCHIVE_AT_MOST: u64 = 100 * 1024 * 1024;

const MEMBER_PREFIX: &str = "com.atproto.memberspace.member/";
const SPACE_REPOS: &str = "SELECT space, rev, state FROM space_repo WHERE did = ?1 ORDER BY space";

/// A DID let into a space: whether it may read, and write.
pub type Grant = (String, bool, bool);
/// A repo in a space's writer set: its DID, revision and digest, and the
/// space's revision it is kept at.
pub type Writer = (String, String, Vec<u8>, String);

fn refused(error: &'static str, message: impl Into<String>) -> Error {
    Error::new(StatusCode::BAD_REQUEST, error, message)
}

/// What this host keeps of the space `meta` holds: its policy, and each
/// account's grant beside it (reading, writing), which only this host's
/// own policy and a memberspace's have. The policy is read first, as
/// atproto reads an archive; each member is a `com.atproto.memberspace.
/// member`, by its `$type`.
pub(crate) fn kept(meta: &SpaceMeta) -> Result<(serde_json::Value, Vec<Grant>), Error> {
    let policy = archived_policy(&Value::Map(meta.policy.clone()).to_json())?;
    let ours = policy["$type"] == POLICY;
    let members = ours || policy["$type"] == space_policy::MEMBER;
    let member = Value::String(space_policy::MEMBER_RECORD.into());
    let grants = meta.policy_state.iter().map(|(key, value)| {
        let did = key.strip_prefix(MEMBER_PREFIX).map(rkey_did);
        let typed = value.get("$type") == Some(&member);
        let did = did.filter(|d| members && typed && syntax::is_did(d));
        let (Some(did), Some(Value::Bool(read)), Some(Value::Bool(write))) =
            (did, value.get("read"), value.get("write"))
        else {
            return Err(refused(
                "InvalidArchive",
                format!("{key} is no member of the space"),
            ));
        };
        Ok((did, *read, *write))
    });
    let grants = grants.collect::<Result<_, _>>()?;
    Ok((policy, grants))
}

/// `policy`, an archive's, as kept: one with no `$type`, or of a type
/// this host keeps that its lexicon refuses, is no policy
/// (`InvalidArchive`); one of any other type is `UnsupportedPolicy`, and
/// one of atproto's is filled in as [`space_policy::normalized`] has it.
fn archived_policy(policy: &serde_json::Value) -> Result<serde_json::Value, Error> {
    let kind = policy["$type"].as_str();
    let kind = kind.ok_or_else(|| refused("InvalidArchive", "its policy has no $type"))?;
    let known = [
        POLICY,
        space_policy::PERSONAL,
        space_policy::MEMBER,
        space_policy::MANAGED,
    ];
    if known.contains(&kind) {
        let checked = lexicons().validate(kind, policy);
        checked.map_err(|e| refused("InvalidArchive", e.to_string()))?;
    }
    match kind == POLICY {
        true => Ok(policy.clone()),
        false => space_policy::normalized(policy),
    }
}

impl Store {
    /// Keeps the space at `uri`, of `authority`'s, as an archive brought it,
    /// replacing what was kept for it: its policy, `grants` beside it,
    /// and `writers`, each with the space's revision it is kept at.
    pub fn import_space(
        &self,
        uri: &str,
        authority: &str,
        policy: &serde_json::Value,
        grants: &[Grant],
        writers: &[Writer],
        now: i64,
    ) -> Result<()> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO space (uri, authority, public_read, created_at, policy)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (uri) DO UPDATE SET public_read = excluded.public_read,
             policy = excluded.policy",
            params![
                uri,
                authority,
                policy["publicRead"] == true,
                now,
                policy.to_string()
            ],
        )?;
        tx.execute("DELETE FROM space_grant WHERE space = ?1", [uri])?;
        tx.execute("DELETE FROM space_writer WHERE space = ?1", [uri])?;
        for (did, read, write) in grants {
            tx.execute(
                "INSERT INTO space_grant (space, did, read, write) VALUES (?1, ?2, ?3, ?4)",
                params![uri, did, read, write],
            )?;
        }
        for (did, rev, data, space_rev) in writers {
            tx.execute(
                "INSERT INTO space_writer (space, did, repo_rev, data, space_rev)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![uri, did, rev, data, space_rev],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// `did`'s repos in spaces: each space, and the repo's head there.
    pub fn space_repos(&self, did: &str) -> Result<Vec<(String, SpaceHead)>> {
        let conn = self.conn();
        let mut q = conn.prepare(SPACE_REPOS)?;
        let rows = q.query_map([did], |r| {
            let head = SpaceHead {
                rev: r.get(1)?,
                state: r.get(2)?,
            };
            Ok((r.get(0)?, head))
        });
        let rows = rows?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}

impl Host {
    /// A space `did` governs, from its meta archive: kept here as this
    /// host would keep it, replacing what an earlier try kept.
    pub(crate) fn import_space_meta(&self, did: &str, bytes: &[u8]) -> Result<String, Error> {
        let meta = read_space_meta(bytes);
        let meta = meta.map_err(|e| refused("InvalidArchive", e.to_string()))?;
        self.take_space_meta(did, meta, false)
    }

    /// A space `did` governs and brings here, as `meta` holds it: kept as
    /// [`Host::keep_space_meta`] keeps it, unless it is one its group
    /// makes as it is made.
    pub(crate) fn take_space_meta(
        &self,
        did: &str,
        meta: SpaceMeta,
        own: bool,
    ) -> Result<String, Error> {
        if [meta_space(did), members_space(did)].contains(&meta.space) {
            return Err(refused(
                "SpaceReserved",
                format!("{} is the group's own, made with it", meta.space),
            ));
        }
        self.keep_space_meta(did, meta, own)
    }

    /// A space `did` governs, as `meta` holds it: kept here as this host
    /// would keep it, replacing what was kept of it, its own place in the
    /// writer set with it if `own`. Its URI.
    pub(crate) fn keep_space_meta(
        &self,
        did: &str,
        meta: SpaceMeta,
        own: bool,
    ) -> Result<String, Error> {
        let space = archived_space(&meta.space)?;
        if space.authority != did {
            return Err(refused("NotSpaceOwner", "that space isn't the account's"));
        }
        let (policy, grants) = kept(&meta)?;
        // Moving an account, its own repo there comes as a repo of its own,
        // and is told to the space as the account is switched on.
        // Each writer at the space's revision it was kept at there.
        let writers: Vec<_> = meta
            .writers
            .into_iter()
            .filter(|w| own || w.did != did)
            .map(|w| (w.did, w.repo_rev, w.data, w.space_rev))
            .collect();
        let now = crate::time::now_millis();
        let kept = self
            .store
            .import_space(&meta.space, did, &policy, &grants, &writers, now);
        kept.map_err(internal)?;
        Ok(meta.space)
    }

    /// `did`'s repo in a space, from its STAR archive once its records are
    /// what its commit says: kept here in place of what an earlier try
    /// kept, less any record this host would not keep. How many it kept.
    pub(crate) fn import_space_repo(
        &self,
        did: &str,
        bytes: &[u8],
    ) -> Result<(String, usize), Error> {
        let read = read_star(bytes).map_err(|e| refused("InvalidArchive", e.to_string()));
        let (commit, records) = read?;
        let (writes, whole) = star_writes(&commit, &records);
        let held = records.keys().map(String::as_str).collect();
        self.keep_space_repo(did, commit, (writes, &held), whole)
    }

    /// `did`'s repo in a space, as its own server read it whole: kept as
    /// [`Host::import_space_repo`] keeps an archive's.
    pub(crate) fn take_space_repo(&self, did: &str, repo: Repo) -> Result<(String, usize), Error> {
        let path = |collection: &str, rkey: &str| format!("{collection}/{rkey}");
        let unreadable = repo.unreadable.iter().map(|u| path(&u.collection, &u.rkey));
        let read = repo.records.iter().map(|r| path(&r.collection, &r.rkey));
        let paths: Vec<String> = read.chain(unreadable).collect();
        let held = paths.iter().map(String::as_str).collect();
        let writes = repo.records.into_iter().map(|r| Write::Create {
            collection: r.collection,
            rkey: r.rkey,
            value: r.value,
        });
        let writes = writes.filter(keeps).collect();
        self.keep_space_repo(did, repo.commit, (writes, &held), true)
    }

    /// `did`'s repo in a space at `commit`: `writes` made of its records,
    /// those it `held` that are not here deleted, in place of what an
    /// earlier try kept, once its records are `whole`, what its commit
    /// says. How many records it kept.
    pub(crate) fn keep_space_repo(
        &self,
        did: &str,
        commit: Commit,
        (mut writes, held): (Vec<Write>, &BTreeSet<&str>),
        whole: bool,
    ) -> Result<(String, usize), Error> {
        if commit.repo != did {
            return Err(refused("NotSpaceOwner", "that repo isn't the account's"));
        }
        let space = archived_space(&commit.space)?;
        let uri = commit.space;
        let governed = self.store.space(&uri).map_err(internal)?;
        if space.authority == did && governed.is_none() {
            return Err(refused(
                "NotFound",
                format!("{uri} is the account's: bring its meta before its repos"),
            ));
        }
        if !whole {
            return Err(refused(
                "InvalidArchive",
                "its records are not what its commit says",
            ));
        }
        let kept = writes.len();
        let here = self.store.space_paths(did, &uri);
        let here = here.map_err(internal)?;
        let gone = here.keys().filter(|p| !held.contains(p.as_str())).map(|p| {
            let (collection, rkey) = p.split_once('/').expect("a path the host keeps");
            Write::Delete {
                collection: collection.into(),
                rkey: rkey.into(),
            }
        });
        writes.extend(gone);
        let copied = Asked {
            put: true,
            off: true,
            copied: true,
            fresh: true,
            ..Asked::default()
        };
        self.space_commit(did, &space, &writes, &copied)?;
        Ok((uri, kept))
    }

    /// Tells each space `did` has a repo in of it, as `did` is switched on
    /// here.
    pub(crate) async fn tell_spaces(&self, did: &str) -> Result<(), Error> {
        let repos = self.store.space_repos(did).map_err(internal)?;
        for (space, head) in repos {
            let parsed = SpaceRef::parse(&space).expect("a space the host keeps");
            let data = LtHash::from_state(&head.state).expect("a state the host wrote");
            let commit = Commit {
                repo: did.into(),
                space,
                rev: head.rev,
                data: data.digest(),
            };
            // The authority not hearing of it fails nothing, as with any write.
            if let Err(e) = self.tell_authority(&parsed, &commit).await {
                let (space, error) = (commit.space, format!("{e:#}"));
                tracing::warn!(space, repo = did, error, "telling the authority failed");
            }
        }
        Ok(())
    }

    /// Publishes the policy of each space `did` governs, listing it in its
    /// index as the policy says, and reads it again: once its members
    /// space, which holds the index, is there.
    pub(crate) async fn open_spaces(&self, did: &str) -> Result<(), Error> {
        let governed = self.store.spaces_of(did).map_err(internal)?;
        for space in governed {
            let policy = self.hosted_space(&space)?.policy;
            self.publish_policy(did, &space, &policy).await?;
            self.reindex(&space);
        }
        Ok(())
    }
}

/// Whether this host keeps `write`'s record: one by the data model, of
/// its collection's type.
pub(crate) fn keeps(write: &Write) -> bool {
    matches!(write, Write::Create { collection, value, .. } if record_cid(collection, value).is_ok())
}

/// The writes a repo's `records`, by path, make, those this host keeps;
/// and whether the records are what its `commit` says.
pub(crate) fn star_writes(
    commit: &Commit,
    records: &BTreeMap<String, Vec<u8>>,
) -> (Vec<Write>, bool) {
    let mut hash = LtHash::default();
    let mut writes = Vec::new();
    for (path, value) in records {
        // `read_star` takes only `collection/rkey` keys.
        let (collection, rkey) = path.split_once('/').expect("a record path");
        hash.add(&element(collection, rkey, &Cid::of_cbor(value)));
        writes.extend(create(path, value).filter(keeps));
    }
    (writes, hash.digest() == commit.data)
}

/// One of a moving account's spaces, its repo in one, or a file there, for
/// whoever started its move, while it is pending. It reads its own body,
/// as long as the part it is may be.
pub async fn import_account_space(
    State(host): State<Arc<Host>>,
    Extension(Member(me)): Extension<Member>,
    Params(p): Params<import_account_space::Params>,
    headers: HeaderMap,
    body: Body,
) -> Result<import_account_space::Output, Error> {
    let did = p.did.as_str();
    let pending = host.store.pending_import(did).map_err(internal)?;
    if !pending.is_some_and(|p| p.founder == me) {
        return Err(refused("NotFound", "no move of that account here of yours"));
    }
    // Its lexicon knows these three, and takes any.
    let part = p.part.as_str();
    let limit = match part {
        "meta" | "repo" => ARCHIVE_AT_MOST,
        "blob" => host.config.blob_upload_limit,
        _ => return Err(invalid(format!("part is meta, repo or blob, not {part}"))),
    };
    let bytes = read_body(body, limit, "TooLarge").await?;
    let mut out = import_account_space::Output::new();
    match part {
        "meta" => out.space = Some(host.import_space_meta(did, &bytes)?),
        "repo" => {
            let (space, records) = host.import_space_repo(did, &bytes)?;
            (out.space, out.records) = (Some(space), Some(records as i64));
        }
        _ => {
            let mime = headers.get(header::CONTENT_TYPE);
            let mime = mime.and_then(|v| v.to_str().ok()).unwrap_or_default();
            let blob = host.upload_blob(did, bytes, mime).await?;
            out.cid = blob["ref"]["$link"].as_str().map(String::from);
        }
    }
    Ok(out)
}
