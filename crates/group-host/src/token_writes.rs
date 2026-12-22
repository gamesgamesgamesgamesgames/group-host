//! Writing as the group, with a token a member approved: records in the
//! group's public repo (`com.atproto.repo.*`) and in its repo in each of
//! its spaces (`com.atproto.space.*`), each as far as the token's scope
//! reaches, and blobs for them.
//!
//! In the group's own meta and members spaces, a token writes only what
//! the host would keep it: in the meta space, the about record, its
//! picture, and the config, kept at `self` and never deleted; in the
//! members space, the rules, as `group_config` has them, the labeler,
//! kept at `self` and never deleted, and roles and memberships, as
//! `member_writes.rs` keeps them, so that nobody gives themselves more
//! than they hold. The group's declaration, in its public repo, follows
//! who may read its meta space. A space's policy, published as
//! `com.atproto.space.policy`, and the group's index of its spaces change
//! only through the space methods (`group_spaces.rs`), never as records.
//!
//! In someone's inbox, a token writes the group's invite to them, as
//! `group_invites` has it.
//!
//! Clearing the group's repo in a space (`clearRecords`) deletes each of
//! its records as a delete through `applyWrites` would, and so refuses in
//! the meta and members spaces, which hold the group itself; the records
//! only the host writes stay.
//!
//! Each method's group session ([`Acting`]) is found before its lexicon
//! check reads what it was sent ([`crate::methods`]); whether that session
//! may write the repo it names, and what it writes there, is asked here.

use crate::Host;
use crate::api::invalid;
use crate::group::{members_space, meta_space};
use crate::group_invites::is_inbox;
use crate::group_spaces::PUBLISHED;
use crate::lexicons::{check_record, validation};
use crate::member_writes::members_writes;
use crate::oauth_resource::Acting;
use crate::oauth_scope::may_write;
use crate::rbac::{self, LABEL, NS, WRITES, label_writes, meta_writes, repo_collections_for};
use crate::repo::{Asked, Write, record_cid, resolve};
use crate::schema::com::atproto::repo::defs::CommitMeta;
use crate::schema::com::atproto::server::get_session;
use crate::schema::com::atproto::{repo as in_repo, space as in_space};
use crate::space_api::space_of;
use crate::space_policy::MEMBER_RECORD;
use crate::xrpc::internal;
use atproto::drisl;
use atproto::format::{AtIdentifier, AtUriString, CidString, Did, SpaceRefString};
use atproto::lex::{self, kept};
use atproto::space::{RECORD_MAX, SpaceRef};
use atproto_server::Error;
use atproto_server::methods::Sent;
use axum::Extension;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use serde_json::{Map, Value, json};
use std::slice;
use std::sync::Arc;

/// The most writes one `applyWrites` makes.
const WRITES_AT_MOST: usize = 200;

/// The most bytes of JSON the body of a write in a space that carries
/// records may be, and of one that names them only, as atproto's PDS
/// reads them: each method's input limit ([`crate::methods`]).
pub(crate) const RECORDS_AT_MOST: usize = 1_000_000;
pub(crate) const NAMES_AT_MOST: usize = 150 * 1024;

fn forbidden(message: impl Into<String>) -> Error {
    Error::new(StatusCode::FORBIDDEN, "Forbidden", message)
}

pub(crate) fn missing(scope: impl Into<String>) -> Error {
    Error::new(
        StatusCode::FORBIDDEN,
        "ScopeMissing",
        format!("the token's scope does not hold {}", scope.into()),
    )
}

pub(crate) fn no_longer(collection: &str) -> Error {
    forbidden(format!(
        "the member who signed this app in may no longer write {collection} as the group"
    ))
}

/// What a write does, as a scope names it.
pub(crate) fn action(write: &Write) -> &'static str {
    match write {
        Write::Create { .. } => "create",
        Write::Update { .. } => "update",
        Write::Delete { .. } => "delete",
    }
}

impl Host {
    /// Refuses a write to `repo` by a session acting as any group but the
    /// one `repo` names: a token writes only its own group's repo.
    fn own_repo(&self, acting: &Acting, repo: &AtIdentifier) -> Result<(), Error> {
        let account = self.store.account(repo.as_str()).map_err(internal)?;
        if account.is_none_or(|a| a.did != acting.grant.group) {
            return Err(forbidden("a token writes only its own group's repo"));
        }
        Ok(())
    }

    /// Refuses a write to the group's own meta or members space that the
    /// host would not make itself, and to any space's published policy.
    fn guard(&self, group: &str, space: &str, writes: &[Write]) -> Result<(), Error> {
        let c = |name: &str| format!("{NS}.{name}");
        let label = LABEL.to_string();
        let allowed = if space == meta_space(group) {
            Some([c("about"), c("config"), label].to_vec())
        } else if space == members_space(group) {
            Some([c("rule"), c("labeler"), c("role"), c("membership"), label].to_vec())
        } else {
            None
        };
        for write in writes {
            let (collection, _) = write.path();
            let ours = allowed
                .as_ref()
                .is_none_or(|a| a.iter().any(|x| x == collection));
            let kept = [PUBLISHED, MEMBER_RECORD, &c("space")].contains(&collection);
            if !ours || kept {
                return Err(forbidden(format!(
                    "{collection} changes through the host's methods, not as a record"
                )));
            }
            if allowed.is_some() {
                self.face(group, write)?;
            }
        }
        self.beside(group, space, writes)
    }
}

impl Host {
    /// Keeps word in the group's log of each of `writes`, made with
    /// `acting`'s grant, in `space` if one.
    pub(crate) fn wrote(
        &self,
        acting: &Acting,
        space: Option<&str>,
        writes: &[Write],
    ) -> Result<(), Error> {
        let g = &acting.grant;
        for w in writes {
            let (collection, rkey) = w.path();
            let at = space.map(|s| format!(" in {s}")).unwrap_or_default();
            let done = match w {
                Write::Create { .. } => "created",
                Write::Update { .. } => "updated",
                Write::Delete { .. } => "deleted",
            };
            let action = format!("{done} {collection}/{rkey}{at}");
            let recorded = self.record(&g.group, &g.member, Some(&g.client_id), &action);
            recorded.map_err(internal)?;
        }
        Ok(())
    }
}

/// Refuses a record of our own collections, among `writes`, that is not
/// what its lexicon describes.
fn checked(writes: &[Write]) -> Result<(), Error> {
    for write in writes {
        if let Write::Create {
            collection, value, ..
        }
        | Write::Update {
            collection, value, ..
        } = write
        {
            check_record(collection, value)?;
        }
    }
    Ok(())
}

/// A write's result, as `applyWrites` lists them, its validation as
/// `validate` asked.
fn result(kind: &str, uri: String, write: &Write, validate: Option<bool>) -> Result<Value, Error> {
    let (collection, _) = write.path();
    Ok(match write {
        Write::Delete { .. } => {
            json!({"$type": format!("com.atproto.{kind}.applyWrites#deleteResult")})
        }
        Write::Create { value, .. } | Write::Update { value, .. } => {
            let which = if matches!(write, Write::Create { .. }) {
                "createResult"
            } else {
                "updateResult"
            };
            let mut out = json!({
                "$type": format!("com.atproto.{kind}.applyWrites#{which}"),
                "uri": uri,
                "cid": record_cid(collection, value)?.to_string(),
            });
            if let Some(status) = status(collection, validate) {
                out["validationStatus"] = json!(status);
            }
            out
        }
    })
}

/// The `validationStatus` of a record of `collection`, as `validate`
/// asked: none when asked not to.
fn status(collection: &str, validate: Option<bool>) -> Option<&'static str> {
    (validate != Some(false)).then(|| validation(collection))
}

/// A create's record key: the one it names, or the next TID.
fn key_or_next(host: &Host, rkey: Option<atproto::format::RecordKey>) -> String {
    rkey.map_or_else(|| host.clock.next(), String::from)
}

/// A write as `applyWrites` lists it, in the group's public repo or in a
/// space: one of the three its lexicon's closed union holds.
trait Listed {
    /// The write it asks for.
    fn write(self, host: &Host) -> Write;
}

impl Listed for in_repo::apply_writes::InputWritesItem {
    fn write(self, host: &Host) -> Write {
        use in_repo::apply_writes::InputWritesItem as Item;
        match self {
            Item::Create(w) => Write::Create {
                collection: w.collection.into(),
                rkey: key_or_next(host, w.rkey),
                value: w.value,
            },
            Item::Update(w) => Write::Update {
                collection: w.collection.into(),
                rkey: w.rkey.into(),
                value: w.value,
            },
            Item::Delete(w) => Write::Delete {
                collection: w.collection.into(),
                rkey: w.rkey.into(),
            },
        }
    }
}

impl Listed for in_space::apply_writes::InputWritesItem {
    fn write(self, host: &Host) -> Write {
        use in_space::apply_writes::InputWritesItem as Item;
        match self {
            Item::Create(w) => Write::Create {
                collection: w.collection.into(),
                rkey: key_or_next(host, w.rkey),
                value: w.value,
            },
            Item::Update(w) => Write::Update {
                collection: w.collection.into(),
                rkey: w.rkey.into(),
                value: w.value,
            },
            Item::Delete(w) => Write::Delete {
                collection: w.collection.into(),
                rkey: w.rkey.into(),
            },
        }
    }
}

/// Refuses more writes at once than one `applyWrites` makes, which its
/// lexicon leaves open, as the reference PDS refuses them.
fn at_most(writes: usize) -> Result<(), Error> {
    if writes > WRITES_AT_MOST {
        return Err(invalid(format!("at most {WRITES_AT_MOST} writes at once")));
    }
    Ok(())
}

/// The writes an `applyWrites` lists.
fn listed(host: &Host, writes: Vec<impl Listed>) -> Result<Vec<Write>, Error> {
    at_most(writes.len())?;
    Ok(writes.into_iter().map(|w| w.write(host)).collect())
}

// ---- the group's public repo ----

fn commit_view(c: &crate::repo::Committed) -> Result<CommitMeta, Error> {
    Ok(CommitMeta::new(c.cid.into(), kept(&c.rev)?))
}

impl Host {
    /// The roles the member who approved a grant holds now, and the
    /// group's roles' grants. What a token may do is asked of them at each
    /// use, so a member whose roles shrink gives the app less at once.
    pub(crate) fn standing(
        &self,
        acting: &Acting,
    ) -> Result<(Vec<String>, Vec<rbac::Grant>), Error> {
        let (group, member) = (&acting.grant.group, &acting.grant.member);
        let roles = self.roles(group, member).map_err(internal)?;
        let granted = self.role_grants(group).map_err(internal)?;
        Ok((roles, granted))
    }

    /// Whether the token may make each of `writes` in the group's repo,
    /// and its member's roles still let them.
    fn may_repo(&self, acting: &Acting, writes: &[Write]) -> Result<(), Error> {
        let (roles, grants) = self.standing(acting)?;
        let repo = repo_collections_for(&grants, &roles);
        // A role may publish what it may write as the group in a space, as
        // it may write it there.
        let publishable = self.publishable(&acting.grant.group, &roles)?;
        for w in writes {
            let (collection, _) = w.path();
            if !acting.permissions.repo(collection, action(w)) {
                return Err(missing(format!("repo:{collection}?action={}", action(w))));
            }
            let granted = repo.contains("*") || repo.contains(collection);
            if !granted && !may_write(&publishable, collection, action(w)) {
                return Err(no_longer(collection));
            }
            self.declaration(&acting.grant.group, w)?;
        }
        checked(writes)
    }
}

/// `at://` of a record in the group's repo.
fn repo_uri(group: &str, collection: &str, rkey: &str) -> String {
    format!("at://{group}/{collection}/{rkey}")
}

/// A create or update in the group's repo, as its view names it: its
/// URI and its record's CID.
fn written(group: &str, write: &Write) -> Result<(AtUriString, CidString), Error> {
    let (collection, rkey) = write.path();
    let value = write.value().expect("a create or update holds its record");
    let uri = kept(&repo_uri(group, collection, rkey))?;
    Ok((uri, record_cid(collection, value)?.into()))
}

/// A swap's CID, as the repo asks it.
fn swap(cid: &Option<CidString>) -> Option<&str> {
    cid.as_ref().map(CidString::as_str)
}

pub async fn create_record(
    State(host): State<Arc<Host>>,
    Extension(acting): Extension<Acting>,
    Sent(input): Sent<in_repo::create_record::Input>,
) -> Result<in_repo::create_record::Output, Error> {
    host.own_repo(&acting, &input.repo)?;
    let group = &acting.grant.group;
    let write = Write::Create {
        collection: input.collection.into(),
        rkey: key_or_next(&host, input.rkey),
        value: input.record,
    };
    host.spend_writes(group, slice::from_ref(&write))?;
    let allow = |w: &[Write]| host.may_repo(&acting, w);
    let asked = Asked {
        swap_commit: swap(&input.swap_commit),
        allow: Some(&allow),
        ..Asked::default()
    };
    let made = host.write_asked(group, slice::from_ref(&write), &asked)?;
    let (committed, made) = made.expect("a create makes a commit");
    host.wrote(&acting, None, &made)?;
    let (uri, cid) = written(group, &write)?;
    let mut out = in_repo::create_record::Output::new(uri, cid);
    out.commit = Some(commit_view(&committed)?);
    out.validation_status = Some(validation(write.path().0).into());
    Ok(out)
}

/// Puts a record, or deletes one, as one write whose create or update is
/// whichever the repo makes it as it is written, as `swap_commit` and
/// `swap_record` ask: the commit made, if one was.
fn put_or_delete(
    host: &Host,
    acting: &Acting,
    write: &Write,
    swap_commit: Option<&str>,
    swap_record: Option<Option<&str>>,
) -> Result<Option<CommitMeta>, Error> {
    let group = &acting.grant.group;
    host.spend_writes(group, slice::from_ref(write))?;
    let allow = |w: &[Write]| host.may_repo(acting, w);
    let asked = Asked {
        swap_commit,
        swap_record,
        put: true,
        allow: Some(&allow),
        ..Asked::default()
    };
    // A put of what is there, or a delete of what is not, makes no commit.
    let Some((c, made)) = host.write_asked(group, slice::from_ref(write), &asked)? else {
        return Ok(None);
    };
    host.wrote(acting, None, &made)?;
    Ok(Some(commit_view(&c)?))
}

pub async fn put_record(
    State(host): State<Arc<Host>>,
    Extension(acting): Extension<Acting>,
    Sent(input): Sent<in_repo::put_record::Input>,
) -> Result<in_repo::put_record::Output, Error> {
    host.own_repo(&acting, &input.repo)?;
    let write = Write::Update {
        collection: input.collection.into(),
        rkey: input.rkey.into(),
        value: input.record,
    };
    let swap_record = input.swap_record.as_ref().map(swap);
    let commit = put_or_delete(
        &host,
        &acting,
        &write,
        swap(&input.swap_commit),
        swap_record,
    )?;
    let (uri, cid) = written(&acting.grant.group, &write)?;
    let mut out = in_repo::put_record::Output::new(uri, cid);
    out.commit = commit;
    out.validation_status = Some(validation(write.path().0).into());
    Ok(out)
}

pub async fn delete_record(
    State(host): State<Arc<Host>>,
    Extension(acting): Extension<Acting>,
    Sent(input): Sent<in_repo::delete_record::Input>,
) -> Result<in_repo::delete_record::Output, Error> {
    host.own_repo(&acting, &input.repo)?;
    let write = Write::Delete {
        collection: input.collection.into(),
        rkey: input.rkey.into(),
    };
    // A CID, never null, as this method's lexicon has it.
    let swap_record = input.swap_record.as_ref().map(|cid| Some(cid.as_str()));
    let commit = put_or_delete(
        &host,
        &acting,
        &write,
        swap(&input.swap_commit),
        swap_record,
    )?;
    let mut out = in_repo::delete_record::Output::new();
    out.commit = commit;
    Ok(out)
}

pub async fn apply_writes(
    State(host): State<Arc<Host>>,
    Extension(acting): Extension<Acting>,
    Sent(input): Sent<in_repo::apply_writes::Input>,
) -> Result<in_repo::apply_writes::Output, Error> {
    host.own_repo(&acting, &input.repo)?;
    let group = &acting.grant.group;
    let writes = listed(&host, input.writes)?;
    host.spend_writes(group, &writes)?;
    let allow = |w: &[Write]| host.may_repo(&acting, w);
    let asked = Asked {
        swap_commit: swap(&input.swap_commit),
        allow: Some(&allow),
        ..Asked::default()
    };
    let made = host.write_asked(group, &writes, &asked)?;
    let (committed, made) = made.expect("writes that are not puts make a commit");
    host.wrote(&acting, None, &made)?;
    let results: Result<Vec<Value>, _> = writes
        .iter()
        .map(|w| result("repo", repo_uri(group, w.path().0, w.path().1), w, None))
        .collect();
    let results = results?;
    let mut out = in_repo::apply_writes::Output::new();
    out.commit = Some(commit_view(&committed)?);
    out.results = Some(lex::typed(Value::Array(results))?);
    Ok(out)
}

/// A blob for the group's records, of a type the token's scope takes:
/// its body read here (`input_unlimited`), once the session may send one,
/// and no further than the host takes.
pub async fn upload_blob(
    State(host): State<Arc<Host>>,
    Extension(acting): Extension<Acting>,
    headers: HeaderMap,
    body: Body,
) -> Result<in_repo::upload_blob::Output, Error> {
    let group = &acting.grant.group;
    host.active(group)?;
    let (roles, grants) = host.standing(&acting)?;
    if !host.writes_anything(group, &roles, &grants)? {
        let no_more = "the member who signed this app in may no longer write anything as the group";
        return Err(forbidden(no_more));
    }
    let mime = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if !acting.permissions.blob(mime) {
        return Err(missing(format!("blob:{mime}")));
    }
    host.spend(&[crate::limits::BLOBS], group, 1)?;
    let limit = host.config.blob_upload_limit;
    let bytes = crate::xrpc::read_body(body, limit, "BlobTooLarge").await?;
    let blob = host.upload_blob(group, bytes, mime).await?;
    let blob = lex::typed(blob)?;
    Ok(in_repo::upload_blob::Output::new(blob))
}

// ---- the group's repos in its spaces ----

impl Host {
    /// Whether the token's scope reaches each of `writes` in `space`.
    fn scoped(&self, acting: &Acting, space: &SpaceRef, writes: &[Write]) -> Result<(), Error> {
        for w in writes {
            let (collection, asked) = (w.path().0, action(w));
            if !acting.permissions.space(space, Some(collection), asked) {
                let scope = format!(
                    "space:{}?collection={collection}&action={asked}",
                    space.kind
                );
                return Err(missing(scope));
            }
        }
        Ok(())
    }

    /// Whether the token may make each of `writes` in `space`, its
    /// member's roles still let them, and the host would make them.
    pub(crate) fn may_space(
        &self,
        acting: &Acting,
        uri: &str,
        space: &SpaceRef,
        writes: &[Write],
    ) -> Result<(), Error> {
        self.scoped(acting, space, writes)?;
        let group = &acting.grant.group;
        let (roles, grants) = self.standing(acting)?;
        let policy = self.policy(uri).map_err(internal)?;
        let mut writable = policy.map(|p| p.writes(&roles)).unwrap_or_default();
        // In someone else's space, the group's own repo, as any account
        // writes its own there: for a member who may act as it anywhere.
        if space.authority != *group && self.may_issue(group, &acting.grant.member)? {
            writable.insert("*".into(), WRITES.map(String::from).into());
        }
        // The meta space's own records, as its policy and the group's roles
        // grant them.
        if uri == meta_space(group) {
            writable.extend(meta_writes(&grants, &roles, group));
        }
        let labels = label_writes(&grants, &roles, group, space);
        for w in writes {
            let (collection, _) = w.path();
            let still = match collection {
                LABEL => labels.contains(action(w)) || may_write(&writable, LABEL, action(w)),
                _ if uri == members_space(group) => may_write(
                    &members_writes(&grants, &roles, group),
                    collection,
                    action(w),
                ),
                _ => may_write(&writable, collection, action(w)),
            };
            if !still {
                return Err(no_longer(collection));
            }
        }
        self.guard(group, uri, writes)?;
        checked(writes)?;
        if uri == members_space(group) {
            self.members_rules(group, &roles, &grants, writes)?;
        }
        Ok(())
    }
}

impl Host {
    /// Makes `writes` in `space`, at `uri`, as `acting`, as `put` has
    /// them, each as far as its scope and its member's roles reach and as
    /// the host would keep it: whether a commit was made. A `fresh` commit
    /// starts the repo's op log over, as clearing it does.
    pub(crate) async fn write_as(
        &self,
        acting: &Acting,
        uri: &str,
        space: &SpaceRef,
        writes: &[Write],
        put: bool,
        fresh: bool,
    ) -> Result<bool, Error> {
        let group = &acting.grant.group;
        let members = uri == members_space(group);
        let leaving = match members {
            true => self.leaving(acting, uri, space, writes).await?,
            false => Default::default(),
        };
        let going = self.labels_going(group, uri, writes)?;
        let allow = |w: &[Write]| self.may_space(acting, uri, space, w);
        let asked = Asked {
            put,
            fresh,
            allow: Some(&allow),
            ..Asked::default()
        };
        let made = self.space_write_asked(group, uri, writes, &asked).await?;
        let Some((_, made)) = made else {
            return Ok(false);
        };
        self.wrote(acting, Some(uri), &made)?;
        self.labelled(group, uri, &acting.grant.member, &made, &going)?;
        // In the members space, what a write means is done too, an app's
        // grant whose member reads less now ends those reads, and a label
        // on an account is copied where it writes.
        if members {
            self.members_written(acting, &made, &leaving).await?;
            let ended = self.end_grant_reads(group).await;
            ended.map_err(internal)?;
            let labels = made.iter().map(Write::path).filter(|(c, _)| *c == LABEL);
            let keys: Vec<&str> = labels.map(|(_, key)| key).collect();
            let copied = self.copy_account_labels(group, &keys).await;
            copied.map_err(internal)?;
        }
        Ok(true)
    }
}

/// A write in a space as asked: who asks, and the space it names.
struct Asking {
    acting: Acting,
    uri: String,
    space: SpaceRef,
}

/// The write in a space `acting` asks, in `space`: a space-ref its
/// lexicon's check holds, but none for one that names a part of a space
/// (`#…`), which is no space to write in ([`space_of`]).
fn asking(acting: Acting, space: &SpaceRefString) -> Result<Asking, Error> {
    Ok(Asking {
        acting,
        space: space_of(space)?.clone(),
        uri: space.as_str().to_string(),
    })
}

impl Asking {
    /// Refuses a write to a `repo` that is not the group's.
    fn own(&self, repo: &Did) -> Result<(), Error> {
        if repo.as_str() != self.acting.grant.group {
            return Err(forbidden("a token writes only its own group's repo"));
        }
        Ok(())
    }

    /// `at://` of a record of the group's in the space.
    fn record_uri(&self, collection: &str, rkey: &str) -> String {
        let (space, group) = (&self.uri, &self.acting.grant.group);
        format!("{space}/{group}/{collection}/{rkey}")
    }
}

/// Refuses a write to a collection the host publishes from a space's
/// configuration, in any repo and space.
fn unpublished(collection: &str) -> Result<(), Error> {
    if [PUBLISHED, MEMBER_RECORD].contains(&collection) {
        return Err(invalid(format!(
            "{collection} records are published from a space's configuration, never written"
        )));
    }
    Ok(())
}

/// A record of `collection` as a space keeps one: its `$type` the
/// collection, written or not; by the data model, a whole number however
/// written an integer, as the record goes on with it; at most
/// [`RECORD_MAX`] bytes of DRISL; and, if `validate` asks, of a lexicon
/// the host knows.
fn typed(collection: &str, value: Value, validate: Option<bool>) -> Result<Value, Error> {
    // An object, as the lexicon's check holds a record (`unknown`).
    let mut record: Map<String, Value> = serde_json::from_value(value).map_err(internal)?;
    let kind = record.entry("$type").or_insert_with(|| json!(collection));
    if kind.as_str() != Some(collection) {
        return Err(invalid(format!(
            "a record in {collection} has $type {collection}, not {kind}"
        )));
    }
    let value = Value::Object(record);
    let model = atproto::Value::from_json(&value).map_err(|e| invalid(e.to_string()))?;
    let size = drisl::encode(&model).len();
    if size > RECORD_MAX {
        return Err(invalid(format!(
            "a record is at most {RECORD_MAX} bytes of DRISL, not {size}"
        )));
    }
    if validate == Some(true) && validation(collection) == "unknown" {
        return Err(invalid(format!("no lexicon is known for {collection}")));
    }
    Ok(model.to_json())
}

/// `write` as a space takes it: of no published collection, and its
/// record as [`typed`] has it.
fn prepared(write: Write, validate: Option<bool>) -> Result<Write, Error> {
    unpublished(write.path().0)?;
    Ok(match write {
        Write::Create {
            collection,
            rkey,
            value,
        } => Write::Create {
            value: typed(&collection, value, validate)?,
            collection,
            rkey,
        },
        Write::Update {
            collection,
            rkey,
            value,
        } => Write::Update {
            value: typed(&collection, value, validate)?,
            collection,
            rkey,
        },
        Write::Delete { .. } => write,
    })
}

impl Host {
    /// Whether `writes`, as `put` has them, go on to be made in `space`,
    /// at `uri`. In a space of the group's own that is not here, never
    /// made or deleted, a write that would make a commit finds no space;
    /// the others, asked of the token's scope, make none.
    fn there(
        &self,
        acting: &Acting,
        uri: &str,
        space: &SpaceRef,
        writes: &[Write],
        put: bool,
    ) -> Result<bool, Error> {
        let group = &acting.grant.group;
        if space.authority != *group || self.store.space(uri).map_err(internal)?.is_some() {
            return Ok(true);
        }
        let paths = self.store.space_paths(group, uri).map_err(internal)?;
        let scoped = |w: &[Write]| self.scoped(acting, space, w);
        let asked = Asked {
            put,
            allow: Some(&scoped),
            ..Asked::default()
        };
        match resolve(writes, &paths, &asked)?.is_empty() {
            true => Ok(false),
            false => Err(Error::new(
                StatusCode::BAD_REQUEST,
                "SpaceNotFound",
                "the group has no such space",
            )),
        }
    }
}

/// Makes the writes `make` reads, in `space`, to `repo`, as `acting`, as
/// `put` has them and `validate` asks: the request, and the writes as made.
async fn space_writes(
    host: &Host,
    acting: Acting,
    space: &SpaceRefString,
    repo: &Did,
    make: impl FnOnce(&Host) -> Result<Vec<Write>, Error>,
    validate: Option<bool>,
    put: bool,
) -> Result<(Asking, Vec<Write>), Error> {
    let asking = asking(acting, space)?;
    let writes = make(host)?;
    asking.own(repo)?;
    let writes: Vec<Write> = writes
        .into_iter()
        .map(|w| prepared(w, validate))
        .collect::<Result<_, _>>()?;
    let Asking {
        acting, uri, space, ..
    } = &asking;
    host.spend_writes(&acting.grant.group, &writes)?;
    // Someone's inbox, where the group writes invites, is theirs.
    if is_inbox(space) {
        let made = host.write_invites(acting, space, writes).await?;
        return Ok((asking, made));
    }
    if host.there(acting, uri, space, &writes, put)? {
        host.write_as(acting, uri, space, &writes, put, false)
            .await?;
    }
    Ok((asking, writes))
}

/// A record view of a space write: its URI, CID and validation, as
/// `validate` asked.
fn space_record_view(
    asking: &Asking,
    write: &Write,
    validate: Option<bool>,
) -> Result<in_space::create_record::Output, Error> {
    let (collection, rkey) = write.path();
    let value = write.value().expect("a record put holds its record");
    let uri = kept(&asking.record_uri(collection, rkey))?;
    let cid = record_cid(collection, value)?.into();
    let mut view = in_space::create_record::Output::new(uri, cid);
    view.validation_status = status(collection, validate).map(String::from);
    Ok(view)
}

pub async fn space_create_record(
    State(host): State<Arc<Host>>,
    Extension(acting): Extension<Acting>,
    Sent(input): Sent<in_space::create_record::Input>,
) -> Result<in_space::create_record::Output, Error> {
    let validate = input.validate;
    let make = |h: &Host| {
        Ok(vec![Write::Create {
            collection: input.collection.into(),
            rkey: key_or_next(h, input.rkey),
            value: input.record,
        }])
    };
    let (space, repo) = (&input.space, &input.repo);
    let made = space_writes(&host, acting, space, repo, make, validate, false).await;
    let (asking, writes) = made?;
    space_record_view(&asking, &writes[0], validate)
}

pub async fn space_put_record(
    State(host): State<Arc<Host>>,
    Extension(acting): Extension<Acting>,
    Sent(input): Sent<in_space::put_record::Input>,
) -> Result<in_space::put_record::Output, Error> {
    let validate = input.validate;
    let make = |_: &Host| {
        Ok(vec![Write::Update {
            collection: input.collection.into(),
            rkey: input.rkey.into(),
            value: input.record,
        }])
    };
    let (space, repo) = (&input.space, &input.repo);
    let made = space_writes(&host, acting, space, repo, make, validate, true).await;
    let (asking, writes) = made?;
    Ok(space_record_view(&asking, &writes[0], validate)?.into())
}

pub async fn space_delete_record(
    State(host): State<Arc<Host>>,
    Extension(acting): Extension<Acting>,
    Sent(input): Sent<in_space::delete_record::Input>,
) -> Result<in_space::delete_record::Output, Error> {
    let make = |_: &Host| {
        Ok(vec![Write::Delete {
            collection: input.collection.into(),
            rkey: input.rkey.into(),
        }])
    };
    let (space, repo) = (&input.space, &input.repo);
    space_writes(&host, acting, space, repo, make, None, true).await?;
    Ok(in_space::delete_record::Output::default())
}

impl Host {
    /// A delete of each record of `group`'s repo in `space`, at `uri`:
    /// but, in the group's own spaces, those the host alone writes, its
    /// published policy, its index, and a member list.
    fn clearing(&self, group: &str, uri: &str, space: &SpaceRef) -> Result<Vec<Write>, Error> {
        let records = self
            .store
            .space_list(group, uri, None, None, u32::MAX, true);
        let records = records.map_err(internal)?;
        let kept = [PUBLISHED, &format!("{NS}.space"), MEMBER_RECORD];
        let own = space.authority == group;
        Ok(records
            .into_iter()
            .filter(|r| !own || !kept.contains(&r.collection.as_str()))
            .map(|r| Write::Delete {
                collection: r.collection,
                rkey: r.rkey,
            })
            .collect())
    }
}

/// Deletes every record of the group's repo in the space a body names, as
/// one commit of deletes each checked as `applyWrites` checks one; in
/// someone's inbox, each invite taken back. Nothing to delete, no commit.
pub async fn space_clear_records(
    State(host): State<Arc<Host>>,
    Extension(acting): Extension<Acting>,
    Sent(input): Sent<in_space::clear_records::Input>,
) -> Result<in_space::clear_records::Output, Error> {
    let asking = asking(acting, &input.space)?;
    asking.own(&input.repo)?;
    let Asking {
        acting, uri, space, ..
    } = &asking;
    let group = &acting.grant.group;
    let writes = host.clearing(group, uri, space)?;
    if writes.is_empty() {
        return Ok(in_space::clear_records::Output::default());
    }
    host.spend_writes(group, &writes)?;
    if is_inbox(space) {
        for write in writes {
            host.write_invite(acting, space, write).await?;
        }
    } else {
        host.write_as(acting, uri, space, &writes, false, true)
            .await?;
    }
    Ok(in_space::clear_records::Output::default())
}

pub async fn space_apply_writes(
    State(host): State<Arc<Host>>,
    Extension(acting): Extension<Acting>,
    Sent(input): Sent<in_space::apply_writes::Input>,
) -> Result<in_space::apply_writes::Output, Error> {
    let validate = input.validate;
    let make = |h: &Host| listed(h, input.writes);
    let (space, repo) = (&input.space, &input.repo);
    let made = space_writes(&host, acting, space, repo, make, validate, false).await;
    let (asking, writes) = made?;
    let results: Result<Vec<Value>, _> = writes
        .iter()
        .map(|w| {
            let (collection, rkey) = w.path();
            result("space", asking.record_uri(collection, rkey), w, validate)
        })
        .collect();
    let results = results?;
    let mut out = in_space::apply_writes::Output::new();
    out.results = Some(lex::typed(Value::Array(results))?);
    Ok(out)
}

/// Who the token is for: the group, and that it is switched on.
pub async fn get_session(
    State(host): State<Arc<Host>>,
    Extension(acting): Extension<Acting>,
) -> Result<get_session::Output, Error> {
    let group = &acting.grant.group;
    let account = host.store.account(group).map_err(internal)?;
    let handle = account.map(|a| a.handle).unwrap_or_default();
    let active = host.deactivation(group)?.is_none();
    let mut out = get_session::Output::new(kept(&handle)?, kept(group)?);
    out.active = Some(active);
    if !active {
        out.status = Some("deactivated".into());
    }
    Ok(out)
}
