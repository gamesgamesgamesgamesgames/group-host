//! The `com.atproto.*` methods a PDS answers for its accounts' repos, and
//! the well-known documents that name the host and its groups.

use crate::Host;
use crate::blobs::sandboxed;
use crate::brand::uri;
use crate::schema::com::atproto::identity::resolve_handle;
use crate::schema::com::atproto::repo::{self, describe_repo, list_records};
use crate::schema::com::atproto::server::describe_server;
use crate::schema::com::atproto::sync::{
    self, get_latest_commit, get_repo_status, list_blobs, list_repos,
};
use crate::schema::org::atgrp::internal::check_address;
use crate::store::Record;
use crate::xrpc::internal;
use atproto::drisl;
use atproto::format::{CidString, FormatError, Tid};
use atproto::lex::{Raw, kept};
use atproto_server::Error;
use atproto_server::lexicon;
use atproto_server::methods::Reply;
use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;

/// The most a JSON answer from another server is read to.
pub const ANSWER_AT_MOST: usize = 16 * 1024 * 1024;
/// The most a repo, or a repo in a space, brought from another server is
/// read to.
pub const REPO_AT_MOST: usize = 256 * 1024 * 1024;
/// A repo, or a record with its proof, as `com.atproto.sync` answers one.
const CAR: &str = "application/vnd.ipld.car";

pub(crate) type Params = HashMap<String, String>;

pub(crate) fn invalid(message: impl Into<String>) -> Error {
    Error::new(StatusCode::BAD_REQUEST, "InvalidRequest", message)
}

/// A cursor this host never gave, as a list whose lexicon names
/// `InvalidCursor` refuses it.
pub(crate) fn invalid_cursor() -> Error {
    Error::new(
        StatusCode::BAD_REQUEST,
        "InvalidCursor",
        "a cursor this host gave",
    )
}

fn repo_not_found(repo: &str) -> Error {
    Error::new(
        StatusCode::BAD_REQUEST,
        "RepoNotFound",
        format!("no repo {repo} here"),
    )
}

/// The DID of the account `repo` names, by DID or handle.
/// Refused for an account switched off.
fn did_of(host: &Host, repo: &str) -> Result<String, Error> {
    let account = host.store.account(repo).map_err(internal)?;
    let did = account.map(|a| a.did).ok_or_else(|| repo_not_found(repo))?;
    host.active(&did)?;
    Ok(did)
}

/// A record of `did`'s, as the repo's reads show it: its address, its
/// CID and its value.
fn view(did: &str, r: &Record) -> Result<list_records::Record, Error> {
    let value = drisl::decode(&r.value)
        .expect("a record the host wrote")
        .to_json();
    let uri = kept(&format!("at://{did}/{}/{}", r.collection, r.rkey))?;
    Ok(list_records::Record::new(uri, r.cid.into(), value))
}

/// Each of `texts`, as the format `T` its lexicon gives it.
fn all<T: TryFrom<String, Error = FormatError>>(texts: &[String]) -> Result<Vec<T>, Error> {
    let typed = texts.iter().map(String::as_str).map(kept);
    Ok(typed.collect::<Result<_, _>>()?)
}

/// Whether an address under this host's domain is free for a new group:
/// no account's handle here, nor kept by a group as its address, nor
/// reserved. Anyone may ask, as anyone may resolve a handle.
pub async fn check_address(
    State(host): State<Arc<Host>>,
    lexicon::Params(p): lexicon::Params<check_address::Params>,
) -> Result<check_address::Output, Error> {
    let address = p.address.to_ascii_lowercase();
    let label = address.strip_suffix(&host.config.handle_domain);
    let ours = label.is_some_and(|l| !l.is_empty() && !l.contains('.'));
    if !ours {
        return Err(invalid(format!(
            "an address is one label under {}",
            host.config.handle_domain
        )));
    }
    let available = !host.held_here(&address)? && !host.reserved_address(&address);
    Ok(check_address::Output::new(address, available))
}

/// The host as a PDS describes itself: its DID, the domain whose names it
/// gives its groups, whether it starts them only for those an invite code
/// or an operator admitted, and its operator's policies and address, as
/// far as set. Nobody signs up here: a group is made for someone.
pub async fn describe_server(
    State(host): State<Arc<Host>>,
) -> Result<describe_server::Output, Error> {
    let (config, b) = (&host.config, &host.config.brand);
    let domains = vec![config.handle_domain.clone()];
    let mut out = describe_server::Output::new(kept(&config.service_did)?, domains);
    out.invite_code_required = Some(config.invite_required);
    out.blob_upload_limit = Some(config.blob_upload_limit as i64);
    let mut links = describe_server::Links::new();
    links.privacy_policy = uri(&b.privacy_policy)?;
    links.terms_of_service = uri(&b.terms_of_service)?;
    out.links = Some(links);
    let mut contact = describe_server::Contact::new();
    contact.email = b.contact_email.clone();
    out.contact = Some(contact);
    Ok(out)
}

pub async fn describe_repo(
    State(host): State<Arc<Host>>,
    lexicon::Params(p): lexicon::Params<describe_repo::Params>,
) -> Result<describe_repo::Output, Error> {
    let repo = p.repo.as_str();
    let account = host.store.account(repo).map_err(internal)?;
    let account = account.ok_or_else(|| repo_not_found(repo))?;
    let doc = host.plc.document(&account.did).await.map_err(internal)?;
    let collections = host.store.collections(&account.did).map_err(internal)?;
    let (handle, did) = (kept(&account.handle)?, kept(&account.did)?);
    let collections = all(&collections)?;
    Ok(describe_repo::Output::new(
        handle,
        did,
        doc,
        collections,
        true,
    ))
}

pub async fn get_record(
    State(host): State<Arc<Host>>,
    lexicon::Params(p): lexicon::Params<repo::get_record::Params>,
) -> Result<repo::get_record::Output, Error> {
    let did = did_of(&host, p.repo.as_str())?;
    let (collection, rkey) = (p.collection.as_str(), p.rkey.as_str());
    let found = host
        .store
        .record(&did, collection, rkey)
        .map_err(internal)?;
    // A `cid` asks for that version, which is only ever the one here.
    let found = found.filter(|r| {
        p.cid
            .as_ref()
            .is_none_or(|c| c.as_str() == r.cid.to_string())
    });
    let not_found = || {
        Error::new(
            StatusCode::BAD_REQUEST,
            "RecordNotFound",
            format!("no record {collection}/{rkey}"),
        )
    };
    let record = view(&did, &found.ok_or_else(not_found)?)?;
    let mut out = repo::get_record::Output::new(record.uri, record.value);
    out.cid = Some(record.cid);
    Ok(out)
}

pub async fn list_records(
    State(host): State<Arc<Host>>,
    lexicon::Params(p): lexicon::Params<list_records::Params>,
) -> Result<list_records::Output, Error> {
    let did = did_of(&host, p.repo.as_str())?;
    // 1 to 100, as its lexicon holds it.
    let limit = p.limit as u32;
    let reverse = p.reverse.unwrap_or_default();
    let records = host
        .store
        .list(
            &did,
            p.collection.as_str(),
            p.cursor.as_deref(),
            limit,
            reverse,
        )
        .map_err(internal)?;
    // A full page may have more after it.
    let cursor = records
        .last()
        .filter(|_| records.len() == limit as usize)
        .map(|r| r.rkey.clone());
    let mut views = Vec::with_capacity(records.len());
    for r in &records {
        views.push(view(&did, r)?);
    }
    let mut out = list_records::Output::new(views);
    out.cursor = cursor;
    Ok(out)
}

pub async fn get_repo(
    State(host): State<Arc<Host>>,
    lexicon::Params(p): lexicon::Params<sync::get_repo::Params>,
) -> Result<Reply<Raw>, Error> {
    let did = &did_of(&host, p.did.as_str())?;
    let car = host.export(did).map_err(internal)?;
    Ok(Reply::bytes(CAR, car))
}

/// A record with the proof of it, or of its absence, from the repo's
/// signed commit: a CAR, as a PDS answers it.
pub async fn get_sync_record(
    State(host): State<Arc<Host>>,
    lexicon::Params(p): lexicon::Params<sync::get_record::Params>,
) -> Result<Reply<Raw>, Error> {
    let did = &did_of(&host, p.did.as_str())?;
    let car = host.record_proof(did, p.collection.as_str(), p.rkey.as_str());
    let car = car.map_err(internal)?;
    Ok(Reply::bytes(CAR, car))
}

pub async fn get_latest_commit(
    State(host): State<Arc<Host>>,
    lexicon::Params(p): lexicon::Params<get_latest_commit::Params>,
) -> Result<get_latest_commit::Output, Error> {
    let did = &did_of(&host, p.did.as_str())?;
    let head = host.store.head(did).map_err(internal)?;
    let head = head.expect("an account has a repo");
    let rev = kept(&head.rev)?;
    Ok(get_latest_commit::Output::new(head.cid.into(), rev))
}

/// Whether a repo here is active, as a PDS says it: its `rev` while it
/// is, its `status` while it is switched off. A deleted account is gone
/// from the host, so it answers `RepoNotFound`, as the reference PDS does.
pub async fn get_repo_status(
    State(host): State<Arc<Host>>,
    lexicon::Params(p): lexicon::Params<get_repo_status::Params>,
) -> Result<get_repo_status::Output, Error> {
    let did = p.did.as_str();
    let account = host.store.account(did).map_err(internal)?;
    let did = account.map(|a| a.did).ok_or_else(|| repo_not_found(did))?;
    if host.deactivation(&did)?.is_some() {
        let mut out = get_repo_status::Output::new(kept(&did)?, false);
        out.status = Some("deactivated".into());
        return Ok(out);
    }
    let head = host.store.head(&did).map_err(internal)?;
    let head = head.expect("an account has a repo");
    let mut out = get_repo_status::Output::new(kept(&did)?, true);
    out.rev = Some(kept(&head.rev)?);
    Ok(out)
}

/// The repos here, a page at a time: 1 to 1000, 500 unless asked, as the
/// lexicon holds it; a relay crawling the host asks for 1000.
pub async fn list_repos(
    State(host): State<Arc<Host>>,
    lexicon::Params(p): lexicon::Params<list_repos::Params>,
) -> Result<list_repos::Output, Error> {
    let limit = p.limit as u32;
    let repos = host
        .store
        .accounts(p.cursor.as_deref(), limit)
        .map_err(internal)?;
    let cursor = repos
        .last()
        .filter(|_| repos.len() == limit as usize)
        .map(|(did, _)| did.clone());
    let mut views = Vec::with_capacity(repos.len());
    for (did, head) in &repos {
        let mut repo = list_repos::Repo::new(kept(did)?, head.cid.into(), kept(&head.rev)?);
        repo.active = Some(true);
        if host.deactivation(did).ok().flatten().is_some() {
            repo.active = Some(false);
            repo.status = Some("deactivated".into());
        }
        views.push(repo);
    }
    let mut out = list_repos::Output::new(views);
    out.cursor = cursor;
    Ok(out)
}

/// The DID a handle names: an account's here, or for someone signed in,
/// anyone's. Who calls is read only for a handle not here, so it is not
/// found first: a stranger's refused token does not stop a lookup here.
pub async fn resolve_handle(
    State(host): State<Arc<Host>>,
    headers: HeaderMap,
    lexicon::Params(p): lexicon::Params<resolve_handle::Params>,
) -> Result<resolve_handle::Output, Error> {
    let handle = p.handle.as_str().to_ascii_lowercase();
    let account = host.store.account(&handle).map_err(internal)?;
    let mut did = account.filter(|a| a.handle == handle).map(|a| a.did);
    // Anyone else's, as a PDS resolves them, for someone signed in: the
    // host asks the handle's own server, which no stranger sends it to.
    let lxm = "com.atproto.identity.resolveHandle";
    if did.is_none()
        && crate::group_api::caller(&host, &headers, lxm)
            .await?
            .is_some()
    {
        did = host.identity.resolve_handle(&handle).await.ok();
    }
    let not_found = || {
        Error::new(
            StatusCode::BAD_REQUEST,
            "HandleNotFound",
            format!("no account {handle} we can find"),
        )
    };
    let did = did.ok_or_else(not_found)?;
    Ok(resolve_handle::Output::new(kept(&did)?))
}

/// A blob a record in the account's public repo references, served as a
/// download: a browser neither sniffs nor runs it. A blob only records in
/// spaces hold is not the public repo's, and is fetched from its space.
pub async fn get_blob(
    State(host): State<Arc<Host>>,
    lexicon::Params(p): lexicon::Params<sync::get_blob::Params>,
) -> Result<Reply<Raw>, Error> {
    let did = did_of(&host, p.did.as_str())?;
    let cid = p.cid.to_cid().map_err(|e| invalid(format!("cid: {e}")))?;
    let public = host.store.held_publicly(&did, &cid);
    let found = match public.map_err(internal)? {
        true => host.read_blob(&did, &cid).await.map_err(internal)?,
        false => None,
    };
    let not_found = || {
        Error::new(
            StatusCode::BAD_REQUEST,
            "BlobNotFound",
            format!("no blob {cid} here"),
        )
    };
    let (blob, bytes) = found.ok_or_else(not_found)?;
    Ok(sandboxed(Reply::bytes(blob.mime_type, bytes)))
}

/// The blobs a repo's records hold, a page at a time: 1 to 1000, 500
/// unless asked, as the lexicon holds it.
pub async fn list_blobs(
    State(host): State<Arc<Host>>,
    lexicon::Params(p): lexicon::Params<list_blobs::Params>,
) -> Result<list_blobs::Output, Error> {
    let did = did_of(&host, p.did.as_str())?;
    let limit = p.limit as u32;
    let since = p.since.as_ref().map(Tid::as_str);
    let cids = host
        .store
        .list_blobs(&did, since, p.cursor.as_deref(), limit)
        .map_err(internal)?;
    let cursor = cids
        .last()
        .filter(|_| cids.len() == limit as usize)
        .map(ToString::to_string);
    let mut out = list_blobs::Output::new(cids.into_iter().map(CidString::from).collect());
    out.cursor = cursor;
    Ok(out)
}

/// The host's own DID document, when its DID is a `did:web` of its address.
pub async fn did_json(State(host): State<Arc<Host>>) -> Result<Json<Value>, StatusCode> {
    let did = &host.config.service_did;
    if atproto::did::web_host(did).is_err() {
        return Err(StatusCode::NOT_FOUND);
    }
    // Its groups' PDS, and the service an app reaches through a person's
    // PDS, by `atproto-proxy: <did>#atgrp`, to act as them here.
    let url = host.config.public_url.as_str();
    let services = [
        ("#atproto_pds", "AtprotoPersonalDataServer", url),
        ("#atgrp", "AtgrpGroupHost", url),
    ];
    Ok(Json(atproto::did::service_document(
        did,
        &host.secrets.signing.public(),
        &services,
    )))
}

/// A group's handle, as its own address answers it: the DID its account is.
pub async fn atproto_did(
    State(host): State<Arc<Host>>,
    headers: HeaderMap,
) -> Result<String, StatusCode> {
    let asked = headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or_default();
    let handle = asked
        .split(':')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let account = host.store.account(&handle);
    let account = account.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    account
        .filter(|a| a.handle == handle)
        .map(|a| a.did)
        .ok_or(StatusCode::NOT_FOUND)
}
