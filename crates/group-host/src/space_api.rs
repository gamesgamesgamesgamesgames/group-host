//! The `com.atproto.space.*` methods a repo host answers for its accounts'
//! repos in spaces: reading them, for whoever holds a credential the
//! space's authority issued, each answer vouched for with a MAC (an HTTP
//! Message Signature) under a secret agreed for the request; and being told
//! credentials are revoked.

use crate::Host;
use crate::api::invalid;
use crate::blobs::sandboxed;
use crate::oauth_resource::Acting;
use crate::schema::com::atproto::space::{
    defs, get_blob, get_latest_commit, get_record, get_repo, list_blobs, list_records,
    list_repo_ops, notify_credentials_revoked,
};
use crate::store::{Account, Record, SpaceHead};
use crate::time::now_millis;
use crate::token_writes::missing;
use crate::xrpc::internal;
use atproto::drisl::Bytes;
use atproto::format::{Did, SpaceRefString};
use atproto::jose;
use atproto::lex::{Raw, kept};
use atproto::space::{
    COMMIT_MAC, COMMIT_VERSION, Commit, LtHash, MacRequest, RECORD_MAC, SpaceRecordUri, SpaceRef,
    decapsulate, mac_headers, read_accept_signature, record_header, star,
};
use atproto::space_auth::{self, CLOCK_SKEW, CREDENTIAL_MAX_AGE, Expect, Kind, TokenError};
use atproto::{Cid, drisl, syntax};
use atproto_server::Error;
use atproto_server::lexicon::Params;
use atproto_server::methods::{Answer, Reply, Sent};
use axum::Extension;
use axum::extract::{FromRequestParts, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use serde_json::Value;
use std::sync::Arc;

/// The method an authority revokes credentials with.
pub const NOTIFY_REVOKED: &str = "com.atproto.space.notifyCredentialsRevoked";

pub(crate) fn unauthorized(code: &'static str, message: impl Into<String>) -> Error {
    Error::new(StatusCode::UNAUTHORIZED, code, message)
}

pub(crate) fn refused(e: TokenError) -> Error {
    unauthorized(e.code, e.message)
}

pub(crate) fn now() -> u64 {
    now_millis() as u64 / 1000
}

/// The space `uri` names, as its format read it: `InvalidRequest`, as
/// for no space, for one with a `#fragment`, which the lexicon's format
/// takes and which names a part of a space, not one.
pub(crate) fn space_of(uri: &SpaceRefString) -> Result<&SpaceRef, Error> {
    match uri.fragment() {
        Some(_) => Err(invalid(format!("not a space: {uri}"))),
        None => Ok(uri.space()),
    }
}

/// What a read in a space asks of: the account whose repo it is, and the
/// space, once the caller's credential lets them read it, or the
/// account's own session reads its own repo there.
struct Asked {
    account: Account,
    space: String,
    /// Asked with the account's own session, not a space credential.
    session: bool,
}

/// The token of `headers`' `Authorization` under `scheme` (upper case),
/// read as the reference reads the header: none without one, with an
/// empty one, or with one of another scheme it knows (`Bearer`, `DPoP`,
/// `Basic`, `Atproto-Space-Credential`), matched whatever its case; one
/// not two words, or of a scheme it does not know, refused (400
/// `InvalidToken`).
fn authorization<'a>(headers: &'a HeaderMap, scheme: &str) -> Result<Option<&'a str>, Error> {
    // A value not ASCII is no two words.
    let value = headers
        .get(header::AUTHORIZATION)
        .map(|v| v.to_str().unwrap_or("-"));
    let Some(value) = value.filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    let words: Vec<&str> = value.split(' ').collect();
    let [named, token] = words[..] else {
        let said = "Malformed authorization header";
        return Err(Error::invalid_request(said).named("InvalidToken"));
    };
    match named.to_ascii_uppercase().as_str() {
        s if s == scheme => Ok(Some(token)),
        "BEARER" | "DPOP" | "BASIC" | "ATPROTO-SPACE-CREDENTIAL" => Ok(None),
        _ => {
            let said = format!("Unsupported authorization type: {named}");
            Err(Error::invalid_request(said).named("InvalidToken"))
        }
    }
}

/// The request's space credential (`Authorization:
/// Atproto-Space-Credential <jwt>`), as far as it is checked without the
/// call's parameters: issued by the space's authority, unrevoked, and the
/// request signed with the key it is bound to. A header not two words, or
/// of a scheme the reference does not know, is a bad request
/// (`InvalidToken`); none, or one of another scheme it knows,
/// `MissingJwt`. Found before the call's lexicon check
/// (`Methods::auth_first_for`), as the reference checks who calls before
/// what they sent, then taken by the handler as
/// `Extension<SpaceCredential>`; whether it is for the space and repo the
/// call names is [`SpaceCredential::holds`]'s.
#[derive(Clone)]
pub struct SpaceCredential {
    /// The space it was issued for, its `sub`.
    space: String,
    /// The repo the request was signed for (`Atproto-Space-Audience`).
    audience: String,
}

impl SpaceCredential {
    async fn of(host: &Host, headers: &HeaderMap) -> Result<SpaceCredential, Error> {
        let text = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
        let jwt = authorization(headers, "ATPROTO-SPACE-CREDENTIAL")?;
        let jwt = jwt.ok_or_else(|| unauthorized("MissingJwt", "missing space credential"))?;
        let (_, token) = space_auth::parse(Kind::Credential, jwt).map_err(refused)?;
        if !syntax::is_did(&token.iss) {
            return Err(unauthorized(
                "BadJwt",
                "space credential issuer is not a DID",
            ));
        }
        let issued_for = SpaceRef::parse(&token.sub)
            .map_err(|_| unauthorized("BadJwtSub", "space credential subject is not a space"))?;
        if token.iss != issued_for.authority {
            return Err(unauthorized(
                "BadJwtIss",
                "space credential issuer is not the space authority",
            ));
        }
        // The space it is for is held to the one asked for last, as the
        // reference does: a credential for another space is a bad
        // request, not a bad token.
        let expect = Expect {
            aud: None,
            sub: None,
        };
        let check = |key: &atproto::PublicKey| {
            space_auth::verify(Kind::Credential, jwt, key, &expect, now())
        };
        let checked = host.identity.with_key(&token.iss, check).await;
        let no_key = |e| {
            unauthorized(
                "BadJwtIss",
                format!("no signing key for {}: {e}", token.iss),
            )
        };
        checked.map_err(no_key)?.map_err(refused)?;
        let audience = text("atproto-space-audience").filter(|a| syntax::is_did(a));
        let audience = audience.ok_or_else(|| {
            unauthorized("BadSpaceSignature", "missing or invalid space audience DID")
        })?;
        let cnf = token.cnf.as_deref().unwrap_or_default();
        space_auth::verify_request(text, cnf).map_err(refused)?;
        let revoked = host.store.revoked(&token.sub, &token.jti, now() as i64);
        if revoked.map_err(internal)? {
            return Err(unauthorized(
                "CredentialRevoked",
                "space credential has been revoked",
            ));
        }
        Ok(SpaceCredential {
            space: token.sub,
            audience: audience.to_string(),
        })
    }

    /// Refuses the credential unless it reads `repo` in `space`: signed
    /// for another repo, `BadSpaceAudience`; for another space,
    /// `InvalidCredential`.
    pub(crate) fn holds(&self, space: &str, repo: &str) -> Result<(), Error> {
        if self.audience != repo {
            return Err(unauthorized(
                "BadSpaceAudience",
                "the space audience is not the repo asked for",
            ));
        }
        if self.space != space {
            return Err(Error::new(
                StatusCode::BAD_REQUEST,
                "InvalidCredential",
                "the space credential is not for this space",
            ));
        }
        Ok(())
    }
}

impl FromRequestParts<Arc<Host>> for SpaceCredential {
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, host: &Arc<Host>) -> Result<Self, Error> {
        SpaceCredential::of(host, &parts.headers).await
    }
}

/// Who reads a repo in a space: a session of a group (DPoP, or an app
/// password's bearer token), reading its own repo there, as an account's
/// session reads its own repo on a PDS; or whoever holds a space
/// credential. Found first as [`SpaceCredential`] is; which space and
/// repo it reads is [`asked`]'s.
#[derive(Clone)]
pub enum Reader {
    Session(Box<Acting>),
    Credential(SpaceCredential),
}

impl FromRequestParts<Arc<Host>> for Reader {
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, host: &Arc<Host>) -> Result<Self, Error> {
        let scheme = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok());
        let scheme = scheme
            .and_then(|a| a.split_once(' '))
            .map(|(s, _)| s.to_ascii_lowercase());
        match matches!(scheme.as_deref(), Some("bearer" | "dpop")) {
            true => {
                let (verb, path) = (parts.method.as_str(), parts.uri.path());
                let acting = host.acting(&parts.headers, verb, path)?;
                Ok(Reader::Session(Box::new(acting)))
            }
            false => Ok(Reader::Credential(
                SpaceCredential::of(host, &parts.headers).await?,
            )),
        }
    }
}

/// The space and repo a read names, once `reader` may read it: a space
/// credential for them, or a session of the group whose repo it is,
/// whose scope reads its own records there. A space with a `#fragment`,
/// which the lexicon's check takes, is none ([`space_of`]).
async fn asked(
    host: &Host,
    reader: Reader,
    space: &SpaceRefString,
    repo: &Did,
) -> Result<Asked, Error> {
    let space = space_of(space)?;
    let repo = repo.as_str();
    let session = match reader {
        Reader::Session(acting) => {
            if acting.grant.group != repo {
                return Err(no_repo(repo));
            }
            if !acting.permissions.space(space, None, "read_self") {
                return Err(missing(format!("space:{}?action=read_self", space.kind)));
            }
            // And a member who reads it now: in its own space as the policy
            // says; in another's, one who may act as the group anywhere. In
            // a space of its own never made, there is nothing to read, and
            // the read answers so, as on a PDS.
            let (group, member) = (&acting.grant.group, &acting.grant.member);
            let uri = space.to_string();
            let hosted = host.store.space(&uri).map_err(internal)?;
            let reads = match (space.authority == *group, hosted) {
                (true, Some(hosted)) => {
                    host.member_reads(&uri, &hosted, member).map_err(internal)?
                }
                (true, None) => true,
                (false, _) => host.may_issue(group, member)?,
            };
            if !reads {
                return Err(not_authorized());
            }
            true
        }
        Reader::Credential(credential) => {
            credential.holds(&space.to_string(), repo)?;
            false
        }
    };
    let account = host.store.account(repo).map_err(internal)?;
    let account = account
        .filter(|a| a.did == repo)
        .ok_or_else(|| no_repo(repo))?;
    host.active(&account.did)?;
    let space = space.to_string();
    Ok(Asked {
        account,
        space,
        session,
    })
}

fn no_repo(repo: &str) -> Error {
    Error::new(
        StatusCode::BAD_REQUEST,
        "RepoNotFound",
        format!("no repo {repo} here"),
    )
}

fn not_authorized() -> Error {
    Error::new(
        StatusCode::FORBIDDEN,
        "NotAuthorized",
        "you do not read this space",
    )
}

/// A MAC a read asks for, and the secret agreed with its key share.
struct Mac {
    request: MacRequest,
    profile: &'static str,
    secret: [u8; 32],
}

fn bad_mac(message: impl Into<String>) -> Error {
    Error::new(StatusCode::BAD_REQUEST, "InvalidSpaceMac", message)
}

fn bad_cursor(message: &str) -> Error {
    Error::new(StatusCode::BAD_REQUEST, "InvalidCursor", message)
}

/// The MAC of `profile` the request's `Accept-Signature` asks for. A read
/// with a space credential must ask for one; the account's own session
/// may ask for none, and a header that asks for none of `profile`, as one
/// tagged otherwise or empty does, asks for none.
fn mac(headers: &HeaderMap, asked: &Asked, profile: &'static str) -> Result<Option<Mac>, Error> {
    let request = match headers.get("accept-signature").map(|v| v.to_str()) {
        None => None,
        Some(Err(_)) => return Err(bad_mac("an Accept-Signature that is not a Dictionary")),
        Some(Ok(header)) => {
            read_accept_signature(header, profile).map_err(|e| bad_mac(e.message()))?
        }
    };
    let request = match (request, asked.session) {
        (Some(request), _) => request,
        (None, true) => return Ok(None),
        (None, false) => {
            let message = format!("a MAC must be asked for with tag \"{profile}\"");
            return Err(bad_mac(message));
        }
    };
    let account = &asked.account;
    // The share is a P-256 key, as reading the request checked, and so is
    // every account's KEM key.
    let secret = decapsulate(&account.kem, &request.key_share).expect("a P-256 key share");
    Ok(Some(Mac {
        request,
        profile,
        secret,
    }))
}

/// `output`, an answer for one reader: not kept by a shared cache, and
/// varying with the credential and the MAC asked for; with a MAC,
/// `vouched` the covered header's value, and the MAC's headers exposed
/// to a browser app.
fn private<O>(output: O, vouched: Option<(&Mac, String)>) -> Answer<O> {
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("private"));
    headers.insert(
        header::VARY,
        HeaderValue::from_static("authorization, accept-signature"),
    );
    if let Some((mac, value)) = vouched {
        let expose = format!("{}, signature-input, signature", mac.profile);
        headers.insert(
            header::ACCESS_CONTROL_EXPOSE_HEADERS,
            expose.parse().unwrap(),
        );
        // The covered header is the host's own, and the request was read
        // by `read_accept_signature`: a Dictionary holds both.
        let vouching = mac_headers(&mac.request, mac.profile, &value, &mac.secret);
        for (name, value) in vouching.expect("a MAC of a header the host wrote") {
            let name = HeaderName::try_from(name).expect("a MAC header's name");
            headers.insert(name, value.parse().expect("a MAC header is ASCII"));
        }
    }
    Answer { output, headers }
}

/// `answer`, a body of `kind` [`private`] answered, as bytes.
fn raw(answer: Answer<Vec<u8>>, kind: String) -> Reply<Raw> {
    let Answer { output, headers } = answer;
    let reply = Reply::bytes(kind, output);
    headers.iter().fold(reply, |r, (name, value)| {
        r.header(name.clone(), value.clone())
    })
}

/// The refusal of a read that may vouch for what it answers, once it is
/// past the reader's credential: varying with `Accept-Signature`
/// whatever it says, a refusal of the MAC asked for too.
fn varied(e: Error) -> Error {
    e.header(header::VARY, HeaderValue::from_static("accept-signature"))
}

/// The repo's commit, from its state.
fn commit(asked: &Asked, head: &SpaceHead) -> Commit {
    let hash = LtHash::from_state(&head.state).expect("a state the host wrote");
    Commit {
        repo: asked.account.did.clone(),
        space: asked.space.clone(),
        rev: head.rev.clone(),
        data: hash.digest(),
    }
}

/// A commit, as the space's methods show one.
fn commit_view(c: &Commit) -> Result<defs::Commit, Error> {
    let (repo, space, rev) = (kept(&c.repo)?, kept(&c.space)?, kept(&c.rev)?);
    let data = Bytes(c.data.to_vec());
    Ok(defs::Commit::new(COMMIT_VERSION, repo, space, rev, data))
}

fn no_repo_in(space: &str) -> Error {
    Error::new(
        StatusCode::BAD_REQUEST,
        "RepoNotFound",
        format!("no repo in {space}"),
    )
}

fn head(host: &Host, asked: &Asked) -> Result<SpaceHead, Error> {
    let head = host
        .store
        .space_head(&asked.account.did, &asked.space)
        .map_err(internal)?;
    head.ok_or_else(|| no_repo_in(&asked.space))
}

fn value(bytes: &[u8]) -> Value {
    drisl::decode(bytes)
        .expect("a record the host wrote")
        .to_json()
}

/// A record's URI in a space: the space's, then the repo and the path.
fn uri(asked: &Asked, collection: &str, rkey: &str) -> String {
    format!("{}/{}/{collection}/{rkey}", asked.space, asked.account.did)
}

pub async fn get_record(
    State(host): State<Arc<Host>>,
    Extension(reader): Extension<Reader>,
    Params(p): Params<get_record::Params>,
    headers: HeaderMap,
) -> Result<Answer<get_record::Output>, Error> {
    let asked = asked(&host, reader, &p.space, &p.repo).await?;
    record(&host, &p, &headers, &asked).map_err(varied)
}

/// One record, vouched for by its URI and CID if a MAC is asked for.
fn record(
    host: &Host,
    p: &get_record::Params,
    headers: &HeaderMap,
    asked: &Asked,
) -> Result<Answer<get_record::Output>, Error> {
    let mac = mac(headers, asked, RECORD_MAC)?;
    let (collection, rkey) = (p.collection.as_str(), p.rkey.as_str());
    let found = host
        .store
        .space_record(&asked.account.did, &asked.space, collection, rkey)
        .map_err(internal)?;
    let uri = uri(asked, collection, rkey);
    let record = found.ok_or_else(|| {
        Error::new(
            StatusCode::BAD_REQUEST,
            "RecordNotFound",
            format!("no record {uri}"),
        )
    })?;
    let vouched = record_header(&uri, &record.cid.to_string()).map_err(internal)?;
    let out = get_record::Output::new(kept(&uri)?, record.cid.into(), value(&record.value));
    Ok(private(out, mac.as_ref().map(|m| (m, vouched))))
}

/// Where a `listRecords` cursor, a record's URI, starts the page: the
/// paths of this repo's records below it. A client may build one for a
/// key, whose record need not be there; any other is refused.
fn below<'a>(cursor: &'a str, asked: &Asked) -> Result<&'a str, Error> {
    let repo = format!("{}/{}/", asked.space, asked.account.did);
    let named = SpaceRecordUri::parse(cursor).ok();
    let path = named.and(cursor.strip_prefix(&repo));
    path.ok_or_else(|| bad_cursor("the cursor is not a record of this repo"))
}

pub async fn list_records(
    State(host): State<Arc<Host>>,
    Extension(reader): Extension<Reader>,
    Params(p): Params<list_records::Params>,
) -> Result<Answer<list_records::Output>, Error> {
    let asked = asked(&host, reader, &p.space, &p.repo).await?;
    // 1 to 1000, as its lexicon holds it.
    let limit = p.limit as u32;
    let cursor = p.cursor.as_deref().map(|c| below(c, &asked)).transpose()?;
    let collection = p.collection.as_ref().map(|c| c.as_str());
    let did = &asked.account.did;
    let records = host
        .store
        .space_list(did, &asked.space, collection, cursor, limit, false)
        .map_err(internal)?;
    let cursor = records
        .last()
        .filter(|_| records.len() == limit as usize)
        .map(|r: &Record| uri(&asked, &r.collection, &r.rkey));
    let mut views = Vec::with_capacity(records.len());
    for r in &records {
        let mut view =
            list_records::Record::new(kept(&r.collection)?, kept(&r.rkey)?, r.cid.into());
        if !p.exclude_values {
            view.value = Some(value(&r.value));
        }
        views.push(view);
    }
    let mut out = list_records::Output::new(views);
    out.cursor = cursor;
    Ok(private(out, None))
}

/// The whole repo, as a STAR archive, its commit vouched for.
pub async fn get_repo(
    State(host): State<Arc<Host>>,
    Extension(reader): Extension<Reader>,
    Params(p): Params<get_repo::Params>,
    headers: HeaderMap,
) -> Result<Reply<Raw>, Error> {
    let asked = asked(&host, reader, &p.space, &p.repo).await?;
    repo_star(&host, &headers, &asked).map_err(varied)
}

fn repo_star(host: &Host, headers: &HeaderMap, asked: &Asked) -> Result<Reply<Raw>, Error> {
    let mac = mac(headers, asked, COMMIT_MAC)?;
    let head = head(host, asked)?;
    let records = host
        .store
        .space_records(&asked.account.did, &asked.space)
        .map_err(internal)?;
    let commit = commit(asked, &head);
    let vouched = commit.header().map_err(internal)?;
    let answer = private(star(&commit, &records), mac.as_ref().map(|m| (m, vouched)));
    Ok(raw(answer, "application/vnd.dasl.star".into()))
}

pub async fn get_latest_commit(
    State(host): State<Arc<Host>>,
    Extension(reader): Extension<Reader>,
    Params(p): Params<get_latest_commit::Params>,
    headers: HeaderMap,
) -> Result<Answer<get_latest_commit::Output>, Error> {
    let asked = asked(&host, reader, &p.space, &p.repo).await?;
    latest_commit(&host, &headers, &asked).map_err(varied)
}

fn latest_commit(
    host: &Host,
    headers: &HeaderMap,
    asked: &Asked,
) -> Result<Answer<get_latest_commit::Output>, Error> {
    let mac = mac(headers, asked, COMMIT_MAC)?;
    let commit = commit(asked, &head(host, asked)?);
    let out = get_latest_commit::Output::new(commit_view(&commit)?);
    let vouched = commit.header().map_err(internal)?;
    Ok(private(out, mac.as_ref().map(|m| (m, vouched))))
}

/// The changes after `since`, a page at a time; each page carries the
/// repo's current commit, vouched for, for the syncer to check its running
/// set hash against once it reaches the last.
pub async fn list_repo_ops(
    State(host): State<Arc<Host>>,
    Extension(reader): Extension<Reader>,
    Params(p): Params<list_repo_ops::Params>,
    headers: HeaderMap,
) -> Result<Answer<list_repo_ops::Output>, Error> {
    let asked = asked(&host, reader, &p.space, &p.repo).await?;
    repo_ops(&host, &p, &headers, &asked).map_err(varied)
}

fn repo_ops(
    host: &Host,
    p: &list_repo_ops::Params,
    headers: &HeaderMap,
    asked: &Asked,
) -> Result<Answer<list_repo_ops::Output>, Error> {
    let mac = mac(headers, asked, COMMIT_MAC)?;
    // 1 to 1000, as its lexicon holds it.
    let limit = p.limit as u32;
    let after = match &p.cursor {
        Some(c) => c
            .split_once('/')
            .and_then(|(rev, idx)| Some((rev, idx.parse().ok()?)))
            .ok_or_else(|| bad_cursor("malformed cursor"))?,
        // Every op of a revision after `since`, or every op.
        None => (p.since.as_ref().map_or("", |s| s.as_str()), i64::MAX),
    };
    let (ops, head) = host
        .store
        .space_ops(&asked.account.did, &asked.space, after, limit)
        .map_err(internal)?;
    let head = head.ok_or_else(|| no_repo_in(&asked.space))?;
    let commit = commit(asked, &head);
    // A full page may not be the end: a cursor to go on from.
    let cursor = ops
        .last()
        .filter(|_| ops.len() == limit as usize)
        .map(|op| format!("{}/{}", op.rev, op.idx));
    let mut entries = Vec::with_capacity(ops.len());
    for op in &ops {
        let (rev, collection, rkey) = (kept(&op.rev)?, kept(&op.collection)?, kept(&op.rkey)?);
        let mut entry = list_repo_ops::OpEntry::new(rev, collection, rkey);
        entry.cid = op.cid.map(Into::into);
        entry.prev = op.prev.map(Into::into);
        entry.value = op.value.as_deref().filter(|_| !p.exclude_values).map(value);
        entries.push(entry);
    }
    let mut out = list_repo_ops::Output::new(entries, commit_view(&commit)?);
    out.cursor = cursor;
    let vouched = commit.header().map_err(internal)?;
    Ok(private(out, mac.as_ref().map(|m| (m, vouched))))
}

/// A blob a record of the repo in the space references, served as a
/// download, as `com.atproto.sync.getBlob` serves one. Its CID, as the
/// lexicon's check holds it, may be one atproto does not bless (version
/// 0, say): `InvalidRequest`.
pub async fn get_blob(
    State(host): State<Arc<Host>>,
    Extension(reader): Extension<Reader>,
    Params(p): Params<get_blob::Params>,
) -> Result<Reply<Raw>, Error> {
    let asked = asked(&host, reader, &p.space, &p.repo).await?;
    let cid = Cid::parse(p.cid.as_str()).map_err(|e| invalid(format!("cid: {e}")))?;
    let not_found = || {
        Error::new(
            StatusCode::BAD_REQUEST,
            "BlobNotFound",
            format!("no blob {cid} in this repo"),
        )
    };
    // Whether a blob no record here references exists is not the reader's.
    let did = &asked.account.did;
    let referenced = host.store.space_has_blob(did, &asked.space, &cid);
    if !referenced.map_err(internal)? {
        return Err(not_found());
    }
    let found = host.read_blob(did, &cid).await.map_err(internal)?;
    let (blob, bytes) = found.ok_or_else(not_found)?;
    // A download, never shown in place.
    let download = format!("attachment; filename=\"{cid}\"");
    let download = HeaderValue::try_from(download).expect("a CID is ASCII");
    let answer = raw(private(bytes, None), blob.mime_type);
    Ok(sandboxed(answer).header(header::CONTENT_DISPOSITION, download))
}

pub async fn list_blobs(
    State(host): State<Arc<Host>>,
    Extension(reader): Extension<Reader>,
    Params(p): Params<list_blobs::Params>,
) -> Result<Answer<list_blobs::Output>, Error> {
    let asked = asked(&host, reader, &p.space, &p.repo).await?;
    // 1 to 1000, as its lexicon holds it.
    let limit = p.limit as u32;
    let cids = host
        .store
        .space_blobs(&asked.account.did, &asked.space, p.cursor.as_deref(), limit)
        .map_err(internal)?;
    let cursor = cids
        .last()
        .filter(|_| cids.len() == limit as usize)
        .map(ToString::to_string);
    let mut out = list_blobs::Output::new(cids.into_iter().map(Into::into).collect());
    out.cursor = cursor;
    Ok(private(out, None))
}

/// Who a service-auth token says calls: its `iss` as written, a service's
/// `#fragment` and all, and its `aud`, if it names one.
#[derive(Clone)]
pub(crate) struct Called {
    pub iss: String,
    pub aud: Option<String>,
}

impl Called {
    /// The account calling: `iss` without a service's `#fragment`.
    pub fn account(&self) -> &str {
        self.iss.split('#').next().unwrap_or_default()
    }
}

/// The request's service auth (`Authorization: Bearer`) for `lxm`,
/// checked as the reference's XRPC server checks one, in its order and
/// by its names: none, or a scheme it takes for something else (`Basic`,
/// `DPoP`, a space credential), `MissingJwt`; a scheme it does not know,
/// or a header not two words, 400 `InvalidToken`; then a token not three
/// parts of JSON with an `alg` and a numeric `exp`, `BadJwt`; of an OAuth
/// or DPoP `typ`, `BadJwtType`; lapsed, `JwtExpired`; an audience `ours`
/// refuses, its refusal, before any key is read; for another method,
/// `BadJwtLexiconMethod`; from no DID (or a DID and a service's
/// fragment), `BadJwtIss`; from one whose key cannot be read,
/// `AuthenticationRequired`; and not signed with that key, low-S or not,
/// `BadJwtSignature`.
pub(crate) async fn service_caller(
    host: &Host,
    headers: &HeaderMap,
    lxm: &str,
    ours: impl Fn(Option<&str>) -> Result<(), Error>,
) -> Result<Called, Error> {
    let token = authorization(headers, "BEARER")?;
    let token = token.ok_or_else(|| unauthorized("MissingJwt", "missing jwt"))?;
    let bad = || unauthorized("BadJwt", "poorly formatted jwt");
    let parts: Vec<&str> = token.split('.').collect();
    let [header, claims, signature] = parts[..] else {
        return Err(bad());
    };
    let header = jose::json_of(header).filter(|h| h["alg"].is_string());
    let header = header.ok_or_else(bad)?;
    if let Some(typ @ ("at+jwt" | "refresh+jwt" | "dpop+jwt")) = header["typ"].as_str() {
        let said = format!("Invalid jwt type \"{typ}\"");
        return Err(unauthorized("BadJwtType", said));
    }
    let claims = jose::json_of(claims).filter(|c| c["exp"].is_number());
    let claims = claims.ok_or_else(bad)?;
    // The reference's clock reads milliseconds: it is past at `exp` itself.
    if claims["exp"].as_f64().unwrap_or_default() <= now() as f64 {
        return Err(unauthorized("JwtExpired", "jwt expired"));
    }
    let aud = claims["aud"].as_str();
    ours(aud)?;
    if claims["lxm"].as_str() != Some(lxm) {
        let said = format!("a token not for {lxm}");
        return Err(unauthorized("BadJwtLexiconMethod", said));
    }
    let iss = claims["iss"].as_str().unwrap_or_default();
    let did = match iss.split_once('#') {
        Some((did, service)) if !service.is_empty() && !service.contains('#') => did,
        Some(_) => "",
        None => iss,
    };
    if !syntax::is_did(did) {
        return Err(unauthorized("BadJwtIss", "jwt iss is not a valid did"));
    }
    let signed = &token[..token.len() - signature.len() - 1];
    let signature = jose::unb64(signature).unwrap_or_default();
    let alg = header["alg"].as_str();
    let check = |key: &atproto::PublicKey| {
        let ok =
            alg == Some(key.curve().alg()) && key.verify_either_s(signed.as_bytes(), &signature);
        ok.then_some(()).ok_or(())
    };
    let checked = host.identity.with_key(did, check).await;
    let no_key = |e| unauthorized("AuthenticationRequired", format!("no key for {did}: {e}"));
    let checked = checked.map_err(no_key)?;
    let forged = |()| unauthorized("BadJwtSignature", "jwt signature does not match jwt issuer");
    checked.map_err(forged)?;
    Ok(Called {
        iss: iss.into(),
        aud: aud.map(String::from),
    })
}

/// Who calls the method the path names by service auth, checked as
/// [`service_caller`] checks it, with no audience of its own refused: run
/// before the call's lexicon check (`Methods::auth_first_for`), as the
/// reference checks the token before the input, then taken by the
/// handler as `Extension<ServiceCaller>`.
#[derive(Clone)]
pub(crate) struct ServiceCaller(pub Called);

impl FromRequestParts<Arc<Host>> for ServiceCaller {
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, host: &Arc<Host>) -> Result<Self, Error> {
        let lxm = atproto_server::method(parts.uri.path()).unwrap_or_default();
        let called = service_caller(host, &parts.headers, lxm, |_| Ok(())).await?;
        Ok(ServiceCaller(called))
    }
}

pub(crate) fn forbidden(message: &str) -> Error {
    Error::new(StatusCode::FORBIDDEN, "Forbidden", message)
}

/// A space's authority says credentials it issued are revoked: they read
/// no repo here until they would have lapsed anyway. The token is checked
/// first, then the input, then that its issuer, as written, is the
/// space's authority, and its audience an account here. A space with a
/// `#fragment`, which the lexicon's check takes, is none ([`space_of`]).
pub(crate) async fn notify_credentials_revoked(
    State(host): State<Arc<Host>>,
    Extension(ServiceCaller(called)): Extension<ServiceCaller>,
    Sent(input): Sent<notify_credentials_revoked::Input>,
) -> Result<(), Error> {
    let space = space_of(&input.space)?;
    // A service of the authority's (`did#fragment`) is not the authority.
    if called.iss != space.authority {
        return Err(forbidden("revocation issuer is not the space authority"));
    }
    let aud = called.aud.as_deref().unwrap_or_default();
    let hosted = host.store.account(aud).map_err(internal)?;
    if !hosted.is_some_and(|a| a.did == aud) {
        return Err(forbidden("revocation audience is not a repo hosted here"));
    }
    let until = now() + CREDENTIAL_MAX_AGE + 2 * CLOCK_SKEW;
    host.store
        .revoke(
            &space.to_string(),
            &input.credentials,
            until as i64,
            now() as i64,
        )
        .map_err(internal)?;
    Ok(())
}
