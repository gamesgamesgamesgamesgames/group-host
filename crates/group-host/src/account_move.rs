//! Moving an account here from the console: the host signs in to the
//! account at its own server, for the person moving it, and does each step
//! of `import.rs` and `import_space.rs` itself.
//!
//! The person, signed in to the console, signs in to the account too
//! (`/console/move/login`), approving at its server what a move needs and
//! no more: a `createAccount` token for this host, its identity, and
//! reading its own repos and files in spaces. The console's sign-in
//! (`console_login::sign_in`) begins it, and takes it back at the move's
//! own callback; its OAuth client keeps that session in the database, in
//! atproto-sqlite's sessions by the account, while its move is
//! ([`MOVING`]), and the host keeps which account each
//! person is moving, one at a time, until the move is finished or
//! forgotten, and then gives the session back. Its calls to the account's
//! server are that session's, DPoP-bound, refreshing it when it is about
//! to lapse, and once more when the server takes it as lapsed, as it may
//! while the server's code is in the mail; they are sent as the host's
//! long reads are, waited on while their answer keeps coming, as a file
//! or a repo copied takes longer than other calls.
//!
//! - `getAccountMove`: the account signed in for the caller to move, if
//!   any, and whether its move is started.
//! - `startAccountMove`: its token for this host, then the account and
//!   its spaces copied (`importAccount`, `importAccountSpace`), and its
//!   server asked to email the code that lets its identity move.
//! - `finishAccountMove`: with the code, its server signs the operation,
//!   and the move finishes (`completeImport`).
//! - `cancelAccountMove`: the session given back and forgotten, and an
//!   unfinished copy discarded.

use crate::Host;
use crate::api::{ANSWER_AT_MOST, REPO_AT_MOST};
use crate::config::Config;
use crate::group_api::Member;
use crate::migration::creds;
use crate::schema::org::atgrp::internal::{
    cancel_account_move, finish_account_move, get_account_move, start_account_move,
};
use crate::store::Store;
use crate::time::now_millis;
use crate::xrpc::internal;
use anyhow::Result;
use atproto::did;
use atproto::lex::typed;
use atproto_client::oauth::{self as login, Session};
use atproto_client::xrpc::{Auth, Malformed, Xrpc};
use atproto_client::{service_auth, space};
use atproto_server::Error;
use atproto_server::methods::Sent;
use atproto_server::sign_in::{Arrived, Begin, Keep};
use axum::Extension;
use axum::extract::{Query, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;

/// Where a move's sign-in comes back to.
pub(crate) const MOVE_CALLBACK: &str = "/console/move/callback";

/// How long the host keeps an account's session for a move not finished.
const KEPT_FOR: i64 = 24 * 60 * 60_000;

/// While the console's client keeps a session: while its account, the
/// session's id (`?1`), is being moved here. One whose move was
/// finished, cancelled or swept meanwhile has ended, and is forgotten
/// (atproto-sqlite's `Sessions::kept_while`).
pub(crate) const MOVING: &str = "EXISTS (SELECT 1 FROM account_move WHERE did = ?1)";

const MOVE_OF: &str = "SELECT s.session FROM account_move m JOIN atproto_oauth_session s ON s.id = m.did WHERE m.mover = ?1 AND m.started > ?2";
const KEEP_MOVE: &str = "INSERT INTO account_move (mover, did, started) VALUES (?1, ?2, ?3) ON CONFLICT (mover) DO UPDATE SET did = ?2, started = ?3";

impl Store {
    /// The session of the account `mover` signed in to move, while it is
    /// kept.
    pub fn move_of(&self, mover: &str, now: i64) -> Result<Option<Session>> {
        let conn = self.conn();
        let found = conn.query_row(MOVE_OF, params![mover, now - KEPT_FOR], |r| r.get(0));
        let found: Option<String> = found.optional()?;
        Ok(found.map(|s| serde_json::from_str(&s)).transpose()?)
    }

    /// Forgets every move kept since before `cutoff`: each account's DID,
    /// to give its session back.
    pub fn sweep_moves(&self, cutoff: i64) -> Result<Vec<String>> {
        let conn = self.conn();
        let sql = "DELETE FROM account_move WHERE started <= ?1 RETURNING did";
        let mut q = conn.prepare(sql)?;
        let rows = q.query_map([cutoff], |r| r.get(0));
        let rows = rows?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Keeps that `mover` is moving `did`, at `now`, in place of any account
    /// they signed in to move before, and of anyone else's move of it: the
    /// account they were moving before, if another, to give back.
    pub fn keep_move(&self, mover: &str, did: &str, now: i64) -> Result<Option<String>> {
        let conn = self.conn();
        let sql = "SELECT did FROM account_move WHERE mover = ?1";
        let before: Option<String> = conn.query_row(sql, [mover], |r| r.get(0)).optional()?;
        let others = "DELETE FROM account_move WHERE did = ?1 AND mover != ?2";
        conn.execute(others, [did, mover])?;
        conn.execute(KEEP_MOVE, params![mover, did, now])?;
        Ok(before.filter(|b| b != did))
    }

    /// Forgets the account `mover` signed in to move.
    pub fn forget_move(&self, mover: &str) -> Result<()> {
        let sql = "DELETE FROM account_move WHERE mover = ?1";
        self.conn().execute(sql, [mover])?;
        Ok(())
    }
}

/// `text` percent-encoded but for what a URI never needs to escape.
fn escaped(text: &str) -> String {
    text.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// The account's server, failing or saying no.
fn upstream(why: impl std::fmt::Display) -> Error {
    Error::new(
        StatusCode::BAD_GATEWAY,
        "UpstreamFailure",
        format!("the account's server: {why}"),
    )
}

fn none_here() -> Error {
    Error::new(
        StatusCode::BAD_REQUEST,
        "NotFound",
        "no account is signed in for you to move: sign in to it first",
    )
}

fn sign_in_again() -> Error {
    Error::new(
        StatusCode::BAD_REQUEST,
        "SignInAgain",
        "the account's sign-in has lapsed: sign in to it again",
    )
}

/// Whether the account's server refused a call as its token lapsed: a 401
/// that does not ask for a nonce, which the client has sent again with.
fn lapsed(e: &space::Error) -> bool {
    e.xrpc()
        .is_some_and(|r| r.status == 401 && r.error != "use_dpop_nonce")
}

/// Logs the entries a listing of `nsid` for the moving account `did` set
/// aside as unreadable: they are left behind.
fn set_aside(did: &str, nsid: &str, malformed: &[Malformed]) {
    for m in malformed {
        tracing::warn!(did, nsid, index = m.index, key = ?m.key, why = %m.why, "left behind an entry its server listed that cannot be read");
    }
}

/// What a move asks of the account, beyond `atproto`: a token for this
/// host's `createAccount`, its identity, and reading its own repos and
/// files in spaces, read_self reaching nobody else's.
pub(crate) fn move_scope(config: &Config) -> String {
    let aud = escaped(&format!("{}#atgrp", config.service_did));
    format!(
        "rpc:com.atproto.server.createAccount?aud={aud} identity:* space:*?authority=*&action=read_self"
    )
}

/// Gives `did`'s session back to its server, as far as it hears, and
/// forgets it.
async fn give_back(oauth: &login::Client, did: &str) {
    let given = oauth.revoke(did).await;
    tracing::debug!(?given, did, "gave back a moving account's session");
}

/// A move's sign-in come back, before its session is kept: only while the
/// one moving it, whom it carries, is still the one signed in to the
/// console. The move is kept for them, in place of any account they signed
/// in to move before, which is given back, and of anyone else's move of
/// it; its session is then kept while the move is.
pub(crate) async fn arrived(
    store: &Store,
    oauth: &login::Client,
    arrived: Arrived,
) -> Result<Value, Error> {
    let mover = arrived.app_state.unwrap_or_default();
    if arrived.signed_in.as_deref() != Some(mover.as_str()) {
        return Err(Error::forbidden("sign in to the console again first"));
    }
    let did = arrived.session.did.as_str();
    let before = store.keep_move(&mover, did, now_millis());
    if let Some(before) = before.map_err(internal)? {
        give_back(oauth, &before).await;
    }
    tracing::info!(did, mover, "signed in to an account to move");
    Ok(Value::Null)
}

impl Host {
    /// Forgets the moves kept longer than a host keeps one, by `now`, and
    /// gives their sessions back: how many.
    pub async fn sweep_moves(&self, now: i64) -> Result<usize> {
        let lapsed = self.store.sweep_moves(now - KEPT_FOR)?;
        for did in &lapsed {
            give_back(self.console.oauth(), did).await;
        }
        Ok(lapsed.len())
    }

    /// `did`'s session, refreshed if it is about to lapse, or `now_anyway`.
    async fn moving_session(&self, did: &str, now_anyway: bool) -> Result<Session, Error> {
        let session = match now_anyway {
            true => self.console.oauth().refresh(did).await.map(|r| r.session),
            false => self.console.oauth().session(did).await,
        };
        session.map_err(|e| match e {
            login::Error::NoRefresh(_) => sign_in_again(),
            e if e.oauth().is_some_and(|r| r.error == "invalid_grant") => sign_in_again(),
            // Finished or cancelled while it was refreshed.
            login::Error::Ended(_) => none_here(),
            e => upstream(e),
        })
    }

    /// The account `did`'s server, read at most `at_most` bytes of each
    /// answer, and what lets a call there in, its session refreshed first
    /// if `renew`, or if it is about to lapse.
    async fn moving_at(
        &self,
        did: &str,
        renew: bool,
        at_most: usize,
    ) -> Result<(Xrpc, Auth), Error> {
        let session = self.moving_session(did, renew).await?;
        let auth = self.console.oauth().auth(&session).map_err(upstream)?;
        let pds = Xrpc::new(self.reading.clone(), &session.pds);
        Ok((pds.at_most(at_most), auth))
    }

    /// `call` of the account's server, as the account `did`, made once
    /// more, the session refreshed, if the server takes it as lapsed; of
    /// each answer, at most `at_most` bytes read. `nsid` names it in a
    /// failure.
    async fn as_moving<T, E, F>(
        &self,
        (did, nsid, at_most): (&str, &str, usize),
        call: impl Fn(Xrpc, Auth) -> F,
    ) -> Result<T, Error>
    where
        E: Into<space::Error>,
        F: Future<Output = Result<T, E>>,
    {
        let (pds, auth) = self.moving_at(did, false, at_most).await?;
        let said = match call(pds, auth).await.map_err(Into::into) {
            Err(e) if lapsed(&e) => {
                let (pds, auth) = self.moving_at(did, true, at_most).await?;
                call(pds, auth).await.map_err(Into::into)
            }
            said => said,
        };
        said.map_err(|e| upstream(format!("{nsid}: {e}")))
    }

    /// The JSON the procedure `nsid` of the account's server answers,
    /// with `body` (one that takes none with a null body).
    async fn moving_procedure(&self, did: &str, nsid: &str, body: &Value) -> Result<Value, Error> {
        let input = (!body.is_null()).then_some(body);
        let call =
            |pds: Xrpc, auth: Auth| async move { pds.procedure(nsid, input, Some(&auth)).await };
        self.as_moving((did, nsid, ANSWER_AT_MOST), call).await
    }

    /// The account's spaces, each brought here as its server serves them:
    /// a space it governs first, then its files there, then its repo,
    /// which holds them. How many spaces, records and files.
    async fn bring_spaces(&self, m: &Session) -> Result<(usize, usize, usize), Error> {
        let did = m.did.as_str();
        // Only a server that says it holds spaces has any to bring: most do
        // not yet, and answer for a method they lack in no one way.
        let pds = Xrpc::new(self.guarded.clone(), &m.pds).at_most(ANSWER_AT_MOST);
        if !space::spaces_alpha(&pds).await.map_err(upstream)? {
            return Ok((0, 0, 0));
        }
        let account = |pds: Xrpc, auth: Auth| space::Account::new(pds, auth, did);
        let list = |pds, auth| account(pds, auth).spaces(None, None).all();
        let nsid = "com.atproto.space.listSpaces";
        let (spaces, aside) = self.as_moving((did, nsid, ANSWER_AT_MOST), list).await?;
        set_aside(did, nsid, &aside);
        let (mut records, mut files) = (0, 0);
        for space in &spaces {
            if space.authority == did {
                let read = |pds, auth| async move { account(pds, auth).space_meta(space).await };
                let nsid = "com.atproto.space.exportSpaceMeta";
                let meta = self.as_moving((did, nsid, REPO_AT_MOST), read).await?;
                self.take_space_meta(did, meta, false)?;
            }
            let list = |pds, auth| account(pds, auth).blobs(space).all();
            let nsid = "com.atproto.space.listBlobs";
            let (cids, aside) = self.as_moving((did, nsid, ANSWER_AT_MOST), list).await?;
            set_aside(did, nsid, &aside);
            for cid in &cids {
                let read = |pds, auth| async move { account(pds, auth).blob(space, cid).await };
                let nsid = "com.atproto.space.getBlob";
                let blob = self.as_moving((did, nsid, REPO_AT_MOST), read).await?;
                let kind = blob.mime_type.as_deref();
                let kind = kind.unwrap_or("application/octet-stream");
                self.upload_blob(did, blob.bytes, kind).await?;
                files += 1;
            }
            let read = |pds, auth| async move { account(pds, auth).repo(space).await };
            let nsid = "com.atproto.space.getRepo";
            if let Some(repo) = self.as_moving((did, nsid, REPO_AT_MOST), read).await? {
                records += self.take_space_repo(did, repo)?.1;
            }
        }
        Ok((spaces.len(), records, files))
    }
}

/// Signs in to an account to move here, for the person signed in to the
/// console: its server asked for what a move needs, the session kept by
/// the account ([`arrived`]), and the browser back at the move's
/// callback.
pub async fn login(
    State(host): State<Arc<Host>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Response, Error> {
    let Some(me) = host.console_caller(&headers).await? else {
        let why = "Signing in failed: sign in to the console first";
        return Ok((StatusCode::UNAUTHORIZED, why).into_response());
    };
    let scope = format!("atproto {}", move_scope(&host.config));
    let begin = Begin {
        input: q.get("handle").map(String::as_str),
        back: q.get("back").map(String::as_str),
        app_state: Some(&me),
        redirect: Some(MOVE_CALLBACK),
        scopes: &[&scope],
        keep: Some(Keep::Account),
        ..Begin::default()
    };
    Ok(match host.console.begin(begin).await {
        Ok(started) => started.into_response(),
        Err(setback) => host.console.failed(setback),
    })
}

/// The browser comes back from approving a move's sign-in: the account's
/// session kept for the one moving it ([`arrived`]), who stays signed in
/// as themselves.
pub async fn callback(
    State(host): State<Arc<Host>>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let query = query.unwrap_or_default();
    match host.console.arrive(MOVE_CALLBACK, &headers, &query).await {
        Ok(arrival) => host.console.back(&arrival),
        Err(setback) => host.console.failed(setback),
    }
}

/// The session of the account `me` signed in to move.
fn moving(host: &Host, me: &str) -> Result<Session, Error> {
    let found = host.store.move_of(me, now_millis()).map_err(internal)?;
    found.ok_or_else(none_here)
}

/// The account signed in for the caller to move, if any.
pub async fn get_account_move(
    State(host): State<Arc<Host>>,
    Extension(Member(me)): Extension<Member>,
) -> Result<get_account_move::Output, Error> {
    let Some(m) = host.store.move_of(&me, now_millis()).map_err(internal)? else {
        return Ok(get_account_move::Output::new());
    };
    let doc = host.identity.document_now(&m.did).await.ok();
    let handle = doc.as_deref().and_then(did::handle);
    let pending = host.store.pending_import(&m.did).map_err(internal)?;
    let started = pending.is_some_and(|p| p.founder == me);
    let mut out = json!({"did": m.did, "pds": m.pds, "started": started});
    if let Some(handle) = handle {
        out["handle"] = json!(handle);
    }
    Ok(typed(out)?)
}

/// Copies the account the caller signed in to move, its spaces with it,
/// and has its server email the code that lets its identity move.
pub async fn start_account_move(
    State(host): State<Arc<Host>>,
    Extension(Member(me)): Extension<Member>,
    Sent(input): Sent<start_account_move::Input>,
) -> Result<start_account_move::Output, Error> {
    let m = moving(&host, &me)?;
    let aud = format!("{}#atgrp", host.config.service_did);
    let lxm = "com.atproto.server.createAccount";
    let ask = |pds: Xrpc, auth: Auth| {
        let aud = &aud;
        async move { service_auth::token(&pds, &auth, aud, Some(lxm), None).await }
    };
    let nsid = "com.atproto.server.getServiceAuth";
    let token = host.as_moving((&m.did, nsid, ANSWER_AT_MOST), ask).await?;
    let address = input.address.as_deref();
    let mut copied = host.import_as(&me, &token, address).await?;
    let (spaces, records, files) = host.bring_spaces(&m).await?;
    let ask = "com.atproto.identity.requestPlcOperationSignature";
    host.moving_procedure(&m.did, ask, &Value::Null).await?;
    copied["spaces"] = json!({"spaces": spaces, "records": records, "blobs": files});
    Ok(typed(copied)?)
}

/// With the code the account's server emailed, has it sign its identity
/// over, and finishes the move; the account's session is given back.
pub async fn finish_account_move(
    State(host): State<Arc<Host>>,
    Extension(Member(me)): Extension<Member>,
    Sent(input): Sent<finish_account_move::Input>,
) -> Result<finish_account_move::Output, Error> {
    let m = moving(&host, &me)?;
    let code = input.code.trim();
    let pending = host.store.pending_import(&m.did).map_err(internal)?;
    if !pending.is_some_and(|p| p.founder == me) {
        return Err(Error::new(
            StatusCode::BAD_REQUEST,
            "NotStarted",
            "start the move first",
        ));
    }
    let account = host.store.account(&m.did).map_err(internal)?;
    let mut asked = creds(&host, &account.expect("a move's account"));
    asked["token"] = json!(code);
    let sign = "com.atproto.identity.signPlcOperation";
    let signed = host.moving_procedure(&m.did, sign, &asked).await?;
    let done = host
        .complete_import_as(&me, &m.did, &signed["operation"])
        .await?;
    host.store.forget_move(&me).map_err(internal)?;
    give_back(host.console.oauth(), &m.did).await;
    Ok(typed(done)?)
}

/// Forgets the account the caller signed in to move, its session given
/// back, and discards a copy of it not yet finished.
pub async fn cancel_account_move(
    State(host): State<Arc<Host>>,
    Extension(Member(me)): Extension<Member>,
) -> Result<cancel_account_move::Output, Error> {
    let m = moving(&host, &me)?;
    let pending = host.store.pending_import(&m.did).map_err(internal)?;
    if pending.is_some_and(|p| p.founder == me) {
        host.forget(&m.did);
    }
    host.store.forget_move(&me).map_err(internal)?;
    give_back(host.console.oauth(), &m.did).await;
    Ok(cancel_account_move::Output::new())
}
