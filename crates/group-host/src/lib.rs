//! The group host: the PDS for every group it runs, the
//! authority for their spaces, their OAuth server, and the
//! `org.atgrp.*` methods that run a group. `docs/design/README.md`
//! says how it is built and what is still to come.

pub mod account_labels;
pub mod account_move;
pub mod actor_search;
pub mod actors;
pub mod admin;
pub mod api;
pub mod app_passwords;
pub mod apps;
pub mod authority;
pub mod authority_api;
pub mod authorization;
pub mod blobs;
pub mod brand;
pub mod config;
pub mod console_login;
pub mod firehose;
pub mod founders;
pub mod group;
pub mod group_api;
pub mod group_config;
pub mod group_domain;
pub mod group_handle;
pub mod group_invites;
pub mod group_join;
pub mod group_lifecycle;
pub mod group_members;
pub mod group_spaces;
pub mod group_tokens;
pub mod import;
pub mod import_space;
pub mod index;
pub mod index_api;
pub mod lexicons;
pub mod lifecycle;
pub mod limits;
pub mod logs;
pub mod mcp;
pub mod member_writes;
pub mod memberspace;
pub mod methods;
pub mod migration;
pub mod moderation;
pub mod move_host;
pub mod oauth;
pub mod oauth_clients;
pub mod oauth_dpop;
pub mod oauth_resource;
pub mod oauth_scope;
pub mod oauth_store;
pub mod observe;
pub mod permission_sets;
pub mod plc;
pub mod preferences;
pub mod provision;
pub mod proxy;
pub mod rbac;
pub mod recovery;
pub mod repo;
pub mod reserved;
pub mod s3;
pub mod schema;
pub mod scopes;
pub mod secrets;
pub mod space;
pub mod space_api;
pub mod space_archive;
pub mod space_policy;
pub mod stats;
pub mod store;
pub mod takedown;
pub mod time;
pub mod token_writes;
pub mod xrpc;

use atproto_client::guard::{Guard, Guarded};
use atproto_client::identity::{self, HandleResolver, Resolver};
use atproto_client::lexicon;
use atproto_client::network::{self, Network, Public};
use axum::routing::{get, post};
use axum::{Json, Router};
use config::Config;
use serde_json::{Value, json};
use std::sync::Arc;
use tokio::net::TcpListener;

/// What every request is answered with.
pub struct Host {
    pub config: Config,
    pub store: store::Store,
    blob_store: blobs::BlobStore,
    blob_turns: blobs::Turns,
    /// Wakes the blob deletion task.
    let_go: tokio::sync::Notify,
    pub secrets: secrets::Secrets,
    pub plc: plc::Directory,
    /// Other accounts' documents and handles, as read.
    pub identity: Resolver,
    /// Each commit's revision, later than the last.
    pub clock: atproto::tid::TidClock,
    /// Held while a commit is made, one lock for each group's commits.
    writing: repo::Writing,
    /// Told of each new event, which wakes the firehose's streams.
    pub events: tokio::sync::broadcast::Sender<()>,
    /// For the services it is set with: the PLC directory, the crawlers.
    pub(crate) http: reqwest::Client,
    /// For the hosts others' data names: a DID document's PDS and
    /// services, a syncer's endpoint, a client's metadata, a group's own
    /// domain. Held to https at public addresses, but for a host on http
    /// itself (`PUBLIC_URL`), as on a network of test servers.
    pub(crate) guarded: Guarded,
    /// The same, for reads that run long by nature, a file or a repo:
    /// waiting on them as long as their answer keeps coming ([`reading`]).
    pub(crate) reading: Guarded,
    /// The console's sign-in, of people as themselves and to accounts
    /// being moved here, over its OAuth client (`console_login::sign_in`).
    pub(crate) console: atproto_server::sign_in::SignIn,
    /// The console's OAuth client's metadata, as it serves it.
    console_client: atproto_server::sign_in::Clients,
    /// The MCP server's OAuth server, MCP clients' tokens checked
    /// (`mcp::issuer`).
    pub(crate) mcp: atproto_server::mcp_auth::Issuer,
    /// The MCP server's tools, made once (`mcp::tools`).
    pub(crate) mcp_tools: atproto_server::mcp_tools::Tools<mcp::Words, Arc<Host>>,
    /// The spaces the index is to read, and its wake.
    indexing: std::sync::Mutex<std::collections::BTreeSet<String>>,
    index_wake: tokio::sync::Notify,
    /// The OAuth clients' metadata, as read.
    pub(crate) clients: oauth_clients::Clients,
    /// The handles the directory names, as last read for a search.
    pub(crate) handles: actor_search::Handles,
    /// Other apps' lexicons, as resolved.
    pub(crate) lexicons: lexicon::Resolver,
    /// Apps' logos, as read.
    pub(crate) logos: apps::Logos,
    /// Its own pictures, its logo and backgrounds, as read.
    pub(crate) host_images: apps::Logos,
    /// The lines it logged, kept for its operators.
    pub logs: Arc<logs::Logs>,
    /// How it is used, counted for its operators.
    pub stats: stats::Stats,
    /// How much each caller has asked, against the limits.
    pub limits: limits::Limiter,
}

impl Host {
    /// The host `config` describes, its data directory made if need be.
    pub fn open(config: Config) -> anyhow::Result<Host> {
        std::fs::create_dir_all(&config.data_dir)?;
        let store = store::Store::open(&config.data_dir.join("host.sqlite"))?;
        let secrets = secrets::Secrets::load(&config.data_dir)?;
        let logs = logs::Logs::open(&config.data_dir.join("logs.sqlite"), config.logs_keep)?;
        let stats = stats::Stats::open(&config.data_dir.join("stats.sqlite"))?;
        let public = outgoing(&config);
        let net = public.clone().build()?;
        let reading = reading(&public)?;
        let blob_store = blobs::BlobStore::new(&config, storing()?);
        let plc = plc::Directory::new(&config.plc_url, net.http.clone());
        let identity = net.resolver;
        let (console, console_client) =
            console_login::sign_in(&config, &secrets, &store, &net.guarded, &identity)?;
        let mcp = mcp::issuer(&config, &console, &store)?;
        let lexicons = lexicon::Resolver::new(identity.clone(), net.dns.resolver());
        // A clock id of its own, so two hosts' revisions never collide.
        let clock = atproto::tid::TidClock::new(u64::from(secrets.signing.public().to_sec1()[1]));
        let limits = limits::Limiter::new(config.rate_limits);
        Ok(Host {
            config,
            store,
            blob_store,
            blob_turns: Default::default(),
            let_go: Default::default(),
            secrets,
            plc,
            identity,
            clock,
            writing: Default::default(),
            events: tokio::sync::broadcast::channel(16).0,
            http: net.http,
            guarded: net.guarded,
            reading,
            console,
            console_client,
            mcp,
            mcp_tools: mcp::tools(),
            indexing: Default::default(),
            index_wake: Default::default(),
            clients: Default::default(),
            handles: Default::default(),
            lexicons,
            logos: Default::default(),
            host_images: Default::default(),
            logs: Arc::new(logs),
            stats,
            limits,
        })
    }
}

/// How long the host waits on another server before giving up on it: a
/// server that takes a request and never answers holds nothing up longer.
pub const OUTGOING_TIMEOUT: std::time::Duration = network::WAIT;

/// The settings of the host's clients for other servers, and of its
/// resolver of other accounts' identities, as `config` sets them, each
/// call of the hosts others' data names traced and logged
/// ([`observe::Calls`]): atproto-client's public network
/// ([`Network::public`]), each request given [`OUTGOING_TIMEOUT`], and
/// each idle connection dropped after [`network::IDLE`], before a Node
/// server, as the reference PDS and PLC are, drops it. The hosts others'
/// data names are held to https at public addresses, but for a host on
/// http itself (`PUBLIC_URL`), as on a network of test servers, and their
/// names asked of the system's resolver; a lexicon's TXT record of
/// `DNS_SERVERS`. Its resolver reads the PLC directory, asks the handle
/// resolvers in their order (`HANDLE_RESOLVERS`), and reads the
/// `did:web`s read elsewhere (`DID_WEB_HOSTS`) and on http
/// (`DID_WEB_SCHEME`).
fn outgoing(config: &Config) -> Public {
    let guard = match config.public_url.starts_with("http://") {
        true => Guard::allowing_private(),
        false => Guard::strict(),
    };
    let resolvers = config.handle_resolvers.iter().map(|r| match r.as_str() {
        config::WELL_KNOWN => HandleResolver::WellKnown,
        service => HandleResolver::Xrpc(service.to_string()),
    });
    let scheme = &config.did_web_scheme;
    let hosts = config.did_web_hosts.iter();
    let hosts = hosts.map(|(host, at)| (host.clone(), format!("{scheme}://{at}")));
    let public = Network::public()
        .guard(guard)
        .dns(&config.dns_servers, identity::LOOKUP)
        .system_dns()
        .plc(&config.plc_url)
        .handles(resolvers.collect())
        .reading_at(hosts.collect())
        .sending(Arc::new(observe::Calls));
    match scheme.as_str() {
        "http" => public.on_http(),
        _ => public,
    }
}

/// How long the host waits on a read that runs long by nature, a file or
/// a repo from another server, while its answer keeps coming: a video of
/// tens of MB takes longer than [`OUTGOING_TIMEOUT`] from a server
/// sending a few MB a second.
const READING_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10 * 60);

/// The host's client for reads that run long, of the hosts others' data
/// names, from `public`'s settings: given up on after [`READING_TIMEOUT`]
/// in all, or once its server is silent for [`OUTGOING_TIMEOUT`], before
/// answering or partway through the answer.
fn reading(public: &Public) -> reqwest::Result<Guarded> {
    let long = public.clone().timeout(Some(READING_TIMEOUT));
    let silent = long
        .connect_timeout(Some(OUTGOING_TIMEOUT))
        .read_timeout(Some(OUTGOING_TIMEOUT));
    silent.guarded()
}

/// The bucket's client: no redirects, and [`reading`]'s timeouts.
fn storing() -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(READING_TIMEOUT)
        .connect_timeout(OUTGOING_TIMEOUT)
        .read_timeout(OUTGOING_TIMEOUT)
        .build()
}

/// The host's routes, each request logged and counted
/// ([`observe`]), open to any origin ([`open`]), and spent from its
/// client's limits ([`limits`]).
pub fn router(host: Arc<Host>) -> Router {
    let observing = axum::middleware::from_fn_with_state(host.clone(), observe::observe);
    let limiting = axum::middleware::from_fn_with_state(host.clone(), limits::by_address);
    let open = axum::middleware::from_fn(open);
    routes(host).layer(limiting).layer(open).layer(observing)
}

/// Lets a page anywhere call the host, as a browser app signed in as a
/// group calls its PDS, or reads a space: every answer, a refusal among
/// them, and every preflight, which spends no limit, allowing the
/// headers it asks to send, as the reference PDS does. It allows no
/// credentials, so no page elsewhere reads what the console's cookie
/// would show. An answer that names the headers it exposes (a space's
/// MAC) keeps its own.
async fn open(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::http::{HeaderValue, Method, StatusCode, header};
    use axum::response::IntoResponse;
    let asked = req
        .headers()
        .get(header::ACCESS_CONTROL_REQUEST_HEADERS)
        .cloned();
    let mut res = if req.method() == Method::OPTIONS {
        StatusCode::NO_CONTENT.into_response()
    } else {
        next.run(req).await
    };
    let headers = res.headers_mut();
    for (k, v) in [
        (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
        (header::ACCESS_CONTROL_ALLOW_METHODS, "GET, POST, OPTIONS"),
        (header::ACCESS_CONTROL_MAX_AGE, "600"),
    ] {
        headers.insert(k, HeaderValue::from_static(v));
    }
    if let Some(asked) = asked {
        headers.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, asked);
    }
    headers
        .entry(header::ACCESS_CONTROL_EXPOSE_HEADERS)
        .or_insert(HeaderValue::from_static(
            "dpop-nonce, www-authenticate, retry-after, ratelimit-limit, ratelimit-remaining, ratelimit-reset, ratelimit-policy, atproto-repo-rev, atproto-content-labelers",
        ));
    res
}

/// The host's routes, as the MCP server calls them for a tool, within
/// the request that called it: its XRPC methods ([`methods`]), and its
/// pages, pictures and OAuth endpoints.
pub(crate) fn routes(host: Arc<Host>) -> Router {
    let sign_in = host.console.routes().merge(host.console_client.routes());
    Router::new()
        .route("/xrpc/_health", get(health))
        .merge(methods::router())
        .route("/oauth/authorize", get(oauth::authorize))
        .merge(sign_in)
        .route("/img/app", get(apps::logo))
        .route("/img/host", get(brand::logo))
        .route("/img/background-light", get(brand::background_light))
        .route("/img/background-dark", get(brand::background_dark))
        .route("/img/{did}/{cid}", get(blobs::image))
        .route("/console/move/login", get(account_move::login))
        .route("/console/move/callback", get(account_move::callback))
        .merge(oauth_routes())
        .merge(mcp::routes(&host.mcp))
        .route("/tls/ask", get(group_domain::tls_ask))
        .route("/.well-known/did.json", get(api::did_json))
        .route("/.well-known/atproto-did", get(api::atproto_did))
        .layer(axum::middleware::from_fn_with_state(
            host.clone(),
            group_domain::serve,
        ))
        .with_state(host)
}

/// The OAuth endpoints.
fn oauth_routes() -> Router<Arc<Host>> {
    Router::new()
        .route(
            "/.well-known/oauth-authorization-server",
            get(oauth::server_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            get(oauth::resource_metadata),
        )
        .route("/oauth/par", post(oauth::par))
        .route("/oauth/token", post(oauth::token))
        .route("/oauth/revoke", post(oauth::revoke))
}

/// The commit the host was built from: `GROUP_HOST_COMMIT` as it was
/// built, which the Dockerfile sets; none in a build of a checkout.
const COMMIT: Option<&str> = option_env!("GROUP_HOST_COMMIT");

/// That the host is up, and which build it is.
async fn health() -> Json<Value> {
    Json(json!({ "version": env!("CARGO_PKG_VERSION"), "commit": COMMIT }))
}

/// What `group-host` prints for a command it does not know.
pub const USAGE: &str = "usage: group-host                 serve, as the environment says
       group-host move-host --from <old address> [--dry-run]
                                  repoint each account's DID document at the
                                  address the environment names now";

/// What `group-host` does with `args` (without its own name): serves,
/// or moves the host, printing what it did.
pub async fn run(args: &[String], config: Config) -> anyhow::Result<()> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        [] => serve(config).await,
        ["move-host", "--from", from, rest @ ..] if rest.iter().all(|a| *a == "--dry-run") => {
            let host = Host::open(config)?;
            let dry_run = !rest.is_empty();
            let report = move_host::move_host(&host, from, dry_run).await?;
            for line in &report.said {
                println!("{line}");
            }
            if report.failed > 0 {
                anyhow::bail!(
                    "{} DID documents not repointed: run it again once the directory answers for them",
                    report.failed
                );
            }
            Ok(())
        }
        _ => anyhow::bail!("{USAGE}"),
    }
}

/// Serves `config` until the process is told to stop (SIGTERM, or ctrl-c),
/// saying where once it listens: `listening on <address>`. Requests under
/// way when it is told are answered first.
pub async fn serve(config: Config) -> anyhow::Result<()> {
    let listener = TcpListener::bind(("0.0.0.0", config.port)).await?;
    println!("listening on {}", listener.local_addr()?);
    let host = Arc::new(Host::open(config)?);
    // Every line from here kept for the operators too, written as it goes.
    logs::sink(&host.logs);
    tokio::spawn(admin::keeping(host.clone(), admin::FLUSH));
    // The relays asked to read the firehose now, before anything is
    // written, and again every twenty minutes, so one is reading when a
    // group's first events go out.
    tokio::spawn(firehose::crawling(host.clone(), firehose::CRAWL_EVERY));
    let config = &host.config;
    tracing::info!(
        public_url = %config.public_url,
        did = %config.service_did,
        version = env!("CARGO_PKG_VERSION"),
        commit = COMMIT,
        "serving"
    );
    // Uploads no record took, moves kept a day, and invites lapsed, swept
    // now and each hour after.
    let sweeping = host.clone();
    tokio::spawn(async move {
        loop {
            let swept = sweeping.sweep_blobs(time::now_millis());
            tracing::info!(?swept, "swept the uploads no record took");
            let moves = sweeping.sweep_moves(time::now_millis()).await;
            tracing::info!(?moves, "gave back the moves kept a day");
            let invites = sweeping.sweep_invites(time::now_millis()).await;
            tracing::info!(?invites, "took back the invites lapsed");
            tokio::time::sleep(std::time::Duration::from_secs(60 * 60)).await;
        }
    });
    // Also wakes each minute, for retries that have come due.
    let deleting = host.clone();
    tokio::spawn(async move {
        loop {
            let woken = deleting.let_go.notified();
            deleting.delete_blobs_noted(time::now_millis()).await;
            let minute = std::time::Duration::from_secs(60);
            let _ = tokio::time::timeout(minute, woken).await;
        }
    });
    // The index reads the spaces whose writers moved, as they move, and
    // each minute, so a wake missed waits no longer.
    let indexing = host.clone();
    tokio::spawn(async move {
        loop {
            let woken = indexing.index_wake.notified();
            indexing.index_pending().await;
            let minute = std::time::Duration::from_secs(60);
            let _ = tokio::time::timeout(minute, woken).await;
        }
    });
    // Word of writes owed to authorities elsewhere, and word of lapses and
    // deletions owed to syncers, tried as it falls due.
    let delivering = host.clone();
    tokio::spawn(async move {
        loop {
            let tried = delivering.deliver_due().await;
            tracing::debug!(?tried, "delivered the notifyRepoUpdates due");
            let retried = delivering.retry_syncers_due().await;
            tracing::debug!(?retried, "retried the word owed to syncers");
            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        }
    });
    // Served knowing each request's address, which the limits count by.
    let app = router(host.clone()).into_make_service_with_connect_info::<std::net::SocketAddr>();
    axum::serve(listener, app)
        .with_graceful_shutdown(stopped())
        .await?;
    tracing::info!("stopped");
    // What was logged and counted since the last write, kept before it
    // goes.
    admin::wrote("logs", host.logs.flush());
    admin::wrote("stats", host.stats.flush());
    Ok(())
}

/// Once the process is told to stop.
async fn stopped() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate()).expect("SIGTERM can be listened for");
    tokio::select! {
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
}
