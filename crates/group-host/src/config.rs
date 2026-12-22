//! What the host is told by its environment: where it answers, who it is,
//! and where its groups' handles and data live. Every variable is in
//! `docs/reference/config.md`.

use anyhow::{Context, Result, bail};
use atproto::did;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;

/// In `HANDLE_RESOLVERS`, a handle's own `/.well-known/atproto-did`.
pub const WELL_KNOWN: &str = "well-known";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// The port it listens on, `PORT`; 0 for any free one.
    pub port: u16,
    /// Its origin, `PUBLIC_URL`, with no trailing slash.
    pub public_url: String,
    /// Its own DID, `SERVICE_DID`: `did:web:` of the public URL's host
    /// unless set.
    pub service_did: String,
    /// The domain its groups' handles are made under, `HANDLE_DOMAIN`,
    /// with its leading dot: `.groups.example.com`.
    pub handle_domain: String,
    /// The database, blobs and keys, `DATA_DIR`.
    pub data_dir: PathBuf,
    /// The PLC directory groups' identities are published to, `PLC_URL`.
    pub plc_url: String,
    /// How a `did:web`'s document is read, `DID_WEB_SCHEME`: `https`, or
    /// `http` for a network of test servers.
    pub did_web_scheme: String,
    /// Where a `did:web`'s document is read instead of at its own host,
    /// `DID_WEB_HOSTS`, comma-separated `host=address` pairs, for a
    /// network of test servers: `grain.social=127.0.0.1:2584`.
    pub did_web_hosts: BTreeMap<String, String>,
    /// How a handle is resolved, `HANDLE_RESOLVERS`, comma-separated, each
    /// tried in turn: [`WELL_KNOWN`] for the handle's own
    /// `/.well-known/atproto-did` (on http where `DID_WEB_SCHEME` is), or
    /// a service answering `com.atproto.identity.resolveHandle`, which
    /// reads its DNS record.
    pub handle_resolvers: Vec<String>,
    /// The DNS servers the host asks for a TXT record, `DNS_SERVERS`,
    /// comma-separated addresses with their ports: for the `_lexicon`
    /// record of another app's permission set.
    pub dns_servers: Vec<SocketAddr>,
    /// Whether this host starts groups only for its founders,
    /// `INVITE_REQUIRED`: `true` (or `on`) unless `false` (or `off`), for
    /// anyone. A founder is admitted by an invite code or by an operator;
    /// `HOST_ADMINS` always are.
    pub invite_required: bool,
    /// Labels no new group may take as its address, as its deployment
    /// uses them for something else ([`crate::reserved`]),
    /// `RESERVED_ADDRESSES`, comma-separated, in lower case.
    pub reserved_addresses: Vec<String>,
    /// The relays asked to read this host's firehose, `PDS_CRAWLERS`,
    /// comma-separated.
    pub crawlers: Vec<String>,
    /// The most bytes one blob may be, `BLOB_UPLOAD_LIMIT`.
    pub blob_upload_limit: u64,
    /// Where blob bytes are kept, `BLOB_STORE`.
    pub blobs: Blobs,
    /// Where the console is, `CONSOLE_URL`, with no trailing slash: where
    /// a member approves an app signing in as their group. The public URL
    /// unless set, as when the console is served beside the host.
    pub console_url: String,
    /// The OAuth clients this host makes groups for with
    /// `provisionGroup`, `PROVISIONING_CLIENTS`, comma-separated client
    /// ids, `*` for any: none unless set.
    pub provisioning_clients: Vec<String>,
    /// Where a handle being typed is looked for, `ACTOR_SEARCH`: `plc`,
    /// the handles in `PLC_URL`'s own export, or the URL of a service
    /// answering `tech.waow.typeahead.searchActors`. The typeahead service
    /// typeahead.waow.tech for plc.directory, which knows the whole
    /// network; `plc` for any other directory, a network of its own.
    pub actor_search: String,
    /// Where someone with no account makes one, `SIGNUP_PDS`, with no
    /// trailing slash: the PDS the console's "Create one" signs them up at,
    /// by its authorization server's sign-up (`prompt=create`).
    pub signup_pds: String,
    /// Who runs this host, `HOST_ADMINS`, comma-separated DIDs: the
    /// accounts that may read its logs and stats and admit founders, and
    /// are founders themselves. None unless set.
    pub host_admins: Vec<String>,
    /// The apps whose word makes someone a founder, `FOUNDER_ISSUERS`,
    /// comma-separated DIDs: an admission one signs for a person
    /// (`redeemAdmission`) admits them. None unless set.
    pub founder_issuers: Vec<String>,
    /// How many of the lines it logs at info and below it keeps to read
    /// back, `LOGS_KEEP`; any line is kept 30 days at most.
    pub logs_keep: u64,
    /// Where the host asks a group's own domain whether it reaches this
    /// host, before serving the group there, `DOMAIN_CHECK_AT`: a URL
    /// asked in the domain's place, with the domain as its `Host` (a proxy
    /// in front that the host can't reach at its public addresses). Unset,
    /// the domain itself, over https.
    pub domain_check_at: Option<String>,
    /// Whether it limits how much one caller asks, `RATE_LIMITS`: `on`,
    /// unless `off` (`limits`).
    pub rate_limits: bool,
    /// How it shows itself to people: its name, logo and pages.
    pub brand: Brand,
}

/// How the host shows itself on its pages, as its operator names it: none
/// of it set, the console's own name, and no logo or links.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Brand {
    /// Its name, `SERVICE_NAME`, at most [`NAME_AT_MOST`] characters.
    pub name: Option<String>,
    /// Its logo, `LOGO_URL`, which it serves at `/img/host`.
    pub logo: Option<String>,
    /// Its operator's home page, `HOME_URL`.
    pub home: Option<String>,
    /// Its privacy policy, `PRIVACY_POLICY_URL`.
    pub privacy_policy: Option<String>,
    /// Its terms of service, `TERMS_OF_SERVICE_URL`.
    pub terms_of_service: Option<String>,
    /// Where people get help, `SUPPORT_URL`.
    pub support: Option<String>,
    /// Where its operator is written to, `CONTACT_EMAIL`.
    pub contact_email: Option<String>,
    /// The picture behind the card an app's request is approved on, in a
    /// light colour scheme, `BACKGROUND_LIGHT_URL`, served at
    /// `/img/background-light`.
    pub background_light: Option<String>,
    /// And in a dark one, `BACKGROUND_DARK_URL`, at `/img/background-dark`.
    pub background_dark: Option<String>,
    /// The colour of what acts on its pages, `PRIMARY_COLOR`, as `#rrggbb`
    /// or `#rgb`, lower case.
    pub primary_color: Option<String>,
    /// The same in a dark colour scheme, `PRIMARY_COLOR_DARK`: unset, the
    /// console lifts `primary_color` lighter.
    pub primary_color_dark: Option<String>,
    /// Which of the console's palettes its pages are in, `PALETTE`, one of
    /// [`PALETTES`] but the first, `paper`, which is none.
    pub palette: Option<String>,
}

/// The most characters a host's name may be, as a page's header has room for.
pub const NAME_AT_MOST: usize = 40;

/// The console's palettes, its own first.
pub const PALETTES: [&str; 5] = ["paper", "slate", "neutral", "sage", "mauve"];

impl Brand {
    /// The brand `var` names, each variable left empty as unset.
    fn from(var: &impl Fn(&str) -> Option<String>) -> Result<Brand> {
        let set = |name: &str| {
            var(name)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let page = |name: &str| -> Result<Option<String>> {
            let Some(url) = set(name) else {
                return Ok(None);
            };
            match reqwest::Url::parse(&url) {
                Ok(u) if ["https", "http"].contains(&u.scheme()) => Ok(Some(url)),
                _ => bail!("{name} is no http or https URL: {url}"),
            }
        };
        let name = set("SERVICE_NAME");
        if let Some(n) = name.as_ref().filter(|n| n.chars().count() > NAME_AT_MOST) {
            bail!("SERVICE_NAME is at most {NAME_AT_MOST} characters: {n}");
        }
        let contact_email = set("CONTACT_EMAIL");
        if let Some(e) = contact_email.as_ref().filter(|e| !e.contains('@')) {
            bail!("CONTACT_EMAIL is no email address: {e}");
        }
        // Only a colour as #rgb or #rrggbb: one the console writes into its
        // styles as it is.
        let colour = |name: &str| -> Result<Option<String>> {
            let Some(c) = set(name) else {
                return Ok(None);
            };
            let hex =
                |h: &&str| [3, 6].contains(&h.len()) && h.chars().all(|d| d.is_ascii_hexdigit());
            match c.strip_prefix('#').filter(hex) {
                Some(_) => Ok(Some(c.to_ascii_lowercase())),
                None => bail!("{name} is a colour as #rgb or #rrggbb, not {c}"),
            }
        };
        let palette = match set("PALETTE") {
            Some(p) if !PALETTES.contains(&p.as_str()) => {
                bail!("PALETTE is one of {}, not {p}", PALETTES.join(", "))
            }
            p => p.filter(|p| p != PALETTES[0]),
        };
        Ok(Brand {
            name,
            logo: page("LOGO_URL")?,
            home: page("HOME_URL")?,
            privacy_policy: page("PRIVACY_POLICY_URL")?,
            terms_of_service: page("TERMS_OF_SERVICE_URL")?,
            support: page("SUPPORT_URL")?,
            contact_email,
            background_light: page("BACKGROUND_LIGHT_URL")?,
            background_dark: page("BACKGROUND_DARK_URL")?,
            primary_color: colour("PRIMARY_COLOR")?,
            primary_color_dark: colour("PRIMARY_COLOR_DARK")?,
            palette,
        })
    }
}

/// Where blob bytes are kept: `disk` by default, or `s3`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Blobs {
    /// Files under `DATA_DIR/blobs`.
    Disk,
    S3(Box<S3>),
}

/// An S3-compatible bucket, from the `S3_*` variables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3 {
    /// `S3_ENDPOINT`, an http or https origin.
    pub endpoint: reqwest::Url,
    /// `S3_BUCKET`.
    pub bucket: String,
    /// `S3_REGION`, `us-east-1` by default.
    pub region: String,
    /// `S3_PREFIX`, ending in `/` unless empty.
    pub prefix: String,
    /// `S3_ACCESS_KEY_ID`.
    pub key_id: String,
    /// `S3_SECRET_ACCESS_KEY`.
    pub secret: Secret,
}

/// A value `Debug` never prints.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(pub String);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("Secret")
    }
}

impl S3 {
    fn from(var: &impl Fn(&str) -> Option<String>) -> Result<S3> {
        let needed = |name: &str| {
            let set = var(name).filter(|v| !v.is_empty());
            set.with_context(|| format!("{name} is required when BLOB_STORE is s3"))
        };
        let endpoint = needed("S3_ENDPOINT")?;
        let origin = reqwest::Url::parse(&endpoint).ok().filter(|u| {
            let bare = u.username().is_empty() && u.password().is_none();
            let scheme = ["https", "http"].contains(&u.scheme());
            scheme && bare && u.path() == "/" && u.query().is_none()
        });
        let Some(origin) = origin else {
            bail!("S3_ENDPOINT must be an http or https origin without credentials");
        };
        let prefix = var("S3_PREFIX").unwrap_or_default();
        let prefix = prefix.trim_matches('/');
        if prefix.split('/').any(|s| s == "." || s == "..") {
            bail!("S3_PREFIX can't have a . or .. segment: {prefix}");
        }
        let prefix = match prefix {
            "" => String::new(),
            p => format!("{p}/"),
        };
        Ok(S3 {
            endpoint: origin,
            bucket: needed("S3_BUCKET")?,
            region: var("S3_REGION")
                .filter(|r| !r.is_empty())
                .unwrap_or_else(|| "us-east-1".into()),
            prefix,
            key_id: needed("S3_ACCESS_KEY_ID")?,
            secret: Secret(needed("S3_SECRET_ACCESS_KEY")?),
        })
    }
}

/// The service that finds anyone on the network by what is typed.
pub const TYPEAHEAD: &str = "https://typeahead.waow.tech/xrpc/tech.waow.typeahead.searchActors";

/// The DNS servers the host asks unless `DNS_SERVERS` names others.
pub const DNS_SERVERS: &str = "1.1.1.1:53,8.8.8.8:53";

impl Config {
    /// The config `var` names, as `std::env::var` would read it; the
    /// environment's own with [`Config::from_env`].
    pub fn from(var: impl Fn(&str) -> Option<String>) -> Result<Config> {
        let port = match var("PORT") {
            Some(p) => p.parse().with_context(|| format!("PORT is no port: {p}"))?,
            None => 2600,
        };
        let public_url = var("PUBLIC_URL")
            .unwrap_or_else(|| format!("http://localhost:{port}"))
            .trim_end_matches('/')
            .to_string();
        let Some(host) = public_url
            .strip_prefix("https://")
            .or_else(|| public_url.strip_prefix("http://"))
            .filter(|h| !h.is_empty() && !h.contains('/'))
        else {
            bail!("PUBLIC_URL is no origin: {public_url}");
        };
        let service_did = match var("SERVICE_DID") {
            Some(did) => did,
            None => did::web(host)?,
        };
        let handle_domain = var("HANDLE_DOMAIN").unwrap_or_else(|| ".test".into());
        if !handle_domain.starts_with('.') {
            bail!("HANDLE_DOMAIN starts with a dot: .{handle_domain}");
        }
        let data_dir = var("DATA_DIR").unwrap_or_else(|| "data".into()).into();
        let plc_url = var("PLC_URL").unwrap_or_else(|| "https://plc.directory".into());
        let did_web_scheme = var("DID_WEB_SCHEME").unwrap_or_else(|| "https".into());
        if !["https", "http"].contains(&did_web_scheme.as_str()) {
            bail!("DID_WEB_SCHEME is https or http, not {did_web_scheme}");
        }
        let list = |name: &str| -> Vec<String> {
            var(name)
                .unwrap_or_default()
                .split(',')
                .map(|c| c.trim().to_string())
                .filter(|c| !c.is_empty())
                .collect()
        };
        // A service's URL is one with or without its trailing slash; any
        // other item is as written, as a client id ending in one is.
        let urls = |name: &str| -> Vec<String> {
            list(name)
                .into_iter()
                .map(|u| u.trim_end_matches('/').to_string())
                .filter(|u| !u.is_empty())
                .collect()
        };
        let mut did_web_hosts = BTreeMap::new();
        for pair in list("DID_WEB_HOSTS") {
            let Some((host, address)) = pair.split_once('=') else {
                bail!("DID_WEB_HOSTS is host=address pairs, not {pair}");
            };
            did_web_hosts.insert(host.to_string(), address.to_string());
        }
        let mut handle_resolvers = urls("HANDLE_RESOLVERS");
        if handle_resolvers.is_empty() {
            handle_resolvers = vec![WELL_KNOWN.into(), "https://public.api.bsky.app".into()];
        }
        let service = |r: &String| r.starts_with("https://") || r.starts_with("http://");
        if let Some(r) = handle_resolvers
            .iter()
            .find(|r| *r != WELL_KNOWN && !service(r))
        {
            bail!("HANDLE_RESOLVERS is {WELL_KNOWN} or a service's URL, not {r}");
        }
        let crawlers = urls("PDS_CRAWLERS");
        let dns_servers = var("DNS_SERVERS").unwrap_or_else(|| DNS_SERVERS.into());
        let dns_servers = dns_servers
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let dns_servers: Vec<SocketAddr> = dns_servers
            .map(|s| {
                s.parse()
                    .with_context(|| format!("DNS_SERVERS is addresses and ports, not {s}"))
            })
            .collect::<Result<_>>()?;
        let blob_upload_limit = match var("BLOB_UPLOAD_LIMIT") {
            Some(l) => l
                .parse()
                .with_context(|| format!("BLOB_UPLOAD_LIMIT is no number of bytes: {l}"))?,
            None => 50 * 1024 * 1024,
        };
        let blobs = match var("BLOB_STORE").as_deref() {
            None | Some("disk") => Blobs::Disk,
            Some("s3") => Blobs::S3(Box::new(S3::from(&var)?)),
            Some(other) => bail!("BLOB_STORE must be disk or s3, not {other}"),
        };
        let provisioning_clients = list("PROVISIONING_CLIENTS");
        let reserved_addresses = list("RESERVED_ADDRESSES");
        if let Some(n) = reserved_addresses
            .iter()
            .find(|n| !crate::reserved::is_label(n))
        {
            bail!("RESERVED_ADDRESSES takes labels of letters, digits and dashes, not {n}");
        }
        let reserved_addresses = reserved_addresses
            .iter()
            .map(|n| n.to_ascii_lowercase())
            .collect();
        let actor_search = match var("ACTOR_SEARCH") {
            Some(s) if s == "plc" || reqwest::Url::parse(&s).is_ok() => s,
            Some(s) => bail!("ACTOR_SEARCH is neither plc nor a URL: {s}"),
            None if plc_url == "https://plc.directory" => TYPEAHEAD.into(),
            None => "plc".into(),
        };
        let console_url = var("CONSOLE_URL").unwrap_or_else(|| public_url.clone());
        let console_url = console_url.trim_end_matches('/').to_string();
        if reqwest::Url::parse(&console_url).is_err() {
            bail!("CONSOLE_URL is no URL: {console_url}");
        }
        let signup_pds = var("SIGNUP_PDS").unwrap_or_else(|| "https://bsky.social".into());
        let signup_pds = signup_pds.trim_end_matches('/').to_string();
        if reqwest::Url::parse(&signup_pds).is_err() {
            bail!("SIGNUP_PDS is no URL: {signup_pds}");
        }
        let host_admins = list("HOST_ADMINS");
        let founder_issuers = list("FOUNDER_ISSUERS");
        let logs_keep = match var("LOGS_KEEP") {
            Some(n) => n
                .parse()
                .with_context(|| format!("LOGS_KEEP is no number of lines: {n}"))?,
            None => crate::logs::KEEP,
        };
        let domain_check_at = var("DOMAIN_CHECK_AT").map(|u| u.trim_end_matches('/').to_string());
        let rate_limits = match var("RATE_LIMITS").as_deref() {
            None | Some("on") => true,
            Some("off") => false,
            Some(other) => bail!("RATE_LIMITS is on or off, not {other}"),
        };
        let invite_required = match var("INVITE_REQUIRED").as_deref() {
            None | Some("true" | "on") => true,
            Some("false" | "off") => false,
            Some(other) => bail!("INVITE_REQUIRED is true or false, not {other}"),
        };
        let brand = Brand::from(&var)?;
        Ok(Config {
            port,
            public_url,
            service_did,
            handle_domain,
            data_dir,
            plc_url,
            did_web_scheme,
            did_web_hosts,
            handle_resolvers,
            dns_servers,
            invite_required,
            reserved_addresses,
            crawlers,
            blob_upload_limit,
            blobs,
            console_url,
            provisioning_clients,
            actor_search,
            signup_pds,
            host_admins,
            founder_issuers,
            logs_keep,
            domain_check_at,
            rate_limits,
            brand,
        })
    }

    pub fn from_env() -> Result<Config> {
        Config::from(|name| std::env::var(name).ok())
    }
}
