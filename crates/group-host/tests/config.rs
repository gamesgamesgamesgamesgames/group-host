//! The config the environment gives, and what it refuses.

use group_host::config::{Blobs, Brand, Config, S3, Secret};
use std::collections::HashMap;

fn config(vars: &[(&str, &str)]) -> anyhow::Result<Config> {
    let vars: HashMap<String, String> = vars
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    Config::from(|name| vars.get(name).cloned())
}

#[test]
fn defaults_serve_localhost() {
    let c = config(&[]).unwrap();
    assert_eq!(c.port, 2600);
    assert_eq!(c.public_url, "http://localhost:2600");
    assert_eq!(c.service_did, "did:web:localhost%3A2600");
    assert_eq!(c.handle_domain, ".test");
    assert_eq!(c.data_dir, std::path::PathBuf::from("data"));
    assert_eq!(c.did_web_scheme, "https");
    assert!(c.invite_required);
    assert_eq!(
        c.handle_resolvers,
        ["well-known", "https://public.api.bsky.app"]
    );
    assert_eq!(c.console_url, "http://localhost:2600");
    let servers: Vec<std::net::SocketAddr> =
        vec!["1.1.1.1:53".parse().unwrap(), "8.8.8.8:53".parse().unwrap()];
    assert_eq!(c.dns_servers, servers);
    assert!(c.provisioning_clients.is_empty());
}

#[test]
fn the_environment_names_the_host() {
    let c = config(&[
        ("PORT", "8080"),
        ("PUBLIC_URL", "https://groups.example.com/"),
        ("HANDLE_DOMAIN", ".groups.example.com"),
        ("DATA_DIR", "/var/lib/group-host"),
    ])
    .unwrap();
    assert_eq!(c.port, 8080);
    assert_eq!(c.public_url, "https://groups.example.com");
    assert_eq!(c.service_did, "did:web:groups.example.com");
    assert_eq!(c.handle_domain, ".groups.example.com");

    let c = config(&[
        ("SERVICE_DID", "did:web:other.example"),
        ("DID_WEB_SCHEME", "http"),
        ("HANDLE_RESOLVERS", "https://resolver.example/, /"),
        ("PDS_CRAWLERS", "https://relay.example/"),
        ("DID_WEB_HOSTS", "grain.social=127.0.0.1:2584, "),
        ("DNS_SERVERS", "9.9.9.9:53, [2620:fe::fe]:53,"),
    ])
    .unwrap();
    // A service's URL is taken without its trailing slash.
    assert_eq!(c.handle_resolvers, ["https://resolver.example"]);
    assert_eq!(c.crawlers, ["https://relay.example"]);
    assert_eq!(c.service_did, "did:web:other.example");
    assert_eq!(c.did_web_scheme, "http");
    assert_eq!(
        c.did_web_hosts,
        [("grain.social".to_string(), "127.0.0.1:2584".to_string())].into()
    );
    let servers: Vec<std::net::SocketAddr> = vec![
        "9.9.9.9:53".parse().unwrap(),
        "[2620:fe::fe]:53".parse().unwrap(),
    ];
    assert_eq!(c.dns_servers, servers);
    let c = config(&[
        ("CONSOLE_URL", "https://console.example.com/"),
        (
            "PROVISIONING_CLIENTS",
            "https://app.example/client.json, https://app.example/, *",
        ),
    ])
    .unwrap();
    assert_eq!(c.console_url, "https://console.example.com");
    // A client id is as written: one may end in a slash.
    assert_eq!(
        c.provisioning_clients,
        [
            "https://app.example/client.json",
            "https://app.example/",
            "*"
        ]
    );
}

#[test]
fn refuses_what_does_not_read() {
    let err = |vars| config(vars).unwrap_err().to_string();
    assert_eq!(err(&[("PORT", "eighty")]), "PORT is no port: eighty");
    assert_eq!(
        err(&[("PUBLIC_URL", "ftp://example.com")]),
        "PUBLIC_URL is no origin: ftp://example.com"
    );
    assert_eq!(
        err(&[("PUBLIC_URL", "https://example.com/path")]),
        "PUBLIC_URL is no origin: https://example.com/path"
    );
    assert_eq!(
        err(&[("PUBLIC_URL", "https://a..example")]),
        "not a host, with a port if any: a..example"
    );
    assert_eq!(
        err(&[("BLOB_UPLOAD_LIMIT", "lots")]),
        "BLOB_UPLOAD_LIMIT is no number of bytes: lots"
    );
    assert_eq!(
        err(&[("DID_WEB_SCHEME", "ftp")]),
        "DID_WEB_SCHEME is https or http, not ftp"
    );
    assert_eq!(
        err(&[("DID_WEB_HOSTS", "grain.social")]),
        "DID_WEB_HOSTS is host=address pairs, not grain.social"
    );
    assert_eq!(
        err(&[("HANDLE_RESOLVERS", "well-known:https")]),
        "HANDLE_RESOLVERS is well-known or a service's URL, not well-known:https"
    );
    assert_eq!(
        err(&[("HANDLE_DOMAIN", "example.com")]),
        "HANDLE_DOMAIN starts with a dot: .example.com"
    );
    assert_eq!(
        err(&[("CONSOLE_URL", "console")]),
        "CONSOLE_URL is no URL: console"
    );
    assert_eq!(
        err(&[("DNS_SERVERS", "dns")]),
        "DNS_SERVERS is addresses and ports, not dns"
    );
}

#[test]
fn a_handle_is_looked_for_where_the_directory_is() {
    let typeahead = "https://typeahead.waow.tech/xrpc/tech.waow.typeahead.searchActors";
    assert_eq!(config(&[]).unwrap().actor_search, typeahead);
    let own = config(&[("PLC_URL", "http://plc.next.test")]).unwrap();
    assert_eq!(own.actor_search, "plc");
    let told = [
        ("PLC_URL", "http://plc.next.test"),
        ("ACTOR_SEARCH", "https://find.test/x"),
    ];
    assert_eq!(config(&told).unwrap().actor_search, "https://find.test/x");
    assert_eq!(
        config(&[("ACTOR_SEARCH", "plc")]).unwrap().actor_search,
        "plc"
    );
    let refused = config(&[("ACTOR_SEARCH", "somewhere")]).unwrap_err();
    assert!(refused.to_string().contains("ACTOR_SEARCH"), "{refused}");
}

#[test]
fn someone_signs_up_at_bluesky_unless_told() {
    assert_eq!(config(&[]).unwrap().signup_pds, "https://bsky.social");
    let told = config(&[("SIGNUP_PDS", "https://pds.next.test/")]).unwrap();
    assert_eq!(told.signup_pds, "https://pds.next.test");
    let refused = config(&[("SIGNUP_PDS", "not a url")]).unwrap_err();
    assert!(refused.to_string().contains("SIGNUP_PDS"), "{refused}");
}

#[test]
fn the_addresses_it_holds_back() {
    assert!(config(&[]).unwrap().reserved_addresses.is_empty());
    let c = config(&[("RESERVED_ADDRESSES", "Harbor, riders-club,, ")]).unwrap();
    assert_eq!(c.reserved_addresses, ["harbor", "riders-club"]);
    let long = "a".repeat(64);
    for bad in [
        "Harbor.example",
        "-harbor",
        "harbor-",
        "har bor",
        "har_bor",
        &long,
    ] {
        let refused = config(&[("RESERVED_ADDRESSES", &format!("fine,{bad}"))]).unwrap_err();
        assert!(
            refused.to_string().starts_with("RESERVED_ADDRESSES takes"),
            "{bad}"
        );
        assert!(refused.to_string().ends_with(bad), "{bad}");
    }
}

#[test]
fn its_admins_and_how_many_lines_it_keeps() {
    let c = config(&[]).unwrap();
    assert!(c.host_admins.is_empty());
    assert!(c.founder_issuers.is_empty());
    assert_eq!(c.logs_keep, 500_000);
    let c = config(&[
        ("HOST_ADMINS", "did:plc:a, did:plc:b,"),
        ("FOUNDER_ISSUERS", "did:web:grain.social, "),
        ("LOGS_KEEP", "10"),
    ])
    .unwrap();
    assert_eq!(c.host_admins, ["did:plc:a", "did:plc:b"]);
    assert_eq!(c.founder_issuers, ["did:web:grain.social"]);
    assert_eq!(c.logs_keep, 10);
    let refused = config(&[("LOGS_KEEP", "many")]).unwrap_err();
    assert_eq!(refused.to_string(), "LOGS_KEEP is no number of lines: many");
}

#[test]
fn rate_limits_are_on_unless_turned_off() {
    assert!(config(&[]).unwrap().rate_limits);
    assert!(config(&[("RATE_LIMITS", "on")]).unwrap().rate_limits);
    assert!(!config(&[("RATE_LIMITS", "off")]).unwrap().rate_limits);
    let refused = config(&[("RATE_LIMITS", "maybe")]).unwrap_err();
    assert_eq!(refused.to_string(), "RATE_LIMITS is on or off, not maybe");
}

#[test]
fn invites_are_required_unless_turned_off() {
    assert!(config(&[]).unwrap().invite_required);
    for on in ["true", "on"] {
        assert!(config(&[("INVITE_REQUIRED", on)]).unwrap().invite_required);
    }
    for off in ["false", "off"] {
        assert!(!config(&[("INVITE_REQUIRED", off)]).unwrap().invite_required);
    }
    let refused = config(&[("INVITE_REQUIRED", "maybe")]).unwrap_err();
    assert_eq!(
        refused.to_string(),
        "INVITE_REQUIRED is true or false, not maybe"
    );
}

#[test]
fn the_host_shows_itself_as_its_operator_names_it() {
    // Nothing set, and nothing written but spaces, is the console's own.
    assert_eq!(config(&[]).unwrap().brand, Brand::default());
    let blank = config(&[("SERVICE_NAME", " "), ("LOGO_URL", "")]).unwrap();
    assert_eq!(blank.brand, Brand::default());

    let c = config(&[
        ("SERVICE_NAME", " Riverside Groups "),
        ("LOGO_URL", "https://riverside.example/logo.png"),
        ("HOME_URL", "https://riverside.example"),
        ("PRIVACY_POLICY_URL", "https://riverside.example/privacy"),
        ("TERMS_OF_SERVICE_URL", "https://riverside.example/terms"),
        ("SUPPORT_URL", "http://help.riverside.test"),
        ("CONTACT_EMAIL", "hello@riverside.example"),
        (
            "BACKGROUND_LIGHT_URL",
            "https://riverside.example/light.jpg",
        ),
        ("BACKGROUND_DARK_URL", "https://riverside.example/dark.jpg"),
        ("PRIMARY_COLOR", "#0F766E"),
        ("PRIMARY_COLOR_DARK", "#2dd"),
        ("PALETTE", "slate"),
    ])
    .unwrap();
    let some = |s: &str| Some(s.to_string());
    assert_eq!(
        c.brand,
        Brand {
            name: some("Riverside Groups"),
            logo: some("https://riverside.example/logo.png"),
            home: some("https://riverside.example"),
            privacy_policy: some("https://riverside.example/privacy"),
            terms_of_service: some("https://riverside.example/terms"),
            support: some("http://help.riverside.test"),
            contact_email: some("hello@riverside.example"),
            background_light: some("https://riverside.example/light.jpg"),
            background_dark: some("https://riverside.example/dark.jpg"),
            primary_color: some("#0f766e"),
            primary_color_dark: some("#2dd"),
            palette: some("slate"),
        }
    );

    let err = |vars: &[(&str, &str)]| config(vars).unwrap_err().to_string();
    let long = "A name longer than any header has room for";
    assert_eq!(
        err(&[("SERVICE_NAME", long)]),
        format!("SERVICE_NAME is at most 40 characters: {long}")
    );
    assert_eq!(
        err(&[("LOGO_URL", "logo.png")]),
        "LOGO_URL is no http or https URL: logo.png"
    );
    assert_eq!(
        err(&[("SUPPORT_URL", "mailto:help@riverside.example")]),
        "SUPPORT_URL is no http or https URL: mailto:help@riverside.example"
    );
    assert_eq!(
        err(&[("CONTACT_EMAIL", "riverside.example")]),
        "CONTACT_EMAIL is no email address: riverside.example"
    );
    for colour in ["teal", "#0f766", "0f766e", "#0f766g"] {
        assert_eq!(
            err(&[("PRIMARY_COLOR", colour)]),
            format!("PRIMARY_COLOR is a colour as #rgb or #rrggbb, not {colour}")
        );
    }
    assert_eq!(
        err(&[("PALETTE", "neon")]),
        "PALETTE is one of paper, slate, neutral, sage, mauve, not neon"
    );
    // The console's own palette is no palette at all.
    assert_eq!(config(&[("PALETTE", "paper")]).unwrap().brand.palette, None);
}

#[test]
fn blobs_are_kept_on_disk_or_in_a_bucket() {
    assert_eq!(config(&[]).unwrap().blobs, Blobs::Disk);
    assert_eq!(
        config(&[("BLOB_STORE", "disk")]).unwrap().blobs,
        Blobs::Disk
    );
    let r2 = [
        ("BLOB_STORE", "s3"),
        ("S3_ENDPOINT", "https://account.r2.cloudflarestorage.com"),
        ("S3_BUCKET", "blobs"),
        ("S3_ACCESS_KEY_ID", "key"),
        ("S3_SECRET_ACCESS_KEY", "secret"),
    ];
    let mut unset = r2.to_vec();
    unset.extend([("S3_REGION", ""), ("S3_PREFIX", "/")]);
    assert_eq!(config(&unset).unwrap(), config(&r2).unwrap());
    let c = config(&r2).unwrap();
    let s3 = S3 {
        endpoint: "https://account.r2.cloudflarestorage.com".parse().unwrap(),
        bucket: "blobs".into(),
        region: "us-east-1".into(),
        prefix: "".into(),
        key_id: "key".into(),
        secret: Secret("secret".into()),
    };
    assert_eq!(c.blobs, Blobs::S3(Box::new(s3)));
    assert!(!format!("{c:?}").contains("\"secret\""));

    let mut named = r2.to_vec();
    named.extend([("S3_REGION", "auto"), ("S3_PREFIX", "/group-host/blobs/")]);
    let Blobs::S3(c) = config(&named).unwrap().blobs else {
        panic!("a bucket");
    };
    assert_eq!(
        (c.region.as_str(), c.prefix.as_str()),
        ("auto", "group-host/blobs/")
    );

    let err = |vars: &[(&str, &str)]| config(vars).unwrap_err().to_string();
    assert_eq!(
        err(&[("BLOB_STORE", "r2")]),
        "BLOB_STORE must be disk or s3, not r2"
    );
    for missing in [
        "S3_ENDPOINT",
        "S3_BUCKET",
        "S3_ACCESS_KEY_ID",
        "S3_SECRET_ACCESS_KEY",
    ] {
        let without: Vec<_> = r2.iter().filter(|(k, _)| *k != missing).copied().collect();
        assert_eq!(
            err(&without),
            format!("{missing} is required when BLOB_STORE is s3")
        );
        let mut empty = without.clone();
        empty.push((missing, ""));
        assert_eq!(
            err(&empty),
            format!("{missing} is required when BLOB_STORE is s3")
        );
    }
    for endpoint in [
        "account.r2.cloudflarestorage.com",
        "ftp://store.example",
        "https://store.example/blobs",
        "https://store.example/?x=1",
        "https://key:secret@store.example",
        "https://key@store.example",
    ] {
        let mut at = r2.to_vec();
        at.push(("S3_ENDPOINT", endpoint));
        assert_eq!(
            err(&at),
            "S3_ENDPOINT must be an http or https origin without credentials"
        );
    }
    for prefix in ["./blobs", "group-host/../blobs", "/.."] {
        let mut under = r2.to_vec();
        under.push(("S3_PREFIX", prefix));
        assert!(err(&under).starts_with("S3_PREFIX can't have a . or .. segment"));
    }
}
