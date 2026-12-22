//! A group's repos in spaces: written a revision at a time, each write
//! told to the space's authority, and read by a syncer holding the
//! authority's credential, each answer vouched for with a MAC.

mod common;

use atproto::plc::Op;
use atproto::service_auth;
use atproto::space::{COMMIT_MAC, Commit, LtHash, RECORD_MAC, accept_signature, element, star};
use atproto::space_auth::{self, Kind, Make};
use atproto::{Cid, Curve, Keypair, Value, drisl};
use axum::Router;
use axum::body::Bytes;
use axum::routing::post;
use common::spaces::*;
use common::{Running, serve, start};
use group_host::repo::Write;
use group_host::store::{Account, Change, Head, SpaceHead, Store};
use serde_json::{Value as Json, json};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

/// A group, a space of an authority elsewhere, and a syncer of it.
struct Fixture {
    h: Running,
    group: String,
    kem: String,
    authority: Authority,
    space: String,
    syncer: Syncer,
}

async fn fixture() -> Fixture {
    // On http, as on a network of test servers: the PDS is on this machine.
    let h = start(&[("PUBLIC_URL", "http://host.test")], false).await;
    let group = h.host.create_account(RIDERS).await.unwrap();
    let kem = h
        .host
        .store
        .account(&group)
        .unwrap()
        .unwrap()
        .kem
        .public()
        .did_key();
    let authority = authority(&h, false, true).await;
    let space = format!("at:space/{}/org.atgrp.content/self", authority.did);
    let syncer = syncer(&authority, &space);
    Fixture {
        h,
        group,
        kem,
        authority,
        space,
        syncer,
    }
}

impl Fixture {
    fn query(&self, rest: &str) -> String {
        format!("space={}&repo={}{rest}", self.space, self.group)
    }

    async fn get(&self, nsid: &str, rest: &str, kind: &str) -> (Read, Mac) {
        let (headers, mac) = signed(&self.syncer, &self.group, &self.kem, kind);
        (read(&self.h, nsid, &self.query(rest), &headers).await, mac)
    }
}

#[tokio::test]
async fn writes_a_repo_in_a_space_and_tells_its_authority() {
    let f = fixture().await;
    let first =
        f.h.host
            .space_write(
                &f.group,
                &f.space,
                &[
                    create(RULE, "one", rule("Be kind")),
                    create(RULE, "two", rule("No spam")),
                ],
            )
            .await
            .unwrap();
    let second =
        f.h.host
            .space_write(
                &f.group,
                &f.space,
                &[
                    Write::Update {
                        collection: RULE.into(),
                        rkey: "one".into(),
                        value: rule("Be kinder"),
                    },
                    Write::Delete {
                        collection: RULE.into(),
                        rkey: "two".into(),
                    },
                ],
            )
            .await
            .unwrap();
    assert!(second.rev > first.rev);

    // The commit is the set hash of the records there now.
    let bytes = drisl::encode(&Value::from_json(&rule("Be kinder")).unwrap());
    let mut hash = LtHash::default();
    hash.add(&element(RULE, "one", &Cid::of_cbor(&bytes)));
    assert_eq!(
        second,
        Commit {
            repo: f.group.clone(),
            space: f.space.clone(),
            rev: second.rev.clone(),
            data: hash.digest(),
        }
    );

    // The authority heard of each, from the group, as the group.
    let told = f.authority.told.writes.lock().unwrap().clone();
    assert_eq!(told.len(), 2);
    let (auth, body) = &told[1];
    assert_eq!(
        body,
        &json!({
            "space": f.space,
            "repo": f.group,
            "repoRev": second.rev,
            "data": Value::Bytes(second.data.to_vec()).to_json(),
        })
    );
    let token = auth.strip_prefix("Bearer ").unwrap();
    let account = f.h.host.store.account(&f.group).unwrap().unwrap();
    let claims = service_auth::verify(token, &account.signing.public(), now()).unwrap();
    let aud = format!("{}#atproto_pds", f.authority.did);
    assert_eq!(
        service_auth::check(&claims, &aud, "com.atproto.space.notifyRepoUpdate").unwrap(),
        f.group
    );

    // Writes the repo's own checks refuse are refused here too.
    let refused =
        f.h.host
            .space_write(&f.group, &f.space, &[create(RULE, "one", rule("Again"))])
            .await
            .unwrap_err();
    assert_eq!(
        refused.message,
        format!("there is a record already at {RULE}/one")
    );
    let refused =
        f.h.host
            .space_write(&f.group, "at://riders/space", &[])
            .await
            .unwrap_err();
    assert_eq!(refused.message, "not a space: at://riders/space");
    let refused =
        f.h.host
            .space_write("did:plc:nobody", &f.space, &[])
            .await
            .unwrap_err();
    assert_eq!(
        (refused.error.as_ref(), refused.message.as_str()),
        ("RepoNotFound", "no repo did:plc:nobody here")
    );
}

#[tokio::test]
async fn a_write_stands_when_its_authority_does_not_hear_of_it() {
    // On http, as on a network of test servers: the PDSes are on this
    // machine.
    let h = start(&[("PUBLIC_URL", "http://host.test")], false).await;
    let group = h.host.create_account(RIDERS).await.unwrap();
    let refusing = authority(&h, true, true).await;
    let pdsless = authority(&h, false, false).await;
    for space in [
        format!("at:space/{}/org.atgrp.content/self", refusing.did),
        format!("at:space/{}/org.atgrp.content/self", pdsless.did),
        "at:space/did:plc:unpublished/org.atgrp.content/self".to_string(),
    ] {
        let written = h
            .host
            .space_write(&group, &space, &[create(RULE, "one", rule("Be kind"))])
            .await;
        assert!(written.is_ok(), "{space}");
    }
    assert_eq!(refusing.told.writes.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn tells_no_authority_whose_pds_is_not_at_a_public_address() {
    // A host on https: the PDS the authority's document names is on this
    // machine, so the host does not ask it, and owes it word still.
    let h = start(&[], false).await;
    let group = h.host.create_account(RIDERS).await.unwrap();
    let inward = authority(&h, false, true).await;
    let space = format!("at:space/{}/org.atgrp.content/self", inward.did);
    h.host
        .space_write(&group, &space, &[create(RULE, "one", rule("Be kind"))])
        .await
        .unwrap();
    assert!(inward.told.writes.lock().unwrap().is_empty());
    let later = now() as i64 + 60;
    assert_eq!(h.host.store.due(later, 10).unwrap().len(), 1);
}

#[tokio::test]
async fn a_write_waits_on_its_authority_no_longer_than_the_timeout() {
    // On http, as on a network of test servers: the PDS is on this machine.
    let h = start(&[("PUBLIC_URL", "http://host.test")], false).await;
    let group = h.host.create_account(RIDERS).await.unwrap();
    // A PDS that takes the request and never answers.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            held.push(socket);
        }
    });
    let rotation = Keypair::generate(Curve::K256);
    let key = Keypair::generate(Curve::K256);
    let op = Op::atproto(
        &key.public().did_key(),
        &[rotation.public().did_key()],
        "silent.test",
        &url,
    );
    let genesis = op.sign(None, &rotation);
    let did = genesis.did();
    h.http
        .post(format!("{}/{did}", plc_url(&h)))
        .json(&genesis.to_json())
        .send()
        .await
        .unwrap();
    let space = format!("at:space/{did}/org.atgrp.content/self");
    let started = std::time::Instant::now();
    h.host
        .space_write(&group, &space, &[create(RULE, "one", rule("Be kind"))])
        .await
        .unwrap();
    let waited = started.elapsed();
    assert!(waited >= group_host::OUTGOING_TIMEOUT, "{waited:?}");
    assert!(waited < group_host::OUTGOING_TIMEOUT * 2, "{waited:?}");
}

#[tokio::test]
async fn lets_a_page_anywhere_read_a_space() {
    let h = start(&[], false).await;
    for nsid in [
        "com.atproto.space.authorizeSpaceSync",
        "com.atproto.space.listWriters",
        "com.atproto.space.getRepo",
        "com.atproto.space.listRepoOps",
    ] {
        let res = h
            .http
            .request(reqwest::Method::OPTIONS, format!("{}/xrpc/{nsid}", h.url))
            .header("origin", "https://hall.groups.test")
            .header("access-control-request-method", "GET")
            .header(
                "access-control-request-headers",
                "authorization, atproto-space-audience, signature-input, signature, accept-signature",
            )
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 204, "{nsid}");
        assert_eq!(res.headers()["access-control-allow-origin"], "*");
        let allowed = res.headers()["access-control-allow-headers"]
            .to_str()
            .unwrap();
        for name in [
            "authorization",
            "atproto-space-audience",
            "signature-input",
            "signature",
            "accept-signature",
        ] {
            assert!(allowed.split(", ").any(|a| a == name), "{allowed}");
        }
    }
}

#[tokio::test]
async fn serves_a_repo_to_a_syncer_vouched_for() {
    let f = fixture().await;
    let writes: Vec<Write> = ["a", "b", "c"]
        .iter()
        .map(|k| create(RULE, k, rule("Be kind")))
        .chain([create(
            "org.atgrp.ruleset",
            "self",
            json!({"$type": "org.atgrp.ruleset", "name": "Rules"}),
        )])
        .collect();
    let commit =
        f.h.host
            .space_write(&f.group, &f.space, &writes)
            .await
            .unwrap();

    // The whole repo, as an archive of its commit and records, the commit
    // vouched for under the secret the syncer agreed.
    let (repo, mac) = f.get("com.atproto.space.getRepo", "", COMMIT_MAC).await;
    assert_eq!(repo.status, 200);
    let records: BTreeMap<String, Vec<u8>> = writes
        .iter()
        .map(|w| {
            let Write::Create {
                collection,
                rkey,
                value,
            } = w
            else {
                unreachable!()
            };
            (
                format!("{collection}/{rkey}"),
                drisl::encode(&Value::from_json(value).unwrap()),
            )
        })
        .collect();
    assert_eq!(repo.body, star(&commit, &records));
    assert_eq!(repo.headers["content-type"], "application/vnd.dasl.star");
    assert_eq!(mac.commit(&repo).unwrap(), commit);
    assert_eq!(repo.headers["cache-control"], "private");
    assert_eq!(repo.headers["vary"], "authorization, accept-signature");
    assert_eq!(
        repo.headers["access-control-expose-headers"],
        "atproto-space-commit, signature-input, signature"
    );
    assert_eq!(repo.headers["access-control-allow-origin"], "*");
    // Checked under another secret, the MAC does not hold.
    let (_, other) = signed(&f.syncer, &f.group, &f.kem, COMMIT_MAC);
    assert!(other.commit(&repo).is_err());

    let (latest, mac) = f
        .get("com.atproto.space.getLatestCommit", "", COMMIT_MAC)
        .await;
    assert_eq!(
        latest.json(),
        json!({"commit": {
            "ver": 1,
            "repo": f.group,
            "space": f.space,
            "rev": commit.rev,
            "data": Value::Bytes(commit.data.to_vec()).to_json(),
        }})
    );
    assert_eq!(mac.commit(&latest).unwrap(), commit);

    // One record, vouched for by its URI and CID.
    let (one, mac) = f
        .get(
            "com.atproto.space.getRecord",
            &format!("&collection={RULE}&rkey=b"),
            RECORD_MAC,
        )
        .await;
    let uri = format!("{}/{}/{RULE}/b", f.space, f.group);
    let cid = Cid::of_cbor(&records[&format!("{RULE}/b")]);
    assert_eq!(
        one.json(),
        json!({"uri": uri, "cid": cid.to_string(), "value": rule("Be kind")})
    );
    assert_eq!(mac.record(&one).unwrap(), (uri, cid.to_string()));
    assert_eq!(
        one.headers["access-control-expose-headers"],
        "atproto-space-record, signature-input, signature"
    );
    let (none, _) = f
        .get(
            "com.atproto.space.getRecord",
            &format!("&collection={RULE}&rkey=z"),
            RECORD_MAC,
        )
        .await;
    assert_eq!(none.error(), (400, "RecordNotFound".into()));

    // A group with no repo in the space has none to give.
    let other = f.h.host.create_account("hikers.groups.test").await.unwrap();
    let kem =
        f.h.host
            .store
            .account(&other)
            .unwrap()
            .unwrap()
            .kem
            .public()
            .did_key();
    for nsid in ["getRepo", "getLatestCommit", "listRepoOps"] {
        let (headers, _) = signed(&f.syncer, &other, &kem, COMMIT_MAC);
        let query = format!("space={}&repo={other}", f.space);
        let got = read(&f.h, &format!("com.atproto.space.{nsid}"), &query, &headers).await;
        assert_eq!(got.error(), (400, "RepoNotFound".into()), "{nsid}");
    }

    // A read with a space credential that asks for no MAC is refused.
    let (headers, _) = signed(&f.syncer, &f.group, &f.kem, COMMIT_MAC);
    let headers: Vec<(&str, String)> = headers
        .into_iter()
        .filter(|(k, _)| *k != "accept-signature")
        .collect();
    let record = format!("&collection={RULE}&rkey=b");
    for (nsid, rest) in [
        ("getRecord", record.as_str()),
        ("getRepo", ""),
        ("getLatestCommit", ""),
        ("listRepoOps", ""),
    ] {
        let got = read(
            &f.h,
            &format!("com.atproto.space.{nsid}"),
            &f.query(rest),
            &headers,
        )
        .await;
        assert_eq!(got.error(), (400, "InvalidSpaceMac".into()), "{nsid}");
        // Its answer varies with what it asked, a refusal of it too.
        assert_eq!(got.header("vary"), Some("accept-signature"), "{nsid}");
    }
}

async fn list(f: &Fixture, rest: String) -> Json {
    let (got, _) = f
        .get("com.atproto.space.listRecords", &rest, COMMIT_MAC)
        .await;
    got.json()
}

#[tokio::test]
async fn lists_a_repos_records_a_page_at_a_time() {
    let f = fixture().await;
    // `org.atgrp.rule.x/…` sorts before `org.atgrp.rule/…` by
    // path, as `.` comes before `/`.
    let writes = [
        create(RULE, "a", rule("A")),
        create(RULE, "b", rule("B")),
        create(
            "org.atgrp.rule.x",
            "a",
            json!({"$type": "org.atgrp.rule.x"}),
        ),
    ];
    f.h.host
        .space_write(&f.group, &f.space, &writes)
        .await
        .unwrap();
    let paths = |page: &Json| -> Vec<String> {
        page["records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                format!(
                    "{}/{}",
                    r["collection"].as_str().unwrap(),
                    r["rkey"].as_str().unwrap()
                )
            })
            .collect()
    };
    let all = list(&f, String::new()).await;
    assert_eq!(
        paths(&all),
        [
            format!("{RULE}/b"),
            format!("{RULE}/a"),
            "org.atgrp.rule.x/a".into()
        ]
    );
    assert_eq!(all["records"][0]["value"], rule("B"));
    assert_eq!(all["cursor"], Json::Null);

    let first = list(&f, "&limit=2".into()).await;
    assert_eq!(paths(&first), [format!("{RULE}/b"), format!("{RULE}/a")]);
    let cursor = first["cursor"].as_str().unwrap().to_string();
    assert_eq!(cursor, format!("{}/{}/{RULE}/a", f.space, f.group));
    let rest = list(&f, format!("&limit=2&cursor={cursor}")).await;
    assert_eq!(paths(&rest), ["org.atgrp.rule.x/a".to_string()]);

    let rules = list(&f, format!("&collection={RULE}&excludeValues=true")).await;
    assert_eq!(paths(&rules), [format!("{RULE}/b"), format!("{RULE}/a")]);
    assert_eq!(rules["records"][0].get("value"), None);

    let (got, _) = f
        .get(
            "com.atproto.space.listRecords",
            "&cursor=at://elsewhere/x/y",
            COMMIT_MAC,
        )
        .await;
    assert_eq!(got.error(), (400, "InvalidCursor".into()));
    // A cursor a client builds for a key, a record URI whose record need
    // not be there: the records below it.
    let built = format!("{}/{}/{RULE}/a~", f.space, f.group);
    let below = list(&f, format!("&cursor={built}")).await;
    assert_eq!(
        paths(&below),
        [format!("{RULE}/a"), "org.atgrp.rule.x/a".into()]
    );
    // Not a record's URI, or another repo's: refused.
    for cursor in [
        format!("{}/{}/nope", f.space, f.group),
        format!("{}/did:plc:other/{RULE}/a", f.space),
    ] {
        let (got, _) = f
            .get(
                "com.atproto.space.listRecords",
                &format!("&cursor={cursor}"),
                COMMIT_MAC,
            )
            .await;
        assert_eq!(got.error(), (400, "InvalidCursor".into()), "{cursor}");
    }
    let (got, _) = f
        .get("com.atproto.space.listRecords", "&limit=1001", COMMIT_MAC)
        .await;
    assert_eq!(got.status, 400);
    // In the reference's words: its xrpc-server's `String(cause)` of
    // @atproto/lexicon's error.
    assert_eq!(
        got.json()["message"],
        "Error: limit can not be greater than 1000"
    );
    // A list carries no MAC.
    assert_eq!(got.header("signature"), None);
}

#[tokio::test]
async fn lists_a_repos_changes_and_vouches_for_where_they_lead() {
    let f = fixture().await;
    let first =
        f.h.host
            .space_write(
                &f.group,
                &f.space,
                &[create(RULE, "a", rule("A")), create(RULE, "b", rule("B"))],
            )
            .await
            .unwrap();
    let second =
        f.h.host
            .space_write(
                &f.group,
                &f.space,
                &[
                    Write::Update {
                        collection: RULE.into(),
                        rkey: "a".into(),
                        value: rule("A again"),
                    },
                    Write::Delete {
                        collection: RULE.into(),
                        rkey: "b".into(),
                    },
                ],
            )
            .await
            .unwrap();
    let cid = |title: &str| {
        Cid::of_cbor(&drisl::encode(&Value::from_json(&rule(title)).unwrap())).to_string()
    };

    let (all, mac) = f.get("com.atproto.space.listRepoOps", "", COMMIT_MAC).await;
    let all_json = all.json();
    // An op superseded since has no value: the record is not what it made.
    assert_eq!(
        all_json["ops"],
        json!([
            {"rev": first.rev, "collection": RULE, "rkey": "a", "cid": cid("A"), "prev": null},
            {"rev": first.rev, "collection": RULE, "rkey": "b", "cid": cid("B"), "prev": null},
            {"rev": second.rev, "collection": RULE, "rkey": "a", "cid": cid("A again"), "prev": cid("A"), "value": rule("A again")},
            {"rev": second.rev, "collection": RULE, "rkey": "b", "cid": null, "prev": cid("B")},
        ])
    );
    assert_eq!(all_json["cursor"], Json::Null);
    assert_eq!(all_json["commit"]["rev"], second.rev);
    assert_eq!(mac.commit(&all).unwrap(), second);

    // A page at a time: a full page has a cursor, and the repo's commit
    // as every page does.
    let (page, mac) = f
        .get("com.atproto.space.listRepoOps", "&limit=3", COMMIT_MAC)
        .await;
    assert_eq!(mac.commit(&page).unwrap(), second);
    let page = page.json();
    assert_eq!(page["ops"].as_array().unwrap().len(), 3);
    assert_eq!(page["commit"], all_json["commit"]);
    let cursor = page["cursor"].as_str().unwrap();
    assert_eq!(cursor, format!("{}/0", second.rev));
    let (last, _) = f
        .get(
            "com.atproto.space.listRepoOps",
            &format!("&limit=3&cursor={cursor}&excludeValues=true"),
            COMMIT_MAC,
        )
        .await;
    let last = last.json();
    assert_eq!(last["ops"], json!([all_json["ops"][3]]));
    assert_eq!(last["commit"], all_json["commit"]);

    // Since a revision, the ops after it.
    let (since, _) = f
        .get(
            "com.atproto.space.listRepoOps",
            &format!("&since={}&excludeValues=true", first.rev),
            COMMIT_MAC,
        )
        .await;
    let since = since.json();
    assert_eq!(since["ops"].as_array().unwrap().len(), 2);
    assert_eq!(since["ops"][0].get("value"), None);

    for cursor in ["nope", "rev/x"] {
        let (bad, _) = f
            .get(
                "com.atproto.space.listRepoOps",
                &format!("&cursor={cursor}"),
                COMMIT_MAC,
            )
            .await;
        assert_eq!(bad.error(), (400, "InvalidCursor".into()));
    }
}

#[tokio::test]
async fn serves_and_lists_a_spaces_blobs() {
    let f = fixture().await;
    let picture =
        f.h.host
            .upload_blob(&f.group, Bytes::from_static(b"picture"), "image/png")
            .await
            .unwrap();
    let elsewhere =
        f.h.host
            .upload_blob(&f.group, Bytes::from_static(b"elsewhere"), "image/png")
            .await
            .unwrap();
    let link = |r: &Json| r["ref"]["$link"].as_str().unwrap().to_string();
    let about = |avatar: &Json| json!({"$type": "org.atgrp.about", "displayName": "Riders", "avatar": avatar});
    f.h.host
        .space_write(
            &f.group,
            &f.space,
            &[create("org.atgrp.about", "self", about(&picture))],
        )
        .await
        .unwrap();
    // A blob a record elsewhere references is not this space's.
    f.h.host
        .write(
            &f.group,
            &[create("org.atgrp.about", "self", about(&elsewhere))],
        )
        .unwrap();

    let (got, _) = f
        .get(
            "com.atproto.space.getBlob",
            &format!("&cid={}", link(&picture)),
            COMMIT_MAC,
        )
        .await;
    assert_eq!(got.status, 200);
    assert_eq!(got.body, b"picture");
    assert_eq!(got.headers["content-type"], "image/png");
    assert_eq!(got.headers["x-content-type-options"], "nosniff");
    // A download, named for its CID, never shown in place.
    assert_eq!(
        got.headers["content-disposition"],
        format!("attachment; filename=\"{}\"", link(&picture))
    );
    for cid in [
        link(&elsewhere),
        "bafkreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm".into(),
    ] {
        let (none, _) = f
            .get(
                "com.atproto.space.getBlob",
                &format!("&cid={cid}"),
                COMMIT_MAC,
            )
            .await;
        assert_eq!(none.error(), (400, "BlobNotFound".into()));
    }
    let (bad, _) = f
        .get("com.atproto.space.getBlob", "&cid=nope", COMMIT_MAC)
        .await;
    assert_eq!(bad.status, 400);
    // A CID of version 0, which the lexicon's format takes and no blob's is.
    let (v0, _) = f
        .get(
            "com.atproto.space.getBlob",
            "&cid=QmbWqxBEKC3P8tqsKc98xmWNzrzDtRLMiMPL8wBuTGsMnR",
            COMMIT_MAC,
        )
        .await;
    assert_eq!(v0.error(), (400, "InvalidRequest".into()));
    // A space with a fragment, which the lexicon's format takes and no
    // space is.
    let (headers, _) = signed(&f.syncer, &f.group, &f.kem, COMMIT_MAC);
    let fragment = format!("space={}%23/x&repo={}", f.space, f.group);
    let read_fragment = read(&f.h, "com.atproto.space.listRecords", &fragment, &headers).await;
    assert_eq!(read_fragment.error(), (400, "InvalidRequest".into()));

    let (listed, _) = f.get("com.atproto.space.listBlobs", "", COMMIT_MAC).await;
    assert_eq!(
        listed.json(),
        json!({ "cids": [link(&picture)] }),
        "the last page names no cursor"
    );
    let (page, _) = f
        .get("com.atproto.space.listBlobs", "&limit=1", COMMIT_MAC)
        .await;
    assert_eq!(page.json()["cursor"], link(&picture));
    // A listing of blobs carries no MAC.
    assert_eq!(listed.header("signature"), None);

    // Held by another record too, it stays when one goes; once no record
    // references it, it is gone.
    f.h.host
        .space_write(
            &f.group,
            &f.space,
            &[create("org.atgrp.about", "other", about(&picture))],
        )
        .await
        .unwrap();
    let delete = |rkey: &str| Write::Delete {
        collection: "org.atgrp.about".into(),
        rkey: rkey.into(),
    };
    f.h.host
        .space_write(&f.group, &f.space, &[delete("self")])
        .await
        .unwrap();
    let (kept, _) = f
        .get(
            "com.atproto.space.getBlob",
            &format!("&cid={}", link(&picture)),
            COMMIT_MAC,
        )
        .await;
    assert_eq!((kept.status, kept.body), (200, b"picture".to_vec()));
    f.h.host
        .space_write(&f.group, &f.space, &[delete("other")])
        .await
        .unwrap();
    let cid = Cid::parse(&link(&picture)).unwrap();
    assert_eq!(f.h.host.store.blob(&f.group, &cid).unwrap(), None);
}

#[tokio::test]
async fn keeps_a_blob_of_a_deleted_space_its_repo_still_references() {
    let f = fixture().await;
    let host = &f.h.host;
    let picture = host
        .upload_blob(&f.group, Bytes::from_static(b"picture"), "image/png")
        .await
        .unwrap();
    let about = json!({"$type": "org.atgrp.about", "displayName": "Riders", "avatar": picture});
    let own = host
        .create_space(&f.group, "org.atgrp.content", "own", &open())
        .unwrap();
    host.space_write(
        &f.group,
        &own,
        &[create("org.atgrp.about", "self", about.clone())],
    )
    .await
    .unwrap();
    host.write(&f.group, &[create("org.atgrp.about", "self", about)])
        .unwrap();
    host.end_space(&f.group, &own).unwrap();
    let cid = picture["ref"]["$link"].as_str().unwrap();
    let url = format!(
        "{}/xrpc/com.atproto.sync.getBlob?did={}&cid={cid}",
        f.h.url, f.group
    );
    let res = f.h.http.get(url).send().await.unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(res.bytes().await.unwrap().as_ref(), b"picture");
}

/// A read of the fixture's repo with `headers` as given.
async fn get_with(f: &Fixture, headers: &[(&str, String)]) -> (u16, String) {
    read(
        &f.h,
        "com.atproto.space.getLatestCommit",
        &f.query(""),
        headers,
    )
    .await
    .error()
}

#[tokio::test]
async fn reads_only_with_a_credential_the_authority_issued() {
    let f = fixture().await;
    f.h.host
        .space_write(&f.group, &f.space, &[create(RULE, "a", rule("A"))])
        .await
        .unwrap();
    let (good, _) = signed(&f.syncer, &f.group, &f.kem, COMMIT_MAC);
    let with = |name: &str, value: String| -> Vec<(&'static str, String)> {
        good.iter()
            .map(|(k, v)| (*k, if *k == name { value.clone() } else { v.clone() }))
            .collect()
    };
    let without = |name: &str| -> Vec<(&'static str, String)> {
        good.iter().filter(|(k, _)| *k != name).cloned().collect()
    };
    let bearing = |credential: &str, key: &Keypair| {
        let s = Syncer {
            key: key.clone(),
            credential: credential.into(),
        };
        signed(&s, &f.group, &f.kem, COMMIT_MAC).0
    };
    let other_key = Keypair::generate(Curve::P256);
    let elsewhere = format!("at:space/{}/org.atgrp.content/other", f.authority.did);
    let stranger = Authority {
        did: f.authority.did.clone(),
        key: Keypair::generate(Curve::K256),
        told: Default::default(),
        rotation: Keypair::generate(Curve::K256),
        pds: String::new(),
        last: None,
    };
    let expired = space_auth::create(
        Kind::Credential,
        &Make {
            iss: &f.authority.did,
            sub: &f.space,
            key_id: Some(&f.syncer.key.public().did_key()),
            ..Make::default()
        },
        &f.authority.key,
        now() - 7200,
    )
    .unwrap();
    let no_sub = atproto::jose::sign(
        &f.authority.key,
        &json!({"typ": "atproto-space-credential+jwt", "kid": "#atproto"}),
        &json!({"iss": f.authority.did, "cnf": {"kid": f.syncer.key.public().did_key()}, "iat": now(), "exp": now() + 600, "jti": "j"}),
    );
    for (headers, refused) in [
        (without("authorization"), (401, "MissingJwt")),
        // A credential sent as a session's token is no session.
        (
            with("authorization", format!("Bearer {}", f.syncer.credential)),
            (401, "InvalidToken"),
        ),
        (
            with("authorization", "Atproto-Space-Credential x.y".into()),
            (401, "BadJwt"),
        ),
        // A header not two words, or of a scheme no one knows, is a bad
        // request; one of another scheme is no credential.
        (
            with(
                "authorization",
                format!("Atproto-Space-Credential {} x", f.syncer.credential),
            ),
            (400, "InvalidToken"),
        ),
        (with("authorization", "Foo x".into()), (400, "InvalidToken")),
        (with("authorization", "Basic x".into()), (401, "MissingJwt")),
        // A signature that is no base64url.
        (
            bearing(
                &format!(
                    "{}!!!",
                    &f.syncer.credential[..f.syncer.credential.len() - 3]
                ),
                &f.syncer.key,
            ),
            (401, "BadJwt"),
        ),
        // Issued by no DID, or for no space at all.
        (
            bearing(
                &credential(&f.authority, &f.space, &f.syncer.key, "authority"),
                &f.syncer.key,
            ),
            (401, "BadJwt"),
        ),
        (bearing(&no_sub, &f.syncer.key), (401, "BadJwtSub")),
        // Issued for a space that is not the authority's.
        (
            bearing(
                &credential(
                    &f.authority,
                    "at://nowhere",
                    &f.syncer.key,
                    &f.authority.did,
                ),
                &f.syncer.key,
            ),
            (401, "BadJwtSub"),
        ),
        // Issued by someone not the space's authority.
        (
            bearing(
                &credential(&f.authority, &f.space, &f.syncer.key, "did:plc:someone"),
                &f.syncer.key,
            ),
            (401, "BadJwtIss"),
        ),
        // Of an authority not on the directory.
        (
            bearing(
                &credential(
                    &f.authority,
                    "at:space/did:plc:unknown/org.atgrp.content/self",
                    &f.syncer.key,
                    "did:plc:unknown",
                ),
                &f.syncer.key,
            ),
            (401, "BadJwtIss"),
        ),
        // Signed by another key than the authority's.
        (
            bearing(
                &credential(&stranger, &f.space, &f.syncer.key, &f.authority.did),
                &f.syncer.key,
            ),
            (401, "BadJwtSignature"),
        ),
        (bearing(&expired, &f.syncer.key), (401, "JwtExpired")),
        // For another space of the same authority: a sound credential, for
        // the wrong space.
        (
            bearing(
                &credential(&f.authority, &elsewhere, &f.syncer.key, &f.authority.did),
                &f.syncer.key,
            ),
            (400, "InvalidCredential"),
        ),
        // For the space, but signed for another repo.
        (
            signed(&f.syncer, "did:plc:other", &f.kem, COMMIT_MAC).0,
            (401, "BadSpaceAudience"),
        ),
        // An audience changed after the request was signed, gone, or not a DID.
        (
            with("atproto-space-audience", "did:plc:other".into()),
            (401, "BadSpaceSignature"),
        ),
        (
            without("atproto-space-audience"),
            (401, "BadSpaceSignature"),
        ),
        (
            with("atproto-space-audience", "nobody".into()),
            (401, "BadSpaceSignature"),
        ),
        // The request signed with a key the credential is not bound to.
        (
            bearing(&f.syncer.credential, &other_key),
            (401, "BadSpaceSignature"),
        ),
        (without("signature"), (401, "BadSpaceSignature")),
        (without("accept-signature"), (400, "InvalidSpaceMac")),
        // Asking for a MAC of a record of a read that vouches for a commit
        // asks for none of what it can give.
        (
            with(
                "accept-signature",
                accept_signature(RECORD_MAC, &other_key.public().did_key()).unwrap(),
            ),
            (400, "InvalidSpaceMac"),
        ),
        (
            with("accept-signature", "((".into()),
            (400, "InvalidSpaceMac"),
        ),
        // A key share that is not a P-256 key.
        (
            with(
                "accept-signature",
                accept_signature(COMMIT_MAC, &f.authority.key.public().did_key()).unwrap(),
            ),
            (400, "InvalidSpaceMac"),
        ),
    ] {
        let headers: Vec<(&str, String)> = headers;
        assert_eq!(
            get_with(&f, &headers).await,
            (refused.0, refused.1.to_string()),
            "{headers:?}"
        );
    }
    let fine = read(
        &f.h,
        "com.atproto.space.getLatestCommit",
        &f.query(""),
        &good,
    )
    .await;
    assert_eq!(fine.status, 200);

    // A repo not here, and a space that is not one.
    let (headers, _) = signed(&f.syncer, "did:plc:nobody", &f.kem, COMMIT_MAC);
    let query = format!("space={}&repo=did:plc:nobody", f.space);
    let got = read(&f.h, "com.atproto.space.getRepo", &query, &headers).await;
    assert_eq!(got.error(), (400, "RepoNotFound".into()));
    let got = read(
        &f.h,
        "com.atproto.space.getRepo",
        "space=nope&repo=x",
        &good,
    )
    .await;
    assert_eq!(got.error(), (400, "InvalidRequest".into()));
    let got = read(
        &f.h,
        "com.atproto.space.getRepo",
        &format!("space={}", f.space),
        &good,
    )
    .await;
    assert_eq!(
        got.json()["message"],
        "Error: Params must have the property \"repo\""
    );
    // Who reads is checked before what they asked: no credential, or a
    // session's token refused, naming no repo, is refused for who asks.
    let query = format!("space={}", f.space);
    for (headers, refused) in [
        (vec![], (401, "MissingJwt")),
        (
            vec![("authorization", format!("Bearer {}", f.syncer.credential))],
            (401, "InvalidToken"),
        ),
    ] {
        let got = read(&f.h, "com.atproto.space.getRepo", &query, &headers).await;
        assert_eq!(got.error(), (refused.0, refused.1.into()), "{headers:?}");
    }
}

/// `notifyCredentialsRevoked` with `body`, as `iss` for `aud`, signed with
/// `key`, for `lxm`.
async fn revoke(
    f: &Fixture,
    body: &Json,
    iss: &str,
    aud: &str,
    key: &Keypair,
    lxm: &str,
) -> (u16, Json) {
    let claims = service_auth::Claims::new(iss, aud, Some(lxm), now(), 60);
    let token = service_auth::sign(key, &claims);
    let res =
        f.h.http
            .post(format!(
                "{}/xrpc/com.atproto.space.notifyCredentialsRevoked",
                f.h.url
            ))
            .bearer_auth(token)
            .json(body)
            .send()
            .await
            .unwrap();
    (
        res.status().as_u16(),
        res.json().await.unwrap_or(Json::Null),
    )
}

#[tokio::test]
async fn reads_no_more_with_a_credential_its_authority_revoked() {
    let f = fixture().await;
    f.h.host
        .space_write(&f.group, &f.space, &[create(RULE, "a", rule("A"))])
        .await
        .unwrap();
    let (headers, _) = signed(&f.syncer, &f.group, &f.kem, COMMIT_MAC);
    assert_eq!(
        read(
            &f.h,
            "com.atproto.space.getLatestCommit",
            &f.query(""),
            &headers
        )
        .await
        .status,
        200
    );
    let (_, token) = space_auth::parse(Kind::Credential, &f.syncer.credential).unwrap();
    let body = json!({"space": f.space, "credentials": [token.jti]});
    let lxm = "com.atproto.space.notifyCredentialsRevoked";
    let a = &f.authority;

    let error = |r: (u16, Json)| (r.0, r.1["error"].as_str().unwrap_or_default().to_string());
    let other = Keypair::generate(Curve::K256);
    for (said, refused) in [
        (
            revoke(
                &f,
                &body,
                &a.did,
                &f.group,
                &a.key,
                "com.atproto.space.notifyRepoUpdate",
            )
            .await,
            (401, "BadJwtLexiconMethod"),
        ),
        (
            revoke(&f, &body, &a.did, &f.group, &other, lxm).await,
            (401, "BadJwtSignature"),
        ),
        (
            revoke(&f, &body, "did:plc:unknown", &f.group, &a.key, lxm).await,
            (401, "AuthenticationRequired"),
        ),
        // The authority's service is not the authority, and a repo's is not
        // the repo.
        (
            revoke(
                &f,
                &body,
                &format!("{}#atproto_pds", a.did),
                &f.group,
                &a.key,
                lxm,
            )
            .await,
            (403, "Forbidden"),
        ),
        (
            revoke(
                &f,
                &body,
                &a.did,
                &format!("{}#atproto_pds", f.group),
                &a.key,
                lxm,
            )
            .await,
            (403, "Forbidden"),
        ),
        (
            revoke(
                &f,
                &body,
                &f.group,
                &f.group,
                &f.h.host.store.account(&f.group).unwrap().unwrap().signing,
                lxm,
            )
            .await,
            (403, "Forbidden"),
        ),
        (
            revoke(&f, &body, &a.did, "did:plc:elsewhere", &a.key, lxm).await,
            (403, "Forbidden"),
        ),
        (
            revoke(
                &f,
                &json!({"space": format!("{}#/x", f.space), "credentials": ["x"]}),
                &a.did,
                &f.group,
                &a.key,
                lxm,
            )
            .await,
            (400, "InvalidRequest"),
        ),
        (
            revoke(
                &f,
                &json!({"space": f.space, "credentials": []}),
                &a.did,
                &f.group,
                &a.key,
                lxm,
            )
            .await,
            (400, "InvalidRequest"),
        ),
        (
            revoke(
                &f,
                &json!({"space": f.space, "credentials": [""]}),
                &a.did,
                &f.group,
                &a.key,
                lxm,
            )
            .await,
            (400, "InvalidRequest"),
        ),
    ] {
        assert_eq!(error(said), (refused.0, refused.1.to_string()));
    }
    let res =
        f.h.http
            .post(format!(
                "{}/xrpc/com.atproto.space.notifyCredentialsRevoked",
                f.h.url
            ))
            .json(&body)
            .send()
            .await
            .unwrap();
    assert_eq!(res.status(), 401);
    // Nor a token that is no JWT.
    let res =
        f.h.http
            .post(format!(
                "{}/xrpc/com.atproto.space.notifyCredentialsRevoked",
                f.h.url
            ))
            .header("authorization", "Bearer nonsense")
            .json(&body)
            .send()
            .await
            .unwrap();
    assert_eq!(res.status(), 401);
    let said: Json = res.json().await.unwrap();
    assert_eq!(said["error"], "BadJwt");

    // Still readable until the authority itself says otherwise.
    let (headers, _) = signed(&f.syncer, &f.group, &f.kem, COMMIT_MAC);
    assert_eq!(
        read(
            &f.h,
            "com.atproto.space.getLatestCommit",
            &f.query(""),
            &headers
        )
        .await
        .status,
        200
    );
    assert_eq!(
        revoke(&f, &body, &a.did, &f.group, &a.key, lxm).await,
        (200, Json::Null)
    );
    let (headers, _) = signed(&f.syncer, &f.group, &f.kem, COMMIT_MAC);
    let got = read(
        &f.h,
        "com.atproto.space.getLatestCommit",
        &f.query(""),
        &headers,
    )
    .await;
    assert_eq!(got.error(), (401, "CredentialRevoked".into()));
    // Another credential to the same space reads on.
    let fresh = syncer(&f.authority, &f.space);
    let (headers, _) = signed(&fresh, &f.group, &f.kem, COMMIT_MAC);
    assert_eq!(
        read(
            &f.h,
            "com.atproto.space.getLatestCommit",
            &f.query(""),
            &headers
        )
        .await
        .status,
        200
    );
}

#[test]
fn a_space_write_builds_on_the_revision_it_read() {
    let store = Store::open(std::path::Path::new(":memory:")).unwrap();
    let account = Account {
        did: "did:plc:a".into(),
        handle: "a.groups.test".into(),
        signing: Keypair::generate(Curve::K256),
        kem: Keypair::generate(Curve::P256),
    };
    let tree = atproto::mst::Tree::build(&Default::default());
    let commit =
        atproto::Commit::sign(&account.did, tree.root(), "3l5mz5mkbn22b", &account.signing);
    let first = Head {
        cid: commit.cid(),
        rev: commit.rev.clone(),
        block: commit.to_bytes(),
    };
    assert!(store.create_account(&account, &first, 0, &[]).unwrap());
    let head = SpaceHead {
        rev: "3l5mz5mkbn22b".into(),
        state: LtHash::default().state(),
    };
    let changes: [Change; 0] = [];
    assert!(
        store
            .space_commit("did:plc:a", "s", None, &head, &changes, false)
            .unwrap()
    );
    // A second first write, or one from a revision no longer the latest,
    // changes nothing.
    assert!(
        !store
            .space_commit("did:plc:a", "s", None, &head, &changes, false)
            .unwrap()
    );
    assert!(
        !store
            .space_commit(
                "did:plc:a",
                "s",
                Some("2222222222222"),
                &head,
                &changes,
                false
            )
            .unwrap()
    );
    assert_eq!(store.space_head("did:plc:a", "s").unwrap(), Some(head));
}

/// What `getLatestCommit` answers the fixture's syncer.
async fn latest(f: &Fixture) -> u16 {
    let (headers, _) = signed(&f.syncer, &f.group, &f.kem, COMMIT_MAC);
    read(
        &f.h,
        "com.atproto.space.getLatestCommit",
        &f.query(""),
        &headers,
    )
    .await
    .status
}

#[tokio::test]
async fn reads_with_a_credential_signed_by_an_authoritys_new_key() {
    let mut f = fixture().await;
    f.h.host
        .space_write(&f.group, &f.space, &[create(RULE, "a", rule("A"))])
        .await
        .unwrap();
    // The host keeps the authority's key it read.
    assert_eq!(latest(&f).await, 200);
    // The authority moves to a new key: a credential it signs with that
    // one is checked against its document read again.
    f.authority.rotate(&f.h).await;
    f.syncer = syncer(&f.authority, &f.space);
    assert_eq!(latest(&f).await, 200);
}

/// A did:web authority's server: its document, and its PDS hearing of
/// writes.
async fn web_authority(told: Arc<Told>) -> (String, Keypair) {
    let doc = Arc::new(Mutex::new(Json::Null));
    let served = doc.clone();
    let router = Router::new()
        .route(
            "/xrpc/com.atproto.space.notifyRepoUpdate",
            post(notify_write),
        )
        .with_state(told)
        .route(
            "/.well-known/did.json",
            axum::routing::get(move || {
                let doc = served.lock().unwrap().clone();
                async move { axum::Json(doc) }
            }),
        );
    let url = serve(router).await;
    let did = format!(
        "did:web:{}",
        url.strip_prefix("http://").unwrap().replace(':', "%3A")
    );
    let key = Keypair::generate(Curve::K256);
    *doc.lock().unwrap() = atproto::did::service_document(
        &did,
        &key.public(),
        &[("#atproto_pds", "AtprotoPersonalDataServer", url.as_str())],
    );
    (did, key)
}

#[tokio::test]
async fn a_space_of_a_did_web_authority() {
    // On http, as on a network of test servers: the did:web is on this
    // machine.
    let vars = [
        ("PUBLIC_URL", "http://host.test"),
        ("DID_WEB_SCHEME", "http"),
    ];
    let h = start(&vars, false).await;
    let group = h.host.create_account(RIDERS).await.unwrap();
    let kem = h
        .host
        .store
        .account(&group)
        .unwrap()
        .unwrap()
        .kem
        .public()
        .did_key();
    let told = Arc::new(Told::default());
    let (did, key) = web_authority(told.clone()).await;
    let authority = Authority {
        did,
        key,
        told,
        rotation: Keypair::generate(Curve::K256),
        pds: String::new(),
        last: None,
    };
    let space = format!("at:space/{}/org.atgrp.content/self", authority.did);
    let commit = h
        .host
        .space_write(&group, &space, &[create(RULE, "a", rule("A"))])
        .await
        .unwrap();
    // Told, at the PDS its document names.
    assert_eq!(
        authority.told.writes.lock().unwrap()[0].1["repoRev"],
        commit.rev
    );
    // And its credential reads.
    let syncer = syncer(&authority, &space);
    let (headers, mac) = signed(&syncer, &group, &kem, COMMIT_MAC);
    // A did:web's `%3A` is sent as it is, escaped.
    let query = format!("space={}&repo={group}", space.replace('%', "%25"));
    let got = read(&h, "com.atproto.space.getLatestCommit", &query, &headers).await;
    assert_eq!(got.status, 200, "{}", String::from_utf8_lossy(&got.body));
    assert_eq!(mac.commit(&got).unwrap(), commit);
}

#[test]
fn names_the_spaces_a_database_kept_the_old_way_as_they_are_named_now() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("host.sqlite");
    let store = Store::open(&path).unwrap();
    let account = Account {
        did: "did:plc:g".into(),
        handle: "g.groups.test".into(),
        signing: Keypair::generate(Curve::K256),
        kem: Keypair::generate(Curve::P256),
    };
    let tree = atproto::mst::Tree::build(&Default::default());
    let commit =
        atproto::Commit::sign(&account.did, tree.root(), "3l5mz5mkbn22b", &account.signing);
    let head = Head {
        cid: commit.cid(),
        rev: commit.rev.clone(),
        block: commit.to_bytes(),
    };
    store.create_account(&account, &head, 0, &[]).unwrap();
    drop(store);
    // As a database from before: its spaces, a grant in one, a record in
    // one, and the queue's subjects, named the alpha's old way.
    let conn = rusqlite::Connection::open(&path).unwrap();
    let old = "at://did:plc:g/space/com.example.forum/general";
    let post = "at://did:plc:g/space/com.example.forum/general/did:plc:a/com.example.post/1";
    let public = "at://did:plc:a/com.example.post/1";
    let rows = [
        "INSERT INTO space (uri, authority, public_read, created_at) VALUES (?1, 'did:plc:g', 0, 0)",
        "INSERT INTO space_grant (space, did, read, write) VALUES (?1, 'did:plc:a', 1, 1)",
    ];
    for row in rows {
        conn.execute(row, [old]).unwrap();
    }
    let row = "INSERT INTO space_record (did, space, path, cid, value, rev) VALUES ('did:plc:a', ?1, 'com.example.post/1', ?2, x'', 'r')";
    conn.execute(row, [old, &head.cid.to_string()]).unwrap();
    for subject in [post, public, "did:plc:a"] {
        let row = "INSERT INTO mod_subject (grp, subject, status, created_at, updated_at) VALUES ('did:plc:g', ?1, 'open', 0, 0)";
        conn.execute(row, [subject]).unwrap();
    }
    let respace = group_host::store::MIGRATIONS
        .iter()
        .position(|m| m.contains("'at:space/'"))
        .unwrap();
    common::rewind(&conn, respace);
    drop(conn);
    let store = Store::open(&path).unwrap();
    let space = "at:space/did:plc:g/com.example.forum/general";
    assert!(store.space(space).unwrap().is_some());
    assert!(store.space(old).unwrap().is_none());
    assert_eq!(store.space_paths("did:plc:a", space).unwrap().len(), 1);
    drop(store);
    let conn = rusqlite::Connection::open(&path).unwrap();
    let one = |sql: &str| -> String { conn.query_row(sql, [], |r| r.get(0)).unwrap() };
    assert_eq!(one("SELECT space FROM space_grant"), space);
    let subjects =
        "SELECT group_concat(subject, ' ') FROM (SELECT subject FROM mod_subject ORDER BY subject)";
    assert_eq!(
        one(subjects),
        format!(
            "{public} at:space/did:plc:g/com.example.forum/general/did:plc:a/com.example.post/1 did:plc:a"
        )
    );
}
