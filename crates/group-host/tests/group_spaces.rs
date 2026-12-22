//! The spaces a group's members make beside its two own, through
//! atproto's space methods as the group: made, changed, read and ended by
//! those whose roles, or the space's own policy, allow it; each kept under
//! its policy, which the host publishes in the space and follows in the
//! group's index, and which decides who reads and who writes there.

mod common;

use atproto::space::SpaceRef;
use axum::body::Bytes;
use common::groups::*;
use common::oauth::*;
use common::spaces::*;
use common::{Running, start};
use group_host::authority::Access;
use group_host::group::{members_space, meta_space};
use group_host::group_invites::inbox_of;
use group_host::repo::Write;
use group_host::store::Registration;
use serde_json::{Value as Json, json};

const CALENDAR: &str = "org.atgrp.calendar";
const POLICY: &str = "org.atgrp.policy";
const PUBLISHED: &str = "com.atproto.space.policy";

fn calendar(did: &str, skey: &str) -> String {
    format!("at:space/{did}/{CALENDAR}/{skey}")
}

fn policy(grants: Json) -> Json {
    json!({"$type": POLICY, "grants": grants})
}

/// `name`, one of atproto's space methods, as the group, by `who` with a
/// group token for `space`.
async fn method(
    h: &Running,
    who: &Authority,
    did: &str,
    space: &str,
    name: &str,
    body: Json,
) -> Said {
    let nsid = format!("com.atproto.space.{name}");
    as_group(h, who, did, space, &nsid, Some(&body)).await
}

/// `getSpace` for `space`, by `who` with a group token for it.
async fn get_space(h: &Running, who: &Authority, did: &str, space: &str) -> Said {
    let nsid = format!("com.atproto.space.getSpace?space={space}");
    as_group(h, who, did, space, &nsid, None).await
}

/// The policy as the host published it in `space`.
fn published(h: &Running, did: &str, space: &str) -> Option<Json> {
    h.host.group_record(did, space, PUBLISHED, "self").unwrap()
}

fn entry(h: &Running, did: &str, space: &str) -> Option<Json> {
    let entries = h
        .host
        .group_records(did, &members_space(did), &format!("{NS}.space"))
        .unwrap();
    entries
        .into_iter()
        .map(|(_, e)| e)
        .find(|e| e["space"] == space)
}

fn may(h: &Running, space: &str, who: Option<&str>, access: Access) -> bool {
    let hosted = h.host.store.space(space).unwrap().unwrap();
    h.host.may(space, &hosted, who, access).unwrap()
}

/// The members in `space`'s writer set, the group's own repo aside.
fn writers(h: &Running, space: &str) -> Vec<String> {
    let group = SpaceRef::parse(space).unwrap().authority;
    let writers = h.host.store.writers(space, None, 100).unwrap();
    let members = writers.into_iter().filter(|w| w.did != group);
    members.map(|w| w.did).collect()
}

/// `did`'s repo in `space`, in its writer set.
fn wrote(h: &Running, space: &str, did: &str) {
    let rev = h.host.clock.next();
    let kept = h.host.store.record_writer(space, did, &rev, &[7; 32], &rev);
    kept.unwrap();
}

/// Gives `who` `roles` in the group, as the host would.
async fn set_roles(h: &Running, did: &str, who: &Authority, roles: &[&str]) {
    let collection = format!("{NS}.membership");
    let members = members_space(did);
    let found = h.host.group_record(did, &members, &collection, &who.did);
    let mut value = found.unwrap().unwrap();
    value["roles"] = json!(roles);
    let update = Write::Update {
        collection,
        rkey: who.did.clone(),
        value,
    };
    h.host.space_write(did, &members, &[update]).await.unwrap();
}

/// A group Alice started, and Bob a plain member of it.
async fn group(h: &Running) -> (String, [Authority; 3]) {
    let [alice, bob, carol] = people(h).await;
    let did = start_group(
        h,
        &alice,
        json!({"handle": RIDERS, "displayName": "Riders"}),
    )
    .await;
    h.host
        .space_write(
            &did,
            &members_space(&did),
            &[Write::Create {
                collection: format!("{NS}.membership"),
                rkey: bob.did.clone(),
                value: json!({"$type": format!("{NS}.membership"), "roles": ["member"], "createdAt": "2026-11-03T00:00:00Z"}),
            }],
        )
        .await
        .unwrap();
    (did, [alice, bob, carol])
}

#[tokio::test]
async fn an_admin_makes_a_space() {
    let h = start(&[], false).await;
    let (did, [alice, bob, carol]) = group(&h).await;
    let rides = calendar(&did, "rides");
    let made = policy(json!([
        {"role": "member", "read": true},
        {"role": "admin", "read": true, "write": true, "permissions": [format!("space:{CALENDAR}?collection=org.atgrp.event")]},
    ]));
    let body = json!({"spaceType": CALENDAR, "skey": "rides", "policy": made});
    let said = method(&h, &alice, &did, &rides, "createSpace", body).await;
    assert_eq!(said.status, 200, "{}", said.body);
    assert_eq!(said.body, json!({ "space": rides }));
    // Kept under its policy, published in the space, and in the index.
    assert_eq!(h.host.store.space(&rides).unwrap().unwrap().policy, made);
    assert_eq!(
        published(&h, &did, &rides),
        Some(json!({"$type": PUBLISHED, "policy": made}))
    );
    assert!(entry(&h, &did, &rides).is_some());
    // Members read it; only admins write in it in their own name; nobody
    // else reads it.
    assert!(may(&h, &rides, Some(&bob.did), Access::Read));
    assert!(!may(&h, &rides, Some(&bob.did), Access::Write));
    assert!(may(&h, &rides, Some(&alice.did), Access::Write));
    assert!(!may(&h, &rides, Some(&carol.did), Access::Read));
    assert!(!may(&h, &rides, None, Access::Read));

    // publicRead, read by anyone, signed in or not; unlisted, in no index.
    let free = calendar(&did, "free");
    let open = json!({"$type": POLICY, "publicRead": true, "unlisted": true, "grants": []});
    let body = json!({"spaceType": CALENDAR, "skey": "free", "policy": open});
    let said = method(&h, &alice, &did, &free, "createSpace", body).await;
    assert_eq!(said.status, 200, "{}", said.body);
    assert!(may(&h, &free, None, Access::Read));
    assert!(may(&h, &free, Some(&carol.did), Access::Read));
    assert!(!may(&h, &free, Some(&carol.did), Access::Write));
    assert_eq!(entry(&h, &did, &free), None);
    // A token for one space makes no other.
    let body = json!({"spaceType": CALENDAR, "skey": "else", "policy": open});
    let said = method(&h, &alice, &did, &free, "createSpace", body).await;
    assert_eq!(said.error(), (403, "ScopeMissing"));
    // An app signed in to make calendars makes one with no key, given one
    // of its own.
    let app = App::loopback(&format!("atproto space:{CALENDAR}?manage=create"));
    let signed = app.sign_in(&h, &alice, &did).await;
    let token = signed["access_token"].as_str().unwrap();
    let body = json!({"spaceType": CALENDAR, "policy": policy(json!([]))});
    let said = app
        .call(&h, "com.atproto.space.createSpace", token, Some(&body))
        .await;
    assert_eq!(said.status, 200, "{}", said.body);
    let made = said.body["space"].as_str().unwrap();
    assert!(made.starts_with(&calendar(&did, "")));
    assert_ne!(made, rides);
    let app = App::new("console");

    let at = |skey: &str| calendar(&did, skey);
    for (space, body, refused) in [
        // A policy of no kind the host keeps.
        (
            at("laps"),
            json!({"spaceType": CALENDAR, "skey": "laps", "policy": {"$type": "com.example.policy", "publicRead": true}}),
            (400, "UnsupportedPolicy"),
        ),
        (
            at("rides"),
            json!({"spaceType": CALENDAR, "skey": "rides", "policy": policy(json!([]))}),
            (403, "ScopeMissing"),
        ),
        (
            at("laps"),
            json!({"spaceType": CALENDAR, "skey": "laps"}),
            (400, "InvalidRequest"),
        ),
        (
            at("laps"),
            json!({"spaceType": CALENDAR, "skey": "laps", "policy": {"$type": POLICY}}),
            (400, "InvalidRequest"),
        ),
        // A role the group has not, one twice, or a scope no space scope.
        (
            at("laps"),
            json!({"spaceType": CALENDAR, "skey": "laps", "policy": policy(json!([{"role": "guest", "read": true}]))}),
            (400, "InvalidRequest"),
        ),
        (
            at("laps"),
            json!({"spaceType": CALENDAR, "skey": "laps", "policy": policy(json!([{"role": "member"}, {"role": "member"}]))}),
            (400, "InvalidRequest"),
        ),
        (
            at("laps"),
            json!({"spaceType": CALENDAR, "skey": "laps", "policy": policy(json!([{"role": "member", "permissions": ["repo:org.atgrp.event"]}]))}),
            (400, "InvalidRequest"),
        ),
        // The meta and members spaces come with the group.
        (
            format!("at:space/{did}/{NS}.meta/other"),
            json!({"spaceType": format!("{NS}.meta"), "skey": "other", "policy": policy(json!([]))}),
            (400, "InvalidRequest"),
        ),
    ] {
        let said = method(&h, &alice, &did, &space, "createSpace", body.clone()).await;
        assert_eq!(said.error(), refused, "{body}");
    }

    // A policy that is no record (a float, which its lexicon lets through
    // and DRISL does not) leaves no space behind, and its key free.
    let laps = at("laps");
    let wrong = policy(json!([{"role": "member", "read": true, "weight": 1.5}]));
    let body = json!({"spaceType": CALENDAR, "skey": "laps", "policy": wrong});
    let said = method(&h, &alice, &did, &laps, "createSpace", body).await;
    assert_eq!(said.error(), (400, "InvalidRequest"));
    assert!(h.host.store.space(&laps).unwrap().is_none());
    let body = json!({"spaceType": CALENDAR, "skey": "laps", "policy": policy(json!([]))});
    let said = method(&h, &alice, &did, &laps, "createSpace", body).await;
    assert_eq!(said.status, 200, "{}", said.body);

    // Bob's roles make no spaces: he has no token to, and one made while
    // he could is refused once he cannot.
    let said = method(&h, &bob, &did, &at("mine"), "createSpace", json!({})).await;
    assert_eq!(said.error(), (403, "Forbidden"));
    let token = app.token_for(&h, &alice, &did, &at("late")).await;
    set_roles(&h, &did, &alice, &["member"]).await;
    let body = json!({"spaceType": CALENDAR, "skey": "late", "policy": policy(json!([]))});
    let said = app
        .call(&h, "com.atproto.space.createSpace", &token, Some(&body))
        .await;
    assert_eq!(said.error(), (403, "NotAuthorized"));
    // Who calls is checked before what they sent: an empty body, sent
    // with a token the host never gave, is refused for the token.
    let said = app
        .call(
            &h,
            "com.atproto.space.createSpace",
            "unknown",
            Some(&json!({})),
        )
        .await;
    assert_eq!(said.error(), (401, "invalid_token"), "{}", said.body);
}

#[tokio::test]
async fn a_space_changes_under_its_policy() {
    let h = start(&[], false).await;
    let (did, [alice, bob, _]) = group(&h).await;
    let rides = calendar(&did, "rides");
    let first = policy(json!([{"role": "member", "read": true, "write": true}]));
    let body = json!({"spaceType": CALENDAR, "skey": "rides", "policy": first});
    let said = method(&h, &alice, &did, &rides, "createSpace", body).await;
    assert_eq!(said.status, 200, "{}", said.body);
    wrote(&h, &rides, &bob.did);
    assert_eq!(writers(&h, &rides), std::slice::from_ref(&bob.did));

    // Members read it still but write no more, and leave its writer set;
    // it leaves the index, and its published policy follows.
    let next = json!({"$type": POLICY, "unlisted": true, "grants": [
        {"role": "member", "read": true, "permissions": [format!("space:{CALENDAR}?manage=update")]},
    ]});
    let body = json!({"space": rides, "policy": next});
    let said = method(&h, &alice, &did, &rides, "updateSpace", body).await;
    assert_eq!(said.status, 200, "{}", said.body);
    // A procedure with no output answers nothing: no body, nor its type.
    assert_eq!(said.body, Json::Null);
    assert_eq!(said.headers.get("content-type"), None);
    assert_eq!(said.headers["content-length"], "0");
    assert_eq!(h.host.store.space(&rides).unwrap().unwrap().policy, next);
    assert_eq!(
        published(&h, &did, &rides),
        Some(json!({"$type": PUBLISHED, "policy": next}))
    );
    assert_eq!(entry(&h, &did, &rides), None);
    assert!(writers(&h, &rides).is_empty());
    assert!(!may(&h, &rides, Some(&bob.did), Access::Write));

    // getSpace answers it to a member who reads it.
    let said = get_space(&h, &bob, &did, &rides).await;
    assert_eq!(said.status, 200, "{}", said.body);
    assert_eq!(said.body, json!({"space": rides, "policy": next}));

    // The policy's own grant lets Bob change it, so long as he changes no
    // role's grant he may not assign: listed again, it is indexed again.
    let listed = json!({"$type": POLICY, "grants": next["grants"]});
    let body = json!({"space": rides, "policy": listed});
    let said = method(&h, &bob, &did, &rides, "updateSpace", body).await;
    assert_eq!(said.status, 200, "{}", said.body);
    assert!(entry(&h, &did, &rides).is_some());
    let mine = policy(
        json!([{"role": "member", "read": true, "write": true, "permissions": [format!("space:{CALENDAR}?manage=update")]}]),
    );
    let body = json!({"space": rides, "policy": mine});
    let said = method(&h, &bob, &did, &rides, "updateSpace", body).await;
    assert_eq!(said.error(), (403, "NotAuthorized"));

    // What is refused, even to Alice, who may change any space.
    let elsewhere = format!("at:space/did:plc:elsewhere/{CALENDAR}/rides");
    for (space, body, refused) in [
        (
            rides.clone(),
            json!({"space": rides, "policy": {"$type": "com.example.policy"}}),
            (400, "UnsupportedPolicy"),
        ),
        (
            rides.clone(),
            json!({"space": rides, "policy": policy(json!([{"role": "guest"}]))}),
            (400, "InvalidRequest"),
        ),
        (
            rides.clone(),
            json!({"space": rides}),
            (400, "InvalidRequest"),
        ),
        // Another account's space, which a token for one of the group's
        // does not reach.
        (
            rides.clone(),
            json!({"space": elsewhere, "policy": policy(json!([]))}),
            (403, "ScopeMissing"),
        ),
        // A token for one space changes no other.
        (
            rides.clone(),
            json!({"space": members_space(&did), "policy": policy(json!([]))}),
            (403, "ScopeMissing"),
        ),
    ] {
        let said = method(&h, &alice, &did, &space, "updateSpace", body.clone()).await;
        assert_eq!(said.error(), refused, "{body}");
    }

    // Meta's publicRead is the group's visibility: its declaration follows.
    let declared = |h: &Running| {
        h.host
            .store
            .record(&did, &format!("{NS}.declaration"), "self")
            .unwrap()
            .is_some()
    };
    let meta = meta_space(&did);
    assert!(declared(&h));
    for (public, listed) in [(false, false), (false, false), (true, true), (true, true)] {
        let body = json!({"space": meta, "policy": {"$type": POLICY, "publicRead": public, "grants": [{"role": "member", "read": true}]}});
        let said = method(&h, &alice, &did, &meta, "updateSpace", body).await;
        assert_eq!(said.status, 200, "{}", said.body);
        assert_eq!(declared(&h), listed);
    }

    // Losing a role that writes takes its holder out of the writer set.
    let admins = calendar(&did, "admins");
    let only = policy(json!([{"role": "admin", "read": true, "write": true}]));
    let body = json!({"spaceType": CALENDAR, "skey": "admins", "policy": only});
    let said = method(&h, &alice, &did, &admins, "createSpace", body).await;
    assert_eq!(said.status, 200, "{}", said.body);
    let members = members_space(&did);
    let app = App::new("console");
    let token = app.token_for(&h, &alice, &did, &members).await;
    let membership = |roles: Json| json!({"$type": format!("{NS}.membership"), "roles": roles, "createdAt": "2026-11-03T00:00:00Z"});
    let collection = format!("{NS}.membership");
    let said = app
        .put(
            &h,
            &token,
            &members,
            &collection,
            &bob.did,
            membership(json!(["admin", "member"])),
        )
        .await;
    assert_eq!(said.status, 200, "{}", said.body);
    wrote(&h, &admins, &bob.did);
    wrote(&h, &admins, &alice.did);
    let said = app
        .put(
            &h,
            &token,
            &members,
            &collection,
            &bob.did,
            membership(json!(["member"])),
        )
        .await;
    assert_eq!(said.status, 200, "{}", said.body);
    assert_eq!(writers(&h, &admins), std::slice::from_ref(&alice.did));

    // getSpace: to a member who neither reads it nor may change it, no;
    // to a token for another space, no.
    let said = get_space(&h, &bob, &did, &admins).await;
    assert_eq!(said.error(), (403, "Forbidden"));
    let said = as_group(
        &h,
        &alice,
        &did,
        &rides,
        &format!("com.atproto.space.getSpace?space={admins}"),
        None,
    )
    .await;
    assert_eq!(said.error(), (403, "ScopeMissing"));
    // Nor for what is no space: a space-ref with a fragment, which the
    // lexicon's format takes.
    let nsid = format!("com.atproto.space.getSpace?space={rides}%23/x");
    let said = as_group(&h, &alice, &did, &rides, &nsid, None).await;
    assert_eq!(said.error(), (400, "InvalidRequest"));
    let token = app.token_for(&h, &bob, &did, &rides).await;
    set_roles(&h, &did, &bob, &[]).await;
    let nsid = format!("com.atproto.space.getSpace?space={rides}");
    let said = app.call(&h, &nsid, &token, None).await;
    assert_eq!(said.error(), (403, "NotAuthorized"));
    // Nor, his roles gone, may his token change it.
    let body = json!({"space": rides, "policy": next});
    let nsid = "com.atproto.space.updateSpace";
    let said = app.call(&h, nsid, &token, Some(&body)).await;
    assert_eq!(said.error(), (403, "NotAuthorized"));
}

#[tokio::test]
async fn the_host_alone_writes_a_policy_and_the_index() {
    let h = start(&[], false).await;
    let (did, [alice, _, _]) = group(&h).await;
    let (meta, members) = (meta_space(&did), members_space(&did));
    let app = App::new("console");
    let token = app.token_for(&h, &alice, &did, &meta).await;
    let said = app
        .put(
            &h,
            &token,
            &meta,
            PUBLISHED,
            "self",
            json!({"$type": PUBLISHED, "policy": policy(json!([]))}),
        )
        .await;
    // A published policy is never a record to write, whatever the scope.
    assert_eq!(said.error(), (400, "InvalidRequest"));
    let token = app.token_for(&h, &alice, &did, &members).await;
    let index = format!("{NS}.space");
    let said = app
        .put(
            &h,
            &token,
            &members,
            &index,
            "3lzzzzzzzzzzz",
            json!({"$type": index, "space": meta, "createdAt": "2026-11-03T00:00:00Z"}),
        )
        .await;
    assert_eq!(said.error(), (403, "ScopeMissing"));
    // A new group's spaces: members and admins read meta, and members
    // read and write members; neither space is in the group's index.
    assert_eq!(
        published(&h, &did, &meta).unwrap()["policy"],
        json!({"$type": POLICY, "publicRead": true, "grants": [
            {"role": "member", "read": true},
            {"role": "admin", "read": true},
        ]})
    );
    assert_eq!(
        published(&h, &did, &members).unwrap()["policy"],
        json!({"$type": POLICY, "grants": [{"role": "member", "read": true, "write": true}]})
    );
    assert!(entry(&h, &did, &meta).is_none());
    assert!(entry(&h, &did, &members).is_none());
}

#[tokio::test]
async fn the_meta_and_members_spaces_are_never_indexed_or_hidden() {
    let h = start(&[], false).await;
    let (did, [alice, ..]) = group(&h).await;
    let (meta, members) = (meta_space(&did), members_space(&did));
    // `unlisted` in their policies is taken, and means nothing.
    for (space, grants) in [
        (
            &meta,
            json!([{"role": "member", "read": true}, {"role": "admin", "read": true}]),
        ),
        (
            &members,
            json!([{"role": "member", "read": true, "write": true}]),
        ),
    ] {
        let asked = json!({"$type": POLICY, "unlisted": true, "grants": grants});
        let body = json!({"space": space, "policy": asked});
        let said = method(&h, &alice, &did, space, "updateSpace", body).await;
        assert_eq!(said.status, 200, "{}", said.body);
        assert_eq!(entry(&h, &did, space), None);
    }
    // getGroup still lists both, first, to a member who reads them.
    let shown = view(&h, &did, Some(&alice)).await;
    let uris: Vec<_> = shown["spaces"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["uri"].clone())
        .collect();
    assert_eq!(uris[..2], [json!(meta), json!(members)]);
}

#[tokio::test]
async fn a_change_grants_no_more_than_its_maker_holds() {
    let h = start(&[], false).await;
    let (did, [alice, bob, _]) = group(&h).await;
    // Hosts change any space, and give `member` alone; Bob is one.
    let host = json!({"$type": format!("{NS}.role"), "displayName": "Host", "permissions": ["space:*?manage=update"], "canAssign": ["member"]});
    let role = Write::Create {
        collection: format!("{NS}.role"),
        rkey: "host".into(),
        value: host,
    };
    let members = members_space(&did);
    h.host.space_write(&did, &members, &[role]).await.unwrap();
    set_roles(&h, &did, &bob, &["member", "host"]).await;
    // Members read the rides, admins write there; nobody reads the vault
    // but admins.
    let rides = calendar(&did, "rides");
    let both = policy(json!([
        {"role": "member", "read": true},
        {"role": "admin", "read": true, "write": true},
    ]));
    let body = json!({"spaceType": CALENDAR, "skey": "rides", "policy": both});
    let said = method(&h, &alice, &did, &rides, "createSpace", body).await;
    assert_eq!(said.status, 200, "{}", said.body);
    let vault = calendar(&did, "vault");
    let admins = policy(json!([{"role": "admin", "read": true}]));
    let body = json!({"spaceType": CALENDAR, "skey": "vault", "policy": admins});
    let said = method(&h, &alice, &did, &vault, "createSpace", body).await;
    assert_eq!(said.status, 200, "{}", said.body);

    let change = |grants: Json| json!({"space": rides, "policy": policy(grants)});
    let admin = json!({"role": "admin", "read": true, "write": true});
    for (space, body) in [
        // A role he may not assign.
        (
            &rides,
            change(json!([{"role": "member", "read": true}, {"role": "admin", "read": true}])),
        ),
        // Writing, which he does not do there.
        (
            &rides,
            change(json!([{"role": "member", "read": true, "write": true}, admin])),
        ),
        // A scope his roles do not hold.
        (
            &rides,
            change(
                json!([{"role": "member", "read": true, "permissions": [format!("space:{CALENDAR}?collection=org.atgrp.event")]}, admin]),
            ),
        ),
        // Reading, where he does not read.
        (
            &vault,
            json!({"space": vault, "policy": policy(json!([{"role": "member", "read": true}, {"role": "admin", "read": true}]))}),
        ),
        // Anyone reading, where he does not read.
        (
            &vault,
            json!({"space": vault, "policy": {"$type": POLICY, "publicRead": true, "grants": [{"role": "admin", "read": true}]}}),
        ),
    ] {
        let said = method(&h, &bob, &did, space, "updateSpace", body.clone()).await;
        assert_eq!(said.error(), (403, "NotAuthorized"), "{body}");
    }
    // A scope he holds, for a role he gives, he may give.
    let body = change(json!([
        {"role": "member", "read": true, "permissions": [format!("space:{CALENDAR}?manage=update")]},
        admin,
    ]));
    let said = method(&h, &bob, &did, &rides, "updateSpace", body).await;
    assert_eq!(said.status, 200, "{}", said.body);
    // Alice gives every role, `*`: hosts too; and, acting as the group in
    // any space, any scope a grant may hold there.
    let body = change(json!([
        {"role": "host", "read": true, "write": true},
        {"role": "member", "read": true, "permissions": [
            format!("space:{CALENDAR}?collection=org.atgrp.event"),
            format!("space:{CALENDAR}?action=read_self"),
            "space:*?manage=delete",
        ]},
        admin,
    ]));
    let said = method(&h, &alice, &did, &rides, "updateSpace", body).await;
    assert_eq!(said.status, 200, "{}", said.body);

    // Every member holds `member`, which reads and writes the members
    // space, and who reads it is fixed: no change takes either from it, or
    // lets anyone read it, not even Alice's.
    let everyone = json!({"role": "member", "read": true, "write": true});
    for asked in [
        policy(json!([{"role": "member", "read": true}])),
        policy(json!([{"role": "member", "write": true}])),
        policy(json!([{"role": "admin", "read": true, "write": true}])),
        json!({"$type": POLICY, "publicRead": true, "grants": [everyone]}),
    ] {
        let body = json!({"space": members, "policy": asked});
        let said = method(&h, &alice, &did, &members, "updateSpace", body).await;
        assert_eq!(said.error(), (400, "MembersSpaceFixed"), "{asked}");
    }
    let kept = policy(
        json!([{"role": "member", "read": true, "write": true, "permissions": [
            format!("space:{NS}.members?collection={NS}.confirmation"),
        ]}]),
    );
    let body = json!({"space": members, "policy": kept});
    let said = method(&h, &alice, &did, &members, "updateSpace", body).await;
    assert_eq!(said.status, 200, "{}", said.body);
}

#[tokio::test]
async fn an_admin_ends_a_space() {
    // On http, so that it calls syncers' endpoints here.
    let h = start(&[("PUBLIC_URL", "http://host.test")], false).await;
    let (did, [alice, bob, _]) = group(&h).await;
    let rides = calendar(&did, "rides");
    let readers = policy(json!([{"role": "member", "read": true}]));
    let body = json!({"spaceType": CALENDAR, "skey": "rides", "policy": readers});
    let said = method(&h, &alice, &did, &rides, "createSpace", body).await;
    assert_eq!(said.status, 200, "{}", said.body);
    let picture = h
        .host
        .upload_blob(&did, Bytes::from_static(b"map"), "image/png")
        .await
        .unwrap();
    h.host
        .space_write(
            &did,
            &rides,
            &[Write::Create {
                collection: "org.atgrp.event".into(),
                rkey: "first".into(),
                value: json!({"$type": "org.atgrp.event", "name": "First ride", "map": picture}),
            }],
        )
        .await
        .unwrap();
    let (url, syncer) = endpoint().await;
    let to = Registration {
        endpoint: url,
        token: "tok".into(),
    };
    h.host
        .store
        .register(&rides, &to, now() as i64 + 60)
        .unwrap();

    let gone = json!({ "space": rides });
    let said = method(&h, &bob, &did, &rides, "deleteSpace", gone.clone()).await;
    assert_eq!(said.error(), (403, "Forbidden"));
    let said = method(
        &h,
        &alice,
        &did,
        &meta_space(&did),
        "deleteSpace",
        gone.clone(),
    )
    .await;
    assert_eq!(said.error(), (403, "ScopeMissing"));
    // A token for it kept from before, to delete it again after.
    let keeper = App::new("console");
    let kept = keeper.token_for(&h, &alice, &did, &rides).await;
    let said = method(&h, &alice, &did, &rides, "deleteSpace", gone.clone()).await;
    assert_eq!((said.status, said.body), (200, Json::Null));
    assert_eq!(entry(&h, &did, &rides), None);
    assert!(h.host.store.space(&rides).unwrap().is_none());
    assert!(h.host.store.space_head(&did, &rides).unwrap().is_none());
    let cid = atproto::Cid::parse(picture["ref"]["$link"].as_str().unwrap()).unwrap();
    assert_eq!(h.host.store.blob(&did, &cid).unwrap(), None);
    // Its syncers are told, and it says it was deleted.
    let told = syncer
        .told_of("com.atproto.space.notifySpaceUpdate#spaceDeleted", 1)
        .await;
    assert_eq!(
        told,
        [
            json!({"space": rides, "token": "tok", "update": {"$type": "com.atproto.space.notifySpaceUpdate#spaceDeleted"}})
        ]
    );
    assert!(h.host.store.space_deleted(&rides).unwrap());
    assert_eq!(h.host.store.registration(&rides, &to).unwrap(), None);
    let said = get_space(&h, &alice, &did, &rides).await;
    assert_eq!(said.error(), (400, "SpaceNotFound"));
    // Deleting it again does nothing, and tells its syncers nothing more,
    // for a scope that may delete it; for one that may not, it is no space.
    let said = keeper
        .call(&h, "com.atproto.space.deleteSpace", &kept, Some(&gone))
        .await;
    assert_eq!((said.status, said.body), (200, Json::Null));
    let meta = meta_space(&did);
    let said = method(&h, &alice, &did, &meta, "deleteSpace", gone.clone()).await;
    assert_eq!(said.error(), (400, "SpaceNotFound"));
    let told = syncer.told_by_now().await;
    let deleted = "com.atproto.space.notifySpaceUpdate#spaceDeleted";
    let deletions = told.iter().filter(|t| t["update"]["$type"] == deleted);
    assert_eq!(deletions.count(), 1, "{told:?}");

    // The meta and members spaces stay as long as the group.
    for space in [meta_space(&did), members_space(&did)] {
        let body = json!({ "space": space });
        let said = method(&h, &alice, &did, &space, "deleteSpace", body).await;
        assert_eq!(said.error(), (403, "NotAuthorized"));
    }
    // One left out of the index ends as well, by the grant in its policy
    // to delete it; and one whose ender lost that grant is not ended.
    let hidden = calendar(&did, "hidden");
    let deleters = json!({"$type": POLICY, "unlisted": true, "grants": [{"role": "member", "read": true, "permissions": [format!("space:{CALENDAR}?manage=delete")]}]});
    let body = json!({"spaceType": CALENDAR, "skey": "hidden", "policy": deleters});
    let said = method(&h, &alice, &did, &hidden, "createSpace", body).await;
    assert_eq!(said.status, 200, "{}", said.body);
    let app = App::new("console");
    let token = app.token_for(&h, &bob, &did, &hidden).await;
    set_roles(&h, &did, &bob, &[]).await;
    let body = json!({ "space": hidden });
    let said = app
        .call(&h, "com.atproto.space.deleteSpace", &token, Some(&body))
        .await;
    assert_eq!(said.error(), (403, "NotAuthorized"));
    set_roles(&h, &did, &bob, &["member"]).await;
    let said = app
        .call(&h, "com.atproto.space.deleteSpace", &token, Some(&body))
        .await;
    assert_eq!((said.status, said.body), (200, Json::Null));
    assert!(h.host.store.space(&hidden).unwrap().is_none());
    let said = app
        .call(&h, "com.atproto.space.deleteSpace", &token, Some(&body))
        .await;
    assert_eq!((said.status, said.body), (200, Json::Null));
}

#[tokio::test]
async fn its_log_says_what_each_change_did_to_a_space() {
    let h = start(&[], false).await;
    let (did, [alice, ..]) = group(&h).await;
    let rides = calendar(&did, "rides");
    let grants = json!([{"role": "member", "read": true}]);
    let closed = json!({"$type": POLICY, "grants": grants});
    let open = json!({"$type": POLICY, "publicRead": true, "grants": grants});
    let body = json!({"spaceType": CALENDAR, "skey": "rides", "policy": closed});
    let said = method(&h, &alice, &did, &rides, "createSpace", body).await;
    assert_eq!(said.status, 200, "{}", said.body);
    // Opened to anyone, changed while open, then closed again.
    for policy in [&open, &open, &closed] {
        let body = json!({"space": rides, "policy": policy});
        let said = method(&h, &alice, &did, &rides, "updateSpace", body).await;
        assert_eq!(said.status, 200, "{}", said.body);
    }
    let body = json!({"space": rides});
    let said = method(&h, &alice, &did, &rides, "deleteSpace", body).await;
    assert_eq!(said.status, 200, "{}", said.body);

    let lxm = format!("{INTERNAL}.listGroupTokens");
    let query = format!("group={did}");
    let (status, listed) = get(&h, &lxm, &query, &[auth(&h, &alice, &lxm)]).await;
    assert_eq!(status, 200, "{listed}");
    let changes: Vec<(&str, &Json)> = listed["activity"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|a| a.get("space").is_some())
        .map(|a| {
            // A change to a space is no write.
            assert_eq!(a.get("write"), None, "{a}");
            (a["action"].as_str().unwrap(), &a["space"])
        })
        .collect();
    let space = |operation: &str| json!({"space": rides, "operation": operation});
    let switched = |public_read: bool| json!({"space": rides, "operation": "update", "publicRead": public_read});
    assert_eq!(
        changes,
        [
            (format!("deleted space {rides}").as_str(), &space("delete")),
            (format!("closed space {rides}").as_str(), &switched(false)),
            (format!("updated space {rides}").as_str(), &space("update")),
            (format!("opened space {rides}").as_str(), &switched(true)),
            (format!("created space {rides}").as_str(), &space("create")),
        ]
    );
}

/// A second group, Hikers, Carol started.
async fn hikers(h: &Running, carol: &Authority) -> String {
    let body = json!({"handle": "hikers.groups.test", "displayName": "Hikers"});
    start_group(h, carol, body).await
}

#[tokio::test]
async fn an_admin_takes_a_writer_out_of_a_space() {
    // On http, so that it calls syncers' endpoints here.
    let h = start(&[("PUBLIC_URL", "http://host.test")], false).await;
    let (did, [alice, bob, _]) = group(&h).await;
    let writes = policy(json!([{"role": "member", "read": true, "write": true}]));
    let rides = make_space(&h, &alice, &did, CALENDAR, "rides", writes).await;
    wrote(&h, &rides, &bob.did);
    assert_eq!(writers(&h, &rides), [bob.did.as_str()]);
    let (url, syncer) = endpoint().await;
    let to = Registration {
        endpoint: url,
        token: "tok".into(),
    };
    h.host
        .store
        .register(&rides, &to, now() as i64 + 60)
        .unwrap();

    // Out of the set, its syncers told; then, out already, nothing changes.
    let out = json!({"space": rides, "repo": bob.did});
    for _ in 0..2 {
        let said = method(&h, &alice, &did, &rides, "removeWriter", out.clone()).await;
        assert_eq!((said.status, said.body), (200, Json::Null));
        assert_eq!(writers(&h, &rides), Vec::<String>::new());
    }
    let told = syncer
        .told_of("com.atproto.space.defs#repoRemoved", 1)
        .await;
    assert_eq!(told[0]["update"]["repo"], bob.did.as_str());
    assert_eq!(syncer.told_by_now().await.len(), 1);
    // The group's log says so once.
    let lxm = format!("{INTERNAL}.listGroupTokens");
    let query = format!("group={did}");
    let (status, listed) = get(&h, &lxm, &query, &[auth(&h, &alice, &lxm)]).await;
    assert_eq!(status, 200, "{listed}");
    let removed = format!("removed writer {} from space {rides}", bob.did);
    let said: Vec<&Json> = listed["activity"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|a| a["action"] == removed.as_str())
        .collect();
    assert_eq!(said.len(), 1, "{listed}");
    // Tracked again by its next write.
    wrote(&h, &rides, &bob.did);
    assert_eq!(writers(&h, &rides), [bob.did.as_str()]);
}

#[tokio::test]
async fn taking_a_writer_out_takes_its_scope_a_role_and_the_groups_space() {
    let h = start(&[], false).await;
    let (did, [alice, bob, carol]) = group(&h).await;
    let writes = policy(json!([{"role": "member", "read": true, "write": true}]));
    let rides = make_space(&h, &alice, &did, CALENDAR, "rides", writes).await;
    wrote(&h, &rides, &bob.did);
    let out = json!({"space": rides, "repo": bob.did});
    let nsid = "com.atproto.space.removeWriter";

    // An app whose scope changes no space.
    let app = App::loopback(&format!("atproto space:{CALENDAR}?manage=create"));
    let signed = app.sign_in(&h, &alice, &did).await;
    let token = signed["access_token"].as_str().unwrap();
    let said = app.call(&h, nsid, token, Some(&out)).await;
    assert_eq!(said.error(), (403, "ScopeMissing"));
    // A space not the group's, which a token for one of the group's does
    // not reach.
    let theirs = meta_space(&hikers(&h, &carol).await);
    let body = json!({"space": theirs, "repo": bob.did});
    let said = method(&h, &alice, &did, &rides, "removeWriter", body).await;
    assert_eq!(said.error(), (403, "ScopeMissing"));
    // A member whose roles no longer change the space.
    let app = App::new("console");
    let token = app.token_for(&h, &alice, &did, &rides).await;
    set_roles(&h, &did, &alice, &["member"]).await;
    let said = app.call(&h, nsid, &token, Some(&out)).await;
    assert_eq!(said.error(), (403, "NotAuthorized"));
    assert_eq!(writers(&h, &rides), [bob.did.as_str()]);
}

#[tokio::test]
async fn the_group_clears_its_records_in_a_space() {
    let h = start(&[], false).await;
    let (did, [alice, _, carol]) = group(&h).await;
    let made = policy(json!([
        {"role": "member", "read": true},
        {"role": "admin", "read": true, "permissions": [format!("space:{CALENDAR}?collection=org.atgrp.event")]},
    ]));
    let rides = make_space(&h, &alice, &did, CALENDAR, "rides", made.clone()).await;
    let nsid = "com.atproto.space.clearRecords";
    let clear = json!({"repo": did, "space": rides});
    let event = |name: &str| {
        create(
            "org.atgrp.event",
            name,
            json!({"$type": "org.atgrp.event", "name": name}),
        )
    };

    // Nothing of its own there yet but the policy: nothing to clear, and
    // no commit.
    let head = h.host.store.space_head(&did, &rides).unwrap();
    let said = method(&h, &alice, &did, &rides, "clearRecords", clear.clone()).await;
    assert_eq!((said.status, said.body), (200, json!({})));
    assert_eq!(h.host.store.space_head(&did, &rides).unwrap(), head);

    h.host
        .space_write(&did, &rides, &[event("first"), event("second")])
        .await
        .unwrap();
    // A token whose scope deletes nothing, and one for another group's
    // repo, clear nothing.
    let app = App::loopback(&format!(
        "atproto space:{CALENDAR}?collection=org.atgrp.event&action=create"
    ));
    let signed = app.sign_in(&h, &alice, &did).await;
    let token = signed["access_token"].as_str().unwrap();
    let said = app.call(&h, nsid, token, Some(&clear)).await;
    assert_eq!(said.error(), (403, "ScopeMissing"));
    let other = hikers(&h, &carol).await;
    let body = json!({"repo": other, "space": rides});
    let said = method(&h, &alice, &did, &rides, "clearRecords", body).await;
    assert_eq!(said.error(), (403, "Forbidden"));
    let events = h.host.group_records(&did, &rides, "org.atgrp.event");
    assert_eq!(events.unwrap().len(), 2);

    // Cleared in one commit, the published policy kept, and the repo's log
    // of changes starting over from it, as a PDS's does.
    let before = h.host.store.space_head(&did, &rides).unwrap().unwrap();
    let said = method(&h, &alice, &did, &rides, "clearRecords", clear.clone()).await;
    assert_eq!((said.status, said.body), (200, json!({})));
    let events = h.host.group_records(&did, &rides, "org.atgrp.event");
    assert_eq!(events.unwrap(), vec![]);
    let (ops, head) = h
        .host
        .store
        .space_ops(&did, &rides, ("", i64::MAX), 100)
        .unwrap();
    assert!(ops.is_empty(), "{ops:?}");
    assert!(head.unwrap().rev > before.rev);
    assert_eq!(
        published(&h, &did, &rides),
        Some(json!({"$type": PUBLISHED, "policy": made}))
    );
    assert!(entry(&h, &did, &rides).is_some());
}

#[tokio::test]
async fn the_meta_and_members_spaces_are_not_cleared() {
    let h = start(&[], false).await;
    let (did, [alice, ..]) = group(&h).await;
    // Each holds the group itself, which is never deleted: refused whole,
    // as deleting its records one by one is.
    let mut refused = vec![];
    for space in [meta_space(&did), members_space(&did)] {
        let records = h.host.store.space_list(&did, &space, None, None, 100, true);
        let before = records.unwrap().len();
        let clear = json!({"repo": did, "space": space});
        let said = method(&h, &alice, &did, &space, "clearRecords", clear).await;
        refused.push((said.status, said.body["error"].clone()));
        let records = h.host.store.space_list(&did, &space, None, None, 100, true);
        assert_eq!(records.unwrap().len(), before);
    }
    let kept = (400, json!("InvalidRequest"));
    assert_eq!(refused, [kept.clone(), kept]);
}

#[tokio::test]
async fn clearing_an_inbox_takes_back_the_groups_invite() {
    // On http, as on a network of test servers: the PDS is on this machine.
    let h = start(&[("PUBLIC_URL", "http://host.test")], false).await;
    let [alice, bob, _] = people(&h).await;
    let body = json!({"handle": RIDERS, "displayName": "Riders", "joinPolicy": "invite"});
    let did = start_group(&h, &alice, body).await;
    let inbox = inbox_of(&bob.did);
    let invite = format!("{NS}.invite");
    let body = json!({"collection": invite, "record": {"$type": invite, "createdAt": "2026-11-03T00:00:00Z"}});
    let made = inbox_write(
        &h,
        &alice,
        &did,
        &inbox,
        "com.atproto.space.createRecord",
        body,
    )
    .await;
    assert_eq!(made.status, 200, "{}", made.body);
    let rkey = made.body["uri"]
        .as_str()
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap();

    let nsid = "com.atproto.space.clearRecords";
    let said = inbox_write(&h, &alice, &did, &inbox, nsid, json!({})).await;
    assert_eq!((said.status, said.body), (200, json!({})));
    let kept = h.host.group_record(&did, &inbox, &invite, rkey).unwrap();
    assert_eq!(kept, None);
    let lxm = format!("{INTERNAL}.listInvites");
    let query = format!("group={did}");
    let (status, listed) = get(&h, &lxm, &query, &[auth(&h, &alice, &lxm)]).await;
    assert_eq!((status, listed["invites"].clone()), (200, json!([])));
}

/// What `listSpaces` answered to `app` with `token`, `query` its
/// parameters.
async fn list_spaces(h: &Running, app: &App, token: &str, query: &str) -> Said {
    let nsid = format!("com.atproto.space.listSpaces{query}");
    app.call(h, &nsid, token, None).await
}

/// The spaces a listing named, in the order it named them.
fn named(said: &Said) -> Vec<&str> {
    assert_eq!(said.status, 200, "{}", said.body);
    let spaces = said.body["spaces"].as_array().unwrap();
    spaces
        .iter()
        .map(|s| s["space"].as_str().unwrap())
        .collect()
}

/// `spaces`, sorted, as a listing of them all names them.
fn sorted<'a>(spaces: &[&'a String]) -> Vec<&'a str> {
    let mut out: Vec<&str> = spaces.iter().map(|s| s.as_str()).collect();
    out.sort();
    out
}

#[tokio::test]
async fn the_group_lists_its_spaces() {
    let h = start(&[], false).await;
    let (did, [alice, bob, carol]) = group(&h).await;
    let read_by = |role: &str| policy(json!([{"role": role, "read": true}]));
    let rides = make_space(&h, &alice, &did, CALENDAR, "rides", read_by("member")).await;
    let admins = make_space(&h, &alice, &did, CALENDAR, "admins", read_by("admin")).await;
    // Nobody reads this one, but admins may change it.
    let quiet = make_space(&h, &alice, &did, CALENDAR, "quiet", policy(json!([]))).await;
    // The group's invite in Carol's inbox, and a repo it keeps in another
    // space of hers.
    let inbox = format!("at:space/{}/{NS}.inbox/self", carol.did);
    let elsewhere = format!("at:space/{}/{CALENDAR}/hers", carol.did);
    let invite = json!({"$type": format!("{NS}.invite"), "createdAt": "2026-11-03T00:00:00Z"});
    for space in [&inbox, &elsewhere] {
        let wrote = create(&format!("{NS}.invite"), "one", invite.clone());
        h.host.space_write(&did, space, &[wrote]).await.unwrap();
    }
    let members = members_space(&did);
    let scope = format!(
        "atproto space:{CALENDAR}?action=read space:{NS}.members?action=read space:{NS}.inbox?authority=*&action=read"
    );
    let app = App::loopback(&scope);
    let signed = app.sign_in(&h, &alice, &did).await;
    let token = signed["access_token"].as_str().unwrap();

    // Of a type, under the group: each with the group's repo there and
    // the space's revision, by URI, a page at a time.
    let query = format!("?spaceType={CALENDAR}&spaceDid={did}&limit=2");
    let said = list_spaces(&h, &app, token, &query).await;
    assert_eq!(named(&said), [admins.as_str(), quiet.as_str()]);
    for view in said.body["spaces"].as_array().unwrap() {
        let uri = view["space"].as_str().unwrap();
        let head = h.host.store.space_head(&did, uri).unwrap().unwrap();
        assert_eq!(view["repoRev"], json!(head.rev), "{view}");
        assert!(view["data"]["$bytes"].is_string(), "{view}");
        let rev = h.host.store.space_rev(uri).unwrap().unwrap();
        assert_eq!(view["spaceRev"], json!(rev), "{view}");
    }
    assert_eq!(said.body["cursor"], json!(quiet));
    let said = list_spaces(&h, &app, token, &format!("{query}&cursor={quiet}")).await;
    assert_eq!(named(&said), [rides.as_str()]);
    assert_eq!(said.body.get("cursor"), None);

    // Unasked to narrow it: every space the token reads, the inbox among
    // them, with the group's repo but no revision of a space it does not
    // govern. Not the meta space, which the token does not read, nor a
    // space elsewhere that is no inbox.
    let said = list_spaces(&h, &app, token, "").await;
    let mut all = named(&said);
    all.sort();
    assert_eq!(all, sorted(&[&admins, &quiet, &rides, &members, &inbox]));
    let spaces = said.body["spaces"].as_array().unwrap();
    let theirs = spaces.iter().find(|s| s["space"] == inbox).unwrap();
    assert!(theirs["repoRev"].is_string(), "{theirs}");
    assert_eq!(theirs.get("spaceRev"), None);
    // Under someone else.
    let said = list_spaces(&h, &app, token, &format!("?spaceDid={}", carol.did)).await;
    assert_eq!(named(&said), [inbox.as_str()]);

    // Bob, a member, reads the rides and the members space; the others he
    // neither reads nor may change, and he sends no invites.
    let signed = app.sign_in(&h, &bob, &did).await;
    let his = signed["access_token"].as_str().unwrap();
    let said = list_spaces(&h, &app, his, "").await;
    let mut seen = named(&said);
    seen.sort();
    assert_eq!(seen, sorted(&[&rides, &members]));
    // Alice no longer an admin, her token lists what a member sees.
    set_roles(&h, &did, &alice, &["member"]).await;
    let said = list_spaces(&h, &app, token, "").await;
    let mut seen = named(&said);
    seen.sort();
    assert_eq!(seen, sorted(&[&rides, &members]));

    // A group token for one space lists that space alone.
    set_roles(&h, &did, &alice, &["admin", "member"]).await;
    let query = format!("com.atproto.space.listSpaces?spaceType={CALENDAR}");
    let said = as_group(&h, &alice, &did, &rides, &query, None).await;
    assert_eq!(named(&said), [rides.as_str()]);

    // A cursor this host never gave, a page too big, or no token at all.
    let said = list_spaces(&h, &app, token, "?cursor=nowhere").await;
    assert_eq!(said.error(), (400, "InvalidCursor"));
    let said = list_spaces(&h, &app, token, "?limit=101").await;
    assert_eq!(said.error(), (400, "InvalidRequest"));
    let url = format!("{}/xrpc/com.atproto.space.listSpaces", h.url);
    let said = app.said(h.http.get(url)).await;
    assert_eq!(said.error(), (401, "AuthMissing"));
}
