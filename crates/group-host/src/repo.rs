//! Groups' accounts and repos: making an account with its `did:plc`, and
//! changing its records a signed commit at a time.

use crate::Host;
use crate::store::{Account, Change, Event, Head};
use crate::time::{iso, now_millis};
use crate::xrpc::internal;
use anyhow::{Context, Result};
use atproto::mst::{Entry, Node, Tree};
use atproto::plc::Op;
use atproto::stream::{self, RepoCommit, RepoEvent, RepoOp};
use atproto::{Cid, Commit, Curve, Keypair, Value, blob, car, drisl, syntax};
use atproto_server::Error;
use axum::http::StatusCode;
use std::collections::BTreeMap;

/// A change to one record.
#[derive(Debug, Clone, PartialEq)]
pub enum Write {
    /// A record at a path where there is none.
    Create {
        collection: String,
        rkey: String,
        value: serde_json::Value,
    },
    /// A record put where there is one.
    Update {
        collection: String,
        rkey: String,
        value: serde_json::Value,
    },
    Delete {
        collection: String,
        rkey: String,
    },
}

impl Write {
    /// The record it puts: none for a delete.
    pub fn value(&self) -> Option<&serde_json::Value> {
        match self {
            Write::Create { value, .. } | Write::Update { value, .. } => Some(value),
            Write::Delete { .. } => None,
        }
    }

    /// Where it writes: its collection and record key.
    pub fn path(&self) -> (&str, &str) {
        match self {
            Write::Create {
                collection, rkey, ..
            }
            | Write::Update {
                collection, rkey, ..
            }
            | Write::Delete { collection, rkey } => (collection, rkey),
        }
    }
}

/// A write checked against the records it changes: its path
/// (`collection/rkey`), the record it puts as its CID and DRISL (none for
/// a delete), and the blobs that record references.
pub(crate) struct Checked {
    pub path: String,
    pub put: Option<(Cid, Vec<u8>)>,
    pub blobs: Vec<Cid>,
}

/// A check of a write before it is made, by the writes as resolved.
pub type Allow<'a> = &'a (dyn Fn(&[Write]) -> Result<(), Error> + Sync);

/// What a write asks of the repo as it is when the write is made, all
/// asked under the write lock, so no other write comes between the asking
/// and the commit.
#[derive(Default, Clone, Copy)]
pub struct Asked<'a> {
    /// The commit the repo must be at.
    pub swap_commit: Option<&'a str>,
    /// The CID of the record the first write's path must hold, or
    /// `Some(None)` for none there.
    pub swap_record: Option<Option<&'a str>>,
    /// The writes put records: each create or update is whichever what is
    /// there makes it, and a put of the record there already, or a delete
    /// where there is none, changes nothing and is left out.
    pub put: bool,
    /// With `put`, a put of the record there already is made all the
    /// same, and so a commit, as a space's policy and members are
    /// published each time they are set; a delete where there is none is
    /// still left out.
    pub again: bool,
    /// Asked of the writes as resolved, before any is made.
    pub allow: Option<Allow<'a>>,
    /// Made while the account is switched off, as one received from
    /// another host is until the directory names this one.
    pub off: bool,
    /// Copied whole from another server: a record may hold a file that did
    /// not come with it, as one whose file was deleted does.
    pub copied: bool,
    /// In a space, the repo starts over from these writes, as an import's
    /// does: a revision made though they change nothing, and its ops kept
    /// from it on, none before.
    pub fresh: bool,
}

/// How many locks the groups' commits are spread over.
const WRITING_LOCKS: usize = 64;

/// The locks commits are made under, a group's always the same one. A
/// group's commits, to its public repo and its repos in spaces, are made
/// one at a time, so each builds on the one before, and what a write asks
/// of the group as it is (its roles) holds until it is made; other
/// groups' are made beside them. The groups share a fixed number of locks,
/// rather than one each, so the locks never grow: two groups on one only
/// wait for each other.
pub(crate) struct Writing([std::sync::Mutex<()>; WRITING_LOCKS]);

impl Default for Writing {
    fn default() -> Writing {
        Writing(std::array::from_fn(|_| Default::default()))
    }
}

impl Writing {
    /// Held while a commit of `did`'s is made: its DID, never its handle,
    /// so that one group is always the one lock.
    pub(crate) fn of(&self, did: &str) -> std::sync::MutexGuard<'_, ()> {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        did.hash(&mut hasher);
        let lock = &self.0[hasher.finish() as usize % WRITING_LOCKS];
        lock.lock().expect("not poisoned")
    }
}

fn invalid_swap(message: impl Into<String>) -> Error {
    Error::new(StatusCode::BAD_REQUEST, "InvalidSwap", message)
}

/// `writes` against the records at `paths`, as `asked` has them: swaps
/// checked, puts resolved, allowed, and only those that change something.
pub(crate) fn resolve(
    writes: &[Write],
    paths: &BTreeMap<String, Cid>,
    asked: &Asked,
) -> Result<Vec<Write>, Error> {
    let current = |w: &Write| {
        let (collection, rkey) = w.path();
        paths.get(&format!("{collection}/{rkey}")).copied()
    };
    if let (Some(swap), Some(first)) = (asked.swap_record, writes.first())
        && swap != current(first).map(|c| c.to_string()).as_deref()
    {
        return Err(invalid_swap("the record is not the one swapped"));
    }
    let resolved: Vec<Write> = writes
        .iter()
        .map(|w| match (asked.put, w.value()) {
            (true, Some(value)) => {
                let (collection, rkey) = w.path();
                let (collection, rkey, value) = (collection.into(), rkey.into(), value.clone());
                match current(w) {
                    Some(_) => Write::Update {
                        collection,
                        rkey,
                        value,
                    },
                    None => Write::Create {
                        collection,
                        rkey,
                        value,
                    },
                }
            }
            _ => w.clone(),
        })
        .collect();
    if let Some(allow) = asked.allow {
        allow(&resolved)?;
    }
    let mut changing = Vec::new();
    for w in resolved {
        let unchanged = asked.put
            && match &w {
                Write::Delete { .. } => current(&w).is_none(),
                Write::Update {
                    collection, value, ..
                } => !asked.again && current(&w) == Some(record(collection, value)?.0),
                Write::Create { .. } => false,
            };
        if !unchanged {
            changing.push(w);
        }
    }
    Ok(changing)
}

/// A commit made: its CID and revision.
#[derive(Debug, Clone, PartialEq)]
pub struct Committed {
    pub cid: Cid,
    pub rev: String,
}

pub(crate) fn invalid(message: impl Into<String>) -> Error {
    Error::new(StatusCode::BAD_REQUEST, "InvalidRequest", message)
}

fn now() -> i64 {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    since.expect("after 1970").as_secs() as i64
}

impl Host {
    /// Whether `name` is an account's here, as its handle or as its
    /// address: a name under this host's domain no new account may take.
    pub fn held_here(&self, name: &str) -> Result<bool, Error> {
        let by_handle = self.store.account(name).map_err(internal)?;
        let by_address = self.store.addressed(name).map_err(internal)?;
        Ok(
            by_handle.is_some_and(|a| a.handle == name.to_ascii_lowercase())
                || by_address.is_some(),
        )
    }

    /// Makes an account at `handle`, one label under the host's handle
    /// domain: its keys, its `did:plc` published to the directory with
    /// the host's rotation key, and an empty repo. Its DID.
    pub async fn create_account(&self, handle: &str) -> Result<String, Error> {
        // A handle names one account whatever its case: kept in lower case.
        let handle = handle.to_ascii_lowercase();
        let handle = handle.as_str();
        let domain = &self.config.handle_domain;
        let label = handle.strip_suffix(domain.as_str()).unwrap_or_default();
        if label.is_empty() || label.contains('.') || !syntax::is_handle(handle) {
            return Err(Error::new(
                StatusCode::BAD_REQUEST,
                "InvalidHandle",
                format!("a group's handle is one label under {domain}"),
            ));
        }
        let taken = || {
            Error::new(
                StatusCode::BAD_REQUEST,
                "HandleNotAvailable",
                format!("{handle} is taken"),
            )
        };
        // Taken as another's handle, or as another's address, kept by a
        // group that has since taken a handle of its own: before anything
        // is sent to the directory.
        if self.held_here(handle)? {
            return Err(taken());
        }
        let signing = Keypair::generate(Curve::K256);
        let kem = Keypair::generate(Curve::P256);
        let rotation = [self.secrets.rotation.public().did_key()];
        let mut op = Op::atproto(
            &signing.public().did_key(),
            &rotation,
            handle,
            &self.config.public_url,
        );
        op.verification_methods
            .insert("atproto_kem".into(), kem.public().did_key());
        let genesis = op.sign(None, &self.secrets.rotation);
        let did = genesis.did();
        let failed = |e: anyhow::Error| {
            Error::new(
                StatusCode::BAD_GATEWAY,
                "AccountCreationFailed",
                format!("{e:#}"),
            )
        };
        // Published before the account is kept: if keeping it fails, or
        // another took the handle meanwhile, the DID stays in the directory
        // with no account here behind it.
        self.plc.publish(&did, &genesis).await.map_err(failed)?;
        let account = Account {
            did: did.clone(),
            handle: handle.to_string(),
            signing,
            kem,
        };
        let tree = Tree::build(&BTreeMap::new());
        let head = self.sign(&account, &tree);
        let events = [
            identity(&did, handle),
            account_status(&did, None),
            commit_event(
                &did,
                &head,
                None,
                None,
                Vec::new(),
                Vec::new(),
                tree.blocks(),
            ),
        ];
        // The handle checked above can still be taken as this was made:
        // the database's unique handle is what holds.
        let kept = self
            .store
            .create_account(&account, &head, now(), &events)
            .map_err(internal)?;
        self.announce();
        kept.then_some(did).ok_or_else(taken)
    }

    /// `account`'s commit of `tree`, at the next revision.
    pub(crate) fn sign(&self, account: &Account, tree: &Tree) -> Head {
        let commit = Commit::sign(
            &account.did,
            tree.root(),
            &self.clock.next(),
            &account.signing,
        );
        Head {
            cid: commit.cid(),
            rev: commit.rev.clone(),
            block: commit.to_bytes(),
        }
    }

    /// Makes `writes` to `did`'s repo, as one commit.
    pub fn write(&self, did: &str, writes: &[Write]) -> Result<Committed, Error> {
        let made = self.write_asked(did, writes, &Asked::default())?;
        Ok(made.expect("writes that are not puts make a commit").0)
    }

    /// Makes `writes` to `did`'s repo, as one commit, as `asked` has them:
    /// its commit, and the writes as made, puts resolved; none if, as
    /// puts, they change nothing.
    pub fn write_asked(
        &self,
        did: &str,
        writes: &[Write],
        asked: &Asked,
    ) -> Result<Option<(Committed, Vec<Write>)>, Error> {
        let account = self.store.account(did).map_err(internal)?;
        let account = account.ok_or_else(|| {
            Error::new(
                StatusCode::BAD_REQUEST,
                "RepoNotFound",
                format!("no repo {did} here"),
            )
        })?;
        let _one_at_a_time = self.writing.of(&account.did);
        if !asked.off {
            self.active(&account.did)?;
        }
        let head = self
            .store
            .head(&account.did)
            .map_err(internal)?
            .expect("an account has a repo");
        if let Some(swap) = asked.swap_commit.filter(|s| *s != head.cid.to_string()) {
            return Err(invalid_swap(format!("the repo is not at {swap}")));
        }
        let mut paths = self.store.paths(&account.did).map_err(internal)?;
        let writes = &resolve(writes, &paths, asked)?;
        if asked.put && writes.is_empty() {
            return Ok(None);
        }
        let before = Tree::build(&paths);
        let mut changes: Vec<Change> = Vec::new();
        let mut ops = Vec::new();
        let mut new_blobs = Vec::new();
        let mut blocks = BTreeMap::new();
        for write in writes {
            let Checked { path, put, blobs } =
                self.check(&account.did, write, &paths, asked.copied, false)?;
            new_blobs.extend(blobs.iter().copied());
            let prev = match &put {
                Some((cid, bytes)) => {
                    blocks.insert(*cid, bytes.clone());
                    paths.insert(path.clone(), *cid)
                }
                None => paths.remove(&path),
            };
            ops.push(op(path, put.as_ref().map(|(cid, _)| *cid), prev));
            let (collection, rkey) = write.path();
            changes.push(Change {
                collection: collection.into(),
                rkey: rkey.into(),
                put,
                blobs,
            });
        }
        let tree = Tree::build(&paths);
        let new = self.sign(&account, &tree);
        // What a reader needs to check the commit against the repo before
        // it: the new nodes, and each changed path's covering proof.
        blocks.extend(tree.new_since(&before));
        for c in &changes {
            blocks.extend(tree.covering_proof(&format!("{}/{}", c.collection, c.rkey)));
        }
        let previous = Commit::from_bytes(&head.block).expect("a commit the host wrote");
        let events = [commit_event(
            &account.did,
            &new,
            Some(&head.rev),
            Some(previous.data),
            ops,
            new_blobs,
            blocks,
        )];
        let moved = self
            .store
            .commit(&account.did, &head.cid, &new, &changes, &events);
        let raced = format!("{did}'s repo moved under a write");
        let made = moved.and_then(|moved| moved.then_some(()).context(raced));
        made.map_err(internal)?;
        self.delete_let_go();
        self.announce();
        let committed = Committed {
            cid: new.cid,
            rev: new.rev,
        };
        Ok(Some((committed, writes.clone())))
    }

    /// `write` to `did`'s records, now at `paths`, checked: its path is a
    /// record's, a create's free and an update's or delete's taken, its
    /// record one by the data model of its collection's `$type`, and each
    /// blob it references uploaded to `did`, or, `copied`, left out. In a
    /// `space`, a path taken or free when it should not be is refused by
    /// its name, as atproto's space methods name it.
    pub(crate) fn check(
        &self,
        did: &str,
        write: &Write,
        paths: &BTreeMap<String, Cid>,
        copied: bool,
        space: bool,
    ) -> Result<Checked, Error> {
        let (collection, rkey) = write.path();
        let (value, exists) = match write {
            Write::Create { value, .. } => (Some(value), false),
            Write::Update { value, .. } => (Some(value), true),
            Write::Delete { .. } => (None, true),
        };
        if !syntax::is_nsid(collection) || !syntax::is_record_key(rkey) {
            return Err(invalid(format!(
                "{collection}/{rkey} is not a record's path"
            )));
        }
        let path = format!("{collection}/{rkey}");
        if paths.contains_key(&path) != exists {
            let (name, what) = match exists {
                true => ("RecordNotFound", "no record at"),
                false => ("RecordAlreadyExists", "a record already at"),
            };
            let said = format!("there is {what} {path}");
            return Err(match space {
                true => Error::new(StatusCode::BAD_REQUEST, name, said),
                false => invalid(said),
            });
        }
        let put = value.map(|v| record(collection, v)).transpose()?;
        // A record may reference only blobs uploaded to its account.
        let refs = value.map(blob::refs).unwrap_or_default();
        let mut cids: Vec<Cid> = refs.into_iter().map(|b| b.cid).collect();
        cids.sort();
        cids.dedup();
        let mut blobs = Vec::new();
        for cid in cids {
            let blob = self.store.blob(did, &cid).map_err(internal)?;
            match blob {
                Some(_) => blobs.push(cid),
                None if copied => {}
                None => return Err(invalid(format!("blob {cid} was not uploaded to {did}"))),
            }
        }
        Ok(Checked { path, put, blobs })
    }

    /// Wakes the firehose's streams: an event was written.
    pub(crate) fn announce(&self) {
        let _ = self.events.send(());
    }

    /// `did`'s whole repo as a CAR file: its commit, then each node of its
    /// tree, parents first, with the records it holds in the order it
    /// holds them.
    pub fn export(&self, did: &str) -> Result<Vec<u8>> {
        let head = self.store.head(did)?.context("an account has a repo")?;
        let records: BTreeMap<Cid, Vec<u8>> = self
            .store
            .records(did)?
            .into_iter()
            .map(|r| (r.cid, r.value))
            .collect();
        let tree = Tree::build(&self.store.paths(did)?);
        let mut blocks: Vec<(Cid, &[u8])> = vec![(head.cid, &head.block)];
        walk(tree.root_node(), &records, &mut blocks);
        Ok(car::write(&[head.cid], blocks.iter().map(|(c, b)| (c, *b))))
    }

    /// The proof of `collection/rkey` in `did`'s repo as it is now, as a
    /// CAR rooted at its signed commit: the commit, the tree's nodes down
    /// to the key's place and its neighbours', and the record when it is
    /// there; when it is not, the same nodes prove it absent.
    pub fn record_proof(&self, did: &str, collection: &str, rkey: &str) -> Result<Vec<u8>> {
        let head = self.store.head(did)?.context("an account has a repo")?;
        let tree = Tree::build(&self.store.paths(did)?);
        let mut blocks = tree.covering_proof(&format!("{collection}/{rkey}"));
        let record = self.store.record(did, collection, rkey)?;
        blocks.extend(record.map(|r| (r.cid, r.value)));
        let commit = std::iter::once((&head.cid, &head.block[..]));
        let rest = blocks.iter().map(|(c, b)| (c, &b[..]));
        Ok(car::write(&[head.cid], commit.chain(rest)))
    }
}

/// An `#identity` event: `did` known as `handle`, for the relays to
/// read its document afresh.
pub(crate) fn identity(did: &str, handle: &str) -> Event {
    Event::of(RepoEvent::Identity(stream::Identity {
        seq: 0,
        did: did.into(),
        time: iso(now_millis()),
        handle: Some(handle.into()),
    }))
}

/// An `#account` event: whether `did` is active, and if not, why.
pub(crate) fn account_status(did: &str, status: Option<&str>) -> Event {
    Event::of(RepoEvent::Account(stream::Account {
        seq: 0,
        did: did.into(),
        time: iso(now_millis()),
        active: status.is_none(),
        status: status.map(Into::into),
    }))
}

/// A commit's op: what changed at `path`, as the firehose has it.
fn op(path: String, cid: Option<Cid>, prev: Option<Cid>) -> RepoOp {
    let action = match (cid, prev) {
        (Some(_), None) => "create",
        (Some(_), Some(_)) => "update",
        (None, _) => "delete",
    };
    RepoOp {
        action: action.into(),
        path,
        cid,
        prev,
    }
}

/// A `#commit` of `head`: its ops, and a CAR of `blocks` and the commit.
fn commit_event(
    did: &str,
    head: &Head,
    since: Option<&str>,
    prev_data: Option<Cid>,
    ops: Vec<RepoOp>,
    blobs: Vec<Cid>,
    mut blocks: BTreeMap<Cid, Vec<u8>>,
) -> Event {
    blocks.insert(head.cid, head.block.clone());
    let car = car::write(&[head.cid], blocks.iter().map(|(c, b)| (c, b.as_slice())));
    Event::of(RepoEvent::Commit(RepoCommit {
        seq: 0,
        rebase: false,
        too_big: false,
        repo: did.into(),
        commit: head.cid,
        rev: head.rev.clone(),
        since: since.map(Into::into),
        blocks: car,
        ops,
        blobs,
        prev_data,
        time: iso(now_millis()),
    }))
}

fn walk<'a>(
    node: &'a Node,
    records: &'a BTreeMap<Cid, Vec<u8>>,
    blocks: &mut Vec<(Cid, &'a [u8])>,
) {
    blocks.push((node.cid(), node.bytes()));
    for entry in node.entries() {
        match entry {
            Entry::Tree(n) => walk(n, records, blocks),
            Entry::Leaf { value, .. } => blocks.push((*value, &records[value])),
        }
    }
}

/// The CID a record's JSON is kept under, once it is a record of
/// `collection`.
pub fn record_cid(collection: &str, value: &serde_json::Value) -> Result<Cid, Error> {
    Ok(record(collection, value)?.0)
}

/// A record's JSON as kept: its CID and DRISL. It must be a record by the
/// data model, of its collection's `$type`.
fn record(collection: &str, value: &serde_json::Value) -> Result<(Cid, Vec<u8>), Error> {
    drisl::check_record(value).map_err(|e| invalid(e.to_string()))?;
    if value.get("$type").and_then(serde_json::Value::as_str) != Some(collection) {
        return Err(invalid(format!(
            "a record in {collection} has $type {collection}"
        )));
    }
    let bytes = drisl::encode(&Value::from_json(value).expect("checked as a record"));
    Ok((Cid::of_cbor(&bytes), bytes))
}
