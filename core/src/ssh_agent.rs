//! SSH agent that asks NodWarden (and so Touch ID) before every signature.
//!
//! Keys come from Bitwarden SSH key items, loaded with the vault session and held
//! in memory only while unlocked. Listing keys is free (like any agent); signing
//! waits for the user, unless an "Allow N minutes" window covers exactly the same
//! key, host, purpose and program.
//!
//! What the prompt shows is verified, not taken from the requester (#2):
//! - Host: from `session-bind@openssh.com`, accepted only if the host key's
//!   signature over the session id verifies. The SIGN_REQUEST payload must be a
//!   userauth request for that session id to be labelled a login.
//! - Purpose: parsed from the data. SSHSIG blobs show their namespace; anything
//!   else is "unverified data".
//! - Program: the peer's executable path from the kernel (`proc_pidpath` of the
//!   pid from `LOCAL_PEERPID`), not argv[0]. Shown as a hint.
//! - Forwarding: a connection that `ssh -A` forwarded from another host says so
//!   (a forwarding `session-bind`). The request then comes from that host, not
//!   from the local program, so the hop is shown and no Allow window applies.

use std::collections::HashMap;
use std::os::unix::io::AsRawFd;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rsa::pkcs1v15::SigningKey;
use rsa::signature::{RandomizedSigner, SignatureEncoding};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Sha256, Sha512};
use ssh_encoding::{Decode, Encode};
use ssh_key::private::KeypairData;
use ssh_key::{HashAlg, PrivateKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, mpsc, oneshot};

use crate::bw::Bw;

const SSH_AGENT_FAILURE: u8 = 5;
const SSH_AGENT_SUCCESS: u8 = 6;
const SSH2_AGENTC_REQUEST_IDENTITIES: u8 = 11;
const SSH2_AGENT_IDENTITIES_ANSWER: u8 = 12;
const SSH2_AGENTC_SIGN_REQUEST: u8 = 13;
const SSH2_AGENT_SIGN_RESPONSE: u8 = 14;
const SSH_AGENTC_EXTENSION: u8 = 27;
const SSH_AGENT_RSA_SHA2_256: u32 = 2;
const SSH_AGENT_RSA_SHA2_512: u32 = 4;
const SSH2_MSG_USERAUTH_REQUEST: u8 = 50;
const MAX_MSG: usize = 256 * 1024;
/// Waiting sign requests per connecting program before new ones are refused (#14).
const MAX_WAITING_PER_PEER: usize = 2;
/// Waiting sign requests in total. A program that forks gets a new pid each time, so the
/// per-program limit alone would let it fill the notch with prompts.
const MAX_WAITING: usize = 8;

pub struct Key {
    pub name: String,
    pub key: PrivateKey,
    pub blob: Vec<u8>,
    pub fingerprint: String,
}

/// The verified identity of the connecting program (#2, #3).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Peer {
    pub pid: i32,
    /// Process start time; with `pid` it identifies one process instance.
    pub start: u64,
    /// Executable path from the kernel, not argv[0].
    pub path: String,
}

impl Peer {
    /// The executable's file name, if it is short visible ASCII; else "unknown program". The
    /// path comes from the kernel, but whoever made the file chose its name (#7).
    pub fn name(&self) -> String {
        let n = self.path.rsplit('/').next().unwrap_or(&self.path);
        if printable(n, 32) { n.to_string() } else { "unknown program".into() }
    }
}

/// A window's id: a hash of what it covers. Labels take no part, so it stays the same.
fn window_id(k: &AllowKey) -> String {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    k.hash(&mut h);
    format!("s{:016x}", h.finish())
}

/// What the agent asks the main loop. `reply` gets true to sign.
pub struct SignAsk {
    pub key_name: String,
    pub fingerprint: String,
    /// Verified host for a login (a label, with the port); None for anything else.
    pub host: Option<String>,
    /// SHA-256 fingerprint of that host's key. The Allow window is keyed on this, not on
    /// the label, so a different server with the same name never matches (#2).
    pub host_key: Option<String>,
    pub user: Option<String>,
    /// "login", "<namespace> signing" (e.g. "git signing"), or "unverified data".
    pub purpose: String,
    /// The program that connected, and its ancestors (nearest first), as a hint.
    pub peer: Option<Peer>,
    pub chain: Vec<String>,
    /// Hosts the request was forwarded through (`ssh -A`), nearest to this Mac first.
    /// Not empty means the request was made on that host, not by `peer`.
    pub via: Vec<String>,
    /// True when an Allow window already covers this; the loop only reports it.
    pub auto: bool,
    pub reply: oneshot::Sender<bool>,
}

impl SignAsk {
    /// What an Allow window for this request would cover; None when it can't have one.
    pub fn allow_key(&self) -> Option<AllowKey> {
        allow_key(&self.fingerprint, &self.host_key, &self.user, &self.purpose, &self.peer, &self.via)
            .map(|mut k| {
                k.host_label = Label(self.host.clone().unwrap_or_default());
                k.key_label = Label(self.key_name.clone());
                k
            })
    }
}

/// A display string that never takes part in equality or hashing.
#[derive(Clone, Debug, Default)]
struct Label(String);
impl PartialEq for Label {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}
impl Eq for Label {}
impl std::hash::Hash for Label {
    fn hash<H: std::hash::Hasher>(&self, _: &mut H) {}
}
impl std::fmt::Display for Label {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// What an Allow window covers: one key, one purpose, one program instance, and for a login
/// one host key and one user (#2, #3, #4).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AllowKey {
    fingerprint: String,
    /// The server's host key fingerprint, not its name (#2); None for git signing.
    host_key: Option<String>,
    /// Shown in the status panel only. Not part of what the window matches on.
    host_label: Label,
    /// The key's name, for the status panel only.
    key_label: Label,
    /// The login user: a window for deploy@server never covers root@server (#4).
    user: Option<String>,
    purpose: String,
    peer: Peer,
}

/// What an Allow window may cover, for an identified local program only (#3):
/// - a verified login: that key, that host key, that user;
/// - git commit signing: that key, the `git` SSHSIG namespace only. There is no host, so the
///   window means "this session may sign commits with this key". Other namespaces never match.
///
/// A forwarded request is made by whoever controls the remote host, so it always asks.
fn allow_key(
    fingerprint: &str,
    host_key: &Option<String>,
    user: &Option<String>,
    purpose: &str,
    peer: &Option<Peer>,
    via: &[String],
) -> Option<AllowKey> {
    let peer = peer.as_ref()?;
    let rememberable = match purpose {
        "login" => host_key.is_some() && user.is_some(),
        "git signing" => host_key.is_none(),
        _ => false,
    };
    (rememberable && via.is_empty()).then(|| AllowKey {
        fingerprint: fingerprint.to_owned(),
        host_key: host_key.clone(),
        host_label: Label::default(),
        key_label: Label::default(),
        user: user.clone(),
        purpose: purpose.to_owned(),
        peer: peer.clone(),
    })
}

#[derive(Default)]
pub struct State {
    pub keys: Vec<Key>,
    /// Window -> (ends at, its full length in seconds).
    allowed: HashMap<AllowKey, (Instant, u64)>,
    waiting: HashMap<i32, usize>,
    /// Counts locks. A request carries the value from when it arrived and is signed only if
    /// it is still the same, so a lock wins over a request in flight even when the keys are
    /// loaded again right after.
    generation: u64,
}

impl State {
    pub fn clear(&mut self) {
        self.generation += 1;
        self.keys.clear();
        self.allowed.clear();
    }

    /// Whether an Allow window covers `k` at this moment. Windows that ran out are dropped.
    fn window_open(&mut self, k: &AllowKey) -> bool {
        let now = Instant::now();
        self.allowed.retain(|_, (t, _)| *t > now);
        self.allowed.contains_key(k)
    }

    /// The last check before a signature is made. The caller holds the lock that End, End
    /// all and Lock also take, so either the signature comes first or it is refused.
    ///
    /// `generation`: `State::generation` when the request arrived; a lock since then refuses it.
    /// `window`: set when no person approved this request and an Allow window stood in for
    /// one. That window must be open now, not only when the request was queued.
    fn may_sign(&mut self, generation: u64, window: Option<&AllowKey>) -> bool {
        self.generation == generation && window.is_none_or(|k| self.window_open(k))
    }

    /// Open Allow windows, for the status panel (#5). `id` is stable for a window, so the UI can
    /// end one.
    pub fn windows(&mut self) -> Vec<Value> {
        let now = Instant::now();
        self.allowed.retain(|_, (t, _)| *t > now);
        self.allowed
            .iter()
            .map(|(k, (t, total))| {
                let (kind, title) = match (&k.user, k.purpose.as_str()) {
                    (Some(u), "login") => ("login", format!("{u}@{}", k.host_label)),
                    (_, "git signing") => ("git", "Git signing".to_string()),
                    _ => ("other", k.purpose.clone()),
                };
                json!({"id": window_id(k), "kind": kind, "title": title,
                       "sub": format!("{} · {}", k.key_label, k.peer.name()),
                       "secs": t.saturating_duration_since(now).as_secs(), "total": total})
            })
            .collect()
    }

    /// Ends the windows with these ids, or all of them (#5).
    pub fn end_windows(&mut self, ids: Option<&[String]>) {
        match ids {
            Some(ids) => self.allowed.retain(|k, _| !ids.contains(&window_id(k))),
            None => self.allowed.clear(),
        }
    }

    /// Takes a place in the queue for the user, unless this program or everyone together
    /// already has too many waiting.
    fn start_waiting(&mut self, pid: i32) -> bool {
        let mine = self.waiting.get(&pid).copied().unwrap_or(0);
        if mine >= MAX_WAITING_PER_PEER || self.waiting.values().sum::<usize>() >= MAX_WAITING {
            return false;
        }
        self.waiting.insert(pid, mine + 1);
        true
    }

    fn stop_waiting(&mut self, pid: i32) {
        if let std::collections::hash_map::Entry::Occupied(mut n) = self.waiting.entry(pid) {
            *n.get_mut() -= 1;
            if *n.get() == 0 {
                n.remove();
            }
        }
    }
}

pub type Shared = Arc<Mutex<State>>;

/// Errors of this module that reach the log are fixed codes, not the system's text.
pub fn socket_path() -> Result<PathBuf, &'static str> {
    Ok(dirs::home_dir().ok_or("no_home")?.join(".nodwarden").join("ssh-agent.sock"))
}

#[derive(Deserialize)]
struct BwSshKey {
    #[serde(rename = "privateKey")]
    private_key: Option<crate::bw::Secret>,
}
#[derive(Deserialize)]
struct BwSshItem {
    name: String,
    #[serde(rename = "deletedDate")]
    deleted: Option<String>,
    #[serde(rename = "sshKey")]
    ssh_key: Option<BwSshKey>,
}

/// Loads SSH key items. Other fields of the vault are never deserialized (#9).
/// The SSH keys in the vault. On failure: (reason code for the panel, code for the log).
/// Neither is `bw`'s own text or the parser's: both can quote what is in the vault.
pub async fn load_keys(bw: &Bw, session: &secrecy::SecretString) -> Result<Vec<Key>, (&'static str, &'static str)> {
    let out = bw.run(Some(session), &["list", "items"]).await
        .map_err(|e| (if e == crate::bw::Failure::Timeout { "timeout" } else { "failed" }, e.code()))?;
    if !out.ok {
        return Err((out.reason(), "bw_list_failed"));
    }
    let items: Vec<BwSshItem> = serde_json::from_slice(&out.stdout).map_err(|_| ("failed", "bw_list_unreadable"))?;
    let mut keys = Vec::new();
    for it in items {
        let Some(pem) = it.ssh_key.and_then(|k| k.private_key) else { continue };
        if it.deleted.is_some() {
            continue;
        }
        let Ok(key) = PrivateKey::from_openssh(pem.as_str().as_bytes()) else { continue };
        if key.is_encrypted() {
            continue; // #27: would fail after the user already gave Touch ID.
        }
        let mut blob = Vec::new();
        if key.public_key().key_data().encode(&mut blob).is_err() {
            continue;
        }
        keys.push(Key { name: it.name, fingerprint: key.fingerprint(HashAlg::Sha256).to_string(), key, blob });
    }
    Ok(keys)
}

pub async fn serve(state: Shared, asks: mpsc::Sender<SignAsk>) -> Result<(), &'static str> {
    serve_at(socket_path()?, state, asks).await
}

async fn serve_at(path: PathBuf, state: Shared, asks: mpsc::Sender<SignAsk>) -> Result<(), &'static str> {
    use std::os::unix::fs::PermissionsExt;
    let dir = path.parent().ok_or("socket_path")?;
    std::fs::create_dir_all(dir).map_err(|_| "socket_dir")?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(|_| "socket_dir")?;
    // Refuse to steal a live socket from another running instance (#25).
    if std::os::unix::net::UnixStream::connect(&path).is_ok() {
        return Err("already_running");
    }
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).map_err(|_| "socket_bind")?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).map_err(|_| "socket_perms")?;
    let uid = unsafe { libc::getuid() };
    raise_fd_limit();
    // At most this many agent connections at once, so idle ones can't use up the descriptors
    // that `bw` (and `bw lock`) need (#22).
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            // Out of file descriptors, most likely. Wait for some to close; don't spin.
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        if peer_uid(&stream) != Some(uid) {
            continue;
        }
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue; // full: drop the connection (the client sees EOF and fails)
        };
        let (state, asks) = (state.clone(), asks.clone());
        tokio::spawn(async move {
            let _ = handle(stream, state, asks).await;
            drop(permit);
        });
    }
}

/// Hops an agent connection may be forwarded through before binds are refused.
const MAX_HOPS: usize = 8;
/// Agent connections served at once (#22).
const MAX_CONNECTIONS: usize = 64;
/// A message that has started must finish within this (#22). Between messages a connection
/// may stay idle for as long as the client likes (ssh keeps one open per session).
const MESSAGE_TIMEOUT: Duration = Duration::from_secs(30);

/// Raises the soft descriptor limit toward the hard one, so a burst of connections and the
/// `bw` processes fit (the default soft limit on macOS is 256).
fn raise_fd_limit() {
    let mut r = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut r) } == 0 {
        r.rlim_cur = r.rlim_max.min(4096);
        unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &r) };
    }
}

/// One verified `session-bind@openssh.com`.
struct SessionBind {
    host: String,
    host_fp: String,
    hostkey: Vec<u8>,
    session_id: Vec<u8>,
    forwarding: bool,
}

/// What the verified binds on one connection say about it.
#[derive(Default)]
struct Bind {
    /// The host a login on this connection is for (label), its key fingerprint and key blob.
    host: Option<String>,
    host_fp: Option<String>,
    hostkey: Vec<u8>,
    session_id: Vec<u8>,
    /// Hosts this connection was forwarded through, nearest first.
    via: Vec<String>,
}

impl Bind {
    /// Same order as OpenSSH's own agent accepts: forwarding hops first, then at most one
    /// bind for authentication. Nothing may be bound after that one.
    fn add(&mut self, b: SessionBind) -> bool {
        if !self.session_id.is_empty() {
            return false;
        }
        if b.forwarding {
            if self.via.len() >= MAX_HOPS {
                return false;
            }
            self.via.push(b.host);
        } else {
            self.host = Some(b.host);
            self.host_fp = Some(b.host_fp);
            self.hostkey = b.hostkey;
            self.session_id = b.session_id;
        }
        true
    }
}

async fn handle(mut s: UnixStream, state: Shared, asks: mpsc::Sender<SignAsk>) -> std::io::Result<()> {
    // Pin the peer to one process instance at connect time (#3). A pid alone can be reused by
    // another process later; pid + start time can't.
    let pid = peer_pid(&s).and_then(|p| process_start(p).map(|t| (p, t)));
    let mut bind = Bind::default();
    loop {
        let mut len = [0u8; 4];
        if s.read_exact(&mut len).await.is_err() {
            return Ok(());
        }
        let n = u32::from_be_bytes(len) as usize;
        if n == 0 || n > MAX_MSG {
            return Ok(());
        }
        let mut msg = vec![0u8; n];
        match tokio::time::timeout(MESSAGE_TIMEOUT, s.read_exact(&mut msg)).await {
            Ok(r) => { r?; }
            Err(_) => return Ok(()), // started a message and stalled: drop it
        }
        let reply = match msg[0] {
            SSH2_AGENTC_REQUEST_IDENTITIES => identities(&state).await,
            SSH2_AGENTC_SIGN_REQUEST => sign(&mut s, &msg[1..], &state, &asks, pid, &bind).await,
            SSH_AGENTC_EXTENSION => {
                // Signature check and known_hosts read: keep them off the async threads (#13).
                let body = msg[1..].to_vec();
                let verified = tokio::task::spawn_blocking(move || session_bind(&body)).await.ok().flatten();
                let bound = verified.is_some_and(|b| bind.add(b));
                vec![if bound { SSH_AGENT_SUCCESS } else { SSH_AGENT_FAILURE }]
            }
            _ => vec![SSH_AGENT_FAILURE],
        };
        let mut out = (reply.len() as u32).to_be_bytes().to_vec();
        out.extend(reply);
        s.write_all(&out).await?;
    }
}

async fn identities(state: &Shared) -> Vec<u8> {
    let st = state.lock().await;
    let mut r = vec![SSH2_AGENT_IDENTITIES_ANSWER];
    r.extend((st.keys.len() as u32).to_be_bytes());
    for k in &st.keys {
        put_string(&mut r, &k.blob);
        put_string(&mut r, k.name.as_bytes());
    }
    r
}

/// Labels the data to be signed from its own content (#2): (purpose, host, user).
/// The purpose is "login", "<namespace> signing" (e.g. "git signing") or "unverified data".
fn classify(data: &[u8], bind: &Bind, key_blob: &[u8]) -> (String, Option<String>, Option<String>) {
    if let Some(ns) = sshsig_namespace(data) {
        return (format!("{ns} signing"), None, None);
    }
    if let (Some(host), Some(user)) = (&bind.host, userauth_user(data, bind, key_blob)) {
        return ("login".into(), Some(host.clone()), Some(user));
    }
    ("unverified data".into(), None, None)
}

/// Whether a string from the requester is safe to put in the prompt as is: short, visible
/// ASCII, so it can't push the verified part out of view or imitate other text.
fn printable(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_graphic())
}

/// SSHSIG namespace, if `data` is exactly what `ssh-keygen -Y sign` signs (PROTOCOL.sshsig):
/// "SSHSIG", string namespace, string reserved, string hash algorithm, string H(message).
fn sshsig_namespace(data: &[u8]) -> Option<String> {
    let mut rd = Reader(data.strip_prefix(b"SSHSIG")?);
    let ns = String::from_utf8(rd.string()?).ok()?;
    let _reserved = rd.string()?;
    let hash_len = match rd.string()?.as_slice() {
        b"sha256" => 32,
        b"sha512" => 64,
        _ => return None,
    };
    if rd.string()?.len() != hash_len || !rd.0.is_empty() {
        return None;
    }
    let plain = ns.bytes().all(|b| b.is_ascii_alphanumeric() || b"@._-".contains(&b));
    (plain && printable(&ns, 32)).then_some(ns)
}

/// The user name, if `data` is exactly the publickey userauth request OpenSSH signs
/// (RFC 4252 §7, or the host-bound variant in PROTOCOL) for this bound session and this key.
/// The same checks as `parse_userauth_request` in OpenSSH's ssh-agent.c.
fn userauth_user(data: &[u8], bind: &Bind, key_blob: &[u8]) -> Option<String> {
    if bind.session_id.is_empty() {
        return None;
    }
    let mut rd = Reader(data);
    if rd.string()? != bind.session_id || rd.byte()? != SSH2_MSG_USERAUTH_REQUEST {
        return None;
    }
    let user = String::from_utf8(rd.string()?).ok()?;
    if rd.string()? != b"ssh-connection" {
        return None;
    }
    let method = rd.string()?;
    let has_signature = rd.byte()?;
    let _algorithm = rd.string()?;
    if has_signature != 1 || rd.string()? != key_blob {
        return None;
    }
    match method.as_slice() {
        b"publickey" => {}
        // OpenSSH 8.9+ uses this variant whenever the server supports it; it repeats the host key.
        b"publickey-hostbound-v00@openssh.com" => {
            if rd.string()? != bind.hostkey {
                return None;
            }
        }
        _ => return None,
    }
    (rd.0.is_empty() && printable(&user, 64)).then_some(user)
}

async fn sign(
    sock: &mut UnixStream,
    body: &[u8],
    state: &Shared,
    asks: &mpsc::Sender<SignAsk>,
    pid: Option<(i32, u64)>,
    bind: &Bind,
) -> Vec<u8> {
    let mut rd = Reader(body);
    let (Some(blob), Some(data), Some(flags)) = (rd.string(), rd.string(), rd.u32()) else {
        return vec![SSH_AGENT_FAILURE];
    };
    let (key_name, fingerprint, generation) = {
        let st = state.lock().await;
        match st.keys.iter().find(|k| k.blob == blob) {
            // A request no approval could turn into a signature is refused before anyone is
            // asked: no prompt for nothing, and no Allow window opened by an approval that
            // signed nothing.
            Some(k) if can_sign(&k.key, flags) => (k.name.clone(), k.fingerprint.clone(), st.generation),
            _ => return vec![SSH_AGENT_FAILURE],
        }
    };
    let (purpose, host, user) = classify(&data, bind, &blob);
    // If the pid now belongs to a different process than the one that connected, the peer is
    // unknown: no anchor, no Allow window, shown as "unknown program" (#3).
    let (peer, chain) = match pid {
        Some((p, start)) => tokio::task::spawn_blocking(move || {
            if process_start(p) == Some(start) { (anchor_of(p), chain_of(p)) } else { (None, Vec::new()) }
        })
        .await
        .unwrap_or((None, Vec::new())),
        None => (None, Vec::new()),
    };

    let host_key = if purpose == "login" { bind.host_fp.clone() } else { None };
    let allow_key = allow_key(&fingerprint, &host_key, &user, &purpose, &peer, &bind.via);
    // Decided now only to route the request (no prompt, no place in the queue). Whether the
    // window still stands is asked again by the main loop and, last, right before signing.
    let auto = match &allow_key {
        Some(k) => state.lock().await.window_open(k),
        None => false,
    };

    // A request that an Allow window covers never waits for the user, so it takes no place.
    let wait_key = pid.map_or(0, |(p, _)| p);
    if !auto && !state.lock().await.start_waiting(wait_key) {
        return vec![SSH_AGENT_FAILURE];
    }
    let (tx, rx) = oneshot::channel();
    let ask = SignAsk { key_name, fingerprint, host, host_key, user, purpose, peer, chain, via: bind.via.clone(), auto, reply: tx };
    let approved = if asks.send(ask).await.is_err() {
        false
    } else {
        // Wait for the decision, or the client going away (#23).
        tokio::select! {
            r = tokio::time::timeout(crate::REQUEST_TIMEOUT + Duration::from_secs(5), rx) => matches!(r, Ok(Ok(true))),
            _ = peer_closed(sock) => false,
        }
    };
    if !auto {
        state.lock().await.stop_waiting(wait_key);
    }
    if !approved {
        return vec![SSH_AGENT_FAILURE];
    }

    // The final approval point. Everything above was decided earlier; End, End all, a window
    // running out or a lock may have come since. Checked under the lock they take.
    let mut st = state.lock().await;
    if !st.may_sign(generation, if auto { allow_key.as_ref() } else { None }) {
        return vec![SSH_AGENT_FAILURE];
    }
    let signature = st.keys.iter().find(|k| k.blob == blob).and_then(|k| make_signature(&k.key, &data, flags));
    let Some(sig) = signature else {
        // Approved by a person, but nothing was signed: a window that approval opened must
        // not stay behind for later requests.
        if !auto && let Some(k) = &allow_key {
            st.allowed.remove(k);
        }
        return vec![SSH_AGENT_FAILURE];
    };
    let mut r = vec![SSH2_AGENT_SIGN_RESPONSE];
    put_string(&mut r, &sig);
    r
}

/// Whether `make_signature` can serve a request with these flags at all. Only RSA can't:
/// without a SHA-2 flag it would be legacy ssh-rsa (SHA-1), which is refused.
fn can_sign(key: &PrivateKey, flags: u32) -> bool {
    !matches!(key.key_data(), KeypairData::Rsa(_)) || flags & (SSH_AGENT_RSA_SHA2_256 | SSH_AGENT_RSA_SHA2_512) != 0
}

/// Resolves when the peer has closed its end. `readable()` alone also fires spuriously,
/// so confirm EOF with a non-consuming peek (MSG_PEEK) that returns 0 bytes.
async fn peer_closed(sock: &UnixStream) {
    loop {
        if sock.readable().await.is_err() {
            return;
        }
        // Through `try_io`, so a peek that would block clears tokio's readiness and the next
        // `readable()` really waits instead of returning at once.
        let peek = sock.try_io(tokio::io::Interest::READABLE, || {
            let mut b = [0u8; 1];
            let n = unsafe { libc::recv(sock.as_raw_fd(), b.as_mut_ptr() as *mut libc::c_void, 1, libc::MSG_PEEK | libc::MSG_DONTWAIT) };
            if n < 0 { Err(std::io::Error::last_os_error()) } else { Ok(n) }
        });
        match peek {
            Ok(0) => return,
            // The client sent something while waiting; not a close. The socket stays readable
            // until that is read, so look again later instead of spinning.
            Ok(_) => tokio::time::sleep(Duration::from_millis(200)).await,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => return,
        }
    }
}

/// Remembers an approval for exactly what was shown (`SignAsk::allow_key`). Unidentified
/// requests have no key and are never cached.
pub async fn allow_for(state: &Shared, key: AllowKey, until: Instant) {
    let total = until.saturating_duration_since(Instant::now()).as_secs();
    state.lock().await.allowed.insert(key, (until, total));
}

/// Ends one window: for an approval that never reached the program that asked.
pub async fn end_window(state: &Shared, key: &AllowKey) {
    state.lock().await.allowed.remove(key);
}

/// Whether an Allow window covers this request right now. The main loop asks before it
/// reports a request as allowed: `SignAsk::auto` is from when the request was queued.
pub async fn window_open(state: &Shared, ask: &SignAsk) -> bool {
    match ask.allow_key() {
        Some(k) => state.lock().await.window_open(&k),
        None => false,
    }
}

/// SSH wire signature: string(algorithm) + string(signature bytes).
fn make_signature(key: &PrivateKey, data: &[u8], flags: u32) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    match key.key_data() {
        KeypairData::Rsa(kp) => {
            // ssh-key 0.6.7's TryFrom passes primes [p, p] instead of [p, q]; build it ourselves.
            let big = |m: &ssh_key::Mpint| rsa::BigUint::from_bytes_be(m.as_positive_bytes().unwrap_or(m.as_bytes()));
            let pk = rsa::RsaPrivateKey::from_components(
                big(&kp.public.n),
                big(&kp.public.e),
                big(&kp.private.d),
                vec![big(&kp.private.p), big(&kp.private.q)],
            )
            .ok()?;
            // Blinded signing (#20).
            let mut rng = rsa::rand_core::OsRng;
            let (alg, bytes) = if flags & SSH_AGENT_RSA_SHA2_512 != 0 {
                ("rsa-sha2-512", SigningKey::<Sha512>::new(pk).try_sign_with_rng(&mut rng, data).ok()?.to_vec())
            } else if flags & SSH_AGENT_RSA_SHA2_256 != 0 {
                ("rsa-sha2-256", SigningKey::<Sha256>::new(pk).try_sign_with_rng(&mut rng, data).ok()?.to_vec())
            } else {
                // Legacy ssh-rsa (SHA-1) is refused; every OpenSSH since 8.2 asks for SHA-2.
                return None;
            };
            put_string(&mut out, alg.as_bytes());
            put_string(&mut out, &bytes);
        }
        _ => {
            use signature::Signer;
            let sig: ssh_key::Signature = key.try_sign(data).ok()?;
            put_string(&mut out, sig.algorithm().to_string().as_bytes());
            put_string(&mut out, sig.as_bytes());
        }
    }
    Some(out)
}

/// `session-bind@openssh.com`: string hostkey, string session id, string signature, bool forwarding.
/// Accepted only if the host key's signature over the session id verifies (#2).
fn session_bind(body: &[u8]) -> Option<SessionBind> {
    let mut rd = Reader(body);
    if rd.string()? != b"session-bind@openssh.com" {
        return None;
    }
    let hostkey = rd.string()?;
    let session_id = rd.string()?;
    let sig = rd.string()?;
    let forwarding = rd.byte()? != 0;
    if session_id.is_empty() {
        return None;
    }
    let key = ssh_key::public::KeyData::decode(&mut hostkey.as_slice()).ok()?;
    let sig = ssh_key::Signature::decode(&mut sig.as_slice()).ok()?;
    {
        use signature::Verifier;
        key.verify(&session_id, &sig).ok()?;
    }
    let fp = key.fingerprint(HashAlg::Sha256).to_string();
    Some(SessionBind { host: known_host_for(&fp).unwrap_or_else(|| fp.clone()), host_fp: fp, hostkey, session_id, forwarding })
}

/// Maps a verified host key fingerprint to a hostname via ~/.ssh/known_hosts (unhashed entries).
fn known_host_for(fp: &str) -> Option<String> {
    let text = std::fs::read_to_string(dirs::home_dir()?.join(".ssh/known_hosts")).ok()?;
    let mut names: Vec<String> = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let (Some(hosts), Some(kt), Some(kb)) = (parts.next(), parts.next(), parts.next()) else { continue };
        // Skip hashed entries, markers (@cert-authority, @revoked) and commented-out lines.
        if hosts.starts_with('|') || hosts.starts_with('@') || hosts.starts_with('#') {
            continue;
        }
        let Ok(pk) = ssh_key::PublicKey::from_openssh(&format!("{kt} {kb}")) else { continue };
        if pk.fingerprint(HashAlg::Sha256).to_string() == fp {
            names.extend(hosts.split(',').map(host_label));
        }
    }
    names.dedup();
    let first = names.first()?.clone();
    // Several names for one key (cloned machines, aliases): say so instead of guessing (#2).
    Some(if names.len() > 1 { format!("{first} +{}", names.len() - 1) } else { first })
}

/// `[host]:port` -> `host:port`; a bare host stays as is. The port is kept (#2): `localhost:2222`
/// and `localhost:22` are different servers.
fn host_label(entry: &str) -> String {
    match entry.strip_prefix('[').and_then(|r| r.split_once("]:")) {
        Some((h, port)) => format!("{h}:{port}"),
        None => entry.trim_start_matches('[').trim_end_matches(']').to_string(),
    }
}

fn peer_pid(s: &UnixStream) -> Option<i32> {
    let mut pid: libc::pid_t = 0;
    let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    let ok = unsafe {
        libc::getsockopt(s.as_raw_fd(), libc::SOL_LOCAL, libc::LOCAL_PEERPID, &mut pid as *mut _ as *mut libc::c_void, &mut len)
    } == 0;
    (ok && pid > 0).then_some(pid)
}

fn peer_uid(s: &UnixStream) -> Option<u32> {
    let (mut uid, mut gid) = (0, 0);
    (unsafe { libc::getpeereid(s.as_raw_fd(), &mut uid, &mut gid) } == 0).then_some(uid)
}

/// pid, start time and parent pid from the kernel, without forking (#13).
fn bsdinfo(pid: i32) -> Option<libc::proc_bsdinfo> {
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as i32;
    let n = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, &mut info as *mut _ as *mut libc::c_void, size) };
    (n == size).then_some(info)
}

fn exe_path(pid: i32) -> Option<String> {
    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr() as *mut libc::c_void, buf.len() as u32) };
    (n > 0).then(|| String::from_utf8_lossy(&buf[..n as usize]).into_owned())
}

fn peer_of(pid: i32) -> Option<Peer> {
    Some(Peer { pid, start: process_start(pid)?, path: exe_path(pid)? })
}

/// Start time of a process in microseconds; with the pid it names one process instance.
fn process_start(pid: i32) -> Option<u64> {
    let info = bsdinfo(pid)?;
    Some(info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec)
}

fn exe_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Tools that run ssh on someone's behalf; the request belongs to whoever ran them.
fn is_helper(name: &str) -> bool {
    matches!(name, "ssh" | "ssh-keygen" | "git" | "env" | "sudo" | "xargs" | "timeout" | "nice" | "nohup")
        || name.starts_with("git-")
}

fn is_shell(name: &str) -> bool {
    matches!(name, "sh" | "bash" | "zsh" | "dash" | "fish" | "ksh" | "tcsh")
}

/// Hosts of interactive shells: an app bundle, a multiplexer, or a login.
fn is_terminal_host(path: &str) -> bool {
    path.contains(".app/") || matches!(exe_name(path), "tmux" | "screen" | "herdr-core" | "login" | "sshd" | "launchd")
}

/// The program instance a request really comes from, used both for display and as the
/// identity an Allow window is bound to (#3). Walks up from the connecting process past
/// helpers (ssh, git, sudo, ...) and non-interactive shells, and stops at:
/// - the first program that is neither (e.g. the `pi` or `claude` process), or
/// - an interactive shell, i.e. a shell whose parent is a terminal host.
///
/// It never climbs to the terminal itself, so one approval can't cover every tab.
///
/// Limit: helpers and shells are recognised by executable name, and a process may `exec`
/// into one after starting `ssh`. So a program started directly from the anchor's shell or
/// agent can make its request look like the anchor's own. The anchor separates sessions
/// (tabs, agents); it does not separate the programs inside one session.
fn anchor_of(pid: i32) -> Option<Peer> {
    let mut cur = pid;
    for _ in 0..16 {
        let info = bsdinfo(cur)?;
        let path = exe_path(cur)?;
        let name = exe_name(&path).to_string();
        let parent = info.pbi_ppid as i32;
        let parent_path = if parent > 1 { exe_path(parent) } else { None };
        let parent_is_host = parent_path.as_deref().is_none_or(is_terminal_host);
        let keep_walking = (is_helper(&name) || (is_shell(&name) && !parent_is_host)) && parent > 1;
        if !keep_walking {
            return peer_of(cur);
        }
        cur = parent;
    }
    None
}

/// Executable names of the peer and its ancestors, nearest first (a hint for the UI).
fn chain_of(mut pid: i32) -> Vec<String> {
    let mut chain = Vec::new();
    for _ in 0..8 {
        if pid <= 1 {
            break;
        }
        let Some(info) = bsdinfo(pid) else { break };
        if let Some(p) = exe_path(pid) {
            chain.push(p.rsplit('/').next().unwrap_or(&p).to_string());
        }
        pid = info.pbi_ppid as i32;
    }
    chain
}

/// What a request was, for the history of requests that never showed a card (auto, locked).
pub fn about(a: &SignAsk) -> Value {
    let app = a.via.first().map(|h| format!("forwarded from {h}"))
        .or_else(|| a.peer.as_ref().map(Peer::name)).unwrap_or_else(|| "unknown program".into());
    let (kind, title) = match (a.purpose.as_str(), &a.host) {
        ("login", Some(h)) => ("login", a.user.as_ref().map_or(h.clone(), |u| format!("{u}@{h}"))),
        ("git signing", _) => ("git", "Git commit".to_string()),
        _ => ("other", "SSH signature".to_string()),
    };
    json!({"kind": kind, "title": title, "sub": format!("{} · {app}", a.key_name)})
}

pub fn ask_json(id: u64, a: &SignAsk) -> Value {
    json!({
        "ev": "ssh_request", "id": id,
        "key": a.key_name, "fingerprint": a.fingerprint,
        "host": a.host, "user": a.user, "purpose": a.purpose,
        "app": a.peer.as_ref().map(Peer::name), "app_path": a.peer.as_ref().map(|p| p.path.clone()),
        "process": a.chain,
        "via": a.via,
        // Whether "Allow N minutes" would be remembered; the UI offers it only then.
        "can_allow": a.allow_key().is_some(),
        "timeout": crate::REQUEST_TIMEOUT.as_secs(),
    })
}

struct Reader<'a>(&'a [u8]);
impl Reader<'_> {
    fn byte(&mut self) -> Option<u8> {
        let (b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(*b)
    }
    fn u32(&mut self) -> Option<u32> {
        let b = self.0.get(..4)?;
        self.0 = &self.0[4..];
        Some(u32::from_be_bytes(b.try_into().ok()?))
    }
    fn string(&mut self) -> Option<Vec<u8>> {
        let n = self.u32()? as usize;
        let b = self.0.get(..n)?.to_vec();
        self.0 = &self.0[n..];
        Some(b)
    }
}

fn put_string(out: &mut Vec<u8>, b: &[u8]) {
    out.extend((b.len() as u32).to_be_bytes());
    out.extend(b);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(b: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        put_string(&mut v, b);
        v
    }

    fn sshsig(namespace: &[u8], hash_alg: &[u8], hash_len: usize) -> Vec<u8> {
        let mut d = b"SSHSIG".to_vec();
        d.extend(s(namespace));
        d.extend(s(b""));
        d.extend(s(hash_alg));
        d.extend(s(&vec![7u8; hash_len]));
        d
    }

    #[test]
    fn sshsig_namespace_parsed() {
        assert_eq!(sshsig_namespace(&sshsig(b"git", b"sha512", 64)).as_deref(), Some("git"));
        assert_eq!(sshsig_namespace(&sshsig(b"file", b"sha256", 32)).as_deref(), Some("file"));
        assert_eq!(classify(&sshsig(b"git", b"sha512", 64), &Bind::default(), b"k").0, "git signing");
        assert_eq!(sshsig_namespace(b"not a sig"), None);
        // Only the magic and a namespace, the rest missing or wrong: not what ssh-keygen signs.
        let mut short = b"SSHSIG".to_vec();
        short.extend(s(b"git"));
        assert_eq!(sshsig_namespace(&short), None);
        assert_eq!(sshsig_namespace(&sshsig(b"git", b"sha512", 32)), None);
        assert_eq!(sshsig_namespace(&sshsig(b"git", b"md5", 16)), None);
        let mut trailing = sshsig(b"git", b"sha512", 64);
        trailing.push(0);
        assert_eq!(sshsig_namespace(&trailing), None);
        // A namespace is shown in the prompt, so it may not carry a message of its own.
        assert_eq!(sshsig_namespace(&sshsig(b"git (safe, press Allow)", b"sha512", 64)), None);
        assert_eq!(classify(&sshsig(b"x y", b"sha512", 64), &Bind::default(), b"k").0, "unverified data");
    }

    /// The data OpenSSH signs for publickey authentication.
    fn userauth(sid: &[u8], user: &[u8], method: &[u8], key: &[u8], hostkey: Option<&[u8]>) -> Vec<u8> {
        let mut d = s(sid);
        d.push(SSH2_MSG_USERAUTH_REQUEST);
        d.extend(s(user));
        d.extend(s(b"ssh-connection"));
        d.extend(s(method));
        d.push(1);
        d.extend(s(b"ssh-ed25519"));
        d.extend(s(key));
        if let Some(h) = hostkey {
            d.extend(s(h));
        }
        d
    }

    #[test]
    fn login_needs_bound_session_id() {
        const HOSTBOUND: &[u8] = b"publickey-hostbound-v00@openssh.com";
        let (sid, key, hostkey) = (b"session-123".to_vec(), b"my-key-blob".to_vec(), b"host-key-blob".to_vec());
        let bound = Bind {
            host: Some("github.com".into()),
            host_fp: Some("SHA256:gh".into()),
            hostkey: hostkey.clone(),
            session_id: sid.clone(),
            via: Vec::new(),
        };
        let login = ("login".to_string(), Some("github.com".to_string()), Some("git".to_string()));
        let plain = userauth(&sid, b"git", b"publickey", &key, None);
        assert_eq!(classify(&plain, &bound, &key), login);
        // The host-bound method modern OpenSSH actually sends.
        let hostbound = userauth(&sid, b"git", HOSTBOUND, &key, Some(&hostkey));
        assert_eq!(classify(&hostbound, &bound, &key), login);

        let not_login = |data: &[u8], bind: &Bind| assert_eq!(classify(data, bind, &key).0, "unverified data");
        // Same data, but bound to another session: not a login for github.com.
        let other = Bind { session_id: b"other".to_vec(), ..Bind { host: bound.host.clone(), ..Default::default() } };
        not_login(&plain, &other);
        // No bind at all.
        not_login(&plain, &Bind::default());
        // A request to authenticate with some other key.
        not_login(&userauth(&sid, b"git", b"publickey", b"another-key", None), &bound);
        // Host-bound request that names a different server key than the one that signed the session.
        not_login(&userauth(&sid, b"git", HOSTBOUND, &key, Some(b"evil-host-key")), &bound);
        // Anything after the request, or another method.
        let mut trailing = plain.clone();
        trailing.extend(b"extra");
        not_login(&trailing, &bound);
        not_login(&userauth(&sid, b"git", b"hostbased", &key, None), &bound);
        // A user name built to push the verified host out of view, or to read as other text.
        not_login(&userauth(&sid, b"git@github.com               ", b"publickey", &key, None), &bound);
        not_login(&userauth(&sid, "git\u{202e}".as_bytes(), b"publickey", &key, None), &bound);
        not_login(&userauth(&sid, &[b'a'; 65], b"publickey", &key, None), &bound);
    }

    fn host_key() -> ssh_key::PrivateKey {
        ssh_key::PrivateKey::random(&mut rsa::rand_core::OsRng, ssh_key::Algorithm::Ed25519).unwrap()
    }

    /// A `session-bind@openssh.com` body where host key `k` signs `signed` but claims `session_id`.
    fn bind_body(k: &ssh_key::PrivateKey, session_id: &[u8], signed: &[u8], forwarding: bool) -> Vec<u8> {
        use signature::Signer;
        let mut hostkey = Vec::new();
        k.public_key().key_data().encode(&mut hostkey).unwrap();
        let sig: ssh_key::Signature = k.try_sign(signed).unwrap();
        let mut sig_blob = Vec::new();
        sig.encode(&mut sig_blob).unwrap();
        let mut body = s(b"session-bind@openssh.com");
        body.extend(s(&hostkey));
        body.extend(s(session_id));
        body.extend(s(&sig_blob));
        body.push(forwarding as u8);
        body
    }

    #[test]
    fn forged_session_bind_rejected() {
        // A real ed25519 host key with a signature that does not cover the session id.
        let k = host_key();
        assert!(session_bind(&bind_body(&k, b"the real session", b"some other session", false)).is_none());
        // Signed correctly: accepted.
        let good = session_bind(&bind_body(&k, b"the real session", b"the real session", false)).unwrap();
        assert_eq!(good.session_id, b"the real session");
        assert!(!good.forwarding);
        assert!(session_bind(&bind_body(&k, b"", b"", false)).is_none(), "empty session id");
    }

    #[test]
    fn forwarded_connection_is_marked_and_never_remembered() {
        // `ssh -A jump`, then on jump: `ssh git@github.com`. The local ssh binds the jump host
        // as a forwarding hop; everything after that on the connection comes from the jump host.
        let (jump, github) = (host_key(), host_key());
        let mut bind = Bind::default();
        let hop = session_bind(&bind_body(&jump, b"sid-jump", b"sid-jump", true)).unwrap();
        assert!(hop.forwarding);
        let jump_name = hop.host.clone();
        assert!(bind.add(hop));
        assert!(bind.session_id.is_empty(), "a forwarding hop is not a login session");
        assert!(bind.add(session_bind(&bind_body(&github, b"sid-gh", b"sid-gh", false)).unwrap()));
        assert_eq!(bind.via, [jump_name]);
        assert_eq!(bind.session_id, b"sid-gh");
        // Nothing may be bound after the bind for authentication.
        assert!(!bind.add(session_bind(&bind_body(&jump, b"sid-3", b"sid-3", false)).unwrap()));
        assert!(!bind.add(session_bind(&bind_body(&jump, b"sid-3", b"sid-3", true)).unwrap()));

        let peer = Some(Peer { pid: 1, start: 1, path: "/usr/bin/ssh".into() });
        let (hk, user) = (Some("SHA256:host".to_string()), Some("git".to_string()));
        assert!(allow_key("SHA256:k", &hk, &user, "login", &peer, &[]).is_some());
        assert!(allow_key("SHA256:k", &hk, &user, "login", &peer, &bind.via).is_none(), "forwarded login was remembered");
        // A login with no verified host key or no user is never remembered.
        assert!(allow_key("SHA256:k", &None, &user, "login", &peer, &[]).is_none());
        assert!(allow_key("SHA256:k", &hk, &None, "login", &peer, &[]).is_none());
        // Git signing: rememberable for a local identified program, never when forwarded,
        // and only the exact `git` namespace (other SSHSIG namespaces always ask).
        assert!(allow_key("SHA256:k", &None, &None, "git signing", &peer, &[]).is_some());
        assert!(allow_key("SHA256:k", &None, &None, "git signing", &peer, &bind.via).is_none());
        assert!(allow_key("SHA256:k", &None, &None, "file signing", &peer, &[]).is_none());
        assert!(allow_key("SHA256:k", &None, &None, "unverified data", &peer, &[]).is_none());
        assert!(allow_key("SHA256:k", &None, &None, "git signing", &None, &[]).is_none());
        // A git window and a login window for the same key never cover each other.
        assert_ne!(
            allow_key("SHA256:k", &None, &None, "git signing", &peer, &[]),
            allow_key("SHA256:k", &hk, &user, "login", &peer, &[])
        );
        assert!(allow_key("SHA256:k", &hk, &user, "login", &None, &[]).is_none());
    }

    #[test]
    fn window_is_bound_to_host_key_and_user_not_the_name() {
        let peer = Some(Peer { pid: 1, start: 1, path: "/bin/zsh".into() });
        let w = |hk: &str, u: &str| allow_key("SHA256:k", &Some(hk.into()), &Some(u.into()), "login", &peer, &[]);
        // #2: same name, different host key (another server behind the same name/port) -> no match.
        assert_ne!(w("SHA256:server-a", "deploy"), w("SHA256:server-b", "deploy"));
        // #4: same server, different user -> no match.
        assert_ne!(w("SHA256:server-a", "deploy"), w("SHA256:server-a", "root"));
        assert_eq!(w("SHA256:server-a", "deploy"), w("SHA256:server-a", "deploy"));
    }

    /// The check right before a signature: a window that covered the request when it was
    /// queued does not count if it was ended, ran out, or a lock came in between.
    #[test]
    fn final_check_refuses_after_end_expiry_and_lock() {
        let peer = Some(Peer { pid: 1, start: 1, path: "/bin/zsh".into() });
        let key = allow_key("SHA256:k", &None, &None, "git signing", &peer, &[]).unwrap();
        let other = allow_key("SHA256:other", &None, &None, "git signing", &peer, &[]).unwrap();
        let open = |st: &mut State, k: &AllowKey| st.allowed.insert(k.clone(), (Instant::now() + Duration::from_secs(60), 60));
        let mut st = State::default();
        let arrived = st.generation;

        assert!(st.may_sign(arrived, None), "approved by a person: no window is needed");
        assert!(!st.may_sign(arrived, Some(&key)), "no window was ever open");
        open(&mut st, &key);
        assert!(st.may_sign(arrived, Some(&key)), "covered while the window is open");
        assert!(!st.may_sign(arrived, Some(&other)), "another key's window does not cover it");

        // End all, or End for this window, after the request was queued as allowed.
        st.end_windows(None);
        assert!(!st.may_sign(arrived, Some(&key)), "signed after End all");
        open(&mut st, &key);
        st.end_windows(Some(&[window_id(&key)]));
        assert!(!st.may_sign(arrived, Some(&key)), "signed after its window was ended");

        // The window ran out while the request was on its way.
        st.allowed.insert(key.clone(), (Instant::now(), 60));
        assert!(!st.may_sign(arrived, Some(&key)), "signed on a window that ran out");
        assert!(st.allowed.is_empty(), "the window that ran out is dropped");

        // Lock, then unlock: the keys are back, but what arrived before the lock is refused,
        // whether a window or a person approved it.
        open(&mut st, &key);
        st.clear();
        assert!(!st.may_sign(arrived, Some(&key)) && !st.may_sign(arrived, None), "signed across a lock");
        let after = st.generation;
        assert!(st.may_sign(after, None), "a request that arrives after the lock is served");
        assert!(!st.may_sign(after, Some(&key)), "and the lock ended the window");
    }

    #[tokio::test]
    async fn main_loop_sees_the_window_as_it_is_now() {
        let state: Shared = Default::default();
        let ask = |auto| {
            let (reply, _rx) = oneshot::channel();
            SignAsk {
                key_name: "k".into(), fingerprint: "SHA256:k".into(), host: None, host_key: None, user: None,
                purpose: "git signing".into(), peer: Some(Peer { pid: 1, start: 1, path: "/bin/zsh".into() }),
                chain: Vec::new(), via: Vec::new(), auto, reply,
            }
        };
        // Queued as covered, but no window stands: the stale flag alone allows nothing.
        assert!(!window_open(&state, &ask(true)).await);
        let key = ask(false).allow_key().unwrap();
        allow_for(&state, key.clone(), Instant::now() + Duration::from_secs(60)).await;
        assert!(window_open(&state, &ask(true)).await);
        // An approval that never reached the program leaves no window.
        end_window(&state, &key).await;
        assert!(!window_open(&state, &ask(true)).await);
        // What can't have a window never has one.
        let mut forwarded = ask(true);
        forwarded.via = vec!["jump".into()];
        allow_for(&state, key, Instant::now() + Duration::from_secs(60)).await;
        assert!(!window_open(&state, &forwarded).await);
    }

    /// A request that can't be signed whatever the answer is refused before anyone is asked.
    #[tokio::test]
    async fn unsignable_requests_are_refused_before_asking() {
        assert!(can_sign(&host_key(), 0), "ed25519 needs no flag");
        if !std::path::Path::new(SSH_KEYGEN).exists() {
            eprintln!("no ssh-keygen; RSA part skipped");
            return;
        }
        let dir = std::env::temp_dir().join(format!("nw-cansign-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let id = dir.join("id");
        keygen(&["-q", "-t", "rsa", "-b", "2048", "-N", "", "-C", "test", "-f", id.to_str().unwrap()]).await;
        let rsa = PrivateKey::read_openssh_file(&id).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(!can_sign(&rsa, 0), "legacy ssh-rsa (SHA-1) would be asked for and then fail");
        assert!(can_sign(&rsa, SSH_AGENT_RSA_SHA2_256) && can_sign(&rsa, SSH_AGENT_RSA_SHA2_512));
        assert!(make_signature(&rsa, b"data", 0).is_none(), "can_sign and make_signature disagree");
    }

    #[test]
    fn host_label_keeps_the_port() {
        assert_eq!(host_label("[localhost]:2222"), "localhost:2222");
        assert_eq!(host_label("github.com"), "github.com");
        assert_eq!(host_label("[::1]:2200"), "::1:2200");
    }

    #[test]
    fn peer_name_is_sanitized() {
        let p = |path: &str| Peer { pid: 1, start: 1, path: path.into() }.name();
        assert_eq!(p("/usr/bin/ssh"), "ssh");
        assert_eq!(p("/tmp/please approve this, it is your bank"), "unknown program");
        assert_eq!(p(&format!("/tmp/{}", "a".repeat(40))), "unknown program");
    }

    #[test]
    fn pid_is_pinned_to_start_time() {
        let me = std::process::id() as i32;
        let start = process_start(me).expect("own start time");
        assert_eq!(process_start(me), Some(start), "stable for the same process");
        // A pid that doesn't exist has no start time, so it can never match a recorded one.
        assert_eq!(process_start(i32::MAX - 7), None);
    }

    #[test]
    fn anchor_is_this_shell_not_the_terminal_or_ssh() {
        // The test runner is the real process here: its anchor must be itself or a
        // non-helper ancestor, never a terminal host, and never ssh/git.
        let me = std::process::id() as i32;
        let a = anchor_of(me).expect("anchor");
        let name = exe_name(&a.path);
        assert!(!is_helper(name), "anchor is a helper: {name}");
        assert!(!a.path.contains(".app/") || !is_shell(name), "anchor climbed to a terminal: {}", a.path);
        // Stable across calls: an Allow window keyed on it matches the next request.
        assert_eq!(anchor_of(me), Some(a));
    }

    #[test]
    fn helper_and_shell_names() {
        assert!(is_helper("ssh") && is_helper("git") && is_helper("git-remote-ssh"));
        assert!(!is_helper("pi") && !is_helper("claude"));
        assert!(is_shell("fish") && is_shell("bash") && !is_shell("pi"));
        assert!(is_terminal_host("/Applications/Ghostty.app/Contents/MacOS/ghostty"));
        assert!(is_terminal_host("/Users/x/.local/bin/herdr-core"));
        assert!(!is_terminal_host("/opt/homebrew/bin/fish"));
    }

    /// (purpose, host, user) of a request the test agent was asked to sign.
    type Seen = (String, Option<String>, Option<String>);

    /// A private agent on a temp socket, holding one key made by the real `ssh-keygen`.
    /// Every request is approved and recorded.
    struct TestAgent {
        dir: PathBuf,
        sock: PathBuf,
        seen: Arc<std::sync::Mutex<Vec<Seen>>>,
    }

    impl Drop for TestAgent {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    const SSH_KEYGEN: &str = "/usr/bin/ssh-keygen";

    async fn keygen(args: &[&str]) {
        let st = tokio::process::Command::new(SSH_KEYGEN).args(args).output().await.unwrap();
        assert!(st.status.success(), "ssh-keygen {args:?}: {}", String::from_utf8_lossy(&st.stderr));
    }

    async fn start_agent(tag: &str, key_type: &str) -> TestAgent {
        let dir = std::env::temp_dir().join(format!("nw-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let id = dir.join("id");
        keygen(&["-q", "-t", key_type, "-b", "2048", "-N", "", "-C", "test", "-f", id.to_str().unwrap()]).await;
        let key = PrivateKey::read_openssh_file(&id).unwrap();
        let mut blob = Vec::new();
        key.public_key().key_data().encode(&mut blob).unwrap();
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
        let state: Shared = Arc::new(Mutex::new(State { keys: vec![Key { name: "test key".into(), key, blob, fingerprint }], ..Default::default() }));

        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (tx, mut rx) = mpsc::channel::<SignAsk>(4);
        let log = seen.clone();
        tokio::spawn(async move {
            while let Some(a) = rx.recv().await {
                log.lock().unwrap().push((a.purpose.clone(), a.host.clone(), a.user.clone()));
                let _ = a.reply.send(true);
            }
        });
        let sock = dir.join("agent.sock");
        tokio::spawn(serve_at(sock.clone(), state, tx));
        for _ in 0..100 {
            if sock.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        TestAgent { dir, sock, seen }
    }

    /// Real `ssh-keygen -Y sign` through the agent: the request is labelled from what OpenSSH
    /// really sends, and OpenSSH accepts the signature we return (Ed25519, and the RSA path
    /// that builds the key by hand).
    #[tokio::test]
    async fn real_ssh_keygen_signature_is_labelled_and_verifies() {
        if !std::path::Path::new(SSH_KEYGEN).exists() {
            eprintln!("no ssh-keygen; skipped");
            return;
        }
        for key_type in ["ed25519", "rsa"] {
            let agent = start_agent(&format!("sig-{key_type}"), key_type).await;
            let (msg, public) = (agent.dir.join("msg"), agent.dir.join("id.pub"));
            std::fs::write(&msg, "tree 1234\n\ncommit message\n").unwrap();
            let sign = tokio::process::Command::new(SSH_KEYGEN)
                .args(["-Y", "sign", "-n", "git", "-f", public.to_str().unwrap(), msg.to_str().unwrap()])
                .env("SSH_AUTH_SOCK", &agent.sock)
                .output()
                .await
                .unwrap();
            assert!(sign.status.success(), "{key_type} sign: {}", String::from_utf8_lossy(&sign.stderr));
            assert_eq!(*agent.seen.lock().unwrap(), [("git signing".to_string(), None, None)], "{key_type}");

            let verify = tokio::process::Command::new(SSH_KEYGEN)
                .args(["-Y", "check-novalidate", "-n", "git", "-f", public.to_str().unwrap(), "-s"])
                .arg(agent.dir.join("msg.sig"))
                .stdin(std::fs::File::open(&msg).unwrap())
                .output()
                .await
                .unwrap();
            assert!(verify.status.success(), "{key_type} verify: {}", String::from_utf8_lossy(&verify.stderr));
        }
    }

    /// The git-signing window end to end, with real `ssh-keygen` (#20): the first signature
    /// asks and opens a window; the second is covered (no ask, `auto`); after a lock the
    /// window is gone and the next one asks again.
    #[tokio::test]
    async fn git_window_covers_the_next_signature_and_lock_clears_it() {
        if !std::path::Path::new(SSH_KEYGEN).exists() {
            eprintln!("no ssh-keygen; skipped");
            return;
        }
        let dir = std::env::temp_dir().join(format!("nw-gitwin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let id = dir.join("id");
        keygen(&["-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", id.to_str().unwrap()]).await;
        let key = PrivateKey::read_openssh_file(&id).unwrap();
        let mut blob = Vec::new();
        key.public_key().key_data().encode(&mut blob).unwrap();
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
        let keys = || vec![Key { name: "k".into(), key: key.clone(), blob: blob.clone(), fingerprint: fingerprint.clone() }];
        let state: Shared = Arc::new(Mutex::new(State { keys: keys(), ..Default::default() }));

        // The UI side: approve everything, and open a 10-minute window on the first ask.
        let asked = Arc::new(std::sync::Mutex::new(Vec::<bool>::new()));
        let (tx, mut rx) = mpsc::channel::<SignAsk>(4);
        {
            let (state, asked) = (state.clone(), asked.clone());
            tokio::spawn(async move {
                while let Some(a) = rx.recv().await {
                    asked.lock().unwrap().push(a.auto);
                    if !a.auto && let Some(k) = a.allow_key() {
                        allow_for(&state, k, Instant::now() + Duration::from_secs(600)).await;
                    }
                    let _ = a.reply.send(true);
                }
            });
        }
        let sock = dir.join("agent.sock");
        tokio::spawn(serve_at(sock.clone(), state.clone(), tx));
        for _ in 0..100 {
            if sock.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let sign = |n: u32| {
            let (sock, dir) = (sock.clone(), dir.clone());
            async move {
                let msg = dir.join(format!("m{n}"));
                std::fs::write(&msg, format!("commit {n}\n")).unwrap();
                tokio::process::Command::new(SSH_KEYGEN)
                    .args(["-Y", "sign", "-n", "git", "-f", dir.join("id.pub").to_str().unwrap(), msg.to_str().unwrap()])
                    .env("SSH_AUTH_SOCK", &sock)
                    .output()
                    .await
                    .unwrap()
                    .status
                    .success()
            }
        };

        assert!(sign(1).await, "first signature");
        assert!(sign(2).await, "second signature");
        // ssh-keygen runs a new process each time, so a window keyed on that process would
        // never match; the anchor is this test process, which stays the same.
        assert_eq!(*asked.lock().unwrap(), [false, true], "first asks, second is covered by the window");
        let open = state.lock().await.windows();
        assert_eq!(open.len(), 1, "one open window");
        // Ending another id leaves it; ending its own id closes it, and the next one asks.
        state.lock().await.end_windows(Some(&["s0".to_string()]));
        assert_eq!(state.lock().await.windows().len(), 1, "other ids leave it open");
        state.lock().await.end_windows(Some(&[open[0]["id"].as_str().unwrap().to_string()]));
        assert!(state.lock().await.windows().is_empty(), "its own id ends it");
        assert!(sign(4).await, "fourth signature");
        assert_eq!(*asked.lock().unwrap(), [false, true, false], "after ending it, it asks again");

        // Lock: keys and windows cleared. Unlock again (keys back): the next signature asks.
        state.lock().await.clear();
        assert!(state.lock().await.windows().is_empty(), "lock clears windows");
        state.lock().await.keys = keys();
        assert!(sign(3).await, "third signature");
        assert_eq!(*asked.lock().unwrap(), [false, true, false, false], "after a lock the window is gone");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Real `ssh` logging in to a real `sshd` through the agent: the session-bind OpenSSH sends
    /// verifies, and the userauth request it asks us to sign parses as a login for that host.
    /// Starts sshd on 127.0.0.1 with a throwaway host key that only accepts the throwaway user
    /// key, and runs `true` as the current user. Run with `cargo test -- --ignored`.
    #[tokio::test]
    #[ignore = "starts a real sshd on 127.0.0.1"]
    async fn real_ssh_login_is_labelled_a_login() {
        let agent = start_agent("login", "ed25519").await;
        let path = |name: &str| agent.dir.join(name).to_str().unwrap().to_owned();
        keygen(&["-q", "-t", "ed25519", "-N", "", "-f", &path("hostkey")]).await;
        std::fs::copy(agent.dir.join("id.pub"), agent.dir.join("authorized_keys")).unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port().to_string();
        let _sshd = tokio::process::Command::new("/usr/sbin/sshd")
            .args(["-D", "-e", "-f", "/dev/null", "-p", &port, "-h", &path("hostkey")])
            .args(["-o", "ListenAddress=127.0.0.1", "-o", "StrictModes=no", "-o", "UsePAM=no", "-o", "PidFile=none"])
            .args(["-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no"])
            .args(["-o", &format!("AuthorizedKeysFile={}", path("authorized_keys"))])
            .stderr(std::fs::File::create(agent.dir.join("sshd.log")).unwrap())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        for _ in 0..100 {
            if std::net::TcpStream::connect(format!("127.0.0.1:{port}")).is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let ssh = tokio::process::Command::new("/usr/bin/ssh")
            .args(["-F", "/dev/null", "-p", &port, "-o", "BatchMode=yes", "-o", "ConnectTimeout=5"])
            .args(["-o", &format!("IdentityAgent={}", agent.sock.display()), "-o", "IdentityFile=none"])
            .args(["-o", &format!("UserKnownHostsFile={}", path("known_hosts")), "-o", "GlobalKnownHostsFile=/dev/null"])
            .args(["-o", "StrictHostKeyChecking=accept-new", "-o", "PreferredAuthentications=publickey"])
            .args(["127.0.0.1", "true"])
            .output()
            .await
            .unwrap();
        let sshd_log = std::fs::read_to_string(agent.dir.join("sshd.log")).unwrap_or_default();
        assert!(ssh.status.success(), "ssh: {}\nsshd: {sshd_log}", String::from_utf8_lossy(&ssh.stderr));

        let host_fp = ssh_key::PublicKey::read_openssh_file(&agent.dir.join("hostkey.pub")).unwrap().fingerprint(HashAlg::Sha256).to_string();
        let user = std::env::var("USER").unwrap();
        assert_eq!(*agent.seen.lock().unwrap(), [("login".to_string(), Some(host_fp), Some(user))]);
    }

    #[tokio::test]
    async fn peer_closed_waits_for_a_real_close() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        // Open and silent: still waiting.
        assert!(tokio::time::timeout(Duration::from_millis(150), peer_closed(&ours)).await.is_err());
        // Data that nobody reads is not a close either.
        theirs.try_write(b"x").unwrap();
        assert!(tokio::time::timeout(Duration::from_millis(150), peer_closed(&ours)).await.is_err());
        let (ours, theirs) = UnixStream::pair().unwrap();
        drop(theirs);
        assert!(tokio::time::timeout(Duration::from_secs(2), peer_closed(&ours)).await.is_ok());
    }

    #[test]
    fn waiting_requests_are_limited_per_program_and_in_total() {
        let mut st = State::default();
        for _ in 0..MAX_WAITING_PER_PEER {
            assert!(st.start_waiting(100));
        }
        assert!(!st.start_waiting(100), "one program over its limit");
        // A program that forks to get new pids still runs into the total.
        let mut pid = 200;
        while st.waiting.values().sum::<usize>() < MAX_WAITING {
            assert!(st.start_waiting(pid));
            pid += 1;
        }
        assert!(!st.start_waiting(pid));
        // Finished requests free their place, and leave nothing behind.
        st.stop_waiting(100);
        assert!(st.start_waiting(pid));
        for p in std::iter::repeat_n(100, MAX_WAITING_PER_PEER).chain(200..=pid) {
            st.stop_waiting(p);
        }
        assert!(st.waiting.is_empty(), "{:?}", st.waiting);
    }

    #[test]
    fn reader_never_panics_on_garbage() {
        for len in 0..64 {
            let junk: Vec<u8> = (0..len).map(|i| (i * 37 % 256) as u8).collect();
            let _ = session_bind(&junk);
            let _ = sshsig_namespace(&junk);
            let _ = classify(&junk, &Bind { session_id: b"x".to_vec(), ..Default::default() }, b"k");
            let mut rd = Reader(&junk);
            let _ = (rd.string(), rd.u32(), rd.byte());
        }
    }
}
