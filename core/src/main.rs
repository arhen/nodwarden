//! aac-core: headless Agent Access listener and SSH agent, driven over stdin/stdout.
//!
//! The parent (NodWarden.app) is the only party that can answer approvals: the
//! only channel is this process's own stdin pipe.
//!
//! Protocol, one JSON object per line.
//!   stdin  {"op":"unlock","session":"..."}
//!          {"op":"decide","id":N,"decision":"approve"|"deny"|"approve_for","minutes":M}
//!          {"op":"lock"}
//!          {"op":"new_token","name":..}                  mint a reusable PSK (needs the relay).
//!                                                        Only ever on this command: a token is
//!                                                        never made by itself, not on first run either
//!          {"op":"end_windows","ids":[..]?}              end these Allow windows, or all
//!          {"op":"agents"}                               list paired devices and tokens
//!          {"op":"remove_device","id":..}                forget exactly this device and block its
//!                                                        identity. Removes no token (see edit_pairings)
//!          {"op":"allow_device","id":..}                 let a blocked identity pair again
//!          {"op":"remove_token","id":..}                 delete exactly this token
//!          {"op":"revoke_all"}                           every device, every token, every block
//!          {"op":"rename_device","id":..,"name":..} | {"op":"rename_token","id":..,"name":..}
//!            An id that names nothing changes nothing; the list is sent again.
//!   stdout {"ev":"status","state":"locked"|"unlocked"|"connecting"|"listening"|"offline","detail":..}
//!            locked/unlocked: the vault. connecting/listening: the relay, which does not change
//!            the vault state. offline: fatal, the process exits. `detail` is one of a fixed set
//!            of texts written here, never an error message from a tool or a library.
//!          {"ev":"token","token":..}                      reusable PSK, once, when minted
//!          {"ev":"windows","items":[{"id","kind","title","sub","secs","total"}]}   open Allow windows (#5)
//!          {"ev":"agents","paired":[{"id","name","paired","seen"}],"tokens":[{"id","name","created"}],
//!           "denied":[{"id","name","at"}],"problem":code?}
//!            denied: removed devices that are blocked. problem: a file could not be read, so
//!            the lists may be incomplete. Which device used which token is not known, and not sent.
//!          {"ev":"device_removed","id":..,"blocked":true,"tokens_left":N?,"same_name_tokens":[id..]?,
//!           "unblocked":id?}
//!            After remove_device. tokens_left: tokens that still exist; any device that holds
//!            one can pair as a new device. same_name_tokens: a hint only (tokens named like the
//!            device), for the panel to offer; nothing is deleted on it. unblocked: the oldest
//!            block, dropped because the list was full.
//!          {"ev":"keys","count":N,"problem":code?}        SSH keys loaded, or why none could be
//!          {"ev":"sync","ok":bool,"reason":code?}         vault sync result; codes: offline, login,
//!                                                         timeout, failed (the panel words them)
//!   stdin  {"op":"refresh"}                               sync now and reload the SSH keys
//!          {"op":"config","offline_ok":bool}              false: while the last sync failed,
//!                                                         refuse SSH and secrets ("offline")
//!          {"ev":"syncing"}                               a sync started (Retry, or the
//!                                                         automatic retry while offline)
//!          {"ev":"request","id":N,"name":..,"domain":..,"username":..,"device":..,"kind":..,"has_totp":..}
//!          {"ev":"ssh_request","id":N,...}                see ssh_agent::ask_json
//!          {"ev":"resolved","id":N,"outcome":"approved"|"denied"|"auto"|"expired"|"not_found"|"locked"|"cancelled"|"offline",
//!           "about":{"kind","title","sub"}?,"detail":code?}   about: for requests that never
//!           showed a card (auto, locked, no match), so the history can name them. Never a
//!           secret. detail: why nothing was found, as a code. expired also means: the Allow
//!           window that covered the request was ended or ran out before it was answered.
//!          {"ev":"notice","code":..}                      something the user should know; the
//!                                                         panel words each code
//! Diagnostics go to stderr (the log file) as fixed codes and counts. What a tool printed, what
//! a parser or a library said, and what a device sent are not logged and not sent to the panel.
//! Vault secrets never go to stdout. The vault session never goes into any child's argv or env.

mod bw;
mod denied;
mod ssh_agent;
#[allow(dead_code)] // copied from upstream; not every helper is used here
mod storage;

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use ap_client::{
    ConnectionStore, CredentialData, CredentialQuery, CredentialRequestReply, DefaultProxyClient,
    FingerprintVerificationReply, IdentityFingerprint, ProxyClient, PskStore, UserClient,
    UserClientNotification, UserClientRequest,
};
use ap_proxy_client::IncomingMessage;
use ap_proxy_protocol::IdentityKeyPair;
use secrecy::SecretString;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

use bw::Bw;
use denied::Denied;
use storage::{ConnectionSummary, FileConnectionCache, FileIdentityStorage, FilePskStore};

const PROXY_URL: &str = "wss://ap.lesspassword.dev";
/// How long a request may wait for a decision. The UI shows the same value from each event.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(110);
/// Retrying the sync while the vault server can't be reached: first wait, and the most.
const SYNC_RETRY_FIRST: Duration = Duration::from_secs(30);
const SYNC_RETRY_MAX: Duration = Duration::from_secs(300);
/// Requests a single device may have waiting at once (#14).
const MAX_PENDING_PER_DEVICE: usize = 3;
/// The longest query a device may send. It becomes an argument of `bw` and a line in the history.
const MAX_QUERY_BYTES: usize = 256;
/// How much of a query the history shows.
const MAX_QUERY_SHOWN: usize = 80;
/// The largest relay message handed to the Agent Access client. A handshake or an encrypted
/// request is a few kilobytes.
const MAX_RELAY_PAYLOAD: usize = 64 * 1024;
/// Pairing tokens that may exist at once; minting stops there.
const MAX_TOKENS: usize = 32;
/// Paired devices the connection file may hold; new ones are refused there. A handshake is
/// stored before the device has proved anything (see `edit_pairings`), so this is what keeps
/// the file from growing without end.
const MAX_DEVICES: usize = 64;

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Cmd {
    Unlock { session: bw::Secret },
    Decide { id: u64, decision: String, minutes: Option<u32>, mobile: Option<String> },
    Lock,
    /// Mint a new reusable pairing token and show it once (#27). Needs the relay. An optional
    /// name labels the device that pairs with it (round-3 #21).
    NewToken { name: Option<String> },
    /// End these Allow windows, or every one (#5).
    EndWindows { ids: Option<Vec<String>> },
    /// List paired devices and pairing tokens (#3 on GitHub).
    Agents,
    /// Forget exactly this paired device and block its identity. No token is removed with
    /// it. Restarts the relay client (#3).
    RemoveDevice { id: String },
    /// Let a blocked identity pair again.
    AllowDevice { id: String },
    /// Delete exactly this token.
    RemoveToken { id: String },
    /// Forget every paired device, token and block (#3).
    RevokeAll,
    /// Settings the core enforces. `offline_ok` false: refuse while working from a stale copy.
    Config { offline_ok: bool },
    /// Sync the vault and reload the SSH keys (the panel's Retry).
    Refresh,
    /// Rename exactly this device, or exactly this token. Empty means unnamed.
    RenameDevice { id: String, name: String },
    RenameToken { id: String, name: String },
}

impl Cmd {
    /// Commands that edit the pairing files, which needs a fresh relay client (#3).
    fn edits_pairings(&self) -> bool {
        matches!(self, Cmd::RemoveDevice { .. } | Cmd::AllowDevice { .. } | Cmd::RemoveToken { .. } | Cmd::RevokeAll
            | Cmd::RenameDevice { .. } | Cmd::RenameToken { .. })
    }
}

/// Characters that can hide or reorder what the panel shows: controls, and the invisible
/// formatting and direction marks.
fn hidden(c: char) -> bool {
    c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
}

/// Text from a device or a file, for showing: nothing hidden, at most `max` characters.
fn clean_text(s: &str, max: usize) -> String {
    s.chars().filter(|c| !hidden(*c)).take(max).collect()
}

/// A name from the user or a file: trimmed, nothing hidden, at most 40 characters; empty
/// means none.
fn clean_name(n: &str) -> Option<String> {
    let n = clean_text(n.trim(), 40);
    (!n.is_empty()).then_some(n)
}

/// Seconds since 1970.
fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// A credential window, as (device, item id): keyed on the item, not the query (#22).
type WindowKey = (IdentityFingerprint, String);

/// An Allow window that was asked for with an approval. It is opened only once the secret
/// has gone out, so an approval that released nothing leaves no window.
struct Window {
    key: WindowKey,
    /// Counted from the approval, not from when the secret was read.
    until: Instant,
    secs: u64,
    name: String,
}

/// Why a secret may go out.
enum Grant {
    /// The user approved this request.
    User { window: Option<Window> },
    /// An open Allow window covered it. It must still be open when the secret goes out, not
    /// only when the request was looked up.
    Window(WindowKey),
}

/// A credential request waiting for the user. Nothing secret is kept (#1): the lookup
/// kept only metadata, and the password is read again after approval.
struct Pending {
    identity: IdentityFingerprint,
    item_id: String,
    reply: oneshot::Sender<CredentialRequestReply>,
    deadline: Instant,
}

/// Item metadata shown before approval. No secrets.
#[derive(Clone)]
struct ItemInfo {
    id: String,
    name: String,
    username: Option<String>,
    uri: Option<String>,
    domain: Option<String>,
    has_totp: bool,
}

fn emit(v: Value) {
    println!("{v}");
}

/// A line for the log file (aac-core's stderr). Never shown in the panel as is.
fn log(level: &str, msg: impl Into<String>) {
    eprintln!("nodwarden {level}: {}", msg.into());
}

/// Tells the panel something happened; it shows its own wording for `code`.
fn notice(code: &str) {
    emit(json!({"ev":"notice","code":code}));
}

fn deny_reply() -> CredentialRequestReply {
    CredentialRequestReply { approved: false, credential: None, credential_id: None }
}

#[derive(Deserialize)]
struct BwUri {
    uri: Option<String>,
}
#[derive(Deserialize)]
struct BwLogin {
    username: Option<String>,
    password: Option<bw::Secret>,
    totp: Option<bw::Secret>,
    #[serde(default)]
    uris: Vec<BwUri>,
}
#[derive(Deserialize)]
struct BwItem {
    id: String,
    name: String,
    login: Option<BwLogin>,
}

enum Lookup {
    Found(ItemInfo),
    /// Why, as a fixed code. `bw`'s own message is not kept: it can quote the query.
    NotFound(&'static str),
    Locked,
}

/// Reads an item's metadata. `bw` prints the whole item, so the password does pass through
/// this process: it is parsed into a Zeroizing field and dropped here, with the wiped output.
async fn bw_lookup(bw: &Bw, session: &SecretString, search: &str) -> Lookup {
    let out = match bw.run(Some(session), &["get", "item", "--", search]).await {
        Ok(o) => o,
        Err(e) => return Lookup::NotFound(e.code()),
    };
    if !out.ok {
        return match out.lookup_reason() {
            "locked" => Lookup::Locked,
            why => Lookup::NotFound(why),
        };
    }
    let Ok(item) = serde_json::from_slice::<BwItem>(&out.stdout) else {
        return Lookup::NotFound("unreadable");
    };
    let Some(login) = item.login else {
        return Lookup::NotFound("not_login");
    };
    let uri = login.uris.into_iter().find_map(|u| u.uri);
    Lookup::Found(ItemInfo {
        domain: uri.as_deref().and_then(host_of),
        id: item.id,
        name: item.name,
        username: login.username,
        uri,
        has_totp: login.totp.is_some(),
    })
}

/// Reads the secret of one item by id, after approval. TOTP is sent as a current code (#17).
async fn bw_secret(bw: &Bw, session: &SecretString, info: &ItemInfo) -> Option<CredentialData> {
    let out = bw.run(Some(session), &["get", "item", "--", &info.id]).await.ok()?;
    if !out.ok {
        return None;
    }
    let item: BwItem = serde_json::from_slice(&out.stdout).ok()?;
    let login = item.login?;
    let totp = if info.has_totp {
        let t = bw.run(Some(session), &["get", "totp", "--", &info.id]).await.ok()?;
        let code = String::from_utf8_lossy(&t.stdout).trim().to_string();
        (t.ok && code.chars().all(|c| c.is_ascii_digit()) && !code.is_empty()).then_some(code)
    } else {
        None
    };
    Some(CredentialData {
        username: login.username,
        password: login.password.map(|p| p.0),
        totp,
        uri: info.uri.clone(),
        notes: None,
        credential_id: Some(info.id.clone()),
        domain: info.domain.clone(),
    })
}

/// Host part of a URI; userinfo is only stripped before the first `/` (#30).
fn host_of(uri: &str) -> Option<String> {
    let rest = uri.split_once("://").map_or(uri, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next()?;
    let hostport = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = match hostport.strip_prefix('[') {
        // IPv6 literal: the colons inside the brackets are not the port separator.
        Some(v6) => v6.split(']').next()?,
        None => hostport.split(':').next()?,
    };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

fn device_label(conns: &[ConnectionSummary], id: &IdentityFingerprint) -> String {
    conns.iter().find(|c| &c.fingerprint == id).and_then(|c| c.name.as_deref().and_then(clean_name))
        .unwrap_or_else(|| short_id(id))
}

fn short_id(id: &IdentityFingerprint) -> String {
    hex::encode(id.0).chars().take(12).collect()
}

/// A secret request, for the history: item (or what was asked for), username, device.
fn secret_about(title: &str, username: Option<&str>, device: &str) -> Value {
    let sub = username.map_or_else(|| format!("→ {device}"), |u| format!("{u} · → {device}"));
    json!({"kind": "secret", "title": title, "sub": sub})
}

/// Where the pairing state is kept. The first two are Agent Access's own files, shared with
/// the `aac` binary; the third is NodWarden's.
struct PairingFiles {
    /// Paired devices: `~/.access-protocol/connection_cache_user_client.json`.
    devices: PathBuf,
    /// Pairing tokens: `~/.access-protocol/psk_store_user_client.json`.
    tokens: PathBuf,
    /// Removed devices that may not come back: `~/.nodwarden/denied-peers.json`.
    denied: PathBuf,
}

impl PairingFiles {
    fn in_home() -> Option<Self> {
        let home = dirs::home_dir()?;
        Some(Self {
            devices: home.join(".access-protocol/connection_cache_user_client.json"),
            tokens: home.join(".access-protocol/psk_store_user_client.json"),
            denied: home.join(".nodwarden/denied-peers.json"),
        })
    }

    fn open_devices(&self) -> Result<FileConnectionCache, &'static str> {
        FileConnectionCache::load_or_create_at(self.devices.clone()).map_err(|_| "pairing_files")
    }

    fn open_tokens(&self) -> Result<FilePskStore, &'static str> {
        FilePskStore::load_or_create_at(self.tokens.clone()).map_err(|_| "pairing_files")
    }
}

async fn load_keys_logged(bw: &Bw, session: &SecretString) -> Result<Vec<ssh_agent::Key>, &'static str> {
    match ssh_agent::load_keys(bw, session).await {
        Ok(k) => {
            log("info", format!("ssh agent: {} keys", k.len()));
            Ok(k)
        }
        Err((code, why)) => {
            log("info", format!("ssh agent: keys not loaded ({code}, {why})"));
            Err(code)
        }
    }
}

/// Syncs the vault, then reads the SSH keys again: from the new data, or from the copy on this
/// Mac when the server can't be reached. Both results go to the panel (#30).
async fn sync_and_reload(bw: &Bw, session: &SecretString, epoch: u64, tx: &mpsc::Sender<Done>) {
    let sync = match tokio::time::timeout(Duration::from_secs(10), bw.run(Some(session), &["sync"])).await {
        Ok(Ok(o)) if o.ok => None,
        Ok(Ok(o)) => Some(o.reason()),
        Ok(Err(e)) if e != bw::Failure::Timeout => Some("failed"),
        _ => Some("timeout"),
    };
    if let Some(r) = sync {
        log("info", format!("bw sync failed ({r}); using the copy on this Mac"));
    }
    let keys = load_keys_logged(bw, session).await;
    let _ = tx.send(Done::Synced { epoch, sync, keys }).await;
}

/// A credential window's id, stable while it is open.
fn approval_id(k: &(IdentityFingerprint, String)) -> String {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    k.hash(&mut h);
    format!("c{:016x}", h.finish())
}

/// Paired devices, pairing tokens and blocked devices, as stored on disk. Never the PSK
/// itself. Which device used which token is not sent: nothing here knows it (`edit_pairings`).
async fn emit_agents(files: &PairingFiles) {
    let mut problem = None;
    let paired: Vec<Value> = match files.open_devices() {
        Ok(c) => c.summaries().iter().map(|c| json!({
            "id": hex::encode(c.fingerprint.0), "name": c.name.as_deref().and_then(clean_name),
            "paired": c.cached_at, "seen": c.last_connected_at,
        })).collect(),
        Err(code) => {
            problem = Some(code);
            Vec::new()
        }
    };
    let tokens: Vec<Value> = match files.open_tokens() {
        Ok(p) => PskStore::list(&p).await.iter().map(|p| json!({
            "id": clean_text(&p.psk_id, 64), "name": p.name.as_deref().and_then(clean_name), "created": p.created_at,
        })).collect(),
        Err(code) => {
            problem = Some(code);
            Vec::new()
        }
    };
    let denied: Vec<Value> = match Denied::load(&files.denied) {
        Ok(d) => d.entries().iter().map(|e| json!({
            "id": e.id, "name": e.name.as_deref().and_then(clean_name), "at": e.at,
        })).collect(),
        Err(code) => {
            problem = Some(code);
            Vec::new()
        }
    };
    emit(json!({"ev":"agents","paired":paired,"tokens":tokens,"denied":denied,"problem":problem}));
}

/// What removing a device did and did not do, for the panel. `tokens`: the tokens that
/// still exist, None when their file could not be read. `same_name_tokens` is a hint the
/// panel may offer ("also delete the token called X?"); nothing is deleted on it.
fn removal_event(id: &str, name: Option<&str>, tokens: Option<&[ap_client::PskEntry]>, dropped: Option<denied::Entry>) -> Value {
    let same_name = tokens.map(|ts| {
        ts.iter()
            .filter(|t| name.is_some() && t.name.as_deref().and_then(clean_name).as_deref() == name)
            .map(|t| clean_text(&t.psk_id, 64))
            .collect::<Vec<_>>()
    });
    json!({
        "ev": "device_removed", "id": id, "blocked": true,
        "tokens_left": tokens.map(<[ap_client::PskEntry]>::len),
        "same_name_tokens": same_name,
        "unblocked": dropped.map(|d| d.id),
    })
}

/// A command named a device or a token that does not exist. Nothing is changed for it.
const UNKNOWN_ID: &str = "unknown_id";

/// Carries out one pairing command on the files. With `apply` false it only checks that
/// the command names something that exists, and writes nothing. Apply only while no relay
/// client is alive: it keeps its own copy of the files and would write it back (#3).
/// Ok: an event for the panel, if the command has one. Err: a fixed code, and for
/// `UNKNOWN_ID` nothing was changed.
///
/// Every command touches exactly what it names. In particular, removing a device removes
/// no token, although a device that still holds a reusable token can pair again. The reason
/// is what the pinned Agent Access client (v0.11.0) can tell us about which token a device
/// used, which is nothing that would hold up:
/// - No callback carries a token id together with a device. `HandshakeFingerprint` and
///   `SessionRefreshed` carry the device only; the audit event `ConnectionEstablished` and
///   `ConnectionStore::save` carry the device and the token's *name*, which is free text
///   that several tokens can share and that either side can be renamed away from.
/// - The handshake is two messages (NNpsk2), and the client stores the device as soon as it
///   has sent the second. At that point the device has not shown that it holds the token's
///   key; that only follows from its first request decrypting. So "stored" is not "proved",
///   and a `handshake-init` seen on the relay (what an earlier version recorded) is less
///   still: anyone who has seen a token's id can send one.
///
/// A guess would delete a token that other devices pair with, or miss the one that
/// matters, without saying so. Instead: the device is forgotten and its identity blocked
/// (`denied`), the panel is told which tokens are left, and the owner deletes a token by
/// its id or revokes everything. Both of those are exact.
async fn edit_pairings(files: &PairingFiles, cmd: &Cmd, apply: bool) -> Result<Option<Value>, &'static str> {
    const FILES: &str = "pairing_files";
    match cmd {
        Cmd::RevokeAll => {
            if !apply {
                return Ok(None);
            }
            // Works whatever state the files are in: all three are replaced, none is read.
            // Tokens first, so nothing can pair while the rest is cleared. With no token
            // left nothing can pair at all, so the blocks have nothing left to stop.
            let tokens = FilePskStore::reset_at(files.tokens.clone()).is_ok();
            let devices = FileConnectionCache::reset_at(files.devices.clone()).is_ok();
            let blocks = tokens && devices && Denied::default().save(&files.denied).is_ok();
            files.tighten();
            if tokens && devices && blocks { Ok(None) } else { Err(FILES) }
        }
        Cmd::RemoveToken { id } => {
            let mut tokens = files.open_tokens()?;
            if !tokens.has(id) {
                return Err(UNKNOWN_ID);
            }
            if apply {
                tokens.remove(id).await.map_err(|_| FILES)?;
            }
            Ok(None)
        }
        Cmd::RenameToken { id, name } => {
            let mut tokens = files.open_tokens()?;
            if !tokens.has(id) {
                return Err(UNKNOWN_ID);
            }
            if apply {
                tokens.rename(id, clean_name(name)).map_err(|_| FILES)?;
            }
            Ok(None)
        }
        Cmd::RenameDevice { id, name } => {
            let device = denied::parse_fingerprint(id).ok_or(UNKNOWN_ID)?;
            let mut devices = files.open_devices()?;
            if !devices.contains(&device) {
                return Err(UNKNOWN_ID);
            }
            if apply {
                devices.rename(&device, clean_name(name)).map_err(|_| FILES)?;
            }
            Ok(None)
        }
        Cmd::AllowDevice { id } => {
            let mut blocks = Denied::load(&files.denied)?;
            if !blocks.contains(id) {
                return Err(UNKNOWN_ID);
            }
            if apply {
                blocks.remove(id);
                blocks.save(&files.denied)?;
            }
            Ok(None)
        }
        Cmd::RemoveDevice { id } => {
            let device = denied::parse_fingerprint(id).ok_or(UNKNOWN_ID)?;
            let mut devices = files.open_devices()?;
            let Some(stored) = devices.summaries().into_iter().find(|c| c.fingerprint == device) else {
                return Err(UNKNOWN_ID);
            };
            let mut blocks = Denied::load(&files.denied)?;
            if blocks.entries().len() >= denied::MAX_DENIED && !blocks.contains(id) {
                return Err("blocked_limit");
            }
            if !apply {
                return Ok(None);
            }
            // Block first. If the next write fails, the device is refused all the same, and
            // the next relay client takes it out of the file (`load_pairings`).
            let name = stored.name.as_deref().and_then(clean_name);
            let dropped = blocks.add(id, name.clone(), unix_now());
            blocks.save(&files.denied)?;
            devices.remove(&device).map_err(|_| FILES)?;
            files.tighten();
            // Only to tell the panel what is left. A token file that can't be read does not
            // stop a device from being removed.
            let tokens = match files.open_tokens() {
                Ok(t) => Some(PskStore::list(&t).await),
                Err(_) => None,
            };
            Ok(Some(removal_event(id, name.as_deref(), tokens.as_deref(), dropped)))
        }
        _ => Ok(None),
    }
}

/// What one relay client lets through. Built from the files when the client connects; a
/// pairing command replaces the client and with it the gate.
struct Gate {
    /// Removed devices. Nothing they send reaches the Agent Access client, nothing is sent
    /// to them, and the connection file does not take them.
    denied: HashSet<IdentityFingerprint>,
    /// The ids of the tokens that exist. One more when a token is minted.
    tokens: std::sync::Mutex<HashSet<String>>,
    /// When a refusal was last logged (seconds since 1970), so a peer can't fill the log.
    logged: AtomicU64,
}

impl Gate {
    fn new(denied: HashSet<IdentityFingerprint>, tokens: HashSet<String>) -> Self {
        Self { denied, tokens: std::sync::Mutex::new(tokens), logged: AtomicU64::new(0) }
    }

    fn knows_token(&self, id: &str) -> bool {
        self.tokens.lock().is_ok_and(|t| t.contains(id))
    }

    fn token_count(&self) -> usize {
        self.tokens.lock().map_or(usize::MAX, |t| t.len())
    }

    /// A token was minted: handshakes that name it are let through from now on.
    fn learn_token(&self, id: String) {
        if let Ok(mut t) = self.tokens.lock() {
            t.insert(id);
        }
    }

    /// Notes a refusal: one log line a minute at most, and only the code. A full device
    /// list is also told to the panel, since pairing stops working until one is removed.
    fn refused(&self, code: &'static str) {
        let (now, last) = (unix_now(), self.logged.load(Ordering::Relaxed));
        if now.saturating_sub(last) >= 60 && self.logged.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
            log("info", format!("relay: refused ({code})"));
            if code == "device_limit" {
                notice(code);
            }
        }
    }
}

/// The two fields of a relay message that decide whether it is let through.
#[derive(Deserialize)]
struct Peek {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    psk_id: Option<String>,
}

/// Whether one relay message may reach the Agent Access client. Err: why not, as a code.
///
/// - Nothing from a removed device.
/// - Nothing oversized, and nothing that is not a protocol message.
/// - A handshake only when it names a token that exists. The Agent Access client by
///   itself is more generous for a device it already has in its file: a handshake that
///   names no token, or one it does not know, is answered without any key. NodWarden
///   pairs with tokens only, so those never get that far.
fn admit(gate: &Gate, source: &IdentityFingerprint, payload: &[u8]) -> Result<(), &'static str> {
    if gate.denied.contains(source) {
        return Err("denied_peer");
    }
    if payload.len() > MAX_RELAY_PAYLOAD {
        return Err("oversize");
    }
    // A JSON object and nothing else: an array can also be read as a message, and then this
    // check and the client would not agree on which element is the token.
    if payload.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err("malformed");
    }
    // A key given twice is an error here, so there is one `type` and one `psk_id` to go by.
    let Ok(peek) = serde_json::from_slice::<Peek>(payload) else {
        return Err("malformed");
    };
    if peek.kind == "handshake-init" && !peek.psk_id.as_deref().is_some_and(|id| gate.knows_token(id)) {
        return Err("handshake_refused");
    }
    Ok(())
}

/// Whether the connection file may take a device: a removed one never, a new one only
/// while there is room.
fn may_store(denied: bool, known: bool, stored: usize) -> Result<(), &'static str> {
    if denied {
        Err("denied_peer")
    } else if !known && stored >= MAX_DEVICES {
        Err("device_limit")
    } else {
        Ok(())
    }
}

/// The connection file as the Agent Access client gets it: behind the gate. A second check
/// after `admit`, at the point where a device would become a paired one.
struct GuardedConnections {
    inner: FileConnectionCache,
    gate: Arc<Gate>,
}

#[async_trait::async_trait]
impl ConnectionStore for GuardedConnections {
    async fn get(&self, fingerprint: &IdentityFingerprint) -> Option<ap_client::ConnectionInfo> {
        if self.gate.denied.contains(fingerprint) {
            return None;
        }
        self.inner.get(fingerprint).await
    }
    async fn save(&mut self, mut connection: ap_client::ConnectionInfo) -> Result<(), ap_client::ClientError> {
        let (denied, known) = (self.gate.denied.contains(&connection.fingerprint), self.inner.contains(&connection.fingerprint));
        if let Err(code) = may_store(denied, known, self.inner.count()) {
            self.gate.refused(code);
            return Err(ap_client::ClientError::ConnectionCache(code.into()));
        }
        // The name is the token's, which can come from a file another program wrote.
        connection.name = connection.name.as_deref().and_then(clean_name);
        self.inner.save(connection).await
    }
    async fn update(&mut self, update: ap_client::ConnectionUpdate) -> Result<(), ap_client::ClientError> {
        self.inner.update(update).await
    }
    async fn list(&self) -> Vec<ap_client::ConnectionInfo> {
        self.inner.list().await
    }
}

/// The relay transport, with a switch to retire it. A retired one never connects again, so a
/// replaced client can't come back with the pairings it had in memory, and dropping it closes
/// the websocket instead of leaving it to time out (#3). It also sends nothing any more: a
/// reply the replaced client was still working on stays here.
struct Relay {
    inner: DefaultProxyClient,
    retired: Arc<storage::ClientWrites>,
    gate: Arc<Gate>,
}

#[async_trait::async_trait]
impl ProxyClient for Relay {
    async fn connect(&mut self, id: IdentityKeyPair) -> Result<mpsc::UnboundedReceiver<IncomingMessage>, ap_client::ClientError> {
        if !self.retired.active() {
            return Err(ap_client::ClientError::ConnectionFailed("relay client replaced".into()));
        }
        // Messages the gate lets through are passed on unchanged; the others stop here.
        let mut from_relay = self.inner.connect(id).await?;
        let (tx, rx) = mpsc::unbounded_channel();
        let gate = self.gate.clone();
        tokio::spawn(async move {
            while let Some(m) = from_relay.recv().await {
                if let IncomingMessage::Send { source, payload, .. } = &m
                    && let Err(code) = admit(&gate, source, payload)
                {
                    gate.refused(code);
                    continue;
                }
                if tx.send(m).is_err() {
                    break;
                }
            }
        });
        Ok(rx)
    }
    async fn request_rendezvous(&self) -> Result<(), ap_client::ClientError> {
        self.inner.request_rendezvous().await
    }
    async fn request_identity(&self, code: ap_client::RendezvousCode) -> Result<(), ap_client::ClientError> {
        self.inner.request_identity(code).await
    }
    async fn send_to(&self, to: IdentityFingerprint, data: Vec<u8>) -> Result<(), ap_client::ClientError> {
        if !self.retired.active() || self.gate.denied.contains(&to) {
            return Err(ap_client::ClientError::ConnectionFailed("relay client replaced".into()));
        }
        self.inner.send_to(to, data).await
    }
    async fn disconnect(&mut self) -> Result<(), ap_client::ClientError> {
        self.inner.disconnect().await
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        let mut c = std::mem::replace(&mut self.inner, DefaultProxyClient::from_url(String::new()));
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let _ = c.disconnect().await;
            });
        }
    }
}

/// Makes the identity key, the other pairing files and their directory private (#26: upstream
/// writes them 0644). Only files: 0600 on a directory would make it unusable.
fn tighten_perms(dir: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            if e.file_type().is_ok_and(|t| t.is_file()) {
                let _ = std::fs::set_permissions(e.path(), std::fs::Permissions::from_mode(0o600));
            }
        }
    }
}

impl PairingFiles {
    /// Makes the Agent Access directory and the files in it private (`tighten_perms`).
    fn tighten(&self) {
        if let Some(dir) = self.devices.parent() {
            tighten_perms(dir);
        }
    }
}

#[tokio::main]
async fn main() {
    // `aac-core --tools`: the trusted paths of node, bw and bwbio, for the app (#23).
    if std::env::args().any(|a| a == "--tools") {
        println!("{}", bw::tools_report());
        return;
    }
    // Whatever this process and `bw` create (pairing files, the agent socket) is private from
    // the moment it exists, not only after a chmod.
    unsafe { libc::umask(0o077) };

    // Off unless RUST_LOG asks for it. The Agent Access crates put what a peer sent (a token
    // id, a parser's complaint about its message) into their warnings, and those would land
    // in the log file. Setting RUST_LOG turns that on, for debugging on one's own machine.
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("off")),
        )
        .with_writer(std::io::stderr)
        .init();

    if let Err(code) = run().await {
        // A fixed text for the panel; which tool and why is in `aac-core --tools`.
        let detail = match code {
            "tools" => "node or the Bitwarden CLI can't be used",
            _ => "can't find the home directory",
        };
        log("error", format!("stopped ({code})"));
        emit(json!({"ev":"status","state":"offline","detail":detail,"code":code}));
        std::process::exit(1);
    }
}

/// Results of work that runs off the main loop (#13). `epoch` is `Core::epoch` when the work started.
enum Done {
    /// `keys`: the SSH keys, or a reason code when none could be read.
    Unlocked { epoch: u64, session: SecretString, keys: Result<Vec<ssh_agent::Key>, &'static str> },
    /// A notice code.
    UnlockFailed(&'static str),
    /// A vault sync finished (`sync`: None, or a reason code) and the keys were read again (#12).
    Synced { epoch: u64, sync: Option<&'static str>, keys: Result<Vec<ssh_agent::Key>, &'static str> },
    /// `relay_epoch`: `Core::relay_epoch` when the work started (see there).
    Looked { epoch: u64, relay_epoch: u64, id: u64, identity: IdentityFingerprint, query_key: String, kind: &'static str,
             reply: oneshot::Sender<CredentialRequestReply>, result: Lookup },
    Released { epoch: u64, relay_epoch: u64, id: u64, reply: oneshot::Sender<CredentialRequestReply>,
               cred: Option<CredentialData>, grant: Grant, domain: Option<String>, about: Value },
}

struct Core {
    bw: Bw,
    session: Option<SecretString>,
    /// Counts locks. An unlock or a release that was started before a lock carries the old
    /// value and is thrown away when it finishes, so a lock always wins over work in flight.
    epoch: u64,
    /// Counts replacements of the relay client (a device or token was removed or renamed).
    /// A lookup or a release that was started before one carries the old value and is
    /// dropped when it finishes: its answer belongs to a client that is gone, and the
    /// device it is for may be the one that was just removed.
    relay_epoch: u64,
    pending: HashMap<u64, (Pending, ItemInfo)>,
    /// Lookups still running, per device. Counted with `pending` against
    /// MAX_PENDING_PER_DEVICE, or a burst would get past the limit before anything is waiting.
    looking: HashMap<IdentityFingerprint, usize>,
    /// (device, item id) -> (allowed until, window length in seconds, item name). Keyed on the
    /// item, not the query (#22).
    approvals: HashMap<WindowKey, (Instant, u64, String)>,
    ssh_state: ssh_agent::Shared,
    ssh_pending: HashMap<u64, (ssh_agent::SignAsk, Instant)>,
    done_tx: mpsc::Sender<Done>,
    /// Asks the locker task for one more `bw lock`.
    locker: mpsc::Sender<()>,
    next_id: u64,
    files: Arc<PairingFiles>,
    /// Names of the paired devices. No key material is kept for this.
    labels: Option<Vec<ConnectionSummary>>,
    labels_mtime: Option<std::time::SystemTime>,
    /// A credential window expired on the tick; report the list again (#5).
    windows_dirty: bool,
    /// While the vault server can't be reached: when to try the sync again, and the wait
    /// after that try. None when the last sync worked, or while locked.
    retry_sync: Option<(Instant, Duration)>,
    /// A sync is running; never start a second.
    syncing: bool,
    /// The last sync failed, so the keys and items come from the copy on this Mac.
    stale: bool,
    /// Setting: work from that copy. When false, requests are refused while `stale`.
    offline_ok: bool,
}


/// Runs `bw lock` one at a time. A request that arrives while one is running is kept, so a
/// lock always runs after the last request for one; a burst (sleep and screen lock arrive
/// together) collapses into at most two runs.
fn spawn_locker(bw: Bw) -> mpsc::Sender<()> {
    let (tx, mut rx) = mpsc::channel::<()>(1);
    tokio::spawn(async move {
        while rx.recv().await.is_some() {
            if !bw.lock().await {
                log("error", "bw lock failed: a copied vault session may still work");
                notice("lock_failed");
            }
        }
    });
    tx
}

impl Core {
    fn new(bw: Bw, done_tx: mpsc::Sender<Done>, locker: mpsc::Sender<()>, files: Arc<PairingFiles>) -> Self {
        Self {
            bw,
            session: None,
            epoch: 0,
            relay_epoch: 0,
            pending: HashMap::new(),
            looking: HashMap::new(),
            approvals: HashMap::new(),
            ssh_state: Default::default(),
            ssh_pending: HashMap::new(),
            done_tx,
            locker,
            files,
            labels: None,
            labels_mtime: None,
            windows_dirty: false,
            retry_sync: None,
            syncing: false,
            stale: false,
            offline_ok: true,
            // Base request ids on the clock so ids from a restarted core never collide (#30).
            next_id: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(1, |d| d.as_millis() as u64 * 1000),
        }
    }

    fn new_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    /// The one way to lock (#6): forget the session, keys and approvals, deny everything waiting,
    /// and lock bw so a session copied earlier stops working.
    async fn lock_all(&mut self, why: Option<&str>) {
        self.epoch += 1;
        self.session = None;
        self.retry_sync = None;
        self.syncing = false;
        self.stale = false;
        self.approvals.clear();
        self.ssh_state.lock().await.clear();
        for (id, (p, _)) in self.pending.drain() {
            let _ = p.reply.send(deny_reply());
            emit(json!({"ev":"resolved","id":id,"outcome":"denied"}));
        }
        for (id, (ask, _)) in self.ssh_pending.drain() {
            let _ = ask.reply.send(false);
            emit(json!({"ev":"resolved","id":id,"outcome":"denied"}));
        }
        let _ = self.locker.try_send(());
        emit(json!({"ev":"windows","items":[]}));
        emit(json!({"ev":"status","state":"locked"}));
        if let Some(code) = why {
            notice(code);
        }
    }

    /// Labels for paired devices, read once and reread only when the file changes (#13).
    async fn device_labels(&mut self) -> &[ConnectionSummary] {
        let mtime = std::fs::metadata(&self.files.devices).ok().and_then(|m| m.modified().ok());
        if mtime != self.labels_mtime || self.labels.is_none() {
            self.labels = self.files.open_devices().ok().map(|c| c.summaries());
            self.labels_mtime = mtime;
        }
        self.labels.as_deref().unwrap_or(&[])
    }

    /// Tells the UI which Allow windows are open (#5). Credential windows are per item.
    async fn report_windows(&mut self) {
        let now = Instant::now();
        let labels = self.device_labels().await.to_vec();
        let mut items: Vec<Value> = self
            .approvals
            .iter()
            .filter(|(_, (t, _, _))| *t > now)
            .map(|(k, (t, total, name))| json!({
                "id": approval_id(k), "kind": "secret", "title": name,
                "sub": format!("secret · {}", device_label(&labels, &k.0)),
                "secs": t.saturating_duration_since(now).as_secs(), "total": total,
            }))
            .collect();
        items.extend(self.ssh_state.lock().await.windows());
        emit(json!({"ev":"windows","items":items}));
    }

    /// Denies credential requests still waiting, and ends credential windows: they belong to
    /// relay connections that are being replaced (#3). Work already under way for them is
    /// dropped when it finishes (`relay_epoch`).
    fn drop_agent_requests(&mut self) {
        self.relay_epoch += 1;
        self.approvals.clear();
        for (id, (p, _)) in self.pending.drain() {
            let _ = p.reply.send(deny_reply());
            emit(json!({"ev":"resolved","id":id,"outcome":"cancelled"}));
        }
    }

    /// True while anything can expire, so the tick can stop otherwise (#13).
    fn has_deadlines(&self) -> bool {
        !self.approvals.is_empty() || !self.pending.is_empty() || !self.ssh_pending.is_empty()
            || self.retry_sync.is_some()
    }

    /// The setting says not to work from a stale copy, and the copy is stale.
    fn offline_blocked(&self) -> bool {
        self.stale && !self.offline_ok
    }

    /// Syncs the vault and reloads the SSH keys, off the loop. One at a time; nothing while
    /// locked. Keeps the retry wait, so a failure after this backs off further (#30).
    fn start_sync(&mut self) {
        let Some(session) = self.session.clone() else { return };
        if self.syncing {
            return;
        }
        self.syncing = true;
        emit(json!({"ev":"syncing"}));
        let (bw, tx, epoch) = (self.bw.clone(), self.done_tx.clone(), self.epoch);
        tokio::spawn(async move { sync_and_reload(&bw, &session, epoch, &tx).await });
    }

    /// Fetches the secret, off the main loop. Whether it goes out is decided when it is back
    /// (`Done::Released`): a lock, a replaced relay client or an ended window still stop it.
    fn release(&self, id: u64, info: ItemInfo, reply: oneshot::Sender<CredentialRequestReply>, grant: Grant, about: Value) {
        let (bw, session, tx) = (self.bw.clone(), self.session.clone(), self.done_tx.clone());
        let (epoch, relay_epoch) = (self.epoch, self.relay_epoch);
        tokio::spawn(async move {
            let cred = match session {
                Some(s) => bw_secret(&bw, &s, &info).await,
                None => None,
            };
            let _ = tx.send(Done::Released { epoch, relay_epoch, id, reply, cred, grant, domain: info.domain, about }).await;
        });
    }

    /// Whether a credential window is open for this device and item at this moment.
    fn window_open(&self, key: &WindowKey) -> bool {
        self.approvals.get(key).is_some_and(|(until, _, _)| *until > Instant::now())
    }

    async fn on_cmd(&mut self, cmd: Cmd) {
        match cmd {
            Cmd::Unlock { session } => {
                let (bw, tx, epoch) = (self.bw.clone(), self.done_tx.clone(), self.epoch);
                let session = SecretString::from(session.as_str().to_owned());
                tokio::spawn(async move {
                    // One bw call: reading the items also proves the session (a bad one answers
                    // "Vault is locked"). A separate `bw status` cost another second or more.
                    let keys = load_keys_logged(&bw, &session).await;
                    if matches!(keys, Err("locked")) {
                        let _ = tx.send(Done::UnlockFailed("session_rejected")).await;
                        return;
                    }
                    // Unlocked even when the keys can't be read, so credential requests still work;
                    // the panel says why there are no keys. Read from the copy on this Mac first,
                    // so unlock doesn't wait on the network (#12).
                    let _ = tx.send(Done::Unlocked { epoch, session: session.clone(), keys }).await;
                });
            }
            Cmd::Refresh => self.start_sync(),
            Cmd::Config { offline_ok } => self.offline_ok = offline_ok,
            Cmd::Lock => self.lock_all(None).await,
            // Handled in run(): it needs the relay client.
            Cmd::NewToken { .. } => {}
            Cmd::EndWindows { ids } => {
                match &ids {
                    Some(ids) => self.approvals.retain(|k, _| !ids.contains(&approval_id(k))),
                    None => self.approvals.clear(),
                }
                self.ssh_state.lock().await.end_windows(ids.as_deref());
                self.report_windows().await;
            }
            Cmd::Agents => emit_agents(&self.files).await,
            Cmd::Decide { id, decision, minutes, mobile } => {
                let approve = matches!(decision.as_str(), "approve" | "approve_for");
                let window = if decision == "approve_for" {
                    let m = minutes.unwrap_or(10);
                    if !matches!(m, 1..=60 | 1440) { return; }
                    Some(Duration::from_secs(u64::from(m) * 60))
                } else { None };
                if let Some((ask, deadline)) = self.ssh_pending.remove(&id) {
                    if deadline <= Instant::now() || ask.reply.is_closed() || self.session.is_none() {
                        let _ = ask.reply.send(false);
                        emit(json!({"ev":"resolved","id":id,"outcome":"expired"}));
                        return;
                    }
                    let mut about = ssh_agent::about(&ask);
                    about["mobile"] = json!(mobile);
                    // The window is there before the answer, so the agent finds it if it has to
                    // take it back (nothing was signed). An answer that reaches nobody opens none.
                    let key = if approve && window.is_some() { ask.allow_key() } else { None };
                    if let (Some(k), Some(w)) = (&key, window) {
                        ssh_agent::allow_for(&self.ssh_state, k.clone(), Instant::now() + w).await;
                    }
                    let delivered = ask.reply.send(approve).is_ok();
                    if let Some(k) = &key {
                        if !delivered {
                            ssh_agent::end_window(&self.ssh_state, k).await;
                        }
                        self.report_windows().await;
                    }
                    let outcome = if !delivered { "cancelled" } else if approve { "approved" } else { "denied" };
                    emit(json!({"ev":"resolved","id":id,"outcome":outcome,"about":about}));
                    return;
                }
                let Some((p, info)) = self.pending.remove(&id) else { return };
                if p.deadline <= Instant::now() || p.reply.is_closed() {
                    let _ = p.reply.send(deny_reply());
                    emit(json!({"ev":"resolved","id":id,"outcome":"expired"}));
                    return;
                }
                let device = device_label(self.device_labels().await, &p.identity);
                let mut about = secret_about(&info.name, info.username.as_deref(), &device);
                about["mobile"] = json!(mobile);
                if !approve || self.session.is_none() {
                    let _ = p.reply.send(deny_reply());
                    emit(json!({"ev":"resolved","id":id,"outcome":"denied","about":about}));
                    return;
                }
                // Asked for now, opened when the secret has gone out (`Done::Released`).
                let window = window.map(|w| Window {
                    key: (p.identity, p.item_id.clone()),
                    until: Instant::now() + w,
                    secs: w.as_secs(),
                    name: info.name.clone(),
                });
                self.release(id, info, p.reply, Grant::User { window }, about);
            }
            // Handled in run(): they restart the relay client.
            _ => {}
        }
    }

    async fn on_done(&mut self, done: Done) {
        match done {
            Done::Unlocked { epoch, .. } if epoch != self.epoch => {
                // Locked (button, sleep, screen lock) while the unlock was still running.
                log("info", "unlock finished after a lock; ignored");
            }
            Done::Unlocked { session, keys, .. } => {
                let keys = keys.map_err(|c| emit(json!({"ev":"keys","count":0,"problem":c}))).unwrap_or_default();
                if !keys.is_empty() {
                    emit(json!({"ev":"keys","count":keys.len()}));
                }
                self.ssh_state.lock().await.keys = keys;
                self.session = Some(session);
                emit(json!({"ev":"status","state":"unlocked"}));
                self.start_sync();
            }
            Done::Synced { epoch, sync, keys } => {
                if epoch != self.epoch || self.session.is_none() {
                    return;
                }
                self.syncing = false;
                self.stale = sync.is_some();
                // Offline: try again by itself, 30 s doubling to 5 min. A login problem needs
                // you, so no retry for it.
                self.retry_sync = match sync {
                    Some("login") | None => None,
                    Some(_) => {
                        let wait = self.retry_sync.map_or(SYNC_RETRY_FIRST, |(_, w)| (w * 2).min(SYNC_RETRY_MAX));
                        Some((Instant::now() + wait, wait))
                    }
                };
                emit(json!({"ev":"sync","ok":sync.is_none(),"reason":sync}));
                let mut st = self.ssh_state.lock().await;
                match keys {
                    Ok(k) => {
                        emit(json!({"ev":"keys","count":k.len()}));
                        st.keys = k;
                    }
                    // Keep keys already loaded; report only when there are none.
                    Err(c) if st.keys.is_empty() => emit(json!({"ev":"keys","count":0,"problem":c})),
                    Err(_) => {}
                }
            }
            Done::UnlockFailed(code) => {
                if self.session.is_none() {
                    emit(json!({"ev":"status","state":"locked"}));
                    notice(code);
                }
            }
            Done::Looked { epoch, relay_epoch, id, identity, query_key, kind, reply, result } => {
                if let std::collections::hash_map::Entry::Occupied(mut n) = self.looking.entry(identity) {
                    *n.get_mut() -= 1;
                    if *n.get() == 0 {
                        n.remove();
                    }
                }
                // Started before a lock: deny it, and don't let a stale "locked" lock again (#19).
                let device = device_label(self.device_labels().await, &identity);
                let asked = secret_about(&query_key, None, &device);
                if relay_epoch != self.relay_epoch {
                    // Came through a relay client that has been replaced; the device may be
                    // the one that was removed. No card, no window, no answer.
                    let _ = reply.send(deny_reply());
                    emit(json!({"ev":"resolved","id":id,"outcome":"cancelled","query":query_key,"about":asked}));
                    return;
                }
                if epoch != self.epoch {
                    let _ = reply.send(deny_reply());
                    emit(json!({"ev":"resolved","id":id,"outcome":"locked","query":query_key,"about":asked}));
                    return;
                }
                let info = match result {
                    Lookup::Found(i) => i,
                    Lookup::Locked => {
                        let _ = reply.send(deny_reply());
                        emit(json!({"ev":"resolved","id":id,"outcome":"locked","query":query_key,"about":asked}));
                        self.lock_all(Some("bw_locked")).await;
                        return;
                    }
                    Lookup::NotFound(why) => {
                        let _ = reply.send(deny_reply());
                        emit(json!({"ev":"resolved","id":id,"outcome":"not_found","query":query_key,"detail":why,"about":asked}));
                        return;
                    }
                };
                if self.session.is_none() {
                    let _ = reply.send(deny_reply());
                    emit(json!({"ev":"resolved","id":id,"outcome":"locked","query":query_key,"about":asked}));
                    return;
                }
                let key = (identity, info.id.clone());
                if self.window_open(&key) {
                    let about = secret_about(&info.name, info.username.as_deref(), &device);
                    self.release(id, info, reply, Grant::Window(key), about);
                    return;
                }
                emit(json!({
                    "ev":"request","id":id,"kind":kind,
                    "name":info.name,"domain":info.domain,"username":info.username,
                    "has_totp":info.has_totp,
                    "device":device,
                    "timeout":REQUEST_TIMEOUT.as_secs(),
                }));
                let p = Pending { identity, item_id: info.id.clone(), reply, deadline: Instant::now() + REQUEST_TIMEOUT };
                self.pending.insert(id, (p, info));
            }
            Done::Released { epoch, id, reply, domain, about, .. } if epoch != self.epoch => {
                // Locked while the secret was being read: it is dropped (and wiped), not sent.
                let _ = reply.send(deny_reply());
                emit(json!({"ev":"resolved","id":id,"outcome":"locked","domain":domain,"about":about}));
            }
            Done::Released { relay_epoch, id, reply, domain, about, .. } if relay_epoch != self.relay_epoch => {
                // The relay client it was for has been replaced (a device or token was removed
                // or renamed) while the secret was being read: dropped (and wiped), not sent.
                let _ = reply.send(deny_reply());
                emit(json!({"ev":"resolved","id":id,"outcome":"cancelled","domain":domain,"about":about}));
            }
            Done::Released { id, reply, cred, grant, domain, about, .. } => {
                // The final approval point. An Allow window stood in for the user when the
                // request was looked up; End, End all or its time running out since then
                // means nobody allows this any more.
                if let Grant::Window(key) = &grant && !self.window_open(key) {
                    let _ = reply.send(deny_reply());
                    emit(json!({"ev":"resolved","id":id,"outcome":"expired","domain":domain,"about":about}));
                    return;
                }
                let auto = matches!(grant, Grant::Window(_));
                let ok = cred.is_some();
                let cid = cred.as_ref().and_then(|c| c.credential_id.clone());
                let delivered = reply.send(CredentialRequestReply { approved: ok, credential: cred, credential_id: cid }).is_ok();
                // "Allow N minutes" opens its window here and only here: the secret was read
                // and handed over. An approval that released nothing leaves no window.
                if ok && delivered && let Grant::User { window: Some(w) } = grant && w.until > Instant::now() {
                    self.approvals.insert(w.key, (w.until, w.secs, w.name));
                    self.report_windows().await;
                }
                let outcome = match (ok, auto) {
                    _ if !delivered => "cancelled",
                    (false, _) => "not_found",
                    (true, true) => "auto",
                    (true, false) => "approved",
                };
                emit(json!({"ev":"resolved","id":id,"outcome":outcome,"domain":domain,"about":about}));
            }
        }
    }

    fn on_credential_request(
        &mut self,
        query: CredentialQuery,
        identity: IdentityFingerprint,
        reply: oneshot::Sender<CredentialRequestReply>,
    ) {
        let id = self.new_id();
        let search = query.search_string().to_string();
        // What the history shows of the query: it comes from the device, so nothing hidden
        // and not all of a long one.
        let shown = clean_text(&search, MAX_QUERY_SHOWN);
        let device = self.labels.as_deref().map_or_else(|| short_id(&identity), |l| device_label(l, &identity));
        // A query is a short line of visible text. Anything else never reaches `bw`.
        if search.is_empty() || search.len() > MAX_QUERY_BYTES || search.chars().any(hidden) {
            let _ = reply.send(deny_reply());
            emit(json!({"ev":"resolved","id":id,"outcome":"not_found","query":shown,"detail":"invalid_query","about":secret_about(&shown, None, &device)}));
            return;
        }
        let Some(session) = self.session.clone() else {
            let _ = reply.send(deny_reply());
            emit(json!({"ev":"resolved","id":id,"outcome":"locked","query":shown,"about":secret_about(&shown, None, &device)}));
            return;
        };
        if self.offline_blocked() {
            let _ = reply.send(deny_reply());
            emit(json!({"ev":"resolved","id":id,"outcome":"offline","query":shown,"about":secret_about(&shown, None, &device)}));
            return;
        }
        let waiting = self.pending.values().filter(|(p, _)| p.identity == identity).count()
            + self.looking.get(&identity).copied().unwrap_or(0);
        if waiting >= MAX_PENDING_PER_DEVICE {
            let _ = reply.send(deny_reply());
            log("error", "too many waiting requests from one device; denied");
            notice("flood");
            return;
        }
        *self.looking.entry(identity).or_default() += 1;
        let kind = match query {
            CredentialQuery::Domain(_) => "domain",
            CredentialQuery::Id(_) => "id",
            CredentialQuery::Search(_) => "search",
        };
        let (bw, tx, epoch, relay_epoch) = (self.bw.clone(), self.done_tx.clone(), self.epoch, self.relay_epoch);
        tokio::spawn(async move {
            let result = bw_lookup(&bw, &session, &search).await;
            let _ = tx.send(Done::Looked { epoch, relay_epoch, id, identity, query_key: shown, kind, reply, result }).await;
        });
    }

    async fn on_ssh_ask(&mut self, ask: ssh_agent::SignAsk) {
        let id = self.new_id();
        if self.session.is_none() {
            let about = ssh_agent::about(&ask);
            let _ = ask.reply.send(false);
            emit(json!({"ev":"resolved","id":id,"outcome":"locked","query":ask.key_name,"about":about}));
            return;
        }
        if self.offline_blocked() {
            let about = ssh_agent::about(&ask);
            let _ = ask.reply.send(false);
            emit(json!({"ev":"resolved","id":id,"outcome":"offline","query":ask.key_name,"about":about}));
            return;
        }
        if ask.auto {
            // `auto` says a window covered this when the agent queued it. Look again now: it
            // may have been ended or have run out since, and then nobody allows it. The agent
            // looks once more, right before it signs.
            let about = ssh_agent::about(&ask);
            if !ssh_agent::window_open(&self.ssh_state, &ask).await {
                let _ = ask.reply.send(false);
                emit(json!({"ev":"resolved","id":id,"outcome":"expired","about":about}));
                return;
            }
            // Still allowed: tell the UI it happened (#22), nothing to decide.
            emit(json!({"ev":"resolved","id":id,"outcome":"auto","domain":ask.host.clone().unwrap_or_else(|| ask.key_name.clone()),
                        "about":about}));
            let _ = ask.reply.send(true);
            return;
        }
        emit(ssh_agent::ask_json(id, &ask));
        self.ssh_pending.insert(id, (ask, Instant::now() + REQUEST_TIMEOUT));
    }

    fn on_tick(&mut self) {
        let now = Instant::now();
        if self.retry_sync.is_some_and(|(at, _)| at <= now) {
            self.start_sync();
        }
        let before = self.approvals.len();
        self.approvals.retain(|_, (t, _, _)| *t > now);
        if self.approvals.len() != before {
            self.windows_dirty = true;
        }
        let expired: Vec<u64> = self.pending.iter().filter(|(_, (p, _))| p.deadline <= now).map(|(k, _)| *k).collect();
        for id in expired {
            if let Some((p, _)) = self.pending.remove(&id) {
                let _ = p.reply.send(deny_reply());
                emit(json!({"ev":"resolved","id":id,"outcome":"expired"}));
            }
        }
        let ssh_gone: Vec<(u64, &'static str)> = self.ssh_pending.iter()
            .filter_map(|(k, (a, d))| {
                if a.reply.is_closed() { Some((*k, "cancelled")) }
                else if *d <= now { Some((*k, "expired")) }
                else { None }
            })
            .collect();
        for (id, outcome) in ssh_gone {
            if let Some((ask, _)) = self.ssh_pending.remove(&id) {
                let _ = ask.reply.send(false);
                emit(json!({"ev":"resolved","id":id,"outcome":outcome}));
            }
        }
    }
}

/// A pairing command that was not carried out. An id that names nothing is only logged: the
/// list the panel is sent next shows what exists. Anything else is a notice.
fn edit_failed(code: &'static str) {
    log("error", format!("pairings not updated ({code})"));
    if code != UNKNOWN_ID {
        notice(if code == "blocked_limit" { "blocked_limit" } else { "pairings_failed" });
    }
}

/// Err: a fixed code for `main`, never the text of an error.
async fn run() -> Result<(), &'static str> {
    // Why a tool was refused is in `aac-core --tools`, which the app reads.
    let bw = Bw::resolve().map_err(|_| "tools")?;
    log("info", format!("bw: {} {}", bw.node.display(), bw.script.display()));
    let files = Arc::new(PairingFiles::in_home().ok_or("no_home")?);

    let (cmd_tx, mut cmd_rx) = mpsc::channel::<Cmd>(32);
    {
        let bw = bw.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(tokio::io::stdin()).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let line = Zeroizing::new(line);
                match serde_json::from_str::<Cmd>(&line) {
                    Ok(c) => {
                        if cmd_tx.send(c).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => log("info", "bad command"),
                }
            }
            // Parent went away (quit, crash, force quit): lock bw so a copied session stops
            // working (#8), then exit so no orphan listener holds the vault session.
            let _ = tokio::time::timeout(Duration::from_secs(5), bw.lock()).await;
            std::process::exit(0);
        });
    }

    // The SSH agent and unlock work without the relay (#24): start them first and connect
    // in the background. "locked" right away; relay state is reported on its own.
    let (done_tx, mut done_rx) = mpsc::channel::<Done>(32);
    let (ssh_tx, mut ssh_rx) = mpsc::channel::<ssh_agent::SignAsk>(16);
    let mut core = Core::new(bw.clone(), done_tx, spawn_locker(bw), files.clone());
    {
        let st = core.ssh_state.clone();
        tokio::spawn(async move {
            for attempt in 0..4 {
                match ssh_agent::serve(st.clone(), ssh_tx.clone()).await {
                    Err("already_running") if attempt < 3 => tokio::time::sleep(Duration::from_secs(1 << attempt)).await,
                    Err(code) => { log("error", format!("ssh agent: not started ({code})")); notice("agent_failed"); break; }
                    Ok(()) => break,
                }
            }
        });
    }
    emit(json!({"ev":"status","state":"locked"}));
    emit(json!({"ev":"status","state":"connecting"}));

    // Connect to the relay in the background, retrying with backoff; the agent keeps working.
    // The pairing files are read there. If they can't be, the relay stays down and the panel
    // is told; the vault, the SSH agent and "revoke all" (which reads none of them) still work.
    let mut retired = Arc::new(storage::ClientWrites::default());
    let mut relay_rx = connect_relay(retired.clone(), files.clone());

    let mut client: Option<UserClient> = None;
    let mut gate: Option<Arc<Gate>> = None;
    let mut notes: Option<mpsc::Receiver<UserClientNotification>> = None;
    let mut requests: Option<mpsc::Receiver<UserClientRequest>> = None;
    let mut relay_up = false;
    // When an error of the relay client was last logged: at most one line a minute.
    let mut relay_error_logged: Option<Instant> = None;
    // The tick only runs while something can expire; when idle it parks (#13).
    let mut tick = tokio::time::interval(Duration::from_secs(1));

    // ap-client answers commands from the same task that reconnects, so awaiting it here would
    // stall Lock, sleep lock and timeouts until the relay is back (#1). Mint off the loop.
    // Only ever called for a `new_token` command: a token is a standing invitation to pair,
    // so none is made that the owner did not ask for, on first run or any other time.
    let mint = |c: UserClient, gate: Arc<Gate>, files: Arc<PairingFiles>, name: Option<String>| {
        // Names come from the user, but keep them short and printable anyway.
        let name = name.as_deref().and_then(clean_name);
        tokio::spawn(async move {
            match tokio::time::timeout(Duration::from_secs(10), c.get_psk_token(name, true)).await {
                Ok(Ok(token)) => {
                    // The gate lets a handshake through only for a token it knows, so the
                    // new one's id goes in before anyone can have the token.
                    let Some(id) = ap_client::PskToken::parse(&token).ok().map(|t| t.psk().id()) else {
                        log("error", "new token failed (token_unreadable)");
                        notice("token_failed");
                        return;
                    };
                    gate.learn_token(id);
                    emit(json!({"ev":"token","token":token}));
                    files.tighten();
                    emit_agents(&files).await;
                }
                Ok(Err(_)) => {
                    log("error", "new token failed (token_error)");
                    notice("token_failed");
                }
                Err(_) => {
                    log("error", "new token failed (token_timeout)");
                    notice("token_failed");
                }
            }
        });
    };

    loop {
        tokio::select! {
            // Commands first: a Lock is always handled before a waiting request (#1).
            biased;
            Some(cmd) = cmd_rx.recv() => match cmd {
                Cmd::NewToken { name } => match (&client, &gate) {
                    (Some(_), Some(g)) if relay_up && g.token_count() >= MAX_TOKENS => {
                        log("info", "new token refused (token_limit)");
                        notice("token_limit");
                    }
                    (Some(c), Some(g)) if relay_up => mint(c.clone(), g.clone(), files.clone(), name),
                    _ => notice("token_relay"),
                },
                cmd if cmd.edits_pairings() => {
                    // Check first, while the client still runs: a command that names nothing
                    // that exists changes nothing and restarts nothing.
                    if let Err(code) = edit_pairings(&files, &cmd, false).await {
                        edit_failed(code);
                        emit_agents(&files).await;
                    } else {
                        // ap-client keeps tokens and devices in memory and has no command to drop
                        // one, so retire this client, edit the files, and connect a new one that
                        // reads them. The vault, the keys and the SSH agent are not touched (#3).
                        retired.retire();
                        client = None;
                        gate = None;
                        requests = None;
                        relay_up = false;
                        // The old client's loop ends once its handles are gone; its notification
                        // channel closing says so. It must be gone before the files change. If it
                        // is slow to go, it still can't send anything: its relay is retired.
                        if let Some(mut n) = notes.take() {
                            let _ = tokio::time::timeout(Duration::from_secs(1), async { while n.recv().await.is_some() {} }).await;
                        }
                        core.drop_agent_requests();
                        core.report_windows().await;
                        match edit_pairings(&files, &cmd, true).await {
                            Ok(Some(event)) => emit(event),
                            Ok(None) => {}
                            Err(code) => edit_failed(code),
                        }
                        emit_agents(&files).await;
                        retired = Arc::new(storage::ClientWrites::default());
                        relay_rx = connect_relay(retired.clone(), files.clone());
                        emit(json!({"ev":"status","state":"connecting","detail":"reconnecting with the new list"}));
                    }
                }
                other => core.on_cmd(other).await,
            },
            Some(done) = done_rx.recv() => core.on_done(done).await,

            Some(r) = relay_rx.recv() => match r {
                Ok((h, g)) => {
                    relay_up = true;
                    client = Some(h.client);
                    gate = Some(g);
                    notes = Some(h.notifications);
                    requests = Some(h.requests);
                    emit(json!({"ev":"status","state":"listening"}));
                }
                Err(code) => {
                    log("error", format!("relay not started ({code})"));
                    notice("pairings_failed");
                }
            },

            Some(req) = async { requests.as_mut()?.recv().await }, if requests.is_some() => match req {
                UserClientRequest::VerifyFingerprint { reply, .. } => {
                    // Only rendezvous pairing asks this; we only accept PSK pairing.
                    let _ = reply.send(FingerprintVerificationReply { approved: false, name: None });
                    log("error", "rejected rendezvous pairing (PSK only)");
                    notice("rendezvous_refused");
                }
                UserClientRequest::CredentialRequest { query, identity, reply } =>
                    core.on_credential_request(query, identity, reply),
            },

            Some(ask) = ssh_rx.recv() => core.on_ssh_ask(ask).await,

            Some(n) = async { notes.as_mut()?.recv().await }, if notes.is_some() => match n {
                // The relay going away does not change the vault state: keys stay loaded and the
                // SSH agent keeps answering, so the UI must keep showing the lock state (and Lock).
                // ap-client reconnects by itself, for as long as it takes.
                UserClientNotification::ClientDisconnected {} => {
                    relay_up = false;
                    emit(json!({"ev":"status","state":"connecting","detail":"relay disconnected, reconnecting"}));
                }
                UserClientNotification::Reconnecting { attempt } => {
                    relay_up = false;
                    emit(json!({"ev":"status","state":"connecting","detail":format!("relay unreachable, retry {attempt}")}));
                }
                UserClientNotification::Reconnected {} => {
                    relay_up = true;
                    emit(json!({"ev":"status","state":"listening"}));
                }
                // The message can quote what a peer sent (a token id, a parser's complaint), so
                // only the fact is logged, and a peer that keeps causing errors gets one line a
                // minute.
                UserClientNotification::Error { .. } if relay_error_logged.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) => {
                    log("info", "relay: the client reported an error (relay_client_error)");
                    relay_error_logged = Some(Instant::now());
                }
                _ => {}
            },

            _ = tick.tick(), if core.has_deadlines() => {
                core.on_tick();
                if std::mem::take(&mut core.windows_dirty) {
                    core.report_windows().await;
                }
            }
        }
    }
}

/// The devices, the tokens and the gate for a new relay client, read from the files. Any of
/// them unreadable is an error: better no relay client than one that has forgotten who was
/// removed.
#[cfg(test)]
async fn open_behind_gate(files: &PairingFiles) -> Result<(FileConnectionCache, FilePskStore, Arc<Gate>), &'static str> {
    open_for_client(files, &Default::default()).await
}

async fn open_for_client(files: &PairingFiles, writes: &Arc<storage::ClientWrites>) -> Result<(FileConnectionCache, FilePskStore, Arc<Gate>), &'static str> {
    let mut devices = files.open_devices()?;
    let mut tokens = files.open_tokens()?;
    devices.writes = writes.clone();
    tokens.writes = writes.clone();
    let denied = Denied::load(&files.denied)?.fingerprints();
    // A removed device that is in the connection file all the same (its removal was cut
    // short, or another program wrote the file) is taken out before the client can use it.
    for device in &denied {
        if devices.remove(device).map_err(|_| "pairing_files")? {
            log("info", "a removed device was in the connection file again; taken out (denied_purged)");
        }
    }
    let ids = PskStore::list(&tokens).await.into_iter().map(|t| t.psk_id).collect();
    Ok((devices, tokens, Arc::new(Gate::new(denied, ids))))
}

/// A relay client that is up, with its gate; or why none could be started, as a code.
type RelayUp = Result<(ap_client::UserClientHandle, Arc<Gate>), &'static str>;

/// Connects to the relay in the background, retrying with backoff (2 s doubling to 60 s), and
/// hands over the client once it's up. Reads the pairing files on each attempt. The SSH agent
/// and unlock never wait for this (#24). Gives up once `retired` is set.
fn connect_relay(retired: Arc<storage::ClientWrites>, files: Arc<PairingFiles>) -> mpsc::Receiver<RelayUp> {
    let (relay_tx, relay_rx) = mpsc::channel::<RelayUp>(1);
    tokio::spawn(async move {
        let mut delay = Duration::from_secs(2);
        while retired.active() {
            let opened = match FileIdentityStorage::load_or_generate("user_client") {
                Ok(identity) => open_for_client(&files, &retired).await.map(|(devices, tokens, gate)| (identity, devices, tokens, gate)),
                Err(_) => Err("identity_file"),
            };
            files.tighten();
            let (identity, devices, tokens, gate) = match opened {
                Ok(o) => o,
                Err(code) => {
                    let _ = relay_tx.send(Err(code)).await;
                    return;
                }
            };
            let relay = Relay { inner: DefaultProxyClient::from_url(PROXY_URL.to_string()), retired: retired.clone(), gate: gate.clone() };
            let store = GuardedConnections { inner: devices, gate: gate.clone() };
            match UserClient::connect(Box::new(identity), Box::new(store), Box::new(relay), None, Some(Box::new(tokens))).await {
                Ok(h) => {
                    let _ = relay_tx.send(Ok((h, gate))).await;
                    return;
                }
                // Why is the library's text, which can name hosts and quote the relay: not shown.
                Err(_) => {
                    emit(json!({"ev":"status","state":"connecting","detail":"relay unreachable"}));
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(Duration::from_secs(60));
                }
            }
        }
    });
    relay_rx
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pairing files in a directory of their own under the temp dir, never the real ones.
    /// The directory does not exist until something is written.
    fn test_files(tag: &str) -> Arc<PairingFiles> {
        let dir = std::env::temp_dir().join(format!("nw-pairing-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Arc::new(PairingFiles {
            devices: dir.join("connection_cache_user_client.json"),
            tokens: dir.join("psk_store_user_client.json"),
            denied: dir.join("denied-peers.json"),
        })
    }

    fn remove_test_files(files: &PairingFiles) {
        let _ = std::fs::remove_dir_all(files.devices.parent().unwrap());
    }

    /// A core whose `bw` is `/usr/bin/true`: every bw call ends at once with no output.
    /// Its pairing files are in a directory that does not exist.
    fn test_core() -> (Core, mpsc::Receiver<Done>, mpsc::Receiver<()>) {
        let (done_tx, done_rx) = mpsc::channel(32);
        let (locker, locks) = mpsc::channel(1);
        let bw = Bw::unchecked("/usr/bin/true".into(), "/dev/null".into());
        (Core::new(bw, done_tx, locker, test_files("core")), done_rx, locks)
    }

    fn fp(b: u8) -> IdentityFingerprint {
        IdentityFingerprint([b; 32])
    }

    fn hex_id(b: u8) -> String {
        hex::encode([b; 32])
    }

    /// Writes synthetic pairing files: devices (fingerprint byte, name) and tokens (id, name).
    async fn pair(files: &PairingFiles, devices: &[(u8, Option<&str>)], tokens: &[(&str, Option<&str>)]) {
        let mut store = files.open_devices().unwrap();
        for (b, name) in devices {
            store.save(ap_client::ConnectionInfo {
                fingerprint: fp(*b), name: name.map(Into::into), cached_at: 1, last_connected_at: 2, transport_state: None,
            }).await.unwrap();
        }
        let mut psks = files.open_tokens().unwrap();
        for (id, name) in tokens {
            psks.save(ap_client::PskEntry {
                psk_id: (*id).into(), psk: ap_client::Psk::generate(), name: name.map(Into::into), created_at: 1,
            }).await.unwrap();
        }
    }

    fn device_ids(files: &PairingFiles) -> Vec<u8> {
        files.open_devices().unwrap().summaries().iter().map(|c| c.fingerprint.0[0]).collect()
    }

    async fn token_ids(files: &PairingFiles) -> Vec<String> {
        PskStore::list(&files.open_tokens().unwrap()).await.into_iter().map(|t| t.psk_id).collect()
    }

    fn denied_ids(files: &PairingFiles) -> Vec<String> {
        Denied::load(&files.denied).unwrap().entries().iter().map(|e| e.id.clone()).collect()
    }

    fn session() -> SecretString {
        SecretString::from("not-a-real-session".to_owned())
    }

    fn credential() -> CredentialData {
        CredentialData {
            username: Some("octocat".into()),
            password: Some(Zeroizing::new("hunter2".into())),
            totp: None,
            uri: None,
            notes: None,
            credential_id: Some("item-1".into()),
            domain: None,
        }
    }

    #[test]
    fn host_of_strips_userinfo_only_in_authority() {
        assert_eq!(host_of("https://github.com/login").as_deref(), Some("github.com"));
        assert_eq!(host_of("https://user:pw@Example.com:8443/x").as_deref(), Some("example.com"));
        assert_eq!(host_of("https://a.com/x@b").as_deref(), Some("a.com"));
        assert_eq!(host_of("a.com").as_deref(), Some("a.com"));
        assert_eq!(host_of("https://"), None);
        assert_eq!(host_of("https://[::1]:8443/x").as_deref(), Some("::1"));
        assert_eq!(host_of("http://[fe80::1]").as_deref(), Some("fe80::1"));
    }

    #[test]
    fn pairing_files_are_made_private_and_directories_stay_usable() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("nw-perms-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("user_client.key"), "seed").unwrap();
        std::fs::write(dir.join("sub/file"), "x").unwrap();
        let chmod = |p: &std::path::Path, m| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        chmod(&dir, 0o755);
        chmod(&dir.join("sub"), 0o755);
        chmod(&dir.join("user_client.key"), 0o644);
        tighten_perms(&dir);
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&dir.join("user_client.key")), 0o600);
        assert_eq!(mode(&dir.join("sub")), 0o755);
        assert!(std::fs::read(dir.join("sub/file")).is_ok());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn unlock_that_finishes_after_a_lock_is_ignored() {
        let (mut core, _done, mut locks) = test_core();
        let started = core.epoch;
        // The screen locks while `bw status` / `bw list items` of the unlock are still running.
        core.on_cmd(Cmd::Lock).await;
        assert!(locks.try_recv().is_ok(), "bw lock was not requested");
        core.on_done(Done::Unlocked { epoch: started, session: session(), keys: Ok(Vec::new()) }).await;
        assert!(core.session.is_none(), "a lock must win over an unlock in flight");

        // An unlock started after the lock is accepted.
        core.on_done(Done::Unlocked { epoch: core.epoch, session: session(), keys: Ok(Vec::new()) }).await;
        assert!(core.session.is_some());
    }

    #[tokio::test]
    async fn secret_read_before_a_lock_is_not_sent_after_it() {
        let (mut core, _done, _locks) = test_core();
        core.session = Some(session());
        let started = core.epoch;
        let (tx, rx) = oneshot::channel();
        core.lock_all(None).await;
        core.on_done(released(started, 0, 1, tx, Some(credential()), Grant::User { window: None })).await;
        let reply = rx.await.unwrap();
        assert!(!reply.approved && reply.credential.is_none());

        // Without a lock in between it goes out.
        let (tx, rx) = oneshot::channel();
        core.on_done(released(core.epoch, 0, 2, tx, Some(credential()), Grant::User { window: None })).await;
        assert!(rx.await.unwrap().approved);
    }

    fn released(epoch: u64, relay_epoch: u64, id: u64, reply: oneshot::Sender<CredentialRequestReply>,
                cred: Option<CredentialData>, grant: Grant) -> Done {
        Done::Released { epoch, relay_epoch, id, reply, cred, grant, domain: None, about: Value::Null }
    }

    fn window(device: IdentityFingerprint, secs: u64) -> Window {
        Window { key: (device, "item-1".into()), until: Instant::now() + Duration::from_secs(secs), secs, name: "GitHub".into() }
    }

    /// "Allow N minutes" opens its window when the secret has gone out, and only then.
    #[tokio::test]
    async fn a_window_opens_only_for_a_secret_that_went_out() {
        let (mut core, _done, _locks) = test_core();
        core.session = Some(session());
        let device = fp(5);
        let user = |secs| Grant::User { window: Some(window(device, secs)) };

        // The secret could not be read: nothing was released, so nothing is remembered.
        let (tx, rx) = oneshot::channel();
        core.on_done(released(core.epoch, core.relay_epoch, 1, tx, None, user(600))).await;
        assert!(!rx.await.unwrap().approved);
        assert!(core.approvals.is_empty(), "a failed release left a window");

        // Read, but the device was gone before it could be handed over.
        let (tx, rx) = oneshot::channel();
        drop(rx);
        core.on_done(released(core.epoch, core.relay_epoch, 2, tx, Some(credential()), user(600))).await;
        assert!(core.approvals.is_empty(), "an undelivered release left a window");

        // A lock while it was being read.
        let (tx, rx) = oneshot::channel();
        let started = core.epoch;
        core.lock_all(None).await;
        core.session = Some(session());
        core.on_done(released(started, core.relay_epoch, 3, tx, Some(credential()), user(600))).await;
        assert!(!rx.await.unwrap().approved);
        assert!(core.approvals.is_empty(), "a release stopped by a lock left a window");

        // The window's time, counted from the approval, was over before the secret was back.
        let (tx, rx) = oneshot::channel();
        core.on_done(released(core.epoch, core.relay_epoch, 4, tx, Some(credential()), user(0))).await;
        assert!(rx.await.unwrap().approved, "the approval itself still stands");
        assert!(core.approvals.is_empty(), "a window opened after its own end");

        // Read and handed over: now the window is open.
        let (tx, rx) = oneshot::channel();
        core.on_done(released(core.epoch, core.relay_epoch, 5, tx, Some(credential()), user(600))).await;
        assert!(rx.await.unwrap().approved);
        assert!(core.window_open(&(device, "item-1".into())));

        // A plain approve never opens one.
        core.approvals.clear();
        let (tx, rx) = oneshot::channel();
        core.on_done(released(core.epoch, core.relay_epoch, 6, tx, Some(credential()), Grant::User { window: None })).await;
        assert!(rx.await.unwrap().approved && core.approvals.is_empty());
    }

    /// A request that an Allow window covered when it was looked up is checked again when
    /// the secret is about to go out: End, End all, the window running out or a lock since
    /// then stop it.
    #[tokio::test]
    async fn a_covered_request_is_checked_again_when_the_secret_goes_out() {
        let (mut core, _done, _locks) = test_core();
        core.session = Some(session());
        let key: WindowKey = (fp(6), "item-1".into());
        let open = |core: &mut Core, secs| core.approvals.insert(key.clone(), (Instant::now() + Duration::from_secs(secs), 600, "GitHub".into()));
        let covered = |core: &mut Core, id| {
            let (tx, rx) = oneshot::channel();
            (released(core.epoch, core.relay_epoch, id, tx, Some(credential()), Grant::Window(key.clone())), rx)
        };

        // Still open: it goes out.
        open(&mut core, 600);
        let (done, rx) = covered(&mut core, 1);
        core.on_done(done).await;
        assert!(rx.await.unwrap().approved);

        // End all while the secret was being read.
        let (done, rx) = covered(&mut core, 2);
        core.on_cmd(Cmd::EndWindows { ids: None }).await;
        core.on_done(done).await;
        let reply = rx.await.unwrap();
        assert!(!reply.approved && reply.credential.is_none(), "released after End all");

        // End for this one window.
        open(&mut core, 600);
        let (done, rx) = covered(&mut core, 3);
        core.on_cmd(Cmd::EndWindows { ids: Some(vec![approval_id(&key)]) }).await;
        core.on_done(done).await;
        assert!(!rx.await.unwrap().approved, "released after its window was ended");

        // The window ran out in the meantime.
        open(&mut core, 0);
        let (done, rx) = covered(&mut core, 4);
        core.on_done(done).await;
        assert!(!rx.await.unwrap().approved, "released on a window that ran out");

        // Never any window at all (the flag alone is worth nothing).
        core.approvals.clear();
        let (done, rx) = covered(&mut core, 5);
        core.on_done(done).await;
        assert!(!rx.await.unwrap().approved);

        // A lock: the window is gone and the release is from before it.
        open(&mut core, 600);
        let (done, rx) = covered(&mut core, 6);
        core.lock_all(None).await;
        core.session = Some(session());
        core.on_done(done).await;
        assert!(!rx.await.unwrap().approved, "released across a lock");
    }

    /// Work started for a relay client that has since been replaced (a device or token was
    /// removed) is dropped: no secret, no card, no window.
    #[tokio::test]
    async fn work_for_a_replaced_relay_client_is_dropped() {
        let (mut core, _done, _locks) = test_core();
        core.session = Some(session());
        let device = fp(7);
        let started = core.relay_epoch;
        core.drop_agent_requests();
        assert_ne!(core.relay_epoch, started);

        let (tx, rx) = oneshot::channel();
        core.on_done(released(core.epoch, started, 1, tx, Some(credential()), Grant::User { window: Some(window(device, 600)) })).await;
        let reply = rx.await.unwrap();
        assert!(!reply.approved && reply.credential.is_none(), "a secret went to a replaced client");
        assert!(core.approvals.is_empty());

        let (tx, rx) = oneshot::channel();
        let found = Lookup::Found(ItemInfo { id: "item-1".into(), name: "GitHub".into(), username: None, uri: None, domain: None, has_totp: false });
        core.on_done(Done::Looked { epoch: core.epoch, relay_epoch: started, id: 2, identity: device, query_key: "github.com".into(), kind: "domain", reply: tx, result: found }).await;
        assert!(!rx.await.unwrap().approved);
        assert!(core.pending.is_empty(), "a card was shown for a replaced client");
    }

    /// An SSH request queued as covered by a window is only reported and allowed if the
    /// window still stands when the main loop gets to it.
    #[tokio::test]
    async fn a_stale_ssh_auto_flag_allows_nothing() {
        let (mut core, _done, _locks) = test_core();
        core.session = Some(session());
        let ask = |auto| {
            let (reply, rx) = oneshot::channel();
            (ssh_agent::SignAsk {
                key_name: "k".into(), fingerprint: "SHA256:k".into(), host: None, host_key: None, user: None,
                purpose: "git signing".into(), peer: Some(ssh_agent::Peer { pid: 1, start: 1, path: "/bin/zsh".into() }),
                chain: Vec::new(), via: Vec::new(), auto, reply,
            }, rx)
        };

        // Queued as covered, but the window was ended before the loop got to it.
        let (a, rx) = ask(true);
        core.on_ssh_ask(a).await;
        assert!(!rx.await.unwrap(), "allowed on a window that no longer exists");
        assert!(core.ssh_pending.is_empty());

        // The window stands: allowed without a card.
        let (a, rx) = ask(true);
        ssh_agent::allow_for(&core.ssh_state, a.allow_key().unwrap(), Instant::now() + Duration::from_secs(60)).await;
        core.on_ssh_ask(a).await;
        assert!(rx.await.unwrap());

        // End all, then the next one that was queued as covered.
        core.on_cmd(Cmd::EndWindows { ids: None }).await;
        let (a, rx) = ask(true);
        core.on_ssh_ask(a).await;
        assert!(!rx.await.unwrap(), "allowed after End all");

        // "Allow N minutes" on a card: the window is open once the answer reached the agent...
        let (a, rx) = ask(false);
        core.on_ssh_ask(a).await;
        let id = *core.ssh_pending.keys().next().expect("a card");
        core.on_cmd(Cmd::Decide { id, decision: "approve_for".into(), minutes: Some(1441), mobile: None }).await;
        assert!(core.ssh_pending.contains_key(&id));
        core.on_cmd(Cmd::Decide { id, decision: "approve_for".into(), minutes: Some(1440), mobile: None }).await;
        assert!(rx.await.unwrap());
        let total = core.ssh_state.lock().await.windows()[0]["total"].as_u64().unwrap();
        assert!((86_399..=86_400).contains(&total));
        assert!(ssh_agent::window_open(&core.ssh_state, &ask(true).0).await);

        // ...and there is none when the program that asked went away before the answer.
        core.on_cmd(Cmd::EndWindows { ids: None }).await;
        let (a, rx) = ask(false);
        core.on_ssh_ask(a).await;
        let id = *core.ssh_pending.keys().next().expect("a card");
        drop(rx);
        core.on_cmd(Cmd::Decide { id, decision: "approve_for".into(), minutes: Some(5), mobile: None }).await;
        assert!(!ssh_agent::window_open(&core.ssh_state, &ask(true).0).await, "an answer nobody got left a window");

        // A deny never opens one, whatever it says about minutes.
        let (a, rx) = ask(false);
        core.on_ssh_ask(a).await;
        let id = *core.ssh_pending.keys().next().expect("a card");
        core.on_cmd(Cmd::Decide { id, decision: "deny".into(), minutes: Some(5), mobile: None }).await;
        assert!(!rx.await.unwrap());
        assert!(!ssh_agent::window_open(&core.ssh_state, &ask(true).0).await);
    }

    #[tokio::test]
    async fn a_burst_from_one_device_is_capped_while_lookups_are_still_running() {
        let (mut core, mut done, _locks) = test_core();
        core.session = Some(session());
        let (device, other) = (IdentityFingerprint([1; 32]), IdentityFingerprint([2; 32]));
        let mut replies = Vec::new();
        for _ in 0..MAX_PENDING_PER_DEVICE + 2 {
            let (tx, rx) = oneshot::channel();
            core.on_credential_request(CredentialQuery::Domain("github.com".into()), device, tx);
            replies.push(rx);
        }
        // Nothing has been looked up yet, and the two over the limit are already refused.
        let refused = replies.iter_mut().filter_map(|r| r.try_recv().ok()).filter(|r| !r.approved).count();
        assert_eq!(refused, 2);
        assert_eq!(core.looking.get(&device), Some(&MAX_PENDING_PER_DEVICE));

        // Another device is not affected.
        let (tx, mut rx) = oneshot::channel();
        core.on_credential_request(CredentialQuery::Domain("github.com".into()), other, tx);
        assert!(rx.try_recv().is_err(), "the other device was refused");

        // Each finished lookup frees its slot.
        for _ in 0..MAX_PENDING_PER_DEVICE + 1 {
            let d = done.recv().await.unwrap();
            core.on_done(d).await;
        }
        assert!(core.looking.is_empty() && core.pending.is_empty());
    }

    /// Removing a device removes exactly that device and blocks its identity. No token goes
    /// with it: not one with the same name, and not one a handshake once named. (An earlier
    /// version deleted both, on the strength of a name and of an observed message.)
    #[tokio::test]
    async fn removing_a_device_removes_no_token() {
        let files = test_files("remove-device");
        pair(&files, &[(1, Some("laptop")), (2, None), (3, Some("ci"))],
             &[("t1", Some("laptop")), ("t2", None), ("t3", Some("ci")), ("t4", Some("ci"))]).await;
        let all_tokens = ["t1", "t2", "t3", "t4"];

        // A named device: the token with its name stays. The panel is told it exists.
        let event = edit_pairings(&files, &Cmd::RemoveDevice { id: hex_id(1) }, true).await.unwrap().expect("an event");
        assert_eq!(device_ids(&files), [2, 3], "exactly the named device goes");
        assert_eq!(token_ids(&files).await, all_tokens, "a token was removed with a device");
        assert_eq!(denied_ids(&files), [hex_id(1)], "its identity is blocked");
        assert_eq!(event, json!({"ev": "device_removed", "id": hex_id(1), "blocked": true, "tokens_left": 4,
                                 "same_name_tokens": ["t1"], "unblocked": null}));

        // An unnamed device: nothing to hint at, and no token removed.
        let event = edit_pairings(&files, &Cmd::RemoveDevice { id: hex_id(2) }, true).await.unwrap().expect("an event");
        assert_eq!(device_ids(&files), [3]);
        assert_eq!(token_ids(&files).await, all_tokens);
        assert_eq!(event["same_name_tokens"], json!([]), "an unnamed device matches no token");
        assert_eq!(event["tokens_left"], 4);

        // Two tokens share its name: the hint names both, and both are still there.
        let event = edit_pairings(&files, &Cmd::RemoveDevice { id: hex_id(3) }, true).await.unwrap().expect("an event");
        assert!(device_ids(&files).is_empty());
        assert_eq!(token_ids(&files).await, all_tokens);
        assert_eq!(event["same_name_tokens"], json!(["t3", "t4"]));
        assert_eq!(denied_ids(&files), [hex_id(1), hex_id(2), hex_id(3)]);

        // The tokens file can't be read: the device is removed and blocked all the same, and
        // the panel is told the tokens are not known, not that there are none.
        pair(&files, &[(4, None)], &[]).await;
        std::fs::write(&files.tokens, "{ damaged").unwrap();
        let event = edit_pairings(&files, &Cmd::RemoveDevice { id: hex_id(4) }, true).await.unwrap().expect("an event");
        assert!(device_ids(&files).is_empty() && denied_ids(&files).contains(&hex_id(4)));
        assert_eq!((&event["tokens_left"], &event["same_name_tokens"]), (&Value::Null, &Value::Null));
        remove_test_files(&files);
    }

    /// Every pairing command touches exactly what it names. An id that names nothing, or a
    /// name where an id belongs, changes nothing; neither does a check before the real edit.
    #[tokio::test]
    async fn pairing_commands_are_exact_and_ignore_unknown_ids() {
        let files = test_files("exact");
        pair(&files, &[(1, Some("laptop")), (0xab, None)], &[("t1", Some("laptop")), ("t2", None)]).await;
        let snapshot = |files: &PairingFiles| {
            (std::fs::read(&files.devices).unwrap(), std::fs::read(&files.tokens).unwrap(), std::fs::read(&files.denied).ok())
        };
        let before = snapshot(&files);

        let unknown = [
            Cmd::RemoveDevice { id: hex_id(9) },
            Cmd::RemoveDevice { id: "laptop".into() },
            Cmd::RemoveDevice { id: hex_id(0xab).to_uppercase() },
            Cmd::RemoveDevice { id: String::new() },
            Cmd::RemoveToken { id: "t9".into() },
            Cmd::RemoveToken { id: "laptop".into() },
            Cmd::RemoveToken { id: String::new() },
            Cmd::RenameDevice { id: hex_id(9), name: "x".into() },
            Cmd::RenameToken { id: "t9".into(), name: "x".into() },
            Cmd::AllowDevice { id: hex_id(1) },
        ];
        for (n, cmd) in unknown.iter().enumerate() {
            for apply in [false, true] {
                assert_eq!(edit_pairings(&files, cmd, apply).await, Err(UNKNOWN_ID), "command {n}, apply {apply}");
            }
        }
        assert!(snapshot(&files) == before, "a command that names nothing changed a file");

        let known = [
            Cmd::RemoveDevice { id: hex_id(1) },
            Cmd::RemoveToken { id: "t1".into() },
            Cmd::RenameDevice { id: hex_id(1), name: "x".into() },
            Cmd::RenameToken { id: "t1".into(), name: "x".into() },
            Cmd::RevokeAll,
        ];
        for cmd in &known {
            assert_eq!(edit_pairings(&files, cmd, false).await, Ok(None));
        }
        assert!(snapshot(&files) == before, "a check wrote to a file");

        // A token: that token only. The device that shares its name stays paired.
        assert_eq!(edit_pairings(&files, &Cmd::RemoveToken { id: "t1".into() }, true).await, Ok(None));
        assert_eq!((device_ids(&files), token_ids(&files).await), (vec![1, 0xab], vec!["t2".to_string()]));
        assert!(denied_ids(&files).is_empty());

        // Renames: one device, one token, cleaned; a device's rename does not reach a token.
        pair(&files, &[], &[("t3", Some("laptop"))]).await;
        edit_pairings(&files, &Cmd::RenameDevice { id: hex_id(1), name: "  desk\u{202e}top\n ".into() }, true).await.unwrap();
        edit_pairings(&files, &Cmd::RenameToken { id: "t2".into(), name: "ci".into() }, true).await.unwrap();
        let devices: Vec<_> = files.open_devices().unwrap().summaries().into_iter().map(|c| c.name).collect();
        assert_eq!(devices, [Some("desktop".to_string()), None]);
        let tokens: Vec<_> = PskStore::list(&files.open_tokens().unwrap()).await.into_iter().map(|t| (t.psk_id, t.name)).collect();
        assert_eq!(tokens, [("t2".to_string(), Some("ci".to_string())), ("t3".to_string(), Some("laptop".to_string()))]);
        remove_test_files(&files);
    }

    /// A removed device stays out: at the gate of the next relay client, and out of the
    /// connection file if something put it back. `allow_device` and `revoke_all` end that.
    /// `revoke_all` works whatever state the files are in.
    #[tokio::test]
    async fn retired_client_cannot_restore_revoked_records() {
        let files = test_files("stale-writer");
        pair(&files, &[(1, Some("device"))], &[("token", None)]).await;
        let lease = Arc::new(storage::ClientWrites::default());
        let (mut devices, mut tokens, _) = open_for_client(&files, &lease).await.unwrap();
        lease.retire();
        edit_pairings(&files, &Cmd::RevokeAll, true).await.unwrap();
        assert!(tokens.rename("token", Some("stale".into())).is_err());
        assert!(devices.rename(&fp(1), Some("stale".into())).is_err());
        assert_eq!(files.open_devices().unwrap().count(), 0);
        assert!(!files.open_tokens().unwrap().has("token"));
        remove_test_files(&files);
    }

    #[tokio::test]
    async fn a_removed_device_is_blocked_until_allowed_or_everything_is_revoked() {
        let files = test_files("blocked");
        pair(&files, &[(1, Some("laptop")), (2, None)], &[("t1", None)]).await;
        edit_pairings(&files, &Cmd::RemoveDevice { id: hex_id(1) }, true).await.unwrap();

        let (devices, _tokens, gate) = open_behind_gate(&files).await.unwrap();
        assert!(gate.denied.contains(&fp(1)) && !gate.denied.contains(&fp(2)));
        assert!(gate.knows_token("t1") && gate.token_count() == 1);
        assert_eq!(devices.count(), 1);

        // Something wrote it back into the connection file (the upstream CLI shares it).
        pair(&files, &[(1, Some("laptop"))], &[]).await;
        assert_eq!(device_ids(&files), [2, 1]);
        let (devices, _tokens, _gate) = open_behind_gate(&files).await.unwrap();
        assert!(!devices.contains(&fp(1)), "a removed device was handed to the relay client");
        assert_eq!(device_ids(&files), [2]);

        // The owner wants it back.
        assert_eq!(edit_pairings(&files, &Cmd::AllowDevice { id: hex_id(1) }, true).await, Ok(None));
        assert!(denied_ids(&files).is_empty());
        assert!(open_behind_gate(&files).await.unwrap().2.denied.is_empty());

        // A block list that can't be read: no relay client, rather than one that has
        // forgotten who was removed. And no other edit pretends to have worked.
        edit_pairings(&files, &Cmd::RemoveDevice { id: hex_id(2) }, true).await.unwrap();
        pair(&files, &[(3, None)], &[]).await;
        std::fs::write(&files.denied, "not json").unwrap();
        assert!(open_behind_gate(&files).await.is_err());
        assert!(edit_pairings(&files, &Cmd::RemoveDevice { id: hex_id(3) }, true).await.is_err());
        assert_eq!(device_ids(&files), [3], "a failed removal still changed the file");

        // Revoke all: nothing is read, everything is replaced.
        std::fs::write(&files.tokens, "{ damaged").unwrap();
        std::fs::write(&files.devices, "").unwrap();
        assert_eq!(edit_pairings(&files, &Cmd::RevokeAll, true).await, Ok(None));
        assert!(device_ids(&files).is_empty() && token_ids(&files).await.is_empty() && denied_ids(&files).is_empty());
        let (_devices, _tokens, gate) = open_behind_gate(&files).await.unwrap();
        assert!(gate.denied.is_empty() && gate.token_count() == 0);
        remove_test_files(&files);
    }

    /// What the relay wrapper lets through to the Agent Access client.
    #[test]
    fn the_gate_admits_only_known_tokens_and_no_removed_device() {
        let gate = Gate::new(HashSet::from([fp(1)]), HashSet::from(["ab12".to_string()]));
        let init = |psk: &str| format!(r#"{{"type":"handshake-init","data":"x","ciphersuite":"y"{psk}}}"#).into_bytes();
        let request = br#"{"type":"credential-request","encrypted":"x"}"#;

        assert_eq!(admit(&gate, &fp(2), &init(r#","psk_id":"ab12""#)), Ok(()), "a token that exists");
        assert_eq!(admit(&gate, &fp(2), request), Ok(()));

        // A removed device: nothing, not even with a token that exists.
        assert_eq!(admit(&gate, &fp(1), &init(r#","psk_id":"ab12""#)), Err("denied_peer"));
        assert_eq!(admit(&gate, &fp(1), request), Err("denied_peer"));

        // A handshake that names no token (a pairing code, or a paired device asking for a
        // new session without any key), or one that does not exist.
        for psk in ["", r#","psk_id":null"#, r#","psk_id":"""#, r#","psk_id":"ffff""#, r#","psk_id":"AB12""#] {
            assert_eq!(admit(&gate, &fp(2), &init(psk)), Err("handshake_refused"), "{psk}");
        }

        // Anything two parsers could read differently, or that is no protocol message.
        assert_eq!(admit(&gate, &fp(2), &init(r#","psk_id":7"#)), Err("malformed"));
        assert_eq!(admit(&gate, &fp(2), &init(r#","psk_id":"ab12","psk_id":"ffff""#)), Err("malformed"), "duplicate key");
        assert_eq!(admit(&gate, &fp(2), br#"{"type":"credential-request","type":"handshake-init","data":"x","ciphersuite":"y"}"#), Err("malformed"));
        assert_eq!(admit(&gate, &fp(2), br#"["handshake-init","x","y"]"#), Err("malformed"), "not an object");
        assert_eq!(admit(&gate, &fp(2), br#"["credential-request","x"]"#), Err("malformed"));
        assert_eq!(admit(&gate, &fp(2), b"not json"), Err("malformed"));
        assert_eq!(admit(&gate, &fp(2), b""), Err("malformed"));
        let big = format!(r#"{{"type":"credential-request","encrypted":"{}"}}"#, "A".repeat(MAX_RELAY_PAYLOAD));
        assert_eq!(admit(&gate, &fp(2), big.as_bytes()), Err("oversize"));

        // A token minted while the client runs is let through from then on.
        gate.learn_token("ffff".into());
        assert_eq!(admit(&gate, &fp(2), &init(r#","psk_id":"ffff""#)), Ok(()));
        assert_eq!(gate.token_count(), 2);
    }

    #[test]
    fn the_connection_file_takes_no_removed_device_and_is_bounded() {
        assert_eq!(may_store(false, false, 0), Ok(()));
        assert_eq!(may_store(false, false, MAX_DEVICES - 1), Ok(()));
        assert_eq!(may_store(false, false, MAX_DEVICES), Err("device_limit"), "one more than the file may hold");
        assert_eq!(may_store(false, true, MAX_DEVICES), Ok(()), "a paired device still gets a new session");
        assert_eq!(may_store(true, false, 0), Err("denied_peer"));
        assert_eq!(may_store(true, true, 0), Err("denied_peer"));
    }

    /// The second check behind the gate, where a device would become a paired one.
    #[tokio::test]
    async fn the_guarded_store_refuses_a_removed_device() {
        let files = test_files("guard");
        pair(&files, &[(1, Some("laptop")), (2, None)], &[]).await;
        let gate = Arc::new(Gate::new(HashSet::from([fp(1)]), HashSet::new()));
        let mut store = GuardedConnections { inner: files.open_devices().unwrap(), gate };
        let conn = |b: u8, name: &str| ap_client::ConnectionInfo {
            fingerprint: fp(b), name: Some(name.into()), cached_at: 1, last_connected_at: 2, transport_state: None,
        };
        assert!(store.get(&fp(1)).await.is_none(), "a removed device was treated as paired");
        assert!(store.get(&fp(2)).await.is_some());
        assert!(store.save(conn(1, "laptop")).await.is_err(), "a removed device was stored again");
        store.save(conn(3, "new\u{202e}\n one")).await.unwrap();
        let stored: Vec<_> = files.open_devices().unwrap().summaries().into_iter().map(|c| (c.fingerprint.0[0], c.name)).collect();
        assert_eq!(stored, [(1, Some("laptop".to_string())), (2, None), (3, Some("new one".to_string()))], "the name is cleaned");
        remove_test_files(&files);
    }

    #[test]
    fn names_and_shown_text_carry_nothing_hidden() {
        assert_eq!(clean_name("  laptop  ").as_deref(), Some("laptop"));
        assert_eq!(clean_name("lap\u{202e}top\u{200b}\r\n").as_deref(), Some("laptop"));
        assert_eq!(clean_name(" \u{feff}\t "), None);
        assert_eq!(clean_name(&"x".repeat(100)).map(|n| n.len()), Some(40));
        assert_eq!(clean_text("a\u{1b}[31mb", 80), "a[31mb");
        assert_eq!(clean_text(&"é".repeat(100), 80).chars().count(), 80);
    }

    /// A query comes from a device and ends up as an argument of `bw` and a line in the
    /// history: anything but a short line of visible text is refused before either.
    #[tokio::test]
    async fn a_query_that_is_not_a_short_visible_line_never_reaches_bw() {
        let (mut core, mut done, _locks) = test_core();
        core.session = Some(session());
        let device = fp(8);
        let bad = [String::new(), "a".repeat(MAX_QUERY_BYTES + 1), "github.com\n--session x".to_string(),
                   "git\u{202e}hub".to_string(), "x\0y".to_string()];
        for query in bad {
            let (tx, mut rx) = oneshot::channel();
            core.on_credential_request(CredentialQuery::Search(query), device, tx);
            assert!(rx.try_recv().is_ok_and(|r| !r.approved), "not refused at once");
        }
        assert!(core.looking.is_empty() && done.try_recv().is_err(), "a lookup was started");

        let (tx, mut rx) = oneshot::channel();
        core.on_credential_request(CredentialQuery::Search("a".repeat(MAX_QUERY_BYTES)), device, tx);
        assert!(rx.try_recv().is_err(), "the longest allowed query was refused");
        assert_eq!(core.looking.get(&device), Some(&1));
    }

    /// Every decision reaches its request: approve starts the release, deny answers no. Guards
    /// the command match against a catch-all arm above it. "Allow N minutes" rides along with
    /// the release; the window itself opens only when the secret has gone out.
    #[tokio::test]
    async fn decisions_reach_their_requests() {
        let (mut core, mut done, _locks) = test_core();
        core.session = Some(session());
        let device = IdentityFingerprint([9; 32]);
        let info = || ItemInfo { id: "item-1".into(), name: "GitHub".into(), username: None, uri: None, domain: None, has_totp: false };
        let pending = |tx| Pending { identity: device, item_id: "item-1".into(), reply: tx, deadline: Instant::now() + REQUEST_TIMEOUT };

        let (tx, _rx) = oneshot::channel();
        core.pending.insert(1, (pending(tx), info()));
        core.on_cmd(Cmd::Decide { id: 1, decision: "approve_for".into(), minutes: Some(5), mobile: Some("device-ticket".into()) }).await;
        assert!(core.pending.is_empty(), "approve takes the request");
        assert!(core.approvals.is_empty(), "no window before the secret has gone out");
        let released = tokio::time::timeout(Duration::from_secs(5), done.recv()).await.unwrap().expect("a release");
        assert!(matches!(&released, Done::Released { id: 1, grant: Grant::User { window: Some(_) }, about, .. } if about["mobile"] == "device-ticket"),
                "release carries the winning decision's ticket and the window that was asked for");
        // This `bw` returns nothing, so no secret went out: the approval leaves no window.
        core.on_done(released).await;
        assert!(core.approvals.is_empty(), "a release that failed left a window");

        let (tx, rx) = oneshot::channel();
        core.pending.insert(2, (pending(tx), info()));
        core.on_cmd(Cmd::Decide { id: 2, decision: "deny".into(), minutes: None, mobile: None }).await;
        assert!(!rx.await.unwrap().approved, "deny answers no");

        let (tx, rx) = oneshot::channel();
        let mut stale = pending(tx);
        stale.deadline = Instant::now();
        core.pending.insert(3, (stale, info()));
        core.on_cmd(Cmd::Decide { id: 3, decision: "approve".into(), minutes: None, mobile: None }).await;
        assert!(!rx.await.unwrap().approved, "expiry wins even before the next timeout tick");
    }

    /// Offline, the sync is tried again by itself with a growing wait; a sync that works, a
    /// login problem, or a lock stops the retries. Retry keeps its place in the backoff.
    #[tokio::test]
    async fn offline_sync_retries_by_itself_until_it_works() {
        let (mut core, _done, _locks) = test_core();
        core.session = Some(session());
        let synced = |sync| Done::Synced { epoch: 0, sync, keys: Ok(Vec::new()) };
        core.syncing = true;
        core.on_done(synced(Some("offline"))).await;
        assert_eq!(core.retry_sync.map(|(_, w)| w), Some(SYNC_RETRY_FIRST), "first failure: retry soon");
        assert!(!core.syncing && core.has_deadlines(), "the tick runs for the retry");
        core.on_done(synced(Some("timeout"))).await;
        assert_eq!(core.retry_sync.map(|(_, w)| w), Some(SYNC_RETRY_FIRST * 2), "then back off");
        for _ in 0..10 {
            core.on_done(synced(Some("offline"))).await;
        }
        assert_eq!(core.retry_sync.map(|(_, w)| w), Some(SYNC_RETRY_MAX), "capped");

        core.retry_sync = Some((Instant::now(), SYNC_RETRY_MAX));
        core.on_tick();
        assert!(core.syncing, "due: the tick starts the sync");
        core.start_sync();
        core.on_done(synced(None)).await;
        assert!(core.retry_sync.is_none() && !core.has_deadlines(), "back online: retries stop");

        core.on_done(synced(Some("login"))).await;
        assert!(core.retry_sync.is_none(), "a login problem needs you; no retry");

        core.on_done(synced(Some("offline"))).await;
        core.lock_all(None).await;
        assert!(core.retry_sync.is_none() && !core.syncing, "lock stops retries");
    }

    /// With "work from the offline copy" off, a failed sync refuses requests until one works.
    #[tokio::test]
    async fn offline_copy_off_refuses_while_stale() {
        let (mut core, _done, _locks) = test_core();
        core.session = Some(session());
        let synced = |sync| Done::Synced { epoch: 0, sync, keys: Ok(Vec::new()) };
        core.on_done(synced(Some("offline"))).await;
        assert!(!core.offline_blocked(), "default: the offline copy is used");
        core.on_cmd(Cmd::Config { offline_ok: false }).await;
        assert!(core.offline_blocked(), "off and stale: refused");
        core.on_done(synced(None)).await;
        assert!(!core.offline_blocked(), "a sync that works lifts it");
        core.on_done(synced(Some("offline"))).await;
        core.lock_all(None).await;
        assert!(!core.stale, "a lock forgets the state; the next unlock syncs again");
    }

    #[tokio::test]
    async fn lock_denies_everything_waiting_and_forgets_approvals() {
        let (mut core, _done, _locks) = test_core();
        core.session = Some(session());
        let device = IdentityFingerprint([7; 32]);
        let (tx, rx) = oneshot::channel();
        let info = ItemInfo { id: "item-1".into(), name: "GitHub".into(), username: None, uri: None, domain: None, has_totp: false };
        core.pending.insert(1, (Pending { identity: device, item_id: "item-1".into(), reply: tx, deadline: Instant::now() + REQUEST_TIMEOUT }, info));
        core.approvals.insert((device, "item-1".into()), (Instant::now() + Duration::from_secs(600), 600, "GitHub".into()));
        core.lock_all(None).await;
        assert!(!rx.await.unwrap().approved);
        assert!(core.session.is_none() && core.pending.is_empty() && core.approvals.is_empty());

        // A decision that arrives for a request the lock already denied does nothing.
        core.on_cmd(Cmd::Decide { id: 1, decision: "approve".into(), minutes: None, mobile: None }).await;
        assert!(core.session.is_none());
    }
}
