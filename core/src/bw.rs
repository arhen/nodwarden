//! Runs the Bitwarden CLI without exposing the vault session.
//!
//! `bw` is a Node script, and macOS lets same-user processes read the
//! environment of non-platform binaries (`ps eww`). So the session is never put
//! in `bw`'s environment or argv: `node` runs a tiny loader that reads the
//! session from its stdin, sets `process.env.BW_SESSION` inside the process,
//! and then loads `bw`. `ps` sees neither.
//!
//! `node` and `bw.js` are resolved once at start to absolute real paths. Every
//! directory walked through on the way, and the files themselves, must be ones
//! no other user can change (see `resolve_trusted`).
//!
//! `bw` gets a small environment of its own, not this process's (see `child_env`): nothing
//! in it can make `node` load other code, and its PATH holds only the directory of the
//! trusted `node` and the system's.
//!
//! What `bw` prints on stderr never leaves this module. Callers get a reason code.

use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

const LOADER: &str = r#"
const fs = require('fs');
const buf = Buffer.alloc(512); let n = 0;
for (;;) { const r = fs.readSync(0, buf, n, 1, null); if (r === 0 || buf[n] === 10) break; n += r; if (n >= buf.length) break; }
process.env.BW_SESSION = buf.toString('utf8', 0, n); buf.fill(0);
const script = process.argv[1];
process.argv = [process.argv[0], script, ...process.argv.slice(2)];
require(script);
"#;

const TIMEOUT: Duration = Duration::from_secs(30);
/// macOS `admin` group. Its members can use sudo, so a directory they can write
/// (Homebrew's `/opt/homebrew/bin` is 775 user:admin) gives them nothing new.
const ADMIN_GID: u32 = 80;
/// The most of `bw`'s stdout that is kept. `list items` is the whole vault, so this is far
/// above any real one; beyond it the run fails instead of filling memory.
const MAX_STDOUT: usize = 256 * 1024 * 1024;
/// The most of its stderr that is kept. It only picks a reason code; the rest is read and dropped.
const MAX_STDERR: usize = 64 * 1024;
/// What `bw` may inherit from this process: where its data is, and how text is encoded.
/// Everything else is dropped. In particular `NODE_OPTIONS`, `NODE_PATH` and `DYLD_*` (they
/// load code into `node`), `BW_SESSION`, and whatever secrets the parent's environment holds.
const PASS_ENV: [&str; 7] = ["HOME", "USER", "LOGNAME", "TMPDIR", "LANG", "LC_ALL", "LC_CTYPE"];
/// Where `bw` may look for programs, after the directory of the trusted `node`.
const SYSTEM_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";

fn process_env(key: &str) -> Option<OsString> {
    std::env::var_os(key)
}

/// The whole environment of a `bw` run. `get` reads this process's environment.
fn child_env(node: &Path, get: impl Fn(&str) -> Option<OsString>) -> Vec<(OsString, OsString)> {
    use std::os::unix::ffi::OsStrExt;
    let mut env: Vec<(OsString, OsString)> = PASS_ENV
        .iter()
        .filter_map(|&k| get(k).filter(|v| !v.is_empty()).map(|v| (OsString::from(k), v)))
        .collect();
    // Never the inherited PATH. The directory of `node` passed `resolve_trusted`; one with a
    // `:` in its name would read as two entries, so it is left out.
    let mut path = OsString::new();
    if let Some(dir) = node.parent().filter(|d| d.is_absolute() && !d.as_os_str().as_bytes().contains(&b':')) {
        path.push(dir);
        path.push(":");
    }
    path.push(SYSTEM_PATH);
    env.push(("PATH".into(), path));
    env.push(("BW_NOINTERACTION".into(), "true".into()));
    env
}

/// Why `bw` could not be run to the end. Only the code is logged or shown, never the
/// operating system's text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Spawn,
    Stdin,
    Pipes,
    Io,
    Timeout,
}

impl Failure {
    pub fn code(self) -> &'static str {
        match self {
            Failure::Spawn => "bw_spawn",
            Failure::Stdin => "bw_stdin",
            Failure::Pipes => "bw_pipes",
            Failure::Io => "bw_io",
            Failure::Timeout => "bw_timeout",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Bw {
    pub node: PathBuf,
    pub script: PathBuf,
    /// The environment every `bw` run gets, fixed when the tools were resolved.
    env: Vec<(OsString, OsString)>,
}

impl Bw {
    /// A `Bw` for tests, from paths that are not checked.
    #[cfg(test)]
    pub(crate) fn unchecked(node: PathBuf, script: PathBuf) -> Self {
        Self { env: child_env(&node, process_env), node, script }
    }

    /// Finds `node` and the real `bw.js`. NodWarden passes both as absolute paths in
    /// `NODWARDEN_NODE` / `NODWARDEN_BW`; PATH is the fallback when aac-core is run by hand.
    pub fn resolve() -> Result<Self, String> {
        let find = |var: &str, name: &str| match std::env::var_os(var).filter(|v| !v.is_empty()) {
            Some(p) => Ok(PathBuf::from(p)),
            None => which(name).ok_or(format!("{name} not found on PATH")),
        };
        Self::from_paths(&find("NODWARDEN_NODE", "node")?, &find("NODWARDEN_BW", "bw")?)
    }

    fn from_paths(node: &Path, bw: &Path) -> Result<Self, String> {
        let node = resolve_trusted(node)?;
        let script = resolve_trusted(bw)?;
        check_node_script(&script)?;
        Ok(Self { env: child_env(&node, process_env), node, script })
    }

    /// Runs `bw <args>` with the session given through stdin. Output is zeroized on drop.
    pub async fn run(&self, session: Option<&SecretString>, args: &[&str]) -> Result<Output, Failure> {
        let mut cmd = tokio::process::Command::new(&self.node);
        // With the vault server unreachable, bw leaves one rejected promise unhandled (its
        // server-config fetch). Node's default for that is to exit before bw prints anything,
        // so even `list items` from the local copy fails. As a warning, bw works offline.
        cmd.arg("--unhandled-rejections=warn").arg("-e").arg(LOADER).arg(&self.script).args(args);
        // Only `child_env`: nothing else of this process's environment reaches `bw`.
        cmd.env_clear()
            .envs(self.env.iter().map(|var| (&var.0, &var.1)))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = cmd.spawn().map_err(|_| Failure::Spawn)?;
        if let Some(mut stdin) = child.stdin.take() {
            let line = Zeroizing::new(format!("{}\n", session.map(|s| s.expose_secret()).unwrap_or("")));
            stdin.write_all(line.as_bytes()).await.map_err(|_| Failure::Stdin)?;
        }
        let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
            return Err(Failure::Pipes);
        };
        let work = async {
            let (out, err, status) =
                tokio::join!(read_zeroizing(stdout, MAX_STDOUT), read_capped(stderr, MAX_STDERR), child.wait());
            Ok::<_, std::io::Error>((out?, err, status?))
        };
        // On timeout `child` is dropped at the end of this function, which kills it.
        let (stdout, stderr, status) = tokio::time::timeout(TIMEOUT, work)
            .await
            .map_err(|_| Failure::Timeout)?
            .map_err(|_| Failure::Io)?;
        let stderr = Zeroizing::new(String::from_utf8_lossy(&stderr).into_owned());
        Ok(Output { ok: status.success(), stdout, stderr })
    }

    /// Locks bw so a session copied from anywhere stops working. Tries twice; the result is
    /// returned so a failure can be reported instead of silently claiming "locked" (#15).
    pub async fn lock(&self) -> bool {
        for _ in 0..2 {
            if matches!(self.run(None, &["lock"]).await, Ok(o) if o.ok) {
                return true;
            }
        }
        false
    }
}

/// What a failed `bw` run means, read from its stderr: "locked", "login", "offline" or
/// "failed". Only this code leaves the module: the text itself is neither shown nor logged,
/// since `bw` can quote what it was asked for.
fn reason(stderr: &str) -> &'static str {
    let s = stderr.to_ascii_lowercase();
    let any = |words: &[&str]| words.iter().any(|w| s.contains(w));
    if any(&["vault is locked", "master password"]) {
        "locked"
    } else if any(&["invalid_grant", "not logged in", "unauthenticated", "statuscode: 401", "status: 401"]) {
        "login"
    } else if any(&["unable to fetch", "econnrefused", "enotfound", "etimedout", "econnreset", "eai_again",
                    "fetch failed", "network", "statuscode: 5", "status: 5"]) {
        "offline"
    } else {
        "failed"
    }
}

/// Why `bw get item` failed, read from its stderr: "locked", "ambiguous" (more than one
/// item matches) or "not_found".
fn lookup_reason(stderr: &str) -> &'static str {
    let s = stderr.to_ascii_lowercase();
    if s.contains("locked") || s.contains("master password") {
        "locked"
    } else if s.contains("more than one result") {
        "ambiguous"
    } else {
        "not_found"
    }
}

/// Reads to the end and keeps at most `max` bytes. It goes on reading past that, so the
/// child never blocks on a full pipe.
async fn read_capped<R: AsyncRead + Unpin>(mut r: R, max: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match r.read(&mut chunk).await {
            Ok(0) | Err(_) => return out,
            Ok(n) => {
                let room = max.saturating_sub(out.len());
                out.extend_from_slice(&chunk[..n.min(room)]);
            }
        }
    }
}

/// Reads to the end without leaving plaintext behind: a plain `Vec` frees its old
/// buffer unwiped every time it grows, and `bw list items` is the whole decrypted vault.
/// More than `max` bytes is an error, reported once the stream ends: what is over the limit
/// is read and dropped, so the child is not left blocked on a full pipe.
async fn read_zeroizing<R: AsyncRead + Unpin>(mut r: R, max: usize) -> std::io::Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(64 * 1024));
    let mut chunk = Zeroizing::new([0u8; 16 * 1024]);
    let mut over = false;
    loop {
        let n = r.read(&mut chunk[..]).await?;
        if n == 0 {
            return if over { Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "output too large")) } else { Ok(out) };
        }
        if over || out.len() + n > max {
            over = true;
            continue;
        }
        if out.len() + n > out.capacity() {
            let mut bigger = Zeroizing::new(Vec::with_capacity((out.capacity() * 2).max(out.len() + n)));
            bigger.extend_from_slice(&out);
            out = bigger; // the old buffer is wiped as it drops
        }
        out.extend_from_slice(&chunk[..n]);
    }
}

/// A string from JSON that is wiped from memory when dropped.
/// (`zeroize` has no serde support, so `Zeroizing<String>` can't be deserialized directly.)
pub struct Secret(pub Zeroizing<String>);

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(Secret(Zeroizing::new(String::deserialize(d)?)))
    }
}

impl Secret {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

pub struct Output {
    pub ok: bool,
    pub stdout: Zeroizing<Vec<u8>>,
    /// Private: read only by the two methods below, and wiped when dropped.
    stderr: Zeroizing<String>,
}

impl Output {
    /// Why the run failed: "locked", "login", "offline" or "failed".
    pub fn reason(&self) -> &'static str {
        reason(&self.stderr)
    }

    /// Why `bw get item` failed: "locked", "ambiguous" or "not_found".
    pub fn lookup_reason(&self) -> &'static str {
        lookup_reason(&self.stderr)
    }
}

/// The one resolver for the tools both sides run (#23). `aac-core --tools` prints this as JSON
/// and the app uses it, so the trust check lives in one place. Each entry: where it was found on
/// PATH and the trusted real path, or why it was refused.
pub fn tools_report() -> serde_json::Value {
    let one = |name: &str| match which(name) {
        None => serde_json::json!({"error": format!("{name} not found on PATH")}),
        Some(found) => match resolve_trusted(&found) {
            Ok(real) => serde_json::json!({"found": found, "real": real}),
            Err(e) => serde_json::json!({"found": found, "error": e}),
        },
    };
    serde_json::json!({"node": one("node"), "bw": one("bw"), "bwbio": one("bwbio")})
}

fn which(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|d| d.join(name))
        .find(|p| p.is_file())
}

/// The loader `require()`s the script, so it must be the Node build of the CLI (npm,
/// Homebrew). The standalone download is a native binary: it can only take the session
/// through its environment, which other processes can read.
fn check_node_script(script: &Path) -> Result<(), String> {
    use std::io::Read;
    let mut head = [0u8; 128];
    let n = std::fs::File::open(script)
        .and_then(|mut f| f.read(&mut head))
        .map_err(|e| format!("{}: {e}", script.display()))?;
    let first = head[..n].split(|b| *b == b'\n').next().unwrap_or_default();
    if first.starts_with(b"#!") && first.windows(4).any(|w| w == b"node") {
        return Ok(());
    }
    Err(format!(
        "{} is not the Node.js build of the Bitwarden CLI; install it with npm or Homebrew",
        script.display()
    ))
}

/// Whether nobody but root, `me` and administrators can change this file or directory.
fn trusted(uid: u32, gid: u32, mode: u32, is_dir: bool, me: u32) -> Result<(), &'static str> {
    if uid != 0 && uid != me {
        return Err("is owned by another user");
    }
    // In a sticky directory (/tmp) others can add entries but not replace ours,
    // and every entry we go on to use is checked for its owner.
    let sticky = is_dir && mode & 0o1000 != 0;
    let group_writable = mode & 0o020 != 0 && gid != ADMIN_GID;
    if (group_writable || mode & 0o002 != 0) && !sticky {
        return Err("is writable by other users");
    }
    Ok(())
}

/// `realpath(3)` that also refuses the result if another user could redirect it: every
/// directory walked through (including the ones that hold a symlink on the way) and the
/// file itself must pass `trusted`. The owner's own directories (e.g. `~/.n/bin`) are
/// accepted: a same-user attacker is out of scope.
pub fn resolve_trusted(p: &Path) -> Result<PathBuf, String> {
    use std::os::unix::fs::MetadataExt;
    let me = unsafe { libc::getuid() };
    let check = |path: &Path, m: &std::fs::Metadata| {
        trusted(m.uid(), m.gid(), m.mode(), m.is_dir(), me)
            .map_err(|why| format!("{} {why}; refusing to run {}", path.display(), p.display()))
    };
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().map_err(|e| e.to_string())?.join(p)
    };
    let push = |todo: &mut Vec<OsString>, path: &Path| {
        todo.extend(path.components().rev().filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_os_string()),
            Component::ParentDir => Some("..".into()),
            _ => None,
        }));
    };
    let mut todo = Vec::new();
    push(&mut todo, &abs);
    let mut cur = PathBuf::from("/");
    let mut meta = std::fs::symlink_metadata(&cur).map_err(|e| format!("/: {e}"))?;
    check(&cur, &meta)?;
    let mut links = 0;
    while let Some(name) = todo.pop() {
        if name == ".." {
            cur.pop();
            continue;
        }
        let next = cur.join(&name);
        let m = std::fs::symlink_metadata(&next).map_err(|e| format!("{}: {e}", next.display()))?;
        if m.file_type().is_symlink() {
            links += 1;
            if links > 40 {
                return Err(format!("{}: too many symlinks", p.display()));
            }
            let target = std::fs::read_link(&next).map_err(|e| format!("{}: {e}", next.display()))?;
            if target.is_absolute() {
                cur = PathBuf::from("/");
            }
            push(&mut todo, &target);
            continue;
        }
        check(&next, &m)?;
        cur = next;
        meta = m;
    }
    if !meta.is_file() {
        return Err(format!("{} is not a file", p.display()));
    }
    Ok(cur)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let d = std::env::temp_dir().join(format!("nw-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            Self(d)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn chmod(p: &Path, mode: u32) {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn rejects_world_writable_dir() {
        let d = TempDir::new("ww");
        let f = d.0.join("bw");
        std::fs::write(&f, "x").unwrap();
        chmod(&d.0, 0o777);
        assert!(resolve_trusted(&f).is_err());
        chmod(&d.0, 0o755);
        assert_eq!(resolve_trusted(&f).unwrap(), std::fs::canonicalize(&f).unwrap());
    }

    #[test]
    fn rejects_symlink_kept_in_a_writable_dir() {
        // The real file is fine, but anyone could repoint the link that leads to it.
        let d = TempDir::new("link");
        let (safe, open) = (d.0.join("safe"), d.0.join("open"));
        std::fs::create_dir_all(&safe).unwrap();
        std::fs::create_dir_all(&open).unwrap();
        std::fs::write(safe.join("bw.js"), "x").unwrap();
        std::os::unix::fs::symlink("../safe/bw.js", open.join("bw")).unwrap();
        assert!(resolve_trusted(&open.join("bw")).is_ok());
        chmod(&open, 0o777);
        assert!(resolve_trusted(&open.join("bw")).is_err());
        chmod(&open, 0o755);
    }

    #[test]
    fn trust_rules() {
        let me = 501;
        assert!(trusted(me, 20, 0o755, true, me).is_ok());
        assert!(trusted(0, 0, 0o755, true, me).is_ok());
        // Another user's file, even when not writable by anyone else.
        assert!(trusted(502, 20, 0o755, false, me).is_err());
        // Group staff is every user; group admin can already sudo (Homebrew dirs are 775 :admin).
        assert!(trusted(me, 20, 0o775, true, me).is_err());
        assert!(trusted(me, ADMIN_GID, 0o775, true, me).is_ok());
        assert!(trusted(me, ADMIN_GID, 0o777, true, me).is_err());
        // Sticky directories (/tmp) are fine to pass through; sticky means nothing on a file.
        assert!(trusted(0, 0, 0o1777, true, me).is_ok());
        assert!(trusted(me, 20, 0o1777, false, me).is_err());
    }

    #[test]
    fn finds_bw_behind_a_homebrew_style_symlink_chain() {
        // bin/bw -> ../libexec/bin/bw -> ../lib/build/bw.js. The real file is named bw.js and
        // sits in a directory that is not on PATH, so both tools must be taken by path.
        let d = TempDir::new("brew");
        for sub in ["bin", "libexec/bin", "libexec/lib/build"] {
            std::fs::create_dir_all(d.0.join(sub)).unwrap();
        }
        let js = d.0.join("libexec/lib/build/bw.js");
        std::fs::write(&js, "#!/usr/bin/env node\n").unwrap();
        std::os::unix::fs::symlink("../lib/build/bw.js", d.0.join("libexec/bin/bw")).unwrap();
        std::os::unix::fs::symlink("../libexec/bin/bw", d.0.join("bin/bw")).unwrap();
        let node = d.0.join("bin/node");
        std::fs::write(&node, "").unwrap();
        let bw = Bw::from_paths(&node, &d.0.join("bin/bw")).unwrap();
        assert_eq!(bw.script, std::fs::canonicalize(&js).unwrap());
        assert_eq!(bw.node, std::fs::canonicalize(&node).unwrap());
    }

    #[test]
    fn refuses_a_native_bw_binary() {
        let d = TempDir::new("native");
        let (node, bw) = (d.0.join("node"), d.0.join("bw"));
        std::fs::write(&node, "").unwrap();
        std::fs::write(&bw, [0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0x00, 0x00, 0x01]).unwrap();
        let err = Bw::from_paths(&node, &bw).unwrap_err();
        assert!(err.contains("not the Node.js build"), "{err}");
    }

    #[test]
    fn failures_are_told_apart() {
        let tunnel = "Unable to fetch ServerConfig from https://vault.example/api ErrorResponse {\n  status: 530,\n  statusCode: 530";
        assert_eq!(reason(tunnel), "offline");
        assert_eq!(reason("request to https://vault.example failed, reason: getaddrinfo ENOTFOUND vault.example"), "offline");
        assert_eq!(reason("Error: invalid_grant"), "login");
        assert_eq!(reason("You are not logged in."), "login");
        assert_eq!(reason("Unexpected token in JSON"), "failed");
        assert_eq!(reason("Vault is locked."), "locked", "a session bw doesn't accept");
    }

    #[test]
    fn a_failed_lookup_is_a_code_never_the_text() {
        assert_eq!(lookup_reason("Vault is locked."), "locked");
        assert_eq!(lookup_reason("? Master password: [input is hidden]"), "locked");
        assert_eq!(lookup_reason("More than one result was found. Try getting a specific object by `id` instead."), "ambiguous");
        assert_eq!(lookup_reason("Not found."), "not_found");
        // Text that quotes the query stays inside the module: callers only ever see a code.
        let out = Output { ok: false, stdout: Zeroizing::new(Vec::new()), stderr: Zeroizing::new("Not found: hunter2@example".into()) };
        assert_eq!((out.lookup_reason(), out.reason()), ("not_found", "failed"));
        for f in [Failure::Spawn, Failure::Stdin, Failure::Pipes, Failure::Io, Failure::Timeout] {
            assert!(f.code().starts_with("bw_") && f.code().bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
        }
    }

    /// `bw` gets a small environment of its own: nothing that loads code into node, no
    /// session, no inherited PATH.
    #[test]
    fn bw_gets_only_the_allowed_environment() {
        let parent = |k: &str| -> Option<OsString> {
            match k {
                "HOME" => Some("/Users/someone".into()),
                "LANG" => Some("en_US.UTF-8".into()),
                "TMPDIR" => Some("".into()),
                "PATH" => Some("/tmp/planted:/usr/bin".into()),
                "NODE_OPTIONS" => Some("--require /tmp/planted/hook.js".into()),
                "NODE_PATH" => Some("/tmp/planted".into()),
                "DYLD_INSERT_LIBRARIES" => Some("/tmp/planted/lib.dylib".into()),
                "BW_SESSION" => Some("not-a-real-session".into()),
                "NODE_EXTRA_CA_CERTS" => Some("/tmp/planted/ca.pem".into()),
                _ => None,
            }
        };
        let env = child_env(Path::new("/opt/homebrew/Cellar/node/22/bin/node"), parent);
        let get = |k: &str| env.iter().find(|(name, _)| name == k).map(|(_, v)| v.to_string_lossy().into_owned());
        assert_eq!(get("HOME").as_deref(), Some("/Users/someone"));
        assert_eq!(get("LANG").as_deref(), Some("en_US.UTF-8"));
        assert_eq!(get("TMPDIR"), None, "an empty value is not passed on");
        assert_eq!(get("PATH").as_deref(), Some("/opt/homebrew/Cellar/node/22/bin:/usr/bin:/bin:/usr/sbin:/sbin"));
        assert_eq!(get("BW_NOINTERACTION").as_deref(), Some("true"));
        for dropped in ["NODE_OPTIONS", "NODE_PATH", "DYLD_INSERT_LIBRARIES", "BW_SESSION", "NODE_EXTRA_CA_CERTS"] {
            assert_eq!(get(dropped), None, "{dropped} reached bw");
        }
        assert!(env.iter().all(|(_, v)| !v.to_string_lossy().contains("planted")));
        // A directory whose name would split PATH in two is left out of it.
        let odd = child_env(Path::new("/opt/a:b/node"), |_| None);
        assert_eq!(odd.iter().find(|(k, _)| k == "PATH").map(|(_, v)| v.clone()), Some(SYSTEM_PATH.into()));
    }

    #[tokio::test]
    async fn output_is_read_whole_across_buffer_growth() {
        let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        let out = read_zeroizing(&data[..], data.len()).await.unwrap();
        assert_eq!(&out[..], &data[..]);
    }

    #[tokio::test]
    async fn output_is_bounded() {
        let data = vec![7u8; 100_000];
        assert!(read_zeroizing(&data[..], data.len() - 1).await.is_err(), "stdout over the limit was kept");
        // stderr: the start is kept, the rest is read and dropped.
        assert_eq!(read_capped(&data[..], 10).await, [7u8; 10]);
        assert_eq!(read_capped(&data[..], usize::MAX).await.len(), data.len());
    }

    /// The point of the loader (#1): `bw` gets the session and its arguments, and `ps` shows neither
    /// the session in argv nor in the environment. Needs a real `node`; skipped without one.
    #[tokio::test]
    async fn loader_passes_the_session_out_of_sight_of_ps() {
        let Some(node) = which("node") else {
            eprintln!("node not on PATH; skipped");
            return;
        };
        let d = TempDir::new("loader");
        let script = d.0.join("fake-bw.js");
        std::fs::write(
            &script,
            r#"#!/usr/bin/env node
const { execFileSync } = require('child_process');
const ps = execFileSync('/bin/ps', ['eww', '-o', 'command=', '-p', String(process.pid)]).toString();
console.log(JSON.stringify({ session: process.env.BW_SESSION, args: process.argv.slice(2), ps }));
"#,
        )
        .unwrap();
        let bw = Bw::unchecked(node, script);
        let marker = "c2Vzc2lvbi1tYXJrZXItbm90LWEtcmVhbC1rZXk=";
        let out = bw.run(Some(&SecretString::from(marker.to_owned())), &["get", "item", "--", "x y"]).await.unwrap();
        assert!(out.ok, "fake bw failed ({})", out.reason());
        #[derive(Deserialize)]
        struct Seen {
            session: String,
            args: Vec<String>,
            ps: String,
        }
        let seen: Seen = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(seen.session, marker);
        assert_eq!(seen.args, ["get", "item", "--", "x y"]);
        assert!(seen.ps.contains("fake-bw.js"), "ps did not show the process: {}", seen.ps);
        assert!(!seen.ps.contains(marker), "session visible to ps: {}", seen.ps);
    }
}
