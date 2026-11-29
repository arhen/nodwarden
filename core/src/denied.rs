//! Devices that were removed here and may not come back under the same identity.
//!
//! Removing a device takes it out of the connection file. A device that still holds a
//! reusable pairing token could pair again at once, and Agent Access has no record of which
//! token a device used (see `edit_pairings` in main.rs). So removal does not guess at a token to
//! delete; it writes the device's identity fingerprint here, and the relay wrapper drops
//! everything that fingerprint sends, before the Agent Access client sees it.
//!
//! What this does not do: a device that keeps its token and makes itself a new identity is
//! a new device. Only deleting the token (or "revoke all") stops that. The panel is told
//! which tokens are left when a device is removed, so it can say so.
//!
//! Lifecycle of an entry:
//! - added when a paired device is removed, never for an id that is not paired;
//! - taken out by `allow_device` (the owner wants that device back);
//! - all taken out by `revoke_all`: no token is left then, so nothing can pair, and tokens
//!   made afterwards are only held by devices the owner gives them to;
//! - the oldest is dropped when the list is full (`MAX_DENIED`), and the panel is told.
//!
//! The file is `~/.nodwarden/denied-peers.json`, private, written in one step. It holds no
//! secret. If it exists but can't be read, no relay client is started: forgetting who was
//! removed would let them back in.

use std::collections::HashSet;
use std::path::Path;

use ap_client::IdentityFingerprint;
use serde::{Deserialize, Serialize};

/// The most entries kept. One is added per removed device, so this is years of removals.
pub const MAX_DENIED: usize = 256;

const UNREADABLE: &str = "denied_list_unreadable";
const UNWRITABLE: &str = "denied_list_unwritable";

/// One removed device: its fingerprint (64 lowercase hex), the name it had, and when.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    pub at: u64,
}

#[derive(Default, Serialize, Deserialize)]
struct OnDisk {
    #[serde(default)]
    denied: Vec<Entry>,
}

/// The removed devices, oldest first.
#[derive(Debug, Default)]
pub struct Denied {
    entries: Vec<Entry>,
}

/// A device id as the panel sends it: exactly 64 lowercase hex characters.
pub fn parse_fingerprint(id: &str) -> Option<IdentityFingerprint> {
    if id.len() != 64 || !id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let bytes: [u8; 32] = hex::decode(id).ok()?.try_into().ok()?;
    Some(IdentityFingerprint(bytes))
}

impl Denied {
    /// Reads the list. No file: an empty list. A file that can't be read, is too large or
    /// too long, or holds anything that is not a fingerprint: an error, never a shorter list.
    pub fn load(path: &Path) -> Result<Self, &'static str> {
        match std::fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(_) => return Err(UNREADABLE),
            Ok(_) => {}
        }
        let bytes = crate::storage::read_private(path).map_err(|_| UNREADABLE)?;
        let file: OnDisk = serde_json::from_slice(&bytes).map_err(|_| UNREADABLE)?;
        if file.denied.len() > MAX_DENIED || file.denied.iter().any(|e| parse_fingerprint(&e.id).is_none()) {
            return Err(UNREADABLE);
        }
        Ok(Self { entries: file.denied })
    }

    pub fn save(&self, path: &Path) -> Result<(), &'static str> {
        let json = serde_json::to_vec(&OnDisk { denied: self.entries.clone() }).map_err(|_| UNWRITABLE)?;
        crate::storage::write_private(path, json).map_err(|_| UNWRITABLE)
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    pub fn contains(&self, id: &str) -> bool {
        self.entries.iter().any(|e| e.id == id)
    }

    /// The fingerprints, for the relay wrapper.
    pub fn fingerprints(&self) -> HashSet<IdentityFingerprint> {
        self.entries.iter().filter_map(|e| parse_fingerprint(&e.id)).collect()
    }

    /// Adds a device. Returns the entry that had to go to make room, if the list was full.
    /// An id that is not a fingerprint is not added.
    pub fn add(&mut self, id: &str, name: Option<String>, now: u64) -> Option<Entry> {
        parse_fingerprint(id)?;
        self.entries.retain(|e| e.id != id);
        self.entries.push(Entry { id: id.to_owned(), name, at: now });
        (self.entries.len() > MAX_DENIED).then(|| self.entries.remove(0))
    }

    /// Lets a device pair again. False when it was not on the list.
    pub fn remove(&mut self, id: &str) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e.id != id);
        self.entries.len() != before
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: usize) -> String {
        format!("{n:064x}")
    }

    fn temp_file(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("nw-denied-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d.join("denied-peers.json")
    }

    #[test]
    fn only_a_whole_lowercase_fingerprint_is_an_id() {
        assert_eq!(parse_fingerprint(&"ab".repeat(32)), Some(IdentityFingerprint([0xab; 32])));
        let bad: Vec<String> = vec![
            String::new(), "ab".into(), "AB".repeat(32), "ab".repeat(33), "zz".repeat(32),
            format!("{} ", "ab".repeat(31)), "../../etc/passwd".into(),
        ];
        for bad in &bad {
            assert_eq!(parse_fingerprint(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_list_survives_a_restart_and_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let file = temp_file("roundtrip");
        assert!(Denied::load(&file).unwrap().entries().is_empty(), "no file: nobody is denied");
        let mut d = Denied::default();
        assert_eq!(d.add(&id(1), Some("laptop".into()), 10), None);
        assert_eq!(d.add(&id(2), None, 20), None);
        assert_eq!(d.add("not-a-fingerprint", None, 30), None);
        d.save(&file).unwrap();
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);

        let back = Denied::load(&file).unwrap();
        assert_eq!(back.entries(), [Entry { id: id(1), name: Some("laptop".into()), at: 10 }, Entry { id: id(2), name: None, at: 20 }]);
        assert!(back.contains(&id(1)) && !back.contains(&id(3)) && !back.contains("not-a-fingerprint"));
        assert_eq!(back.fingerprints().len(), 2);
        std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_damaged_list_is_an_error_not_an_empty_list() {
        let file = temp_file("damaged");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        let too_many: Vec<String> = (0..=MAX_DENIED).map(|n| format!(r#"{{"id":"{}","at":1}}"#, id(n))).collect();
        let damaged: Vec<String> = vec![
            String::new(),
            "not json".into(),
            r#"{"denied":"all"}"#.into(),
            r#"{"denied":[{"id":"short","at":1}]}"#.into(),
            format!(r#"{{"denied":[{}]}}"#, too_many.join(",")),
        ];
        for (n, content) in damaged.iter().enumerate() {
            std::fs::write(&file, content).unwrap();
            assert_eq!(Denied::load(&file).err(), Some(UNREADABLE), "damaged file {n} was accepted");
        }
        std::fs::write(&file, r#"{"denied":[]}"#).unwrap();
        assert!(Denied::load(&file).is_ok());
        std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
    }

    #[test]
    fn the_list_is_bounded_and_says_what_it_dropped() {
        let mut d = Denied::default();
        for n in 0..MAX_DENIED {
            assert_eq!(d.add(&id(n), None, n as u64), None);
        }
        // Removing the same device again moves it to the end; the list does not grow.
        assert_eq!(d.add(&id(0), None, 999), None);
        assert_eq!(d.entries().len(), MAX_DENIED);
        // Full: the oldest goes, and the caller learns which.
        let dropped = d.add(&id(MAX_DENIED), None, 1000).expect("the list was full");
        assert_eq!(dropped.id, id(1));
        assert_eq!(d.entries().len(), MAX_DENIED);
        assert!(d.contains(&id(0)) && d.contains(&id(MAX_DENIED)) && !d.contains(&id(1)));

        assert!(d.remove(&id(0)) && !d.remove(&id(0)), "allowed again once");
        assert!(!d.contains(&id(0)));
    }
}
