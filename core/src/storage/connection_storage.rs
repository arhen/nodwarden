// Copied from bitwarden/agent-access v0.11.0 (crates/ap-cli/src/storage), Apache-2.0.
// Copyright Bitwarden Inc. Modified by NodWarden (see mod.rs): private atomic writes,
// bounded owner-checked reads, error text without parser output, `load_or_create_at`,
// `reset_at`, `summaries`, `count`, `contains`, `remove` and `rename`.

use std::fs;
use std::path::{Path, PathBuf};

use ap_client::{ClientError, ConnectionInfo, ConnectionStore, ConnectionUpdate};
use ap_noise::{MultiDeviceTransport, PersistentTransportState};
use ap_proxy_protocol::IdentityFingerprint;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tracing::debug;
use zeroize::Zeroizing;

/// Connection record stored in cache (serde representation).
///
/// Transport state is stored as CBOR bytes for serialization.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ConnectionRecord {
    remote_fingerprint: IdentityFingerprint,
    cached_at: u64,
    last_connected_at: u64,
    #[serde(default)]
    transport_state: Option<Vec<u8>>,
    #[serde(default)]
    name: Option<String>,
}

/// Cache data structure
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ConnectionCacheData {
    connections: Vec<ConnectionRecord>,
}

/// What NodWarden shows about a stored connection: who, its name and when. No key material,
/// and every record is listed, also one whose transport state can't be read (NodWarden).
#[derive(Debug, Clone)]
pub struct ConnectionSummary {
    pub fingerprint: IdentityFingerprint,
    pub name: Option<String>,
    pub cached_at: u64,
    pub last_connected_at: u64,
}

/// Convert a `ConnectionRecord` to a `ConnectionInfo`, deserializing transport state.
fn record_to_info(record: &ConnectionRecord) -> Result<ConnectionInfo, ClientError> {
    let transport_state = match &record.transport_state {
        Some(bytes) => {
            Some(PersistentTransportState::from_bytes(bytes).map(MultiDeviceTransport::from)?)
        }
        None => None,
    };

    Ok(ConnectionInfo {
        fingerprint: record.remote_fingerprint,
        name: record.name.clone(),
        cached_at: record.cached_at,
        last_connected_at: record.last_connected_at,
        transport_state,
    })
}

/// Convert a `ConnectionInfo` to a `ConnectionRecord`, serializing transport state.
fn info_to_record(info: &ConnectionInfo) -> Result<ConnectionRecord, ClientError> {
    let transport_bytes = match &info.transport_state {
        Some(transport) => Some(
            PersistentTransportState::from(transport)
                .to_bytes()
                .map_err(|_| {
                    ClientError::NoiseProtocol("Failed to serialize transport state".to_string())
                })?,
        ),
        None => None,
    };

    Ok(ConnectionRecord {
        remote_fingerprint: info.fingerprint,
        cached_at: info.cached_at,
        last_connected_at: info.last_connected_at,
        transport_state: transport_bytes,
        name: info.name.clone(),
    })
}

/// File-based connection cache implementation
///
/// Stores connections in a JSON file at ~/.access-protocol/connection_cache_{name}.json
pub struct FileConnectionCache {
    pub(crate) writes: std::sync::Arc<super::ClientWrites>,
    cache_path: PathBuf,
    data: ConnectionCacheData,
}

#[async_trait]
impl ConnectionStore for FileConnectionCache {
    async fn get(&self, fingerprint: &IdentityFingerprint) -> Option<ConnectionInfo> {
        self.data
            .connections
            .iter()
            .find(|s| s.remote_fingerprint == *fingerprint)
            .and_then(|record| match record_to_info(record) {
                Ok(info) => Some(info),
                Err(_) => {
                    debug!("Failed to deserialize a connection");
                    None
                }
            })
    }

    async fn save(&mut self, connection: ConnectionInfo) -> Result<(), ClientError> {
        let record = info_to_record(&connection)?;

        if let Some(existing) = self
            .data
            .connections
            .iter_mut()
            .find(|s| s.remote_fingerprint == connection.fingerprint)
        {
            *existing = record;
            debug!("Updated existing connection cache entry");
        } else {
            self.data.connections.push(record);
            debug!("Added new connection cache entry");
        }

        self.persist()?;
        Ok(())
    }

    async fn update(&mut self, update: ConnectionUpdate) -> Result<(), ClientError> {
        if let Some(connection) = self
            .data
            .connections
            .iter_mut()
            .find(|s| s.remote_fingerprint == update.fingerprint)
        {
            connection.last_connected_at = update.last_connected_at;
            self.persist()?;
            debug!("Updated last_connected_at for connection");
            Ok(())
        } else {
            Err(ClientError::ConnectionCache(
                "Connection not found".to_string(),
            ))
        }
    }

    async fn list(&self) -> Vec<ConnectionInfo> {
        self.data
            .connections
            .iter()
            .filter_map(|record| match record_to_info(record) {
                Ok(info) => Some(info),
                Err(_) => {
                    debug!("Failed to deserialize a connection");
                    None
                }
            })
            .collect()
    }
}

impl FileConnectionCache {
    /// Clear all cached connections.
    pub async fn clear(&mut self) -> Result<(), ClientError> {
        self.data.connections.clear();
        self.persist()?;
        debug!("Cleared all connection cache entries");
        Ok(())
    }

    /// Load or create connection cache
    pub fn load_or_create(cache_name: &str) -> Result<Self, ClientError> {
        Self::load_or_create_at(Self::default_cache_path(cache_name)?)
    }

    /// Load or create the connection cache kept in this file (NodWarden).
    pub fn load_or_create_at(cache_path: PathBuf) -> Result<Self, ClientError> {
        // `symlink_metadata`, not `exists`: a dangling symlink is something to refuse, not a
        // missing file to start over from.
        let data = if fs::symlink_metadata(&cache_path).is_ok() {
            debug!("Loading connection cache from {:?}", cache_path);
            Self::load_from_file(&cache_path)?
        } else {
            debug!("Creating new connection cache");
            ConnectionCacheData {
                connections: Vec::new(),
            }
        };

        Ok(Self { cache_path, data, writes: Default::default() })
    }

    /// Replace the file with an empty cache without reading it, so that every device can be
    /// forgotten even when the file is damaged (NodWarden).
    pub fn reset_at(cache_path: PathBuf) -> Result<(), ClientError> {
        Self { writes: Default::default(), cache_path, data: ConnectionCacheData { connections: Vec::new() } }.persist()
    }

    /// Every stored connection, without its transport state (NodWarden).
    pub fn summaries(&self) -> Vec<ConnectionSummary> {
        self.data
            .connections
            .iter()
            .map(|r| ConnectionSummary {
                fingerprint: r.remote_fingerprint,
                name: r.name.clone(),
                cached_at: r.cached_at,
                last_connected_at: r.last_connected_at,
            })
            .collect()
    }

    /// How many connections are stored (NodWarden).
    pub fn count(&self) -> usize {
        self.data.connections.len()
    }

    /// Whether a connection with this fingerprint is stored (NodWarden).
    pub fn contains(&self, fingerprint: &IdentityFingerprint) -> bool {
        self.data.connections.iter().any(|r| r.remote_fingerprint == *fingerprint)
    }

    /// Remove exactly this connection; the others are written back as they were stored.
    /// False when it was not there, and then nothing is written (NodWarden).
    pub fn remove(&mut self, fingerprint: &IdentityFingerprint) -> Result<bool, ClientError> {
        let before = self.data.connections.len();
        self.data.connections.retain(|r| r.remote_fingerprint != *fingerprint);
        if self.data.connections.len() == before {
            return Ok(false);
        }
        self.persist()?;
        Ok(true)
    }

    /// Rename exactly this connection, leaving its transport state as stored. False when it
    /// was not there (NodWarden).
    pub fn rename(
        &mut self,
        fingerprint: &IdentityFingerprint,
        name: Option<String>,
    ) -> Result<bool, ClientError> {
        let Some(record) = self
            .data
            .connections
            .iter_mut()
            .find(|r| r.remote_fingerprint == *fingerprint)
        else {
            return Ok(false);
        };
        record.name = name;
        self.persist()?;
        Ok(true)
    }

    /// Save cache to disk
    fn persist(&self) -> Result<(), ClientError> {
        let _live = self.writes.guard().map_err(|_| ClientError::ConnectionCache("pairing client retired".into()))?;
        // The JSON holds the transport keys of every device: wiped once written.
        let json = Zeroizing::new(
            serde_json::to_string_pretty(&self.data)
                .map_err(|_| ClientError::ConnectionCache("Serialization failed".to_string()))?,
        );

        super::write_private(&self.cache_path, json.as_bytes()).map_err(|e| {
            ClientError::ConnectionCache(format!("Failed to write cache file: {}", e.kind()))
        })?;

        debug!("Saved connection cache");
        Ok(())
    }

    /// Get default cache path (~/.access-protocol/connection_cache_{cache_name}.json)
    fn default_cache_path(cache_name: &str) -> Result<PathBuf, ClientError> {
        let home_dir = dirs::home_dir().ok_or_else(|| {
            ClientError::ConnectionCache("Could not find home directory".to_string())
        })?;

        let ap_dir = home_dir.join(".access-protocol");
        if !ap_dir.exists() {
            fs::create_dir_all(&ap_dir).map_err(|e| {
                ClientError::ConnectionCache(format!(
                    "Failed to create .access-protocol directory: {}",
                    e.kind()
                ))
            })?;
        }

        Ok(ap_dir.join(format!("connection_cache_{cache_name}.json")))
    }

    /// Load cache from file
    fn load_from_file(path: &Path) -> Result<ConnectionCacheData, ClientError> {
        let contents = super::read_private(path).map_err(|e| {
            ClientError::ConnectionCache(format!("Failed to read cache file: {}", e.kind()))
        })?;

        // The parser's message can quote the file, which holds keys: it is not passed on.
        let data: ConnectionCacheData = serde_json::from_slice(&contents)
            .map_err(|_| ClientError::ConnectionCache("Failed to parse cache file".to_string()))?;

        debug!("Loaded {} connection(s) from cache", data.connections.len());
        Ok(data)
    }
}
