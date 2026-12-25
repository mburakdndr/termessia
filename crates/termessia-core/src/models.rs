use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::secret::SecretString;

/// Current schema version for serialized `VaultData`.
pub const VAULT_DATA_SCHEMA_VERSION: u32 = 1;

/// Common sync metadata attached to every vault record.
///
/// Enables conflict-free, record-level Last-Write-Wins (LWW) merging across
/// independent devices synced via Dropbox, iCloud Drive, Google Drive,
/// Syncthing, or USB drives without losing data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordMeta {
    pub id: Uuid,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub deleted: bool,
    pub deleted_at: Option<DateTime<Utc>>,
}

impl RecordMeta {
    pub fn new_at(now: DateTime<Utc>) -> Self {
        Self {
            id: Uuid::new_v4(),
            created_at: now,
            updated_at: now,
            deleted: false,
            deleted_at: None,
        }
    }

    pub fn new_now() -> Self {
        Self::new_at(Utc::now())
    }

    /// Updates `updated_at` (monotonically moving forward if needed).
    pub fn touch(&mut self, now: DateTime<Utc>) {
        if now >= self.updated_at {
            self.updated_at = now;
        }
    }

    /// Marks the record as deleted (tombstone) without physically erasing it,
    /// so deletions propagate cleanly during folder-based sync merges.
    pub fn mark_deleted(&mut self, now: DateTime<Utc>) {
        self.deleted = true;
        self.deleted_at = Some(now);
        self.touch(now);
    }

    /// Restores a tombstoned record.
    pub fn restore(&mut self, now: DateTime<Utc>) {
        self.deleted = false;
        self.deleted_at = None;
        self.touch(now);
    }
}

/// Trait implemented by every mergeable record stored inside the encrypted vault.
pub trait VaultRecord: Clone + PartialEq + Serialize {
    fn meta(&self) -> &RecordMeta;
    fn meta_mut(&mut self) -> &mut RecordMeta;

    fn id(&self) -> Uuid {
        self.meta().id
    }

    fn is_deleted(&self) -> bool {
        self.meta().deleted
    }
}

/// Host authentication strategy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HostAuth {
    /// Inline password stored encrypted inside the vault.
    Password { password: SecretString },
    /// Reference to a reusable `IdentityEntry` inside the vault.
    Identity { identity_id: Uuid },
    /// Authenticate via the local operating system SSH agent (`$SSH_AUTH_SOCK` / Pageant).
    Agent,
    /// Prompt user interactively when connecting (nothing stored for auth).
    Interactive,
}

/// Port forwarding rule attached to a host (used in Phase 4, modeled from day 1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortForwardKind {
    Local,
    Remote,
    Dynamic,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortForwardRule {
    pub id: Uuid,
    pub label: String,
    pub kind: PortForwardKind,
    pub bind_host: String,
    pub bind_port: u16,
    pub target_host: String,
    pub target_port: u16,
    pub auto_start: bool,
}

/// Saved SSH host record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostEntry {
    pub meta: RecordMeta,
    pub name: String,
    pub hostname: String,
    pub port: u16,
    pub username: String,
    pub auth: HostAuth,
    pub group_id: Option<Uuid>,
    pub tags: Vec<String>,
    pub jump_host_id: Option<Uuid>,
    pub port_forwards: Vec<PortForwardRule>,
    pub notes: String,
    /// Optional command executed automatically once the remote shell connects (e.g. `tmux attach || tmux new`).
    #[serde(default)]
    pub startup_command: Option<String>,
    /// Optional semantic color tag (`"prod"`, `"staging"`, `"dev"`, `"infra"`, `"personal"`).
    #[serde(default)]
    pub color_tag: Option<String>,
    /// Pin favorite/critical servers to the top of the Hosts dashboard.
    #[serde(default)]
    pub pinned: bool,
}

impl HostEntry {
    pub fn new(
        name: impl Into<String>,
        hostname: impl Into<String>,
        port: u16,
        username: impl Into<String>,
        auth: HostAuth,
    ) -> Self {
        Self {
            meta: RecordMeta::new_now(),
            name: name.into(),
            hostname: hostname.into(),
            port,
            username: username.into(),
            auth,
            group_id: None,
            tags: Vec::new(),
            jump_host_id: None,
            port_forwards: Vec::new(),
            notes: String::new(),
            startup_command: None,
            color_tag: None,
            pinned: false,
        }
    }
}

impl VaultRecord for HostEntry {
    fn meta(&self) -> &RecordMeta {
        &self.meta
    }

    fn meta_mut(&mut self) -> &mut RecordMeta {
        &mut self.meta
    }
}

/// Reusable SSH identity (private key or shared credential).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IdentityKind {
    PrivateKey {
        private_key_pem: SecretString,
        passphrase: Option<SecretString>,
    },
    Password {
        secret: SecretString,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityEntry {
    pub meta: RecordMeta,
    pub name: String,
    pub kind: IdentityKind,
    pub fingerprint: Option<String>,
}

impl IdentityEntry {
    pub fn new_private_key(
        name: impl Into<String>,
        private_key_pem: SecretString,
        passphrase: Option<SecretString>,
        fingerprint: Option<String>,
    ) -> Self {
        Self {
            meta: RecordMeta::new_now(),
            name: name.into(),
            kind: IdentityKind::PrivateKey {
                private_key_pem,
                passphrase,
            },
            fingerprint,
        }
    }

    pub fn new_password(name: impl Into<String>, secret: SecretString) -> Self {
        Self {
            meta: RecordMeta::new_now(),
            name: name.into(),
            kind: IdentityKind::Password { secret },
            fingerprint: None,
        }
    }
}

impl VaultRecord for IdentityEntry {
    fn meta(&self) -> &RecordMeta {
        &self.meta
    }

    fn meta_mut(&mut self) -> &mut RecordMeta {
        &mut self.meta
    }
}

/// Trusted SSH server host key stored inside the encrypted vault.
///
/// Storing known hosts inside the authenticated vault protects against silent
/// tampering and syncs trust decisions safely across user devices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownHostEntry {
    pub meta: RecordMeta,
    pub hostname: String,
    pub port: u16,
    pub algorithm: String,
    pub public_key_base64: String,
    pub sha256_fingerprint: String,
    pub first_seen_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
}

impl KnownHostEntry {
    pub fn new(
        hostname: impl Into<String>,
        port: u16,
        algorithm: impl Into<String>,
        public_key_base64: impl Into<String>,
        sha256_fingerprint: impl Into<String>,
    ) -> Self {
        let now = Utc::now();
        Self {
            meta: RecordMeta::new_at(now),
            hostname: hostname.into().to_ascii_lowercase(),
            port,
            algorithm: algorithm.into(),
            public_key_base64: public_key_base64.into(),
            sha256_fingerprint: sha256_fingerprint.into(),
            first_seen_at: now,
            last_seen_at: now,
        }
    }
}

impl VaultRecord for KnownHostEntry {
    fn meta(&self) -> &RecordMeta {
        &self.meta
    }

    fn meta_mut(&mut self) -> &mut RecordMeta {
        &mut self.meta
    }
}

/// Result of mandatory SSH host key verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostKeyVerification {
    /// Server key matches a trusted known host entry.
    Trusted { entry_id: Uuid },
    /// First time seeing this host+port (requires explicit user trust confirmation).
    Unknown,
    /// WARNING: Host key changed! Possible MITM attack or server rebuild.
    KeyChanged {
        entry_id: Uuid,
        expected_fingerprint: String,
        presented_fingerprint: String,
    },
}

/// Saved reusable command snippet (used in Phase 4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnippetEntry {
    pub meta: RecordMeta,
    pub name: String,
    pub command: String,
    pub description: String,
    pub tags: Vec<String>,
}

impl SnippetEntry {
    pub fn new(name: impl Into<String>, command: impl Into<String>) -> Self {
        Self {
            meta: RecordMeta::new_now(),
            name: name.into(),
            command: command.into(),
            description: String::new(),
            tags: Vec::new(),
        }
    }
}

impl VaultRecord for SnippetEntry {
    fn meta(&self) -> &RecordMeta {
        &self.meta
    }

    fn meta_mut(&mut self) -> &mut RecordMeta {
        &mut self.meta
    }
}

/// Host group / folder for organizing servers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupEntry {
    pub meta: RecordMeta,
    pub name: String,
    pub parent_id: Option<Uuid>,
    pub color_tag: Option<String>,
}

impl GroupEntry {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            meta: RecordMeta::new_now(),
            name: name.into(),
            parent_id: None,
            color_tag: None,
        }
    }
}

impl VaultRecord for GroupEntry {
    fn meta(&self) -> &RecordMeta {
        &self.meta
    }

    fn meta_mut(&mut self) -> &mut RecordMeta {
        &mut self.meta
    }
}

/// Summary statistics returned by a record-level vault merge.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct MergeSummary {
    /// Records present only in the incoming vault and newly added.
    pub added: usize,
    /// Records updated because the incoming record had a newer timestamp (or won tie-break).
    pub updated: usize,
    /// Records kept unchanged (local was equal or newer).
    pub unchanged: usize,
    /// Records where both sides had the exact same `updated_at` with different content and a deterministic tie-breaker ran.
    pub tie_broken: usize,
}

impl MergeSummary {
    pub fn has_changes(&self) -> bool {
        self.added > 0 || self.updated > 0
    }
}

/// Plaintext vault data structure stored encrypted inside `vault.termessia`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultData {
    pub schema_version: u32,
    #[serde(default)]
    pub hosts: BTreeMap<Uuid, HostEntry>,
    #[serde(default)]
    pub identities: BTreeMap<Uuid, IdentityEntry>,
    #[serde(default)]
    pub known_hosts: BTreeMap<Uuid, KnownHostEntry>,
    #[serde(default)]
    pub snippets: BTreeMap<Uuid, SnippetEntry>,
    #[serde(default)]
    pub groups: BTreeMap<Uuid, GroupEntry>,
}

impl Default for VaultData {
    fn default() -> Self {
        Self::new()
    }
}

impl VaultData {
    pub fn new() -> Self {
        Self {
            schema_version: VAULT_DATA_SCHEMA_VERSION,
            hosts: BTreeMap::new(),
            identities: BTreeMap::new(),
            known_hosts: BTreeMap::new(),
            snippets: BTreeMap::new(),
            groups: BTreeMap::new(),
        }
    }

    pub fn upsert_host(&mut self, host: HostEntry) -> Uuid {
        let id = host.id();
        self.hosts.insert(id, host);
        id
    }

    pub fn delete_host(&mut self, id: Uuid, now: DateTime<Utc>) -> bool {
        if let Some(host) = self.hosts.get_mut(&id) {
            host.meta.mark_deleted(now);
            true
        } else {
            false
        }
    }

    pub fn active_hosts(&self) -> impl Iterator<Item = &HostEntry> {
        self.hosts.values().filter(|h| !h.is_deleted())
    }

    pub fn upsert_identity(&mut self, identity: IdentityEntry) -> Uuid {
        let id = identity.id();
        self.identities.insert(id, identity);
        id
    }

    pub fn active_identities(&self) -> impl Iterator<Item = &IdentityEntry> {
        self.identities.values().filter(|i| !i.is_deleted())
    }

    pub fn upsert_known_host(&mut self, entry: KnownHostEntry) -> Uuid {
        let id = entry.id();
        self.known_hosts.insert(id, entry);
        id
    }

    /// Mandatory SSH host key check against active known-host records.
    pub fn verify_host_key(
        &self,
        hostname: &str,
        port: u16,
        presented_fingerprint: &str,
    ) -> HostKeyVerification {
        let normalized = hostname.to_ascii_lowercase();
        let matching: Vec<&KnownHostEntry> = self
            .known_hosts
            .values()
            .filter(|e| !e.is_deleted() && e.hostname == normalized && e.port == port)
            .collect();

        if matching.is_empty() {
            return HostKeyVerification::Unknown;
        }

        if let Some(exact) = matching
            .iter()
            .find(|e| e.sha256_fingerprint == presented_fingerprint)
        {
            return HostKeyVerification::Trusted {
                entry_id: exact.id(),
            };
        }

        // Most recently updated known key for this host+port
        let latest = matching
            .into_iter()
            .max_by_key(|e| e.meta.updated_at)
            .expect("matching is non-empty");

        HostKeyVerification::KeyChanged {
            entry_id: latest.id(),
            expected_fingerprint: latest.sha256_fingerprint.clone(),
            presented_fingerprint: presented_fingerprint.to_owned(),
        }
    }

    pub fn upsert_snippet(&mut self, snippet: SnippetEntry) -> Uuid {
        let id = snippet.id();
        self.snippets.insert(id, snippet);
        id
    }

    pub fn active_snippets(&self) -> impl Iterator<Item = &SnippetEntry> {
        self.snippets.values().filter(|s| !s.is_deleted())
    }

    pub fn upsert_group(&mut self, group: GroupEntry) -> Uuid {
        let id = group.id();
        self.groups.insert(id, group);
        id
    }

    pub fn active_groups(&self) -> impl Iterator<Item = &GroupEntry> {
        self.groups.values().filter(|g| !g.is_deleted())
    }

    /// Record-level CRDT/LWW merge of `other` into a new merged `VaultData`.
    ///
    /// Properties guaranteed by this merge:
    /// - **No data loss**: Records unique to either side are always preserved.
    /// - **Tombstone-aware**: Deletions carry `updated_at` timestamps and win
    ///   over older edits, while newer edits win over older deletions.
    /// - **Commutative**: `a.merge(&b).0 == b.merge(&a).0`.
    /// - **Associative**: `a.merge(&b).0.merge(&c).0 == a.merge(&b.merge(&c).0).0`.
    /// - **Idempotent**: `a.merge(&a).0 == a`.
    pub fn merge(&self, other: &VaultData) -> (VaultData, MergeSummary) {
        let mut summary = MergeSummary::default();
        let merged = VaultData {
            schema_version: self.schema_version.max(other.schema_version),
            hosts: merge_collection(&self.hosts, &other.hosts, &mut summary),
            identities: merge_collection(&self.identities, &other.identities, &mut summary),
            known_hosts: merge_collection(&self.known_hosts, &other.known_hosts, &mut summary),
            snippets: merge_collection(&self.snippets, &other.snippets, &mut summary),
            groups: merge_collection(&self.groups, &other.groups, &mut summary),
        };
        (merged, summary)
    }
}

fn merge_collection<T: VaultRecord>(
    local: &BTreeMap<Uuid, T>,
    remote: &BTreeMap<Uuid, T>,
    summary: &mut MergeSummary,
) -> BTreeMap<Uuid, T> {
    let mut all_ids: BTreeSet<Uuid> = local.keys().copied().collect();
    all_ids.extend(remote.keys().copied());

    let mut out = BTreeMap::new();
    for id in all_ids {
        match (local.get(&id), remote.get(&id)) {
            (Some(l), None) => {
                out.insert(id, l.clone());
                summary.unchanged += 1;
            }
            (None, Some(r)) => {
                out.insert(id, r.clone());
                summary.added += 1;
            }
            (Some(l), Some(r)) => {
                if l == r {
                    out.insert(id, l.clone());
                    summary.unchanged += 1;
                } else {
                    match pick_winner(l, r) {
                        Winner::Local { tie_broken } => {
                            out.insert(id, l.clone());
                            summary.unchanged += 1;
                            if tie_broken {
                                summary.tie_broken += 1;
                            }
                        }
                        Winner::Remote { tie_broken } => {
                            out.insert(id, r.clone());
                            summary.updated += 1;
                            if tie_broken {
                                summary.tie_broken += 1;
                            }
                        }
                    }
                }
            }
            (None, None) => unreachable!(),
        }
    }
    out
}

enum Winner {
    Local { tie_broken: bool },
    Remote { tie_broken: bool },
}

fn pick_winner<T: VaultRecord>(local: &T, remote: &T) -> Winner {
    let lm = local.meta();
    let rm = remote.meta();

    if rm.updated_at > lm.updated_at {
        return Winner::Remote { tie_broken: false };
    }
    if lm.updated_at > rm.updated_at {
        return Winner::Local { tie_broken: false };
    }

    // Exact same `updated_at` timestamp with different content.
    // 1. Prefer non-deleted over deleted to avoid accidental data loss on exact tie.
    if lm.deleted != rm.deleted {
        return if !rm.deleted {
            Winner::Remote { tie_broken: true }
        } else {
            Winner::Local { tie_broken: true }
        };
    }

    // 2. Deterministic total order by SHA-256 of JSON serialization so merge is
    // strictly commutative and associative across all devices.
    let lh = record_digest(local);
    let rh = record_digest(remote);
    if rh > lh {
        Winner::Remote { tie_broken: true }
    } else {
        Winner::Local { tie_broken: true }
    }
}

fn record_digest<T: Serialize>(record: &T) -> [u8; 32] {
    let serialized = serde_json::to_vec(record).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(&serialized);
    hasher.finalize().into()
}
