use chrono::{Duration, Utc};
use tempfile::TempDir;
use termessia_core::{
    GroupEntry, HostAuth, HostEntry, HostKeyVerification, IdentityEntry, KdfParams, KeyMaterial,
    KeyringStore, KnownHostEntry, MemoryKeyring, PortForwardKind, PortForwardRule, RecoveryKey,
    SecretBytes, SecretString, SnippetEntry, TermessiaError, VAULT_FILENAME, VAULT_FORMAT_VERSION,
    VAULT_MAGIC, Vault, VaultData, VaultRecord, VaultStorage,
};
use uuid::Uuid;

fn test_password(s: &str) -> SecretString {
    SecretString::new(s)
}

#[test]
fn vault_create_encrypt_unlock_roundtrip_and_no_plaintext_leak() {
    let master = test_password("correct-horse-battery-staple-!99");
    let (mut vault, recovery_key) =
        Vault::create(&master, KdfParams::fast_for_tests()).expect("create vault");

    let secret_host_pw = "ULTRA_SECRET_HOST_PASSWORD_987654";
    let secret_pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nTOP_SECRET_PRIVATE_KEY_MATERIAL\n-----END OPENSSH PRIVATE KEY-----";
    let secret_passphrase = "PRIVATE_KEY_PASSPHRASE_XYZ";

    let group = GroupEntry::new("Production EU");
    let group_id = vault.data.upsert_group(group);

    let identity = IdentityEntry::new_private_key(
        "Ops Ed25519",
        SecretString::new(secret_pem),
        Some(SecretString::new(secret_passphrase)),
        Some("SHA256:abcdef1234567890".into()),
    );
    let identity_id = vault.data.upsert_identity(identity);

    let mut host1 = HostEntry::new(
        "Web Edge 01",
        "edge01.internal.example",
        2222,
        "deploy",
        HostAuth::Password {
            password: SecretString::new(secret_host_pw),
        },
    );
    host1.group_id = Some(group_id);
    host1.tags = vec!["prod".into(), "edge".into()];
    host1.port_forwards.push(PortForwardRule {
        id: Uuid::new_v4(),
        label: "Metrics".into(),
        kind: PortForwardKind::Local,
        bind_host: "127.0.0.1".into(),
        bind_port: 9090,
        target_host: "127.0.0.1".into(),
        target_port: 9090,
        auto_start: true,
    });
    let host1_id = vault.data.upsert_host(host1);

    let host2 = HostEntry::new(
        "DB Primary",
        "db01.internal.example",
        22,
        "postgres",
        HostAuth::Identity { identity_id },
    );
    let host2_id = vault.data.upsert_host(host2);

    let known = KnownHostEntry::new(
        "edge01.internal.example",
        2222,
        "ssh-ed25519",
        "AAAAC3NzaC1lZDI1NTE5AAAAIMockPublicKey",
        "SHA256:expectedFingerprint001",
    );
    vault.data.upsert_known_host(known);

    let snippet = SnippetEntry::new("Disk usage", "df -h && lsblk");
    vault.data.upsert_snippet(snippet);

    // Serialize encrypted vault bytes
    let encrypted = vault.to_bytes().expect("encrypt vault");
    assert!(encrypted.starts_with(&VAULT_MAGIC));

    // Security check: NONE of the plaintext secrets or hostnames may appear anywhere on disk!
    for forbidden in [
        secret_host_pw,
        secret_pem,
        secret_passphrase,
        master.expose_secret(),
        "edge01.internal.example",
        "db01.internal.example",
        "df -h && lsblk",
    ] {
        assert!(
            !encrypted
                .windows(forbidden.len())
                .any(|w| w == forbidden.as_bytes()),
            "vault ciphertext leaked plaintext substring!"
        );
    }

    // Unlock with master password
    let unlocked =
        Vault::from_bytes_with_password(&encrypted, &master).expect("unlock with password");
    assert_eq!(unlocked.vault_id(), vault.vault_id());
    assert_eq!(unlocked.data, vault.data);
    assert_eq!(unlocked.data.hosts[&host1_id].port, 2222);
    assert_eq!(unlocked.data.hosts[&host2_id].username, "postgres");

    // Unlock with recovery key
    let unlocked_recovery =
        Vault::from_bytes_with_recovery_key(&encrypted, &recovery_key).expect("unlock with recovery");
    assert_eq!(unlocked_recovery.vault_id(), vault.vault_id());
    assert_eq!(unlocked_recovery.data, vault.data);
}

#[test]
fn production_argon2id_kdf_parameters_roundtrip() {
    let master = test_password("StrongProdPassphrase#2026");
    let (mut vault, _recovery) =
        Vault::create(&master, KdfParams::production()).expect("create with production KDF");
    vault.data.upsert_host(HostEntry::new(
        "Bastion",
        "10.0.0.1",
        22,
        "admin",
        HostAuth::Interactive,
    ));

    let bytes = vault.to_bytes().expect("encrypt");
    let reopened = Vault::from_bytes_with_password(&bytes, &master).expect("reopen");
    assert_eq!(reopened.header().kdf_params, KdfParams::production());
    assert_eq!(reopened.data.hosts.len(), 1);
}

#[test]
fn recovery_key_formatting_parsing_and_checksum_validation() {
    let key = RecoveryKey::generate().expect("generate recovery key");
    let formatted = key.to_display_string();
    assert!(formatted.starts_with("TRMS-"));

    // Exact parse
    let parsed = RecoveryKey::parse(&formatted).expect("parse formatted key");
    assert_eq!(parsed, key);

    // Tolerates lowercase, whitespace, missing prefix/hyphens
    let messy = format!("  {}  ", formatted.to_lowercase().replace('-', " "));
    let parsed_messy = RecoveryKey::parse(&messy).expect("parse messy key");
    assert_eq!(parsed_messy, key);

    // Crockford alias normalization: O->0, I/L->1 (modify one char if present)
    let aliased = formatted.replace('0', "O").replace('1', "l");
    let parsed_aliased = RecoveryKey::parse(&aliased).expect("parse Crockford aliases");
    assert_eq!(parsed_aliased, key);

    // Single character typo must fail checksum
    let mut chars: Vec<char> = formatted.chars().collect();
    let last = chars.len() - 1;
    chars[last] = if chars[last] == 'A' { 'B' } else { 'A' };
    let typo: String = chars.into_iter().collect();
    let err = RecoveryKey::parse(&typo).expect_err("typo must fail checksum");
    assert!(matches!(err, TermessiaError::InvalidRecoveryKey(_)));
}

#[test]
fn password_change_and_recovery_key_rotation() {
    let old_pw = test_password("old-password-123");
    let new_pw = test_password("new-password-456");

    let (mut vault, old_recovery) =
        Vault::create(&old_pw, KdfParams::fast_for_tests()).expect("create");
    vault.data.upsert_snippet(SnippetEntry::new("Uptime", "uptime"));

    // Change master password
    vault
        .change_master_password(&new_pw, KdfParams::fast_for_tests())
        .expect("change password");
    let bytes = vault.to_bytes().expect("save");

    // Old password fails, new password works, original recovery key STILL works
    assert!(matches!(
        Vault::from_bytes_with_password(&bytes, &old_pw),
        Err(TermessiaError::AuthenticationFailed)
    ));
    let mut reopened = Vault::from_bytes_with_password(&bytes, &new_pw).expect("new pw works");
    assert!(Vault::from_bytes_with_recovery_key(&bytes, &old_recovery).is_ok());

    // Rotate recovery key
    let new_recovery = reopened.rotate_recovery_key().expect("rotate recovery");
    let bytes2 = reopened.to_bytes().expect("save after rotation");

    assert!(matches!(
        Vault::from_bytes_with_recovery_key(&bytes2, &old_recovery),
        Err(TermessiaError::AuthenticationFailed)
    ));
    assert!(Vault::from_bytes_with_recovery_key(&bytes2, &new_recovery).is_ok());
    assert!(Vault::from_bytes_with_password(&bytes2, &new_pw).is_ok());
}

#[test]
fn tamper_detection_on_ciphertext_and_authenticated_header() {
    let master = test_password("tamper-test-password");
    let (mut vault, recovery) =
        Vault::create(&master, KdfParams::fast_for_tests()).expect("create");
    vault.data.upsert_host(HostEntry::new(
        "App",
        "192.168.1.50",
        22,
        "ubuntu",
        HostAuth::Interactive,
    ));

    let bytes = vault.to_bytes().expect("encrypt");

    // 1. Flip a byte in the ciphertext tail
    let mut tampered_ct = bytes.clone();
    let last_idx = tampered_ct.len() - 1;
    tampered_ct[last_idx] ^= 0x01;
    assert!(matches!(
        Vault::from_bytes_with_password(&tampered_ct, &master),
        Err(TermessiaError::AuthenticationFailed)
    ));

    // 2. Tamper with the unencrypted header JSON (e.g. alter a timestamp digit in header)
    // Because the entire header prefix is bound into XChaCha20-Poly1305 AAD, this MUST fail!
    let header_len = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
    let header_str = std::str::from_utf8(&bytes[16..16 + header_len]).expect("valid utf8 header");
    assert!(header_str.contains("\"updated_at\""));

    let mut tampered_header = bytes.clone();
    // Flip a whitespace/quote-safe digit inside created_at year/second
    let pos = header_str
        .find("\"created_at\":\"")
        .expect("created_at field")
        + "\"created_at\":\"".len()
        + 3; // last digit of 4-digit year
    let target_byte = 16 + pos;
    tampered_header[target_byte] = if tampered_header[target_byte] == b'0' {
        b'1'
    } else {
        b'0'
    };

    assert!(matches!(
        Vault::from_bytes_with_password(&tampered_header, &master),
        Err(TermessiaError::AuthenticationFailed)
    ));
    assert!(matches!(
        Vault::from_bytes_with_recovery_key(&tampered_header, &recovery),
        Err(TermessiaError::AuthenticationFailed)
    ));

    // 3. Invalid magic & unsupported version
    let mut bad_magic = bytes.clone();
    bad_magic[0] = b'X';
    assert!(matches!(
        Vault::from_bytes_with_password(&bad_magic, &master),
        Err(TermessiaError::InvalidFormat(_))
    ));

    let mut future_ver = bytes.clone();
    let bad_ver: u32 = VAULT_FORMAT_VERSION + 99;
    future_ver[8..12].copy_from_slice(&bad_ver.to_le_bytes());
    assert!(matches!(
        Vault::from_bytes_with_password(&future_ver, &master),
        Err(TermessiaError::UnsupportedVersion { .. })
    ));
}

#[test]
fn fresh_nonce_and_unique_ciphertext_on_every_save() {
    let master = test_password("nonce-uniqueness-test");
    let (mut vault, _) = Vault::create(&master, KdfParams::fast_for_tests()).expect("create");

    let bytes1 = vault.to_bytes().expect("first save");
    let header1 = Vault::inspect_header(&bytes1).expect("header1");

    let bytes2 = vault.to_bytes().expect("second save");
    let header2 = Vault::inspect_header(&bytes2).expect("header2");

    assert_ne!(header1.payload_nonce_b64, header2.payload_nonce_b64);
    assert_ne!(bytes1, bytes2);
}

#[test]
fn secrets_are_always_redacted_in_debug_and_display_logs() {
    let pw = SecretString::new("SUPER_SENSITIVE_PASSWORD");
    let raw = SecretBytes::new(b"RAW_SECRET_BYTES".to_vec());
    let key = KeyMaterial::from_bytes([0xAB; 32]);
    let recovery = RecoveryKey::generate().expect("recovery");

    let host = HostEntry::new(
        "Prod",
        "prod.example",
        22,
        "root",
        HostAuth::Password {
            password: pw.clone(),
        },
    );
    let identity = IdentityEntry::new_private_key(
        "Key",
        SecretString::new("PRIVATE_KEY_DO_NOT_LOG"),
        Some(SecretString::new("PASSPHRASE_DO_NOT_LOG")),
        None,
    );

    let (vault, _) = Vault::create(&pw, KdfParams::fast_for_tests()).expect("create");

    let outputs = [
        format!("{pw}"),
        format!("{pw:?}"),
        format!("{raw}"),
        format!("{raw:?}"),
        format!("{key}"),
        format!("{key:?}"),
        format!("{recovery}"),
        format!("{recovery:?}"),
        format!("{host:?}"),
        format!("{identity:?}"),
        format!("{vault:?}"),
    ];

    for out in &outputs {
        assert!(!out.contains("SUPER_SENSITIVE_PASSWORD"));
        assert!(!out.contains("RAW_SECRET_BYTES"));
        assert!(!out.contains("PRIVATE_KEY_DO_NOT_LOG"));
        assert!(!out.contains("PASSPHRASE_DO_NOT_LOG"));
        assert!(out.contains("[REDACTED]"), "expected [REDACTED] in: {out}");
    }
}

#[test]
fn atomic_storage_permissions_rolling_backups_and_restore() {
    let dir = TempDir::new().expect("tempdir");
    let vault_dir = dir.path().join("sync_folder");
    let backup_dir = dir.path().join("local_backups");
    let storage = VaultStorage::new(vault_dir.clone(), backup_dir.clone(), 3);

    assert_eq!(storage.vault_path(), vault_dir.join(VAULT_FILENAME));
    assert!(!storage.exists());

    let master = test_password("storage-test-pw");
    let (mut vault, _) = Vault::create(&master, KdfParams::fast_for_tests()).expect("create");

    // Save 1 (initial): no backup created yet
    vault.data.upsert_host(HostEntry::new(
        "Server-1",
        "10.0.0.1",
        22,
        "ops",
        HostAuth::Password {
            password: SecretString::new("SECRET_BACKUP_CHECK"),
        },
    ));
    let b1 = storage.save_vault(&mut vault).expect("save 1");
    assert!(b1.is_none());
    assert!(storage.exists());

    // Verify restrictive permissions on Unix
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(storage.vault_path())
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "vault.termessia must be owner-only (0600)");
    }

    // Saves 2..=6: rolling backups capped at max_backups = 3
    for i in 2..=6 {
        vault.data.upsert_host(HostEntry::new(
            format!("Server-{i}"),
            format!("10.0.0.{i}"),
            22,
            "ops",
            HostAuth::Interactive,
        ));
        let backup = storage.save_vault(&mut vault).expect("save next");
        assert!(backup.is_some());
    }

    let backups = storage.list_backups().expect("list backups");
    assert_eq!(backups.len(), 3, "must prune old backups beyond max_backups");

    // No stray temp files left in sync folder (only vault.termessia)
    let sync_entries: Vec<_> = std::fs::read_dir(&vault_dir)
        .expect("read sync dir")
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(sync_entries.len(), 1);
    assert_eq!(sync_entries[0], VAULT_FILENAME);

    // Verify backup files contain no plaintext secrets
    let oldest_backup_bytes = std::fs::read(backups.last().unwrap()).expect("read backup");
    assert!(
        !oldest_backup_bytes
            .windows(b"SECRET_BACKUP_CHECK".len())
            .any(|w| w == b"SECRET_BACKUP_CHECK")
    );

    // Restore oldest kept backup (which had 3 hosts: Server-1..3, since saves 2..6 created backups of 1,2,3,4,5 and kept 3,4,5!)
    let oldest_kept = backups.last().unwrap().clone();
    storage
        .restore_backup(&oldest_kept)
        .expect("restore backup");
    let restored = storage
        .load_vault_with_password(&master)
        .expect("unlock restored");
    assert_eq!(restored.data.hosts.len(), 3);

    // Restoring a garbage file must fail and leave vault untouched
    let bad_file = dir.path().join("corrupt.bak");
    std::fs::write(&bad_file, b"not-a-vault").expect("write corrupt");
    assert!(storage.restore_backup(&bad_file).is_err());
    let still_intact = storage
        .load_vault_with_password(&master)
        .expect("vault still intact");
    assert_eq!(still_intact.data.hosts.len(), 3);
}

#[test]
fn keyring_remember_me_unlock_and_forget() {
    let dir = TempDir::new().expect("tempdir");
    let storage = VaultStorage::new(dir.path().to_path_buf(), dir.path().join("bak"), 5);
    let keyring = MemoryKeyring::new();

    let master = test_password("keyring-test-pw");
    let (mut vault, _) = Vault::create(&master, KdfParams::fast_for_tests()).expect("create");
    vault.data.upsert_host(HostEntry::new(
        "Remembered Host",
        "10.1.2.3",
        22,
        "alice",
        HostAuth::Interactive,
    ));
    storage.save_vault(&mut vault).expect("save");

    // Store DEK in keyring ("Remember me")
    keyring
        .store_vault_key(vault.vault_id(), vault.dek())
        .expect("store key");

    // Later launch: inspect header -> find vault_id -> load DEK -> unlock without asking password
    let raw = storage.read_raw().expect("read raw");
    let header = Vault::inspect_header(&raw).expect("inspect header");
    let cached_dek = keyring
        .load_vault_key(header.vault_id)
        .expect("load key")
        .expect("key present");
    let unlocked = Vault::from_bytes_with_dek(&raw, cached_dek).expect("unlock with DEK");
    assert_eq!(unlocked.data.hosts.len(), 1);

    // Wrong DEK fails
    let wrong_dek = KeyMaterial::from_bytes([0x42; 32]);
    assert!(matches!(
        Vault::from_bytes_with_dek(&raw, wrong_dek),
        Err(TermessiaError::AuthenticationFailed)
    ));

    // Forget vault key
    keyring
        .delete_vault_key(header.vault_id)
        .expect("delete key");
    assert!(
        keyring
            .load_vault_key(header.vault_id)
            .expect("load after delete")
            .is_none()
    );
}

#[test]
fn record_level_merge_preserves_data_propagates_tombstones_and_is_crdt_algebraic() {
    let t0 = Utc::now();
    let t1 = t0 + Duration::seconds(10);
    let t2 = t0 + Duration::seconds(20);

    // Base vault on Device A & Device B
    let mut base = VaultData::new();
    let mut shared_host = HostEntry::new(
        "Shared API",
        "api.example",
        22,
        "ops",
        HostAuth::Interactive,
    );
    shared_host.meta.created_at = t0;
    shared_host.meta.updated_at = t0;
    let shared_id = base.upsert_host(shared_host);

    let mut to_delete = HostEntry::new(
        "Legacy Box",
        "old.example",
        22,
        "root",
        HostAuth::Interactive,
    );
    to_delete.meta.created_at = t0;
    to_delete.meta.updated_at = t0;
    let delete_id = base.upsert_host(to_delete);

    let mut device_a = base.clone();
    let mut device_b = base.clone();

    // Device A: adds Host A, edits shared_host at t1, deletes Legacy Box at t2
    let host_a = HostEntry::new("Only A", "a.example", 22, "a", HostAuth::Interactive);
    let host_a_id = device_a.upsert_host(host_a);
    {
        let h = device_a.hosts.get_mut(&shared_id).unwrap();
        h.port = 2201;
        h.meta.touch(t1);
    }
    device_a.delete_host(delete_id, t2);

    // Device B: adds Host B, edits shared_host later at t2 (should win over A's t1)
    let host_b = HostEntry::new("Only B", "b.example", 22, "b", HostAuth::Interactive);
    let host_b_id = device_b.upsert_host(host_b);
    {
        let h = device_b.hosts.get_mut(&shared_id).unwrap();
        h.port = 2202;
        h.meta.touch(t2);
    }

    let (merged_ab, summary_ab) = device_a.merge(&device_b);
    let (merged_ba, _) = device_b.merge(&device_a);

    // Commutativity: merge(A, B) == merge(B, A)
    assert_eq!(merged_ab, merged_ba);
    // Idempotency: merge(M, M) == M
    assert_eq!(merged_ab.merge(&merged_ab).0, merged_ab);

    // Zero data loss: both unique hosts exist
    assert!(merged_ab.hosts.contains_key(&host_a_id));
    assert!(merged_ab.hosts.contains_key(&host_b_id));
    assert_eq!(summary_ab.added, 1);
    assert_eq!(summary_ab.updated, 1);

    // Newer edit wins on shared host (t2 > t1)
    assert_eq!(merged_ab.hosts[&shared_id].port, 2202);

    // Deletion tombstone propagates
    assert!(merged_ab.hosts[&delete_id].is_deleted());
    assert_eq!(merged_ab.active_hosts().count(), 3);

    // Associativity with a 3rd device C that has an exact-timestamp tie on shared_host
    let mut device_c = base.clone();
    {
        let h = device_c.hosts.get_mut(&shared_id).unwrap();
        h.port = 2299;
        h.meta.updated_at = t2; // exact same timestamp as Device B!
    }

    let lhs = device_a.merge(&device_b).0.merge(&device_c).0;
    let rhs = device_a.merge(&device_b.merge(&device_c).0).0;
    assert_eq!(lhs, rhs, "merge must be strictly associative even on exact timestamp ties");

    // Exact-timestamp tie between delete and active prefers non-deleted (data preservation)
    let mut active_tie = VaultData::new();
    let mut rec = SnippetEntry::new("Tie Snippet", "echo hi");
    rec.meta.updated_at = t2;
    let tie_id = active_tie.upsert_snippet(rec);

    let mut deleted_tie = active_tie.clone();
    deleted_tie.snippets.get_mut(&tie_id).unwrap().meta.mark_deleted(t2);

    let (m1, s1) = active_tie.merge(&deleted_tie);
    let (m2, _) = deleted_tie.merge(&active_tie);
    assert_eq!(m1, m2);
    assert!(!m1.snippets[&tie_id].is_deleted());
    assert_eq!(s1.tie_broken, 1);
}

#[test]
fn mandatory_host_key_verification_detects_unknown_trusted_and_changed_keys() {
    let mut data = VaultData::new();

    // 1. Unknown server
    assert_eq!(
        data.verify_host_key("Server.Example.COM", 22, "SHA256:aaa"),
        HostKeyVerification::Unknown
    );

    // 2. Trust host key
    let entry = KnownHostEntry::new(
        "Server.Example.COM",
        22,
        "ssh-ed25519",
        "PUBKEY_BASE64",
        "SHA256:aaa",
    );
    let entry_id = data.upsert_known_host(entry);

    // Case-insensitive match
    assert_eq!(
        data.verify_host_key("server.example.com", 22, "SHA256:aaa"),
        HostKeyVerification::Trusted { entry_id }
    );

    // Different port is treated as a separate endpoint
    assert_eq!(
        data.verify_host_key("server.example.com", 2222, "SHA256:aaa"),
        HostKeyVerification::Unknown
    );

    // 3. Key changed (MITM / rebuild warning!)
    assert_eq!(
        data.verify_host_key("server.example.com", 22, "SHA256:EVIL_NEW_KEY"),
        HostKeyVerification::KeyChanged {
            entry_id,
            expected_fingerprint: "SHA256:aaa".into(),
            presented_fingerprint: "SHA256:EVIL_NEW_KEY".into(),
        }
    );

    // 4. Tombstoned known host is no longer trusted
    data.known_hosts
        .get_mut(&entry_id)
        .unwrap()
        .meta
        .mark_deleted(Utc::now());
    assert_eq!(
        data.verify_host_key("server.example.com", 22, "SHA256:aaa"),
        HostKeyVerification::Unknown
    );
}

#[test]
fn kdf_params_validation_rejects_unsafe_values() {
    let too_small = KdfParams {
        m_cost_kib: 16,
        t_cost: 1,
        p_cost: 1,
    };
    assert!(matches!(
        too_small.validate(),
        Err(TermessiaError::InvalidKdfParams(_))
    ));

    let too_huge = KdfParams {
        m_cost_kib: 10 * 1024 * 1024,
        t_cost: 1,
        p_cost: 1,
    };
    assert!(matches!(
        too_huge.validate(),
        Err(TermessiaError::InvalidKdfParams(_))
    ));

    let zero_iter = KdfParams {
        m_cost_kib: 1024,
        t_cost: 0,
        p_cost: 1,
    };
    assert!(matches!(
        zero_iter.validate(),
        Err(TermessiaError::InvalidKdfParams(_))
    ));
}
