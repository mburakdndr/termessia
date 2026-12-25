use chrono::{Duration, Utc};
use tempfile::TempDir;
use termessia_core::{
    AppConfig, GroupEntry, HostAuth, HostEntry, KdfParams, KnownHostEntry, SecretString,
    SnippetEntry, VAULT_FILENAME, Vault, VaultRecord, VaultStorage, VaultSyncEngine,
    discover_conflict_files, is_conflict_filename_candidate,
};

fn pw(s: &str) -> SecretString {
    SecretString::new(s)
}

#[test]
fn conflict_filename_candidate_matching_covers_major_sync_tools() {
    // Must match real-world conflict naming patterns
    assert!(is_conflict_filename_candidate(
        "vault (Burak's conflicted copy 2026-12-23).termessia"
    ));
    assert!(is_conflict_filename_candidate(
        "vault.sync-conflict-20261223-231500-ABCDEFG.termessia"
    ));
    assert!(is_conflict_filename_candidate("vault 2.termessia"));
    assert!(is_conflict_filename_candidate("vault.termessia 2"));
    assert!(is_conflict_filename_candidate("vault (1).termessia"));
    assert!(is_conflict_filename_candidate("vault - Copy.termessia"));
    assert!(is_conflict_filename_candidate("vault-MacBookPro.termessia"));

    // Must NOT match primary vault, backups, hidden temp files, or unrelated files
    assert!(!is_conflict_filename_candidate(VAULT_FILENAME));
    assert!(!is_conflict_filename_candidate(".tmp12345.termessia"));
    assert!(!is_conflict_filename_candidate("vault.20261223.000.termessia.bak"));
    assert!(!is_conflict_filename_candidate("vault.termessia.tmp"));
    assert!(!is_conflict_filename_candidate("vault.termessia.part"));
    assert!(!is_conflict_filename_candidate("notes.txt"));
}

#[test]
fn merges_dropbox_syncthing_icloud_and_gdrive_conflict_copies_with_zero_data_loss() {
    let dir = TempDir::new().unwrap();
    let sync_dir = dir.path().join("cloud_sync");
    let backup_dir = dir.path().join("local_backups");
    let storage = VaultStorage::new(sync_dir.clone(), backup_dir.clone(), 10);

    let master = pw("multi-device-sync-pass");
    let t0 = Utc::now();
    let t1 = t0 + Duration::seconds(10);
    let t2 = t0 + Duration::seconds(20);
    let t3 = t0 + Duration::seconds(30);

    // Create base vault with a shared host and a host that will be deleted on one device
    let (mut base_vault, _) = Vault::create(&master, KdfParams::fast_for_tests()).unwrap();
    let mut shared = HostEntry::new("Core API", "api.internal", 22, "ops", HostAuth::Interactive);
    shared.meta.created_at = t0;
    shared.meta.updated_at = t0;
    let shared_id = base_vault.data.upsert_host(shared);

    let mut obsolete = HostEntry::new("Old Box", "old.internal", 22, "root", HostAuth::Interactive);
    obsolete.meta.created_at = t0;
    obsolete.meta.updated_at = t0;
    let obsolete_id = base_vault.data.upsert_host(obsolete);

    let base_bytes = base_vault.to_bytes().unwrap();
    storage.write_atomic(&base_bytes).unwrap();

    // Clone the exact vault onto 4 devices (same vault_id & DEK)
    let mut dev_local = Vault::from_bytes_with_password(&base_bytes, &master).unwrap();
    let mut dev_dropbox = Vault::from_bytes_with_password(&base_bytes, &master).unwrap();
    let mut dev_syncthing = Vault::from_bytes_with_password(&base_bytes, &master).unwrap();
    let mut dev_icloud = Vault::from_bytes_with_password(&base_bytes, &master).unwrap();
    let mut dev_gdrive = Vault::from_bytes_with_password(&base_bytes, &master).unwrap();

    // Device 1 (local): adds Host Local
    let id_local = dev_local.data.upsert_host(HostEntry::new(
        "Local Host",
        "local.internal",
        22,
        "local",
        HostAuth::Interactive,
    ));

    // Device 2 (Dropbox conflict): adds Host Dropbox + edits shared_host at t1
    let id_dropbox = dev_dropbox.data.upsert_host(HostEntry::new(
        "Dropbox Host",
        "dbx.internal",
        22,
        "dbx",
        HostAuth::Password {
            password: pw("dbx-pw"),
        },
    ));
    {
        let h = dev_dropbox.data.hosts.get_mut(&shared_id).unwrap();
        h.port = 2201;
        h.meta.touch(t1);
    }

    // Device 3 (Syncthing conflict): adds Host Syncthing + edits shared_host at t3 (LATEST -> wins!)
    let id_syncthing = dev_syncthing.data.upsert_host(HostEntry::new(
        "Syncthing Host",
        "sync.internal",
        2222,
        "sync",
        HostAuth::Interactive,
    ));
    {
        let h = dev_syncthing.data.hosts.get_mut(&shared_id).unwrap();
        h.port = 2299;
        h.notes = "Updated on Syncthing laptop".into();
        h.meta.touch(t3);
    }

    // Device 4 (iCloud conflict): adds a Group + tombstones Old Box at t2
    let id_group = dev_icloud.data.upsert_group(GroupEntry::new("EU Cluster"));
    dev_icloud.data.delete_host(obsolete_id, t2);

    // Device 5 (Google Drive conflict): adds KnownHost + Snippet
    let id_known = dev_gdrive.data.upsert_known_host(KnownHostEntry::new(
        "sync.internal",
        2222,
        "ssh-ed25519",
        "PUBKEY_BLOB",
        "SHA256:syncFp",
    ));
    let id_snippet = dev_gdrive
        .data
        .upsert_snippet(SnippetEntry::new("Restart Nginx", "sudo systemctl reload nginx"));

    // Write the 4 cloud conflict files into sync_dir
    std::fs::write(
        sync_dir.join("vault (Burak's conflicted copy 2026-12-23).termessia"),
        dev_dropbox.to_bytes().unwrap(),
    )
    .unwrap();
    std::fs::write(
        sync_dir.join("vault.sync-conflict-20261223-231500-ABCDEFG.termessia"),
        dev_syncthing.to_bytes().unwrap(),
    )
    .unwrap();
    std::fs::write(
        sync_dir.join("vault 2.termessia"),
        dev_icloud.to_bytes().unwrap(),
    )
    .unwrap();
    std::fs::write(
        sync_dir.join("vault (1).termessia"),
        dev_gdrive.to_bytes().unwrap(),
    )
    .unwrap();

    // Run sync engine from local device
    let mut engine = VaultSyncEngine::new(storage.clone());
    engine.mark_current_disk_synced().unwrap();
    assert!(
        engine
            .has_pending_remote_changes(dev_local.vault_id())
            .unwrap()
    );

    let report = engine.sync_now(&mut dev_local).unwrap();
    assert!(report.wrote_vault);
    assert_eq!(report.resolved_conflict_files.len(), 4);
    assert!(report.skipped_conflict_files.is_empty());

    // Re-open vault.termessia from disk to verify persistence!
    let final_vault = storage.load_vault_with_password(&master).unwrap();

    // Zero data loss across ALL 5 devices!
    assert!(final_vault.data.hosts.contains_key(&id_local));
    assert!(final_vault.data.hosts.contains_key(&id_dropbox));
    assert!(final_vault.data.hosts.contains_key(&id_syncthing));
    assert!(final_vault.data.groups.contains_key(&id_group));
    assert!(final_vault.data.known_hosts.contains_key(&id_known));
    assert!(final_vault.data.snippets.contains_key(&id_snippet));

    // Latest edit won on shared host (t3 > t1 > t0)
    assert_eq!(final_vault.data.hosts[&shared_id].port, 2299);
    assert_eq!(
        final_vault.data.hosts[&shared_id].notes,
        "Updated on Syncthing laptop"
    );

    // Tombstone from iCloud propagated cleanly
    assert!(final_vault.data.hosts[&obsolete_id].is_deleted());

    // Sync folder should now contain ONLY vault.termessia (no lingering conflict files)
    let remaining: Vec<_> = std::fs::read_dir(&sync_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0], VAULT_FILENAME);

    // All 4 conflict files were safely archived in local backup_dir
    let archived_conflicts: Vec<_> = std::fs::read_dir(&backup_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.starts_with("conflict.") && n.ends_with(".bak"))
        })
        .collect();
    assert_eq!(archived_conflicts.len(), 4);
}

#[test]
fn pre_save_merge_prevents_clobbering_concurrent_external_vault_updates() {
    let dir = TempDir::new().unwrap();
    let sync_dir = dir.path().join("shared_usb");
    let backup_dir = dir.path().join("bak");
    let storage = VaultStorage::new(sync_dir, backup_dir, 5);
    let master = pw("concurrent-save-pass");

    let (mut initial, _) = Vault::create(&master, KdfParams::fast_for_tests()).unwrap();
    let initial_bytes = initial.to_bytes().unwrap();
    storage.write_atomic(&initial_bytes).unwrap();

    // Device A opens vault and remembers disk hash
    let mut vault_a = Vault::from_bytes_with_password(&initial_bytes, &master).unwrap();
    let mut engine_a = VaultSyncEngine::new(storage.clone());
    engine_a.mark_current_disk_synced().unwrap();

    // Meanwhile Device B opens vault, adds Host B, and overwrites vault.termessia in sync folder
    let mut vault_b = Vault::from_bytes_with_password(&initial_bytes, &master).unwrap();
    let id_b = vault_b.data.upsert_host(HostEntry::new(
        "From Device B",
        "b.example",
        22,
        "bob",
        HostAuth::Interactive,
    ));
    storage.save_vault(&mut vault_b).unwrap();

    // Device A makes its own edit (adds Host A) and saves with save_with_merge
    let id_a = vault_a.data.upsert_host(HostEntry::new(
        "From Device A",
        "a.example",
        22,
        "alice",
        HostAuth::Interactive,
    ));
    let report = engine_a.save_with_merge(&mut vault_a).unwrap();

    assert!(report.external_vault_merged);
    assert!(report.wrote_vault);
    assert!(vault_a.data.hosts.contains_key(&id_a));
    assert!(vault_a.data.hosts.contains_key(&id_b));

    let reloaded = storage.load_vault_with_password(&master).unwrap();
    assert!(reloaded.data.hosts.contains_key(&id_a));
    assert!(reloaded.data.hosts.contains_key(&id_b));
}

#[test]
fn unrelated_vaults_and_corrupted_conflict_files_are_never_deleted() {
    let dir = TempDir::new().unwrap();
    let sync_dir = dir.path().join("sync");
    let backup_dir = dir.path().join("bak");
    let storage = VaultStorage::new(sync_dir.clone(), backup_dir, 5);

    let master = pw("vault-one-pass");
    let (mut vault1, _) = Vault::create(&master, KdfParams::fast_for_tests()).unwrap();
    let v1_bytes = vault1.to_bytes().unwrap();
    storage.write_atomic(&v1_bytes).unwrap();

    // Unrelated vault (different vault_id!) in same folder
    let (mut other_vault, _) = Vault::create(&pw("other-pass"), KdfParams::fast_for_tests()).unwrap();
    let unrelated_path = sync_dir.join("vault (other user).termessia");
    std::fs::write(&unrelated_path, other_vault.to_bytes().unwrap()).unwrap();

    // Corrupted conflict copy with SAME vault_id (bit flipped in ciphertext -> partial sync / corrupt)
    let mut corrupt_bytes = v1_bytes.clone();
    let tail = corrupt_bytes.len() - 1;
    corrupt_bytes[tail] ^= 0xFF;
    let corrupt_path = sync_dir.join("vault (corrupt copy).termessia");
    std::fs::write(&corrupt_path, &corrupt_bytes).unwrap();

    // discover_conflict_files must ignore unrelated vault_id, but find same-vault_id corrupt candidate
    let discovered = discover_conflict_files(&sync_dir, vault1.vault_id()).unwrap();
    assert_eq!(discovered, vec![corrupt_path.clone()]);

    let mut engine = VaultSyncEngine::new(storage);
    engine.mark_current_disk_synced().unwrap();
    let report = engine.sync_now(&mut vault1).unwrap();

    assert!(report.resolved_conflict_files.is_empty());
    assert_eq!(report.skipped_conflict_files, vec![corrupt_path.clone()]);
    // BOTH files must remain intact on disk!
    assert!(unrelated_path.is_file());
    assert!(corrupt_path.is_file());
}

#[test]
fn switch_storage_safely_copies_merges_and_refuses_foreign_vault_overwrite() {
    let dir = TempDir::new().unwrap();
    let local_dir = dir.path().join("local");
    let empty_sync_dir = dir.path().join("dropbox_empty");
    let foreign_dir = dir.path().join("foreign");
    let backup_dir = dir.path().join("bak");

    let master = pw("switch-test-pass");
    let (mut vault, _) = Vault::create(&master, KdfParams::fast_for_tests()).unwrap();
    let h1 = vault.data.upsert_host(HostEntry::new(
        "Primary",
        "10.0.0.1",
        22,
        "ops",
        HostAuth::Interactive,
    ));

    let local_storage = VaultStorage::new(local_dir, backup_dir.clone(), 5);
    let mut engine = VaultSyncEngine::new(local_storage);
    engine.save_with_merge(&mut vault).unwrap();

    // 1. Switch to empty sync folder -> copies vault there
    let sync_storage = VaultStorage::new(empty_sync_dir.clone(), backup_dir.clone(), 5);
    let report = engine.switch_storage(sync_storage.clone(), &mut vault).unwrap();
    assert!(report.wrote_vault);
    assert!(sync_storage.exists());
    let loaded = sync_storage.load_vault_with_password(&master).unwrap();
    assert!(loaded.data.hosts.contains_key(&h1));

    // 2. Switch to folder containing a DIFFERENT vault -> MUST fail without overwriting!
    let foreign_storage = VaultStorage::new(foreign_dir.clone(), backup_dir, 5);
    let (mut foreign_vault, _) =
        Vault::create(&pw("foreign-pass"), KdfParams::fast_for_tests()).unwrap();
    let foreign_id = foreign_vault.vault_id();
    foreign_storage.save_vault(&mut foreign_vault).unwrap();

    let err = engine.switch_storage(foreign_storage.clone(), &mut vault);
    assert!(err.is_err());

    // Foreign vault must remain untouched
    let foreign_header = Vault::inspect_header(&foreign_storage.read_raw().unwrap()).unwrap();
    assert_eq!(foreign_header.vault_id, foreign_id);
}

#[test]
fn app_config_defaults_to_local_only_and_persists_atomically() {
    let dir = TempDir::new().unwrap();
    let cfg_path = dir.path().join("config.json");

    // Non-existent config defaults cleanly to local-only mode
    let default_cfg = AppConfig::load_from(&cfg_path).unwrap();
    assert!(default_cfg.sync_folder.is_none());
    assert!(!default_cfg.remember_vault_in_keyring);
    assert!(!default_cfg.vault_locked);

    let updated = AppConfig {
        sync_folder: Some(dir.path().join("SyncthingVault")),
        remember_vault_in_keyring: true,
        terminal_font_size: 16.0,
        vault_locked: true,
        max_backups: 15,
        ..AppConfig::default()
    };
    updated.save_to(&cfg_path).unwrap();

    let reloaded = AppConfig::load_from(&cfg_path).unwrap();
    assert_eq!(reloaded, updated);
    assert!(reloaded.vault_locked);
}
