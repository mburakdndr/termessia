use tempfile::TempDir;
use termessia_core::{
    EXPORT_MAGIC, GroupEntry, HostAuth, HostEntry, IdentityEntry, ImportMode, KdfParams,
    KnownHostEntry, PortForwardKind, SecretString, SnippetEntry, SshConfigImportOptions,
    TermessiaError, Vault, VaultRecord, export_vault_to_bytes, export_vault_to_file,
    import_from_bytes, import_from_file, import_ssh_config_into_vault, parse_ssh_config_str,
};

fn pw(s: &str) -> SecretString {
    SecretString::new(s)
}

#[test]
fn encrypted_export_import_roundtrip_tamper_resistance_and_permissions() {
    let dir = TempDir::new().unwrap();
    let export_path = dir.path().join("backup.termessia-export");

    let master_a = pw("vault-a-master-pass");
    let export_pass = pw("separate-export-passphrase-!@#");
    let (mut vault_a, _) = Vault::create(&master_a, KdfParams::fast_for_tests()).unwrap();

    let group_id = vault_a.data.upsert_group(GroupEntry::new("Edge Fleet"));
    let ident_id = vault_a.data.upsert_identity(IdentityEntry::new_private_key(
        "Deploy Key",
        pw("-----BEGIN OPENSSH PRIVATE KEY-----\nEXPORT_SECRET_KEY\n-----END OPENSSH PRIVATE KEY-----"),
        Some(pw("EXPORT_KEY_PASSPHRASE")),
        None,
    ));
    let mut host = HostEntry::new(
        "Edge 01",
        "edge01.example.net",
        2222,
        "deploy",
        HostAuth::Identity {
            identity_id: ident_id,
        },
    );
    host.group_id = Some(group_id);
    let host_id = vault_a.data.upsert_host(host);
    vault_a.data.upsert_known_host(KnownHostEntry::new(
        "edge01.example.net",
        2222,
        "ssh-ed25519",
        "PUBKEY_B64",
        "SHA256:edgeFp",
    ));
    vault_a
        .data
        .upsert_snippet(SnippetEntry::new("Logs", "journalctl -n 100"));

    // Export to file atomically
    export_vault_to_file(&vault_a, &export_path, &export_pass, KdfParams::fast_for_tests())
        .expect("export to file");

    let raw = std::fs::read(&export_path).unwrap();
    assert!(raw.starts_with(&EXPORT_MAGIC));

    // Must never leak secrets in plaintext
    for forbidden in [
        "EXPORT_SECRET_KEY",
        "EXPORT_KEY_PASSPHRASE",
        "edge01.example.net",
        "journalctl -n 100",
        export_pass.expose_secret(),
    ] {
        assert!(!raw.windows(forbidden.len()).any(|w| w == forbidden.as_bytes()));
    }

    // Unix 0o600 permissions
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&export_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Wrong passphrase must fail
    let (mut vault_b, _) = Vault::create(&pw("vault-b-pass"), KdfParams::fast_for_tests()).unwrap();
    assert!(matches!(
        import_from_file(&mut vault_b, &export_path, &pw("wrong-pass"), ImportMode::Merge),
        Err(TermessiaError::AuthenticationFailed)
    ));

    // Tampered ciphertext must fail
    let mut tampered = raw.clone();
    let tail = tampered.len() - 1;
    tampered[tail] ^= 0x01;
    assert!(matches!(
        import_from_bytes(&mut vault_b, &tampered, &export_pass, ImportMode::Merge),
        Err(TermessiaError::AuthenticationFailed)
    ));

    // Import into vault_b with Merge mode preserves exact records
    let report = import_from_file(&mut vault_b, &export_path, &export_pass, ImportMode::Merge)
        .expect("import merge");
    assert_eq!(report.hosts_imported, 1);
    assert_eq!(report.identities_imported, 1);
    assert_eq!(report.snippets_imported, 1);
    assert_eq!(report.groups_imported, 1);
    assert!(vault_b.data.hosts.contains_key(&host_id));

    // ImportAsCopies remaps UUIDs AND preserves group_id / identity_id links without collision!
    let report_copy =
        import_from_file(&mut vault_b, &export_path, &export_pass, ImportMode::ImportAsCopies)
            .expect("import as copies");
    assert_eq!(report_copy.hosts_imported, 1);
    assert_eq!(vault_b.data.active_hosts().count(), 2);
    assert_eq!(vault_b.data.active_groups().count(), 2);
    assert_eq!(vault_b.data.active_identities().count(), 2);

    // Verify copied host references the newly remapped group & identity (not the original ones)
    let copied_host = vault_b
        .data
        .active_hosts()
        .find(|h| h.id() != host_id)
        .expect("copied host");
    let copied_group_id = copied_host.group_id.expect("remapped group_id");
    assert_ne!(copied_group_id, group_id);
    assert!(vault_b.data.groups.contains_key(&copied_group_id));
    if let HostAuth::Identity { identity_id: cid } = copied_host.auth {
        assert_ne!(cid, ident_id);
        assert!(vault_b.data.identities.contains_key(&cid));
    } else {
        panic!("expected remapped Identity auth");
    }

    // Also verify importing directly from another standard vault.termessia file works
    let raw_vault_a = vault_a.to_bytes().unwrap();
    let (mut vault_c, _) = Vault::create(&pw("vault-c-pass"), KdfParams::fast_for_tests()).unwrap();
    let direct_report =
        import_from_bytes(&mut vault_c, &raw_vault_a, &master_a, ImportMode::Merge).unwrap();
    assert_eq!(direct_report.hosts_imported, 1);
    assert!(vault_c.data.hosts.contains_key(&host_id));
}

#[test]
fn export_rejects_empty_passphrase() {
    let (vault, _) = Vault::create(&pw("master-1234"), KdfParams::fast_for_tests()).unwrap();
    assert!(export_vault_to_bytes(&vault, &pw(""), KdfParams::fast_for_tests()).is_err());
}

#[test]
fn parses_openssh_config_with_wildcards_defaults_forwards_and_comments() {
    // OpenSSH uses first-match-wins: specific Host blocks first, wildcard defaults at the bottom.
    let config_text = r#"
Host bastion
    HostName 203.0.113.10
    Port=22
    User jumpuser # inline comment
    DynamicForward 127.0.0.1:1080

Host prod-web prod-api
    HostName %h.internal.example
    LocalForward 8080 127.0.0.1:80
    RemoteForward 9000 localhost:3000
    ProxyJump bastion

Host prod-*
    User prod_deploy

# Global defaults applied to all hosts unless already specified above
Host *
    User default_ops
    Port 2200
"#;

    let (hosts, warnings) = parse_ssh_config_str(config_text);
    assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
    assert_eq!(hosts.len(), 3);

    // 1. bastion (first-match-wins: Port=22 overrides Host *'s 2200)
    assert_eq!(hosts[0].alias, "bastion");
    assert_eq!(hosts[0].hostname, "203.0.113.10");
    assert_eq!(hosts[0].port, 22);
    assert_eq!(hosts[0].username, "jumpuser");
    assert_eq!(hosts[0].port_forwards.len(), 1);
    assert_eq!(hosts[0].port_forwards[0].kind, PortForwardKind::Dynamic);
    assert_eq!(hosts[0].port_forwards[0].bind_port, 1080);

    // 2. prod-web (%h expanded, inherits User prod_deploy from Host prod-* and Port 2200 from Host *)
    assert_eq!(hosts[1].alias, "prod-web");
    assert_eq!(hosts[1].hostname, "prod-web.internal.example");
    assert_eq!(hosts[1].port, 2200);
    assert_eq!(hosts[1].username, "prod_deploy");
    assert_eq!(hosts[1].proxy_jump.as_deref(), Some("bastion"));
    assert_eq!(hosts[1].port_forwards.len(), 2);
    assert_eq!(hosts[1].port_forwards[0].kind, PortForwardKind::Local);
    assert_eq!(hosts[1].port_forwards[0].bind_port, 8080);
    assert_eq!(hosts[1].port_forwards[0].target_port, 80);
    assert_eq!(hosts[1].port_forwards[1].kind, PortForwardKind::Remote);
    assert_eq!(hosts[1].port_forwards[1].bind_port, 9000);
    assert_eq!(hosts[1].port_forwards[1].target_port, 3000);

    // 3. prod-api
    assert_eq!(hosts[2].alias, "prod-api");
    assert_eq!(hosts[2].hostname, "prod-api.internal.example");
    assert_eq!(hosts[2].username, "prod_deploy");
}

#[test]
fn imports_ssh_config_with_includes_key_deduplication_and_duplicate_skipping() {
    let dir = TempDir::new().unwrap();
    let ssh_dir = dir.path().join(".ssh");
    let conf_d = ssh_dir.join("config.d");
    std::fs::create_dir_all(&conf_d).unwrap();

    // Create a mock private key file referenced by two hosts
    let key_file = ssh_dir.join("id_ed25519_shared");
    std::fs::write(
        &key_file,
        "-----BEGIN OPENSSH PRIVATE KEY-----\nMOCK_KEY_BODY\n-----END OPENSSH PRIVATE KEY-----\n",
    )
    .unwrap();

    // Main config includes config.d/*.conf AND circularly includes itself (must not infinite-loop!)
    let main_config = format!(
        "Include config.d/*.conf\nInclude {}\n\nHost bastion\n  HostName 10.0.0.1\n  User ops\n  IdentityFile \"{}\"\n",
        ssh_dir.join("config").display(),
        key_file.display()
    );
    let sub_config = format!(
        "Host db01\n  HostName 10.0.0.50\n  Port 5432\n  User postgres\n  IdentityFile \"{}\"\n  ProxyJump bastion\n",
        key_file.display()
    );

    let config_path = ssh_dir.join("config");
    std::fs::write(&config_path, main_config).unwrap();
    std::fs::write(conf_d.join("databases.conf"), sub_config).unwrap();

    let (mut vault, _) = Vault::create(&pw("import-ssh-pass"), KdfParams::fast_for_tests()).unwrap();
    let opts = SshConfigImportOptions::default();

    let report = import_ssh_config_into_vault(&mut vault, &config_path, &opts).unwrap();
    assert_eq!(report.parsed_hosts, 2);
    assert_eq!(report.imported_hosts, 2);
    assert_eq!(report.skipped_duplicates, 0);
    // Both hosts shared the same key file -> MUST deduplicate into 1 encrypted IdentityEntry!
    assert_eq!(report.imported_identities, 1);
    assert_eq!(vault.data.active_identities().count(), 1);
    assert_eq!(vault.data.active_groups().count(), 1);

    // Verify db01's jump_host_id linked to bastion!
    let bastion = vault
        .data
        .active_hosts()
        .find(|h| h.name == "bastion")
        .expect("bastion imported");
    let db01 = vault
        .data
        .active_hosts()
        .find(|h| h.name == "db01")
        .expect("db01 imported");
    assert_eq!(db01.jump_host_id, Some(bastion.id()));
    assert_eq!(db01.auth, bastion.auth);

    // Re-importing the same config skips duplicates cleanly
    let report2 = import_ssh_config_into_vault(&mut vault, &config_path, &opts).unwrap();
    assert_eq!(report2.imported_hosts, 0);
    assert_eq!(report2.skipped_duplicates, 2);
    assert_eq!(vault.data.active_hosts().count(), 2);
}
