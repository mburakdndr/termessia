use termessia_core::{
    ReleaseAssetInfo, is_newer_version, parse_semver, select_asset_for_platform,
};

#[test]
fn semver_parsing_and_update_comparison() {
    assert_eq!(parse_semver("v0.1.0"), Some(((0, 1, 0), false)));
    assert_eq!(parse_semver("0.2.5"), Some(((0, 2, 5), false)));
    assert_eq!(parse_semver("v1.0.0-rc.1"), Some(((1, 0, 0), true)));
    assert_eq!(parse_semver("invalid"), None);
    assert_eq!(parse_semver("1.2"), None);

    assert!(!is_newer_version("0.1.0", "v0.1.0"));
    assert!(!is_newer_version("0.1.0", "0.1.0"));
    assert!(!is_newer_version("0.2.0", "v0.1.9"));
    assert!(is_newer_version("0.1.0", "v0.1.1"));
    assert!(is_newer_version("0.1.0", "v0.2.0"));
    assert!(is_newer_version("0.9.9", "v1.0.0"));
    assert!(is_newer_version("0.2.0-beta.1", "v0.2.0"));
    assert!(!is_newer_version("0.2.0", "v0.2.0-beta.1"));
    assert!(!is_newer_version("0.1.0", "not-a-version"));
}

#[test]
fn selects_platform_specific_release_asset() {
    let assets = vec![
        ReleaseAssetInfo {
            name: "termessia-v0.2.0-macos-arm64.dmg".into(),
            download_url: "https://example.invalid/arm64.dmg".into(),
            size: 9_000_000,
        },
        ReleaseAssetInfo {
            name: "termessia-v0.2.0-macos-x64.dmg".into(),
            download_url: "https://example.invalid/x64.dmg".into(),
            size: 9_500_000,
        },
        ReleaseAssetInfo {
            name: "termessia-v0.2.0-windows-x64.zip".into(),
            download_url: "https://example.invalid/win.zip".into(),
            size: 9_800_000,
        },
        ReleaseAssetInfo {
            name: "termessia-v0.2.0-linux-x64.tar.gz".into(),
            download_url: "https://example.invalid/linux.tar.gz".into(),
            size: 12_000_000,
        },
    ];

    assert_eq!(
        select_asset_for_platform(&assets, "macos", "aarch64")
            .unwrap()
            .name,
        "termessia-v0.2.0-macos-arm64.dmg"
    );
    assert_eq!(
        select_asset_for_platform(&assets, "macos", "x86_64")
            .unwrap()
            .name,
        "termessia-v0.2.0-macos-x64.dmg"
    );
    assert_eq!(
        select_asset_for_platform(&assets, "windows", "x86_64")
            .unwrap()
            .name,
        "termessia-v0.2.0-windows-x64.zip"
    );
    assert_eq!(
        select_asset_for_platform(&assets, "linux", "x86_64")
            .unwrap()
            .name,
        "termessia-v0.2.0-linux-x64.tar.gz"
    );
    assert!(select_asset_for_platform(&assets, "freebsd", "x86_64").is_none());
}
