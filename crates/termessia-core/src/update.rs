//! Optional GitHub Releases update checker.
//!
//! Zero custom backend, zero telemetry, zero forced updates. Queries only the public
//! GitHub Releases API (`api.github.com/repos/mburakdndr/termessia/releases/latest`)
//! when enabled or manually triggered by the user, and degrades cleanly offline.

use std::time::Duration;

use serde::Deserialize;

use crate::error::{Result, TermessiaError};

/// Public GitHub Releases API endpoint for latest Termessia release metadata.
pub const GITHUB_LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/mburakdndr/termessia/releases/latest";

/// Public GitHub Releases web page for manual downloads.
pub const GITHUB_RELEASES_URL: &str = "https://github.com/mburakdndr/termessia/releases/latest";

/// Official project landing page with install notes and ready releases.
pub const PROJECT_PAGE_URL: &str = "https://burakdundar.com.tr/labs/termessia";

/// Downloadable release artifact metadata from GitHub Releases.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseAssetInfo {
    pub name: String,
    pub download_url: String,
    pub size: u64,
}

/// Result of checking GitHub Releases for a newer Termessia version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateInfo {
    pub current_version: String,
    pub latest_version: String,
    pub tag_name: String,
    pub release_url: String,
    pub published_at: Option<String>,
    pub notes: String,
    pub recommended_asset: Option<ReleaseAssetInfo>,
    pub is_update_available: bool,
}

#[derive(Debug, Deserialize)]
struct GithubReleaseResponse {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    assets: Vec<GithubAssetResponse>,
}

#[derive(Debug, Deserialize)]
struct GithubAssetResponse {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: u64,
}

/// Parses a `MAJOR.MINOR.PATCH` version string (with optional leading `v` and optional
/// `-prerelease` / `+build` suffix). Returns `((major, minor, patch), is_prerelease)`.
pub fn parse_semver(input: &str) -> Option<((u64, u64, u64), bool)> {
    let trimmed = input.trim().trim_start_matches(['v', 'V']);
    let without_build = trimmed.split('+').next()?;
    let (core, is_prerelease) = match without_build.split_once('-') {
        Some((c, pre)) if !pre.is_empty() => (c, true),
        _ => (without_build, false),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some(((major, minor, patch), is_prerelease))
}

/// Returns `true` strictly when `latest` is a newer SemVer release than `current`.
pub fn is_newer_version(current: &str, latest: &str) -> bool {
    let (Some((cur_ver, cur_pre)), Some((lat_ver, lat_pre))) =
        (parse_semver(current), parse_semver(latest))
    else {
        return false;
    };
    match lat_ver.cmp(&cur_ver) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        // Stable release (`0.1.0`) is newer than a pre-release (`0.1.0-rc.1`).
        std::cmp::Ordering::Equal => cur_pre && !lat_pre,
    }
}

/// Picks the best release binary asset matching `(target_os, target_arch)`.
pub fn select_asset_for_platform(
    assets: &[ReleaseAssetInfo],
    target_os: &str,
    target_arch: &str,
) -> Option<ReleaseAssetInfo> {
    let preferred_suffixes: &[&str] = match (target_os, target_arch) {
        ("macos", "aarch64") => &["-macos-arm64.dmg", "-macos-arm64.tar.gz"],
        ("macos", "x86_64") => &["-macos-x64.dmg", "-macos-x64.tar.gz"],
        ("windows", _) => &["-windows-x64.zip"],
        ("linux", _) => &["-linux-x64.tar.gz"],
        _ => &[],
    };

    for suffix in preferred_suffixes {
        if let Some(asset) = assets.iter().find(|a| a.name.ends_with(suffix)) {
            return Some(asset.clone());
        }
    }
    None
}

/// Queries the public GitHub Releases API once with a 10-second timeout.
///
/// Always run this on a background thread (`tokio::task::spawn_blocking`), never on the UI thread.
pub fn check_latest_release(current_version: &str) -> Result<UpdateInfo> {
    let config = ureq::config::Config::builder()
        .timeout_global(Some(Duration::from_secs(10)))
        .build();
    let agent = ureq::Agent::new_with_config(config);

    let mut response = agent
        .get(GITHUB_LATEST_RELEASE_API)
        .header("User-Agent", &format!("Termessia/{current_version}"))
        .header("Accept", "application/vnd.github+json")
        .call()
        .map_err(|e| TermessiaError::Io(std::io::Error::other(format!("update check failed: {e}"))))?;

    let payload: GithubReleaseResponse = response.body_mut().read_json().map_err(|e| {
        TermessiaError::Serialization(format!("invalid GitHub Releases JSON: {e}"))
    })?;

    let assets: Vec<ReleaseAssetInfo> = payload
        .assets
        .into_iter()
        .map(|a| ReleaseAssetInfo {
            name: a.name,
            download_url: a.browser_download_url,
            size: a.size,
        })
        .collect();

    let latest_version = payload
        .tag_name
        .trim()
        .trim_start_matches(['v', 'V'])
        .to_owned();
    let is_update_available = is_newer_version(current_version, &payload.tag_name);
    let recommended_asset =
        select_asset_for_platform(&assets, std::env::consts::OS, std::env::consts::ARCH);

    Ok(UpdateInfo {
        current_version: current_version.trim_start_matches(['v', 'V']).to_owned(),
        latest_version,
        tag_name: payload.tag_name,
        release_url: payload.html_url,
        published_at: payload.published_at,
        notes: payload.body.unwrap_or_default(),
        recommended_asset,
        is_update_available,
    })
}
