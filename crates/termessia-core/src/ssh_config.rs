use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use uuid::Uuid;

use crate::error::Result;
use crate::models::{
    GroupEntry, HostAuth, HostEntry, IdentityEntry, PortForwardKind, PortForwardRule, VaultRecord,
};
use crate::secret::SecretString;
use crate::vault::Vault;

/// A single parsed host entry from an OpenSSH client config (`~/.ssh/config`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSshHost {
    pub alias: String,
    pub hostname: String,
    pub port: u16,
    pub username: String,
    pub identity_files: Vec<PathBuf>,
    pub proxy_jump: Option<String>,
    pub port_forwards: Vec<PortForwardRule>,
}

/// Options controlling how `~/.ssh/config` hosts are imported into a `Vault`.
#[derive(Debug, Clone)]
pub struct SshConfigImportOptions {
    /// If `true`, reads referenced `IdentityFile` private keys from disk and imports
    /// them encrypted into `vault.data.identities` (deduplicated per key path).
    pub import_private_keys: bool,
    /// If `true`, skips hosts that already exist in the vault with the same
    /// `(hostname, port, username)` or alias name.
    pub skip_duplicates: bool,
    /// Optional group name to assign to all imported hosts (created if not present).
    pub target_group_name: Option<String>,
}

impl Default for SshConfigImportOptions {
    fn default() -> Self {
        Self {
            import_private_keys: true,
            skip_duplicates: true,
            target_group_name: Some("Imported from SSH Config".into()),
        }
    }
}

/// Summary report returned after importing `~/.ssh/config` into a vault.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SshConfigImportReport {
    pub parsed_hosts: usize,
    pub imported_hosts: usize,
    pub skipped_duplicates: usize,
    pub imported_identities: usize,
    pub imported_forwards: usize,
    pub warnings: Vec<String>,
}

/// Returns the default OS path for the user's OpenSSH client config (`~/.ssh/config`).
pub fn default_ssh_config_path() -> Option<PathBuf> {
    home_dir().map(|h| h.join(".ssh").join("config"))
}

/// Parses an OpenSSH config file (recursively following `Include` directives with
/// cycle protection) and returns all concrete host entries.
pub fn parse_ssh_config_file(path: &Path) -> Result<(Vec<ParsedSshHost>, Vec<String>)> {
    let mut visited = HashSet::new();
    let mut blocks = Vec::new();
    let mut warnings = Vec::new();
    collect_blocks_from_file(path, &mut visited, &mut blocks, &mut warnings)?;
    let hosts = materialize_hosts(blocks, &mut warnings);
    Ok((hosts, warnings))
}

/// Parses raw OpenSSH config text (without resolving external `Include` files).
pub fn parse_ssh_config_str(content: &str) -> (Vec<ParsedSshHost>, Vec<String>) {
    let mut blocks = Vec::new();
    let mut warnings = Vec::new();
    parse_blocks_from_str(content, None, &mut HashSet::new(), &mut blocks, &mut warnings);
    let hosts = materialize_hosts(blocks, &mut warnings);
    (hosts, warnings)
}

/// Imports parsed hosts from `config_path` into `vault` according to `options`.
pub fn import_ssh_config_into_vault(
    vault: &mut Vault,
    config_path: &Path,
    options: &SshConfigImportOptions,
) -> Result<SshConfigImportReport> {
    let (parsed, mut warnings) = parse_ssh_config_file(config_path)?;
    let mut report = SshConfigImportReport {
        parsed_hosts: parsed.len(),
        ..Default::default()
    };

    if parsed.is_empty() {
        report.warnings = warnings;
        return Ok(report);
    }

    // Resolve or create target group if requested
    let group_id = if let Some(group_name) = options
        .target_group_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(existing) = vault
            .data
            .active_groups()
            .find(|g| g.name.eq_ignore_ascii_case(group_name))
        {
            Some(existing.id())
        } else {
            let group = GroupEntry::new(group_name);
            Some(vault.data.upsert_group(group))
        }
    } else {
        None
    };

    // Deduplicate imported key files within this import run
    let mut imported_key_map: HashMap<PathBuf, Uuid> = HashMap::new();
    let mut alias_to_host_id: HashMap<String, Uuid> = HashMap::new();
    let mut pending_jump_links: Vec<(Uuid, String)> = Vec::new();

    for entry in parsed {
        if options.skip_duplicates {
            let dup = vault.data.active_hosts().any(|h| {
                h.name.eq_ignore_ascii_case(&entry.alias)
                    || (h.hostname.eq_ignore_ascii_case(&entry.hostname)
                        && h.port == entry.port
                        && h.username == entry.username)
            });
            if dup {
                report.skipped_duplicates += 1;
                continue;
            }
        }

        let mut auth = HostAuth::Interactive;
        if options.import_private_keys {
            for key_path in &entry.identity_files {
                if let Some(&existing_ident_id) = imported_key_map.get(key_path) {
                    auth = HostAuth::Identity {
                        identity_id: existing_ident_id,
                    };
                    break;
                }
                if key_path.is_file() {
                    match fs::read_to_string(key_path) {
                        Ok(pem) if pem.contains("PRIVATE KEY") => {
                            let label = key_path
                                .file_name()
                                .and_then(|n| n.to_str())
                                .map(|n| format!("SSH Key ({n})"))
                                .unwrap_or_else(|| "Imported SSH Key".into());
                            let ident = IdentityEntry::new_private_key(
                                label,
                                SecretString::new(pem),
                                None,
                                None,
                            );
                            let ident_id = vault.data.upsert_identity(ident);
                            imported_key_map.insert(key_path.clone(), ident_id);
                            report.imported_identities += 1;
                            auth = HostAuth::Identity {
                                identity_id: ident_id,
                            };
                            break;
                        }
                        Ok(_) => {
                            warnings.push(format!(
                                "Skipped '{}' for '{}': not a private key PEM file.",
                                key_path.display(),
                                entry.alias
                            ));
                        }
                        Err(e) => {
                            warnings.push(format!(
                                "Could not read key '{}' for '{}': {e}",
                                key_path.display(),
                                entry.alias
                            ));
                        }
                    }
                }
            }
        }

        let mut host = HostEntry::new(
            entry.alias.clone(),
            entry.hostname,
            entry.port,
            entry.username,
            auth,
        );
        host.group_id = group_id;
        host.tags = vec!["ssh-config".into()];
        report.imported_forwards += entry.port_forwards.len();
        host.port_forwards = entry.port_forwards;

        if let Some(pj) = &entry.proxy_jump {
            host.notes = format!("ProxyJump: {pj}");
        }

        let host_id = vault.data.upsert_host(host);
        alias_to_host_id.insert(entry.alias.clone(), host_id);
        if let Some(pj) = entry.proxy_jump {
            pending_jump_links.push((host_id, pj));
        }
        report.imported_hosts += 1;
    }

    // Link ProxyJump aliases to their imported jump_host_id when present
    for (host_id, jump_alias) in pending_jump_links {
        let first_hop = jump_alias.split(',').next().unwrap_or(&jump_alias).trim();
        let clean_alias = first_hop.rsplit('@').next().unwrap_or(first_hop);
        if let Some(&jump_id) = alias_to_host_id.get(clean_alias)
            && let Some(h) = vault.data.hosts.get_mut(&host_id)
        {
            h.jump_host_id = Some(jump_id);
        }
    }

    report.warnings = warnings;
    Ok(report)
}

#[derive(Debug, Default, Clone)]
struct RawHostBlock {
    patterns: Vec<String>,
    hostname: Option<String>,
    port: Option<u16>,
    user: Option<String>,
    identity_files: Vec<PathBuf>,
    proxy_jump: Option<String>,
    port_forwards: Vec<PortForwardRule>,
}

fn collect_blocks_from_file(
    path: &Path,
    visited: &mut HashSet<PathBuf>,
    blocks: &mut Vec<RawHostBlock>,
    warnings: &mut Vec<String>,
) -> Result<()> {
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if !visited.insert(canonical) {
        return Ok(()); // Prevent circular Include loops
    }

    let content = fs::read_to_string(path)?;
    let base_dir = path
        .parent()
        .map(Path::to_path_buf)
        .or_else(|| home_dir().map(|h| h.join(".ssh")));

    parse_blocks_from_str(&content, base_dir.as_deref(), visited, blocks, warnings);
    Ok(())
}

fn parse_blocks_from_str(
    content: &str,
    base_dir: Option<&Path>,
    visited: &mut HashSet<PathBuf>,
    blocks: &mut Vec<RawHostBlock>,
    warnings: &mut Vec<String>,
) {
    let mut current: Option<RawHostBlock> = None;

    for raw_line in content.lines() {
        let line = strip_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        let Some((keyword, value)) = split_keyword_value(line) else {
            continue;
        };

        let kw = keyword.to_ascii_lowercase();
        match kw.as_str() {
            "include" => {
                // Flush current block before resolving Include so included Host blocks stay clean
                if let Some(blk) = current.take() {
                    blocks.push(blk);
                }
                if let Some(dir) = base_dir {
                    for pattern in split_args(value) {
                        for included_path in expand_include_pattern(&pattern, dir) {
                            if included_path.is_file()
                                && let Err(e) = collect_blocks_from_file(
                                    &included_path,
                                    visited,
                                    blocks,
                                    warnings,
                                )
                            {
                                warnings.push(format!(
                                    "Could not read included config '{}': {e}",
                                    included_path.display()
                                ));
                            }
                        }
                    }
                }
            }
            "host" => {
                if let Some(blk) = current.take() {
                    blocks.push(blk);
                }
                let patterns = split_args(value);
                if !patterns.is_empty() {
                    current = Some(RawHostBlock {
                        patterns,
                        ..Default::default()
                    });
                }
            }
            "match" => {
                // Stop accumulating into the previous Host block on Match directives
                if let Some(blk) = current.take() {
                    blocks.push(blk);
                }
            }
            _ => {
                let blk = current.get_or_insert_with(|| RawHostBlock {
                    patterns: vec!["*".into()],
                    ..Default::default()
                });
                match kw.as_str() {
                    "hostname" => {
                        if blk.hostname.is_none() {
                            blk.hostname = Some(unquote(value).to_owned());
                        }
                    }
                    "port" => {
                        if blk.port.is_none() {
                            match unquote(value).parse::<u16>() {
                                Ok(p) if p > 0 => blk.port = Some(p),
                                _ => warnings.push(format!("Ignored invalid Port '{value}'")),
                            }
                        }
                    }
                    "user" => {
                        if blk.user.is_none() {
                            blk.user = Some(unquote(value).to_owned());
                        }
                    }
                    "identityfile" => {
                        let expanded = expand_path_tokens(unquote(value));
                        if !blk.identity_files.contains(&expanded) {
                            blk.identity_files.push(expanded);
                        }
                    }
                    "proxyjump" => {
                        if blk.proxy_jump.is_none() && !unquote(value).eq_ignore_ascii_case("none")
                        {
                            blk.proxy_jump = Some(unquote(value).to_owned());
                        }
                    }
                    "localforward" => {
                        if let Some(rule) = parse_local_or_remote_forward(value, PortForwardKind::Local)
                        {
                            blk.port_forwards.push(rule);
                        } else {
                            warnings.push(format!("Ignored unsupported LocalForward '{value}'"));
                        }
                    }
                    "remoteforward" => {
                        if let Some(rule) =
                            parse_local_or_remote_forward(value, PortForwardKind::Remote)
                        {
                            blk.port_forwards.push(rule);
                        } else {
                            warnings.push(format!("Ignored unsupported RemoteForward '{value}'"));
                        }
                    }
                    "dynamicforward" => {
                        if let Some(rule) = parse_dynamic_forward(value) {
                            blk.port_forwards.push(rule);
                        } else {
                            warnings.push(format!("Ignored unsupported DynamicForward '{value}'"));
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    if let Some(blk) = current {
        blocks.push(blk);
    }
}

fn materialize_hosts(blocks: Vec<RawHostBlock>, _warnings: &mut [String]) -> Vec<ParsedSshHost> {
    let default_user = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "root".into());

    // Collect concrete host aliases in order of first appearance (ignoring wildcards & negations)
    let mut concrete_aliases: Vec<String> = Vec::new();
    let mut seen_aliases: HashSet<String> = HashSet::new();
    for blk in &blocks {
        for pat in &blk.patterns {
            if !is_wildcard_or_negated(pat) && seen_aliases.insert(pat.clone()) {
                concrete_aliases.push(pat.clone());
            }
        }
    }

    // Apply OpenSSH first-match-wins across ALL matching blocks (including `Host *` defaults!)
    let mut result = Vec::with_capacity(concrete_aliases.len());
    for alias in concrete_aliases {
        let mut hostname: Option<String> = None;
        let mut port: Option<u16> = None;
        let mut user: Option<String> = None;
        let mut identity_files: Vec<PathBuf> = Vec::new();
        let mut proxy_jump: Option<String> = None;
        let mut port_forwards: Vec<PortForwardRule> = Vec::new();

        for blk in &blocks {
            if host_matches_patterns(&alias, &blk.patterns) {
                if hostname.is_none()
                    && let Some(h) = &blk.hostname
                {
                    hostname = Some(h.replace("%h", &alias));
                }
                if port.is_none() {
                    port = blk.port;
                }
                if user.is_none() {
                    user = blk.user.clone();
                }
                for key in &blk.identity_files {
                    if !identity_files.contains(key) {
                        identity_files.push(key.clone());
                    }
                }
                if proxy_jump.is_none() {
                    proxy_jump = blk.proxy_jump.clone();
                }
                for pf in &blk.port_forwards {
                    let mut cloned = pf.clone();
                    cloned.id = Uuid::new_v4();
                    port_forwards.push(cloned);
                }
            }
        }

        result.push(ParsedSshHost {
            hostname: hostname.unwrap_or_else(|| alias.clone()),
            alias,
            port: port.unwrap_or(22),
            username: user.unwrap_or_else(|| default_user.clone()),
            identity_files,
            proxy_jump,
            port_forwards,
        });
    }

    result
}

fn is_wildcard_or_negated(pattern: &str) -> bool {
    pattern.starts_with('!') || pattern.contains('*') || pattern.contains('?')
}

fn host_matches_patterns(alias: &str, patterns: &[String]) -> bool {
    let mut matched = false;
    for pat in patterns {
        if let Some(neg) = pat.strip_prefix('!') {
            if glob_match(neg, alias) {
                return false;
            }
        } else if glob_match(pat, alias) {
            matched = true;
        }
    }
    matched
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn parse_local_or_remote_forward(value: &str, kind: PortForwardKind) -> Option<PortForwardRule> {
    let args = split_args(value);
    if args.len() != 2 {
        return None;
    }
    let (bind_host, bind_port) = parse_bind_spec(&args[0])?;
    let (target_host, target_port) = parse_host_port(&args[1])?;
    Some(PortForwardRule {
        id: Uuid::new_v4(),
        label: format!(
            "{} :{} → {}:{}",
            if kind == PortForwardKind::Local {
                "Local"
            } else {
                "Remote"
            },
            bind_port,
            target_host,
            target_port
        ),
        kind,
        bind_host,
        bind_port,
        target_host,
        target_port,
        auto_start: false,
    })
}

fn parse_dynamic_forward(value: &str) -> Option<PortForwardRule> {
    let args = split_args(value);
    if args.len() != 1 {
        return None;
    }
    let (bind_host, bind_port) = parse_bind_spec(&args[0])?;
    Some(PortForwardRule {
        id: Uuid::new_v4(),
        label: format!("SOCKS5 :{bind_port}"),
        kind: PortForwardKind::Dynamic,
        bind_host,
        bind_port,
        target_host: String::new(),
        target_port: 0,
        auto_start: false,
    })
}

fn parse_bind_spec(spec: &str) -> Option<(String, u16)> {
    if let Ok(port) = spec.parse::<u16>() {
        return Some(("127.0.0.1".into(), port));
    }
    let (host, port) = parse_host_port(spec)?;
    let bind_host = if host.is_empty() || host == "*" {
        "0.0.0.0".into()
    } else {
        host
    };
    Some((bind_host, port))
}

fn parse_host_port(spec: &str) -> Option<(String, u16)> {
    if let Some(rest) = spec.strip_prefix('[') {
        let (host, port_part) = rest.split_once("]:")?;
        let port = port_part.parse::<u16>().ok()?;
        return Some((host.to_owned(), port));
    }
    let (host, port_part) = spec.rsplit_once(':')?;
    let port = port_part.parse::<u16>().ok()?;
    Some((host.to_owned(), port))
}

fn expand_include_pattern(pattern: &str, base_dir: &Path) -> Vec<PathBuf> {
    let expanded = expand_path_tokens(pattern);
    let resolved = if expanded.is_absolute() {
        expanded
    } else {
        base_dir.join(expanded)
    };

    if !resolved.to_string_lossy().contains('*') && !resolved.to_string_lossy().contains('?') {
        return vec![resolved];
    }

    // Simple single-level wildcard matching (e.g., `config.d/*` or `config.d/*.conf`)
    let Some(parent) = resolved.parent() else {
        return Vec::new();
    };
    let Some(file_glob) = resolved.file_name().and_then(|n| n.to_str()) else {
        return Vec::new();
    };
    let Ok(rd) = fs::read_dir(parent) else {
        return Vec::new();
    };
    let mut matches: Vec<PathBuf> = rd
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|name| glob_match(file_glob, name))
        })
        .collect();
    matches.sort();
    matches
}

fn expand_path_tokens(raw: &str) -> PathBuf {
    let replaced = if let Some(home) = home_dir() {
        let home_str = home.to_string_lossy();
        if let Some(rest) = raw.strip_prefix("~/") {
            return home.join(rest);
        }
        raw.replace("%d", &home_str)
    } else {
        raw.to_owned()
    };
    PathBuf::from(replaced)
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

fn strip_comment(line: &str) -> &str {
    let mut in_quotes = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn split_keyword_value(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() && !bytes[idx].is_ascii_whitespace() && bytes[idx] != b'=' {
        idx += 1;
    }
    if idx == 0 {
        return None;
    }
    let keyword = &line[..idx];
    let mut rest = line[idx..].trim_start();
    if let Some(after_eq) = rest.strip_prefix('=') {
        rest = after_eq.trim_start();
    }
    if rest.is_empty() {
        return None;
    }
    Some((keyword, rest))
}

fn split_args(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;

    for ch in input.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c.is_ascii_whitespace() && !in_quotes => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn unquote(s: &str) -> &str {
    let trimmed = s.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    }
}
