# Changelog

All notable changes to **Termessia** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and Termessia adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-25

Initial public release of **Termessia** — a 100% native Rust, self-contained SSH & SFTP client with an end-to-end encrypted vault and zero developer dependencies.

### Added

#### Encrypted Vault & Zero-Data-Loss Folder Sync
- End-to-end encrypted `vault.termessia` format using **Argon2id** (`64 MiB`, 3 iterations) + **HKDF-SHA256** + **XChaCha20-Poly1305** with unique 192-bit nonces and authenticated header metadata (AAD).
- 256-bit **Recovery Key** (`TRMS-...` Crockford Base32 with 16-bit SHA-256 checksum), master password rotation, and recovery key rotation.
- **OS Keyring** ("Remember me") support on macOS Keychain, Windows Credential Manager, and Linux Secret Service, with persistent explicit **Vault Lock** across restarts and configurable **Idle Auto-Lock**.
- **Folder-Based Sync** compatible with Dropbox, iCloud Drive, Google Drive, Syncthing, OneDrive, Nextcloud, and USB drives — plus 100% local-only mode.
- Commutative, associative record-level Last-Write-Wins (LWW) CRDT merging with automatic conflict-copy discovery & merging, atomic `0600` + `fsync` writes, and rolling local encrypted backups.
- Memory hygiene: secrets (`SecretString`, `SecretBytes`, `KeyMaterial`, `RecoveryKey`) zeroized on drop and redacted in logs.

#### SSH, Terminal Emulation & Networking
- Native `alacritty_terminal` VT100 / xterm-256color emulator with 24-bit TrueColor, 10,000-line scrollback, bracketed paste, dynamic PTY resize, mouse selection, and **4 built-in terminal color themes** (Obsidian Teal, Graphite Amber, Nordic Slate, High Contrast Dark).
- Async `russh` client supporting **Password**, **SSH Key File**, **Vault Private Key**, **OS SSH Agent** (`SSH_AUTH_SOCK` / Pageant), **2FA / Keyboard-Interactive** (TOTP, PAM, Duo), and multi-hop **Jump Host (`ProxyJump`)** tunneling.
- Mandatory SSH **host key verification** with SHA-256 fingerprint approval and loud fail-closed alerts on key changes.
- Configurable **SSH Keepalive**, per-host **Startup Commands** (e.g. `tmux attach || tmux new`), live session uptime, and **1-Click Reconnect**.
- Pure-Rust **Ed25519 Keypair Generator**, 1-click **Copy Public Key**, and **Deploy Key (`ssh-copy-id`)** directly into `~/.ssh/authorized_keys`.

#### SFTP, Port Forwarding & Power-User Workflow
- Multiplexed **SFTP File Browser** with **Drag-and-Drop Upload**, progress bars, `.dotfiles` toggle, sorting (Name / Size / Modified), **Create New File**, **`chmod` Permissions Editor**, **Copy Remote Path**, and a **Built-in Remote Text/Config File Editor** (`Cmd/Ctrl+S`).
- **Port Forwarding** for Local (`-L`), Remote (`-R`), and Dynamic SOCKS5 (`-D`) tunnels with per-host auto-start and a live dashboard tunnel monitor.
- **Split Pane Terminals** (Horizontal / Vertical) with **Broadcast Input**, **In-Buffer Scrollback Search (`Cmd/Ctrl+F`)**, **Session Recording (`Rec`)**, **Log Export (`Save Log`)**, and Right-Click Context Menu.
- **Command Palette (`Cmd/Ctrl+K`)**, encrypted **Snippets** (drawer & dashboard page), **Encrypted Export/Import** (`.termessia-export`), and **`~/.ssh/config` Importer**.
- Soft native **Vault Dashboard** (Light Workspace & Obsidian Dark modes) with **separate native OS dialog windows**, custom app icons (`.icns` / `.ico` / `.png`), optional **automatic & manual GitHub Releases update checker**, Pinned servers, semantic Environment Color Tags, omnibar `ssh user@host[:port]` quick connect, Keychain, Port Forwarding, Snippets, Known Hosts, and Session Logs pages.
