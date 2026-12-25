# Termessia

**Termessia** is a free, self-contained, native SSH & SFTP client written **100% in Rust** (including its GUI) with an end-to-end encrypted vault and zero developer dependencies.

> **Zero-Dependency Guarantee:** Even if the original developer disappears tomorrow, every single feature of Termessia keeps working forever. There is no backend, no account system, no license check, no telemetry, no analytics, no developer API keys or relays, no remote configuration, and no forced updates. An optional, user-configurable GitHub Releases update check (`auto_check_updates`) can be turned off anytime for 100% offline/direct-SSH-only operation.

---

## Pre-built Releases & macOS Gatekeeper Note

Ready-to-run binaries for **macOS (Apple Silicon & Intel)**, **Windows (x64)**, and **Linux (x64)** are published on [GitHub Releases](https://github.com/mburakdndr/termessia/releases) and on [burakdundar.com.tr/labs/termessia](https://burakdundar.com.tr/labs/termessia).

> [!IMPORTANT]
> **macOS Gatekeeper Important Note (İlk Kurulum Notu):**
> Because Termessia is a free, self-contained open-source build without a paid Apple Developer notarization certificate, macOS adds a browser `com.apple.quarantine` flag to downloaded `.dmg` files and may show *"Termessia is damaged and can't be opened"* (*"Termessia hasar görmüş olduğu için açılamıyor"*).
> After dragging **Termessia.app** into **Applications**, run this command once in Terminal:
> ```bash
> xattr -cr /Applications/Termessia.app
> ```

---

## Features

- **100% Native Rust Architecture**
  - **GUI:** `egui` / `eframe` (no JavaScript, TypeScript, Electron, or WebView; fonts and assets embedded in the binary)
  - **Terminal Emulator:** `alacritty_terminal` (VT100 / xterm-256color, 24-bit TrueColor, 10,000-line scrollback, DECCKM, bracketed paste, dynamic PTY resize, mouse selection & copy/paste)
  - **SSH & SFTP:** `russh` + `russh-sftp` running asynchronously on `tokio` (the UI thread is never blocked)
  - **Modular Core:** All business logic, cryptography, sync, SSH, SFTP, port forwarding, and terminal emulation live in `termessia-core` with zero GUI dependencies so mobile frontends can be added in the future.
- **End-to-End Encrypted Vault (`vault.termessia`)**
  - **Key Derivation:** Argon2id (`v0x13`, 64 MiB memory, 3 iterations, 1 lane) via audited RustCrypto `argon2`
  - **Authenticated Encryption:** XChaCha20-Poly1305 (`chacha20poly1305`) with a unique random 192-bit nonce on every save and full header authentication (AAD)
  - **256-bit Recovery Key:** Generated at vault setup (`TRMS-...` Crockford Base32 with 16-bit SHA-256 checksum)
  - **Memory & Log Hygiene:** Secrets (`SecretString`, `SecretBytes`, `KeyMaterial`, `RecoveryKey`) are zeroized on drop (`zeroize`) and always redacted (`[REDACTED]`) in `Debug`/`Display` output. Plaintext secrets are never written to disk.
  - **OS Keyring ("Remember Me"):** Uses macOS Keychain, Windows Credential Manager, or Linux Secret Service via `keyring`.
  - **Mandatory Host Key Verification:** Unknown servers prompt for SHA-256 fingerprint approval; changed host keys trigger a prominent security warning and fail closed by default.
- **Folder-Based Sync & Zero-Data-Loss Merging**
  - Choose any folder synced by **Dropbox, iCloud Drive, Google Drive, Syncthing, OneDrive, Nextcloud, or a USB drive** — or leave unset to run 100% locally.
  - Every record (`HostEntry`, `IdentityEntry`, `KnownHostEntry`, `SnippetEntry`, `GroupEntry`) carries a UUID, timestamps, and tombstone deletion flag.
  - Commutative, associative record-level Last-Write-Wins (LWW) merging automatically discovers and merges cloud conflict copies (`conflicted copy`, `sync-conflict`, `vault 2.termessia`, `vault (1).termessia`, etc.), persists atomically (`fsync` + `0600` + rename), and maintains rolling encrypted local backups.
- **Productivity & Power-User Tools**
  - **Separate Native OS Dialog Windows** for Add/Edit Host, SSH Identities, Vault & Sync Settings, Import/Export, Command Palette, About & Updates, Host Key Verification, and 2FA Prompts — plus custom app icons (`.icns`, `.ico`, `.png`)
  - **Automatic & Manual GitHub Releases Update Checker** (zero custom backend, zero telemetry, configurable in Settings & About window)
  - **Soft Vault Dashboard** (Light Workspace & Obsidian Dark modes) with Pinned servers, semantic Environment Color Tags (Production / Staging / Dev / Infra / Personal), omnibar `ssh user@host[:port]` quick connect, and dedicated Keychain, Port Forwarding (with Live Tunnels monitor), Snippets, Known Hosts, and Session Logs pages
  - Multi-tab SSH workspace with Password, SSH Key File, Vault Identity, **OS SSH Agent** (`SSH_AUTH_SOCK` / Pageant), **2FA / Keyboard-Interactive** (TOTP, PAM, Duo), **Jump Host (`ProxyJump`)** multi-hop tunneling, configurable **SSH Keepalive**, per-host **Startup Commands** (e.g. `tmux attach || tmux new`), live session uptime, and **1-Click Reconnect**
  - **Pure-Rust `ssh-copy-id` (Deploy Key)** to install any Vault public key into `~/.ssh/authorized_keys` over an active SSH session, plus 1-click **Copy Public Key** on every Keychain identity and **In-App Ed25519 Keypair Generator**
  - **Command Palette (`Cmd/Ctrl+K`)** for instant fuzzy switching across saved hosts, open tabs, snippets, terminal themes, and built-in actions
  - **Split Pane Terminals** (Horizontal / Vertical) with optional **Broadcast Input**, **In-Buffer Scrollback Search (`Cmd/Ctrl+F`)**, **Session Transcript Recording & Log Export**, **Right-Click Context Menu**, and **4 Built-in Terminal Color Themes** (Obsidian Teal, Graphite Amber, Nordic Slate, High Contrast Dark)
  - Configurable **Idle Auto-Lock** and persistent **Vault Lock** across app restarts
  - Multiplexed **SFTP File Browser** with **Drag-and-Drop Upload**, `.dotfiles` toggle, sorting (Name / Size / Modified), **Create New File**, **`chmod` Permissions Editor**, **Copy Remote Path**, progress bars, and a **Built-in Remote Text/Config File Editor** (`Cmd/Ctrl+S` save back over SFTP)
  - **Port Forwarding** (`-L` Local, `-R` Remote, `-D` Dynamic SOCKS5 proxy, with per-host auto-start)
  - Encrypted **Snippets** drawer (`Cmd/Ctrl+Shift+S`) with 1-click **Run ▶** or **Insert** into the active terminal
  - **Encrypted Export / Import** (`.termessia-export`, Argon2id + XChaCha20-Poly1305) and **`~/.ssh/config` Importer** (including `Include`, `Host *` defaults, `IdentityFile` key import, `ProxyJump`, and port forwards)

---

## Workspace Structure

```text
termessia/
├── Cargo.toml
├── LICENSE.md                        # PolyForm Shield License 1.0.0
├── crates/
│   ├── termessia-core/               # UI-independent core library
│   │   ├── src/
│   │   │   ├── crypto.rs             # Argon2id, HKDF-SHA256, XChaCha20-Poly1305, RecoveryKey
│   │   │   ├── keygen.rs             # Pure-Rust Ed25519 SSH keypair generator
│   │   │   ├── secret.rs             # Zeroized & redacted SecretString / KeyMaterial
│   │   │   ├── models.rs             # CRDT/LWW mergeable vault records
│   │   │   ├── vault.rs              # vault.termessia binary envelope codec
│   │   │   ├── storage.rs            # Atomic writes (0600 + fsync) & rolling backups
│   │   │   ├── sync.rs               # Folder sync & conflict copy discovery/merging
│   │   │   ├── keyring.rs            # OS keyring abstraction (macOS/Windows/Linux)
│   │   │   ├── config.rs             # Non-secret local preferences (config.json)
│   │   │   ├── terminal.rs           # alacritty_terminal wrapper & VT key encoder
│   │   │   ├── ssh.rs                # Async russh client & mandatory host key verification
│   │   │   ├── sftp.rs               # Multiplexed russh-sftp client
│   │   │   ├── port_forward.rs       # Local (-L), Remote (-R), Dynamic SOCKS5 (-D)
│   │   │   ├── transfer.rs           # Encrypted export/import archives
│   │   │   └── ssh_config.rs         # ~/.ssh/config parser & importer
│   │   └── tests/                    # Automated vault, sync, terminal, SSH, SFTP & transfer tests
│   └── termessia-app/                # Native egui/eframe desktop binary (`termessia`)
```

---

## Building from Source

### Prerequisites

- **Rust toolchain:** Rust **1.92 or newer** (`rustup` or Homebrew; edition 2024)
- **C compiler & CMake** (required to compile `aws-lc-sys`, used by `russh` for TLS/SSH crypto)

#### macOS

```bash
xcode-select --install
brew install cmake rust
```

#### Linux (Debian / Ubuntu)

```bash
sudo apt-get update
sudo apt-get install -y \
  build-essential cmake pkg-config \
  libxkbcommon-dev libwayland-dev libx11-dev libxcursor-dev libxi-dev libxrandr-dev \
  libgl1-mesa-dev libvulkan-dev \
  libdbus-1-dev
```

*(For native file dialogs and OS Keyring on Linux, ensure an `xdg-desktop-portal` and Secret Service daemon such as GNOME Keyring or KWallet are running.)*

#### Linux (Fedora)

```bash
sudo dnf install -y \
  gcc gcc-c++ cmake pkgconf-pkg-config \
  libxkbcommon-devel wayland-devel libX11-devel libXcursor-devel libXi-devel libXrandr-devel \
  mesa-libGL-devel vulkan-loader-devel \
  dbus-devel
```

#### Linux (Arch)

```bash
sudo pacman -S --needed \
  base-devel cmake pkgconf \
  libxkbcommon wayland libx11 libxcursor libxi libxrandr \
  mesa vulkan-icd-loader dbus
```

#### Windows

1. Install **Visual Studio Build Tools** with the **Desktop development with C++** workload and **CMake** (or install CMake via `winget install Kitware.CMake`).
2. Install Rust via [rustup.rs](https://rustup.rs/) (`x86_64-pc-windows-msvc`).

---

### Build & Run

```bash
# Clone the repository
git clone git@github.com:mburakdndr/termessia.git
cd termessia

# Run in development mode
cargo run --bin termessia

# Build an optimized release binary
cargo build --release --bin termessia
# Output binary: target/release/termessia (or target\release\termessia.exe on Windows)
```

---

## Running Tests & Lints

All tests run 100% locally (including real in-process loopback SSH, SFTP, and Local/Remote/SOCKS5 port-forwarding servers on `127.0.0.1` — zero external network required):

```bash
# Run the full test suite
cargo test --workspace

# Run strict Clippy checks
cargo clippy --workspace --all-targets -- -D warnings
```

---

## Keyboard Shortcuts

| Shortcut | Action |
|---|---|
| `Cmd/Ctrl + K` | Open Command Palette (hosts, tabs, snippets, actions, themes) |
| `Cmd/Ctrl + 0` | Switch to Vaults Dashboard |
| `Cmd/Ctrl + 1..9` | Switch directly to open session tab 1..9 |
| `Cmd/Ctrl + D` | Duplicate active SSH session in a new tab |
| `Cmd/Ctrl + Shift + D` | Split active terminal side-by-side |
| `Cmd/Ctrl + F` | Find in terminal scrollback |
| `Cmd/Ctrl + T` | Open new Quick Connect tab |
| `Cmd/Ctrl + W` | Close active tab |
| `Cmd/Ctrl + B` | Toggle Hosts sidebar |
| `Cmd/Ctrl + Shift + S` | Toggle Snippets drawer |
| `Cmd/Ctrl + S` | Save file inside SFTP Remote Editor |
| `Cmd/Ctrl + +` / `-` | Increase / decrease terminal font size |
| `Shift + PageUp` / `PageDown` | Scroll terminal history |
| `Cmd + C` / `Ctrl + Shift + C` | Copy selected terminal text |
| `Cmd + V` / `Ctrl + Shift + V` | Paste into terminal (bracketed paste supported) |

---

## Author

Created by **M. Burak Dündar** ([hello@burakdundar.com.tr](mailto:hello@burakdundar.com.tr) • [@mburakdndr](https://github.com/mburakdndr)).

---

## License

Licensed under the **PolyForm Shield License 1.0.0**. See [LICENSE.md](LICENSE.md) for the full text.
