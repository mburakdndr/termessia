use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

use russh::client;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::error::{Result, TermessiaError};
use crate::models::{PortForwardKind, PortForwardRule};
use crate::ssh::TermessiaSshHandler;

type RemoteForwardMap = HashMap<(String, u32), (String, u16)>;

/// Registry mapping server-side remote-forward `(bind_host, bound_port)` to
/// local destination `(target_host, target_port)` for `forwarded-tcpip` channels.
#[derive(Debug, Default, Clone)]
pub(crate) struct RemoteForwardRegistry {
    inner: Arc<Mutex<RemoteForwardMap>>,
}

impl RemoteForwardRegistry {
    pub fn register(&self, bind_host: String, bound_port: u32, target_host: String, target_port: u16) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.insert((bind_host, bound_port), (target_host, target_port));
        }
    }

    pub fn unregister(&self, bind_host: &str, bound_port: u32) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.remove(&(bind_host.to_owned(), bound_port));
        }
    }

    pub fn lookup(&self, connected_address: &str, connected_port: u32) -> Option<(String, u16)> {
        let guard = self.inner.lock().ok()?;
        if let Some(target) = guard.get(&(connected_address.to_owned(), connected_port)) {
            return Some(target.clone());
        }
        // Fallback: some SSH servers report wildcard or localhost differently on forwarded-tcpip.
        guard
            .iter()
            .find(|((_, port), _)| *port == connected_port)
            .map(|(_, target)| target.clone())
    }
}

/// Port forwarding events emitted from the async SSH task to the UI/caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortForwardEvent {
    Started { rule_id: Uuid, bound_port: u16 },
    Stopped { rule_id: Uuid },
    Error { rule_id: Uuid, message: String },
}

/// Tracks active port forwarding tasks and remote forwards for one SSH session.
pub(crate) struct PortForwardManager {
    local_tasks: HashMap<Uuid, JoinHandle<()>>,
    remote_bindings: HashMap<Uuid, (String, u32)>,
    remote_registry: RemoteForwardRegistry,
}

impl PortForwardManager {
    pub fn new(remote_registry: RemoteForwardRegistry) -> Self {
        Self {
            local_tasks: HashMap::new(),
            remote_bindings: HashMap::new(),
            remote_registry,
        }
    }

    pub async fn start_rule(
        &mut self,
        handle: Arc<client::Handle<TermessiaSshHandler>>,
        rule: PortForwardRule,
    ) -> Result<u16> {
        // Stop any existing tunnel with the same rule ID first.
        self.stop_rule(&handle, rule.id).await;

        match rule.kind {
            PortForwardKind::Local => {
                let listener = TcpListener::bind((rule.bind_host.as_str(), rule.bind_port))
                    .await
                    .map_err(|e| {
                        TermessiaError::Ssh(format!(
                            "failed to bind local forward {}:{}: {e}",
                            rule.bind_host, rule.bind_port
                        ))
                    })?;
                let bound_port = listener.local_addr()?.port();
                let target_host = rule.target_host.clone();
                let target_port = u32::from(rule.target_port);

                let task = tokio::spawn(async move {
                    loop {
                        let Ok((mut local_stream, peer_addr)) = listener.accept().await else {
                            break;
                        };
                        let handle_clone = Arc::clone(&handle);
                        let target_host = target_host.clone();
                        tokio::spawn(async move {
                            let Ok(channel) = handle_clone
                                .channel_open_direct_tcpip(
                                    target_host,
                                    target_port,
                                    peer_addr.ip().to_string(),
                                    u32::from(peer_addr.port()),
                                )
                                .await
                            else {
                                return;
                            };
                            let mut ssh_stream = channel.into_stream();
                            let _ =
                                tokio::io::copy_bidirectional(&mut local_stream, &mut ssh_stream)
                                    .await;
                        });
                    }
                });

                self.local_tasks.insert(rule.id, task);
                Ok(bound_port)
            }
            PortForwardKind::Remote => {
                let requested_port = u32::from(rule.bind_port);
                let returned_port = handle
                    .tcpip_forward(rule.bind_host.clone(), requested_port)
                    .await
                    .map_err(|e| {
                        TermessiaError::Ssh(format!(
                            "remote forward {}:{} rejected by server: {e}",
                            rule.bind_host, rule.bind_port
                        ))
                    })?;
                let bound_port = if returned_port > 0 {
                    returned_port
                } else {
                    requested_port
                };
                self.remote_registry.register(
                    rule.bind_host.clone(),
                    bound_port,
                    rule.target_host.clone(),
                    rule.target_port,
                );
                self.remote_bindings
                    .insert(rule.id, (rule.bind_host.clone(), bound_port));
                Ok(bound_port as u16)
            }
            PortForwardKind::Dynamic => {
                let listener = TcpListener::bind((rule.bind_host.as_str(), rule.bind_port))
                    .await
                    .map_err(|e| {
                        TermessiaError::Ssh(format!(
                            "failed to bind SOCKS5 dynamic forward {}:{}: {e}",
                            rule.bind_host, rule.bind_port
                        ))
                    })?;
                let bound_port = listener.local_addr()?.port();

                let task = tokio::spawn(async move {
                    loop {
                        let Ok((local_stream, peer_addr)) = listener.accept().await else {
                            break;
                        };
                        let handle_clone = Arc::clone(&handle);
                        tokio::spawn(async move {
                            let _ = handle_socks5_client(
                                local_stream,
                                peer_addr.ip().to_string(),
                                u32::from(peer_addr.port()),
                                handle_clone,
                            )
                            .await;
                        });
                    }
                });

                self.local_tasks.insert(rule.id, task);
                Ok(bound_port)
            }
        }
    }

    pub async fn stop_rule(
        &mut self,
        handle: &client::Handle<TermessiaSshHandler>,
        rule_id: Uuid,
    ) {
        if let Some(task) = self.local_tasks.remove(&rule_id) {
            task.abort();
        }
        if let Some((bind_host, bound_port)) = self.remote_bindings.remove(&rule_id) {
            self.remote_registry.unregister(&bind_host, bound_port);
            let _ = handle.cancel_tcpip_forward(bind_host, bound_port).await;
        }
    }

    pub async fn stop_all(&mut self, handle: &client::Handle<TermessiaSshHandler>) {
        for (_, task) in self.local_tasks.drain() {
            task.abort();
        }
        for (_, (bind_host, bound_port)) in self.remote_bindings.drain() {
            self.remote_registry.unregister(&bind_host, bound_port);
            let _ = handle.cancel_tcpip_forward(bind_host, bound_port).await;
        }
    }
}

/// Minimal RFC 1928 SOCKS5 `CONNECT` handler forwarding traffic over SSH `direct-tcpip`.
async fn handle_socks5_client(
    mut stream: TcpStream,
    originator_ip: String,
    originator_port: u32,
    handle: Arc<client::Handle<TermessiaSshHandler>>,
) -> std::io::Result<()> {
    // 1. Greeting: VER (1) | NMETHODS (1) | METHODS (NMETHODS)
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await?;
    if header[0] != 0x05 {
        return Ok(());
    }
    let nmethods = usize::from(header[1]);
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await?;

    if !methods.contains(&0x00) {
        stream.write_all(&[0x05, 0xFF]).await?;
        return Ok(());
    }
    // Reply: SOCKS5, NO AUTHENTICATION REQUIRED (0x00)
    stream.write_all(&[0x05, 0x00]).await?;

    // 2. Request: VER (1) | CMD (1) | RSV (1) | ATYP (1) | DST.ADDR | DST.PORT (2)
    let mut req = [0u8; 4];
    stream.read_exact(&mut req).await?;
    if req[0] != 0x05 || req[1] != 0x01 {
        // Only CONNECT (0x01) is supported
        stream
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        return Ok(());
    }

    let dest_host = match req[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            stream.read_exact(&mut ip).await?;
            Ipv4Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut domain = vec![0u8; usize::from(len[0])];
            stream.read_exact(&mut domain).await?;
            String::from_utf8_lossy(&domain).into_owned()
        }
        0x04 => {
            let mut ip = [0u8; 16];
            stream.read_exact(&mut ip).await?;
            Ipv6Addr::from(ip).to_string()
        }
        _ => {
            stream
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            return Ok(());
        }
    };

    let mut port_buf = [0u8; 2];
    stream.read_exact(&mut port_buf).await?;
    let dest_port = u16::from_be_bytes(port_buf);

    let channel = match handle
        .channel_open_direct_tcpip(dest_host, u32::from(dest_port), originator_ip, originator_port)
        .await
    {
        Ok(ch) => ch,
        Err(_) => {
            stream
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            return Ok(());
        }
    };

    // Success reply
    stream
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;

    let mut ssh_stream = channel.into_stream();
    let _ = tokio::io::copy_bidirectional(&mut stream, &mut ssh_stream).await;
    Ok(())
}
