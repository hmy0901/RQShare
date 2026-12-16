use anyhow::Result;
use clap::{Parser, Subcommand};
use rqshare_core::{
    OutgoingItem, RqShareConfig, RqShareEngine, RqShareEvent, TransferState, Visibility,
};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "rqshare-cli",
    version,
    about = "RQShare Quick Share protocol CLI"
)]
struct Cli {
    /// Display name advertised on the local network
    #[arg(long)]
    name: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Listen and receive incoming Quick Share files/text
    Receive {
        /// Output directory for received files
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Automatically accept all incoming transfers
        #[arg(long)]
        auto_accept: bool,
        /// Optional fixed TCP listening port
        #[arg(short, long, default_value_t = 0)]
        port: u16,
    },
    /// Scan the local network for Quick Share devices
    Scan {
        /// Duration in seconds to scan
        #[arg(short, long, default_value_t = 5)]
        seconds: u64,
    },
    /// Send files or text to a target ip:port or discovered endpoint ID
    Send {
        /// Target socket address (e.g. 192.168.1.25:41234)
        #[arg(long)]
        addr: Option<SocketAddr>,
        /// Target discovered Quick Share Endpoint ID (4 chars)
        #[arg(long)]
        peer: Option<String>,
        /// Plain text or URL to send
        #[arg(long)]
        text: Option<String>,
        /// One or more file paths to send
        files: Vec<PathBuf>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let mut cfg = RqShareConfig::default();
    if let Some(name) = cli.name {
        cfg.device_name = name;
    }

    match cli.command {
        Commands::Receive {
            out,
            auto_accept,
            port,
        } => {
            if let Some(dir) = out {
                cfg.download_dir = dir;
            }
            cfg.listen_port = port;
            cfg.visibility = Visibility::Everyone;

            let engine = RqShareEngine::new(cfg);
            let mut rx = engine.subscribe();
            let actual_port = engine.start().await?;
            println!(
                "RQShare listening on port {} (Endpoint ID: {}, Name: {})",
                actual_port,
                engine.endpoint_id(),
                engine.config().device_name
            );
            println!(
                "Saving received files to: {}",
                engine.config().download_dir.display()
            );
            println!("Press Ctrl+C to stop.");

            loop {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {
                        println!("\nShutting down...");
                        engine.stop();
                        break;
                    }
                    Ok(ev) = rx.recv() => {
                        match ev {
                            RqShareEvent::IncomingRequest { request } => {
                                println!(
                                    "\n[INCOMING] From '{}' | PIN: {} | {} file(s), {} text(s), {:.2} MB",
                                    request.peer_name,
                                    request.pin_code,
                                    request.files.len(),
                                    request.texts.len(),
                                    request.total_bytes as f64 / 1_048_576.0
                                );
                                if auto_accept {
                                    println!("Auto-accepting transfer {}...", request.transfer_id);
                                    let _ = engine.respond_to_transfer(&request.transfer_id, true);
                                } else {
                                    println!("Accepting transfer {} (run with --auto-accept for non-interactive mode)...", request.transfer_id);
                                    let _ = engine.respond_to_transfer(&request.transfer_id, true);
                                }
                            }
                            RqShareEvent::TransferProgress { progress } => {
                                match progress.state {
                                    TransferState::Transferring => {
                                        let pct = if progress.total_bytes > 0 {
                                            (progress.bytes_transferred as f64 / progress.total_bytes as f64) * 100.0
                                        } else { 100.0 };
                                        print!(
                                            "\r[RECEIVING] {:.1}% | {:.2} MB/s | {}   ",
                                            pct,
                                            progress.speed_mbps,
                                            progress.current_file.as_deref().unwrap_or("")
                                        );
                                    }
                                    TransferState::Completed => {
                                        println!(
                                            "\n[DONE] Received {:.2} MB at {:.2} MB/s -> {:?}",
                                            progress.bytes_transferred as f64 / 1_048_576.0,
                                            progress.speed_mbps,
                                            progress.saved_paths
                                        );
                                        if !progress.received_texts.is_empty() {
                                            println!("[TEXT] {:?}", progress.received_texts);
                                        }
                                    }
                                    TransferState::Rejected | TransferState::Canceled | TransferState::Failed => {
                                        println!("\n[ENDED] State: {:?}", progress.state);
                                    }
                                    _ => {}
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        Commands::Scan { seconds } => {
            cfg.visibility = Visibility::Hidden;
            let engine = RqShareEngine::new(cfg);
            let mut rx = engine.subscribe();
            engine.start().await?;
            println!("Scanning LAN for Quick Share devices for {seconds}s...");
            let deadline = tokio::time::sleep(Duration::from_secs(seconds));
            tokio::pin!(deadline);
            loop {
                tokio::select! {
                    _ = &mut deadline => break,
                    Ok(ev) = rx.recv() => {
                        if let RqShareEvent::PeerDiscovered { peer } = ev {
                            println!(
                                "  - [{}] {} ({:?}) @ {:?}:{}",
                                peer.endpoint_id, peer.name, peer.device_type, peer.addresses, peer.port
                            );
                        }
                    }
                    else => {}
                }
            }
            println!("Total discovered: {}", engine.peers().len());
            engine.stop();
        }
        Commands::Send {
            addr,
            peer,
            text,
            files,
        } => {
            let mut items: Vec<OutgoingItem> = files.into_iter().map(OutgoingItem::File).collect();
            if let Some(t) = text {
                items.push(OutgoingItem::Text {
                    title: "Shared text".into(),
                    content: t,
                });
            }
            if items.is_empty() {
                anyhow::bail!("Provide at least one file or --text to send");
            }

            let engine = RqShareEngine::new(cfg);
            let mut rx = engine.subscribe();
            let printer = tokio::spawn(async move {
                while let Ok(ev) = rx.recv().await {
                    if let RqShareEvent::TransferProgress { progress } = ev {
                        match progress.state {
                            TransferState::WaitingForConsent => {
                                println!(
                                    "[WAITING] Waiting for '{}' to accept | PIN: {}",
                                    progress.peer_name, progress.pin_code
                                );
                            }
                            TransferState::Transferring => {
                                let pct = if progress.total_bytes > 0 {
                                    (progress.bytes_transferred as f64
                                        / progress.total_bytes as f64)
                                        * 100.0
                                } else {
                                    100.0
                                };
                                print!(
                                    "\r[SENDING] {:.1}% | {:.2} MB/s   ",
                                    pct, progress.speed_mbps
                                );
                            }
                            TransferState::Completed => {
                                println!(
                                    "\n[DONE] Sent {:.2} MB at {:.2} MB/s",
                                    progress.bytes_transferred as f64 / 1_048_576.0,
                                    progress.speed_mbps
                                );
                            }
                            _ => {}
                        }
                    }
                }
            });

            if let Some(target_addr) = addr {
                engine
                    .send_items_direct(target_addr, target_addr.to_string(), items)
                    .await?;
            } else if let Some(ep) = peer {
                engine.start().await?;
                tokio::time::sleep(Duration::from_secs(3)).await;
                let target = engine
                    .peers()
                    .into_iter()
                    .find(|p| p.endpoint_id.eq_ignore_ascii_case(&ep))
                    .ok_or_else(|| anyhow::anyhow!("Peer '{ep}' not found on LAN"))?;
                let ip = target
                    .preferred_addr()
                    .ok_or_else(|| anyhow::anyhow!("Peer '{ep}' has no IP"))?;
                engine
                    .send_items_direct(SocketAddr::new(ip, target.port), target.name, items)
                    .await?;
                engine.stop();
            } else {
                anyhow::bail!("Specify either --addr <ip:port> or --peer <endpoint_id>");
            }

            printer.abort();
        }
    }

    Ok(())
}
