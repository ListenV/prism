mod config;
mod core;

use std::io::Write;
use std::sync::Arc;

use anyhow::{Context, Result};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

use crate::config::{get_config, get_rules};

const CONVERT_SMARTDNS_ARG: &str = "--convert-to-smartdns-config";

#[tokio::main]
async fn main() -> Result<()> {
    let cfg = get_config();
    env_logger::Builder::new()
        .filter_level(cfg.log_level)
        .format(|buf, record| {
            writeln!(buf, "{} [{}] {}", buf.timestamp_seconds(), record.level(), record.args())
        })
        .init();

    if let Some(path) = convert_smartdns_target() {
        let text = config::render_smartdns_config(get_rules());
        match path.as_deref() {
            Some(path) => {
                std::fs::write(path, &text)
                    .with_context(|| format!("write {path} failed"))?;
                log::info!("smartdns config written to {path}");
            }
            None => print!("{text}"),
        }
        return Ok(());
    }

    log::info!("{} rule(s) loaded", get_rules().len());

    let http_listener = match &cfg.http_listen {
        Some(addr) => {
            let listener = TcpListener::bind(addr)
                .await
                .with_context(|| format!("bind http_listen {addr} failed"))?;
            log::info!("HTTP proxy listening on {addr}");
            Some(listener)
        }
        None => None,
    };

    let tproxy_listener = match cfg.tproxy_port {
        Some(port) => {
            let addr = format!("[::]:{port}");
            let listener = core::tproxy_listener(&addr)
                .with_context(|| format!("bind tproxy_port {port} failed"))?;
            log::info!("transparent proxy listening on {addr}");
            Some(listener)
        }
        None => None,
    };

    let semaphore = Arc::new(Semaphore::new(cfg.max_connections));
    let mut tasks = Vec::new();
    if let Some(http) = http_listener {
        let semaphore = semaphore.clone();
        tasks.push(tokio::spawn(async move {
            serve_http(http, semaphore).await
        }));
    }
    if let Some(tproxy) = tproxy_listener {
        let semaphore = semaphore.clone();
        tasks.push(tokio::spawn(async move {
            serve_tproxy(tproxy, semaphore).await
        }));
    }
    debug_assert!(!tasks.is_empty());
    for task in tasks {
        task.await??;
    }

    Ok(())
}

fn convert_smartdns_target() -> Option<Option<String>> {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == CONVERT_SMARTDNS_ARG {
            return Some(args.next());
        }
    }
    None
}

async fn serve_http(listener: TcpListener, semaphore: Arc<Semaphore>) -> Result<()> {
    loop {
        let (sock, addr) = listener.accept().await?;
        // 超出并发上限时等待,形成背压,避免无限制 spawn 耗尽资源
        let permit = semaphore.clone().acquire_owned().await?;
        tokio::spawn(async move {
            if let Err(e) = core::run_http_conn(sock).await {
                log::warn!("http {addr}: {e:#}");
            }
            drop(permit);
        });
    }
}

async fn serve_tproxy(listener: TcpListener, semaphore: Arc<Semaphore>) -> Result<()> {
    loop {
        let (sock, addr) = listener.accept().await?;
        // 超出并发上限时等待,形成背压,避免无限制 spawn 耗尽资源
        let permit = semaphore.clone().acquire_owned().await?;
        tokio::spawn(async move {
            if let Err(e) = core::run_tproxy_conn(sock).await {
                log::warn!("tproxy {addr}: {e:#}");
            }
            drop(permit);
        });
    }
}
