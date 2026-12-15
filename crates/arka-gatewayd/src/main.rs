//! ARKA Standalone LLM Gateway Daemon Binary (arka-gatewayd).

#![forbid(unsafe_code)]

use arka_gatewayd::{runtime, GatewayServer, GatewayServerConfig, MockProvider};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::broadcast;
use tracing::{error, info};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    info!("Starting ARKA LLM Gateway Daemon (arka-gatewayd)...");

    let socket_path = std::env::var("ARKA_GATEWAY_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/run/arka/gateway.sock"));

    let environment =
        std::env::var("ARKA_ENVIRONMENT").map_err(|_| "ARKA_ENVIRONMENT is required")?;
    let allow_mock = std::env::var("ARKA_ALLOW_MOCK_PROVIDER")
        .map(|value| value == "1" || value.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let provider_name =
        std::env::var("ARKA_LLM_PROVIDER").map_err(|_| "ARKA_LLM_PROVIDER is required")?;
    let provider_credential = std::env::var("ARKA_PROVIDER_CREDENTIAL").ok();
    runtime::validate_provider_config(
        Some(&provider_name),
        &environment,
        allow_mock,
        provider_credential.as_deref(),
    )?;

    let allowed_uid = std::env::var("ARKA_GATEWAY_ALLOWED_UID")
        .map_err(|_| "ARKA_GATEWAY_ALLOWED_UID is required")?
        .parse::<u32>()
        .map_err(|_| "ARKA_GATEWAY_ALLOWED_UID must be a numeric UID")?;
    let enforce_peer_auth = std::env::var("ARKA_GATEWAY_ENFORCE_PEER_AUTH")
        .map(|value| value == "1" || value.eq_ignore_ascii_case("true"))
        .unwrap_or(true);
    if !enforce_peer_auth {
        return Err("Gateway peer authentication cannot be disabled".into());
    }

    let config = GatewayServerConfig {
        socket_path,
        enforce_peer_auth,
        allowed_uid: Some(allowed_uid),
        allow_insecure_test_mode: false,
        ..Default::default()
    };

    let provider: Arc<dyn arka_gatewayd::LlmProvider> = match provider_name.to_lowercase().as_str()
    {
        "mock" => {
            info!("Initializing explicitly opted-in MockProvider for development");
            Arc::new(MockProvider::new())
        }
        other => {
            return Err(format!(
                "provider '{}' is configured but no production adapter is registered",
                other
            )
            .into());
        }
    };
    let server = GatewayServer::new(config, provider);

    let (shutdown_tx, shutdown_rx) = broadcast::channel(1);

    tokio::spawn(async move {
        let mut sigterm = signal(SignalKind::terminate()).expect("Failed to register SIGTERM");
        let mut sigint = signal(SignalKind::interrupt()).expect("Failed to register SIGINT");

        tokio::select! {
            _ = sigterm.recv() => info!("Received SIGTERM"),
            _ = sigint.recv() => info!("Received SIGINT"),
        }

        let _ = shutdown_tx.send(());
    });

    if let Err(e) = server.run(shutdown_rx).await {
        error!("Fatal gateway error: {:?}", e);
        std::process::exit(1);
    }

    info!("arka-gatewayd shutdown cleanly.");
    Ok(())
}
