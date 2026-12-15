//! ARKA Security Kernel Daemon Executable Entrypoint.

#![forbid(unsafe_code)]

use arka_core_types::clock::SystemClock;
use arka_crypto::provider::DevKeyProvider;
use arka_kernel::audit::AuditChainEngine;
use arka_kernel::auth::AuthenticationService;
use arka_kernel::capabilities::StandardCapabilityRegistry;
use arka_kernel::policy::AuthorizationEngine;
use arka_kernel::ActionNormalizer;
use arka_kerneld::{KernelServer, KernelServerConfig};
use arka_storage_sqlite::SqliteStorage;
use std::sync::Arc;
use tokio::sync::broadcast;
use tracing::info;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    info!("Initializing ARKA Security Kernel Daemon (arka-kerneld)...");

    let socket_path = std::env::var("ARKA_KERNEL_SOCKET")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| std::path::PathBuf::from("/run/arka/kernel.sock"));

    let environment =
        std::env::var("ARKA_ENVIRONMENT").map_err(|_| "ARKA_ENVIRONMENT is required")?;
    let allowed_uid = std::env::var("ARKA_KERNEL_ALLOWED_UID")
        .map_err(|_| "ARKA_KERNEL_ALLOWED_UID is required")?
        .parse::<u32>()
        .map_err(|_| "ARKA_KERNEL_ALLOWED_UID must be a numeric UID")?;
    let database_path =
        std::env::var("ARKA_DATABASE_PATH").map_err(|_| "ARKA_DATABASE_PATH is required")?;
    let allow_in_memory_storage = std::env::var("ARKA_ALLOW_IN_MEMORY_STORAGE")
        .map(|value| value == "1" || value.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let allow_simulated_execution = std::env::var("ARKA_ALLOW_SIMULATED_EXECUTION")
        .map(|value| value == "1" || value.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let enforce_token_auth = std::env::var("ARKA_KERNEL_ENFORCE_TOKEN_AUTH")
        .map(|value| value == "1" || value.eq_ignore_ascii_case("true"))
        .unwrap_or(true);
    arka_kerneld::runtime::validate_kernel_startup(&arka_kerneld::runtime::KernelRuntimeConfig {
        environment: environment.clone(),
        allowed_uid: Some(allowed_uid),
        enforce_peer_auth: true,
        enforce_token_auth,
        database_path: Some(database_path.clone()),
        allow_in_memory_storage,
        allow_simulated_execution,
    })?;
    arka_kerneld::runtime::validate_key_provider(
        &environment,
        Some(&std::env::var("ARKA_KEY_PROVIDER").unwrap_or_default()),
    )?;
    let api_bind = arka_kerneld::runtime::validate_api_bind(
        &environment,
        std::env::var("ARKA_API_BIND").ok().as_deref(),
        std::env::var("ARKA_API_ALLOW_INSECURE_LOOPBACK")
            .map(|value| value == "1" || value.eq_ignore_ascii_case("true"))
            .unwrap_or(false),
    )?;

    let config = KernelServerConfig {
        socket_path,
        enforce_peer_auth: true,
        allowed_uid: Some(allowed_uid),
        allow_insecure_test_mode: false,
        allow_simulated_execution: false,
        enforce_token_auth,
        ..Default::default()
    };
    let conn_str = format!("sqlite://{}?mode=rwc", database_path);
    let storage = Arc::new(SqliteStorage::new(&conn_str).await?);
    let clock = Arc::new(SystemClock);
    let key_provider = Arc::new(DevKeyProvider::new());
    let audit_engine = Arc::new(AuditChainEngine::new(key_provider.clone()));
    let registry = Arc::new(StandardCapabilityRegistry::new());
    let normalizer = Arc::new(ActionNormalizer::new(registry));
    let auth_engine = Arc::new(AuthorizationEngine::with_audit(
        storage.clone(),
        clock.clone(),
        audit_engine,
    ));
    let auth_service = Arc::new(AuthenticationService::new(key_provider, clock.clone()));

    let server = KernelServer::new(
        config,
        normalizer,
        auth_engine,
        auth_service,
        storage,
        clock,
    );

    let (shutdown_tx, shutdown_rx) = broadcast::channel(1);

    if let Some(bind) = api_bind {
        let router = server.api_router().await?;
        let listener = tokio::net::TcpListener::bind(bind).await?;
        let mut api_shutdown_rx = shutdown_tx.subscribe();
        info!("arka-apid listening on {} (pre-alpha loopback mode)", bind);
        tokio::spawn(async move {
            let result = axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    let _ = api_shutdown_rx.recv().await;
                })
                .await;
            if let Err(error) = result {
                tracing::error!(%error, "arka-apid stopped");
            }
        });
    }

    tokio::spawn(async move {
        tokio::signal::ctrl_c()
            .await
            .expect("Failed to listen for ctrl-c");
        info!("SIGINT / Ctrl-C received, shutting down arka-kerneld...");
        let _ = shutdown_tx.send(());
    });

    server.run(shutdown_rx).await?;
    Ok(())
}
