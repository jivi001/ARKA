use std::path::Path;

#[derive(Debug, Clone)]
pub struct KernelRuntimeConfig {
    pub environment: String,
    pub allowed_uid: Option<u32>,
    pub enforce_peer_auth: bool,
    pub enforce_token_auth: bool,
    pub database_path: Option<String>,
    pub allow_in_memory_storage: bool,
    pub allow_simulated_execution: bool,
}

pub fn validate_kernel_startup(config: &KernelRuntimeConfig) -> Result<(), String> {
    let is_test = matches!(
        config.environment.to_ascii_lowercase().as_str(),
        "unit_testing" | "ci_automation"
    );

    if config.enforce_peer_auth != config.allowed_uid.is_some() {
        return Err("peer authentication requires one configured allowed UID".into());
    }
    if !config.enforce_peer_auth {
        if !is_test {
            return Err("peer authentication may be disabled only in isolated tests".into());
        }
        if config.enforce_token_auth {
            return Err("test peer-auth configuration is inconsistent with token-only mode".into());
        }
    }
    if config.database_path.is_none() && (!config.allow_in_memory_storage || !is_test) {
        return Err("durable database path is required outside isolated tests".into());
    }
    if config.allow_simulated_execution && !is_test {
        return Err("simulated execution is restricted to isolated tests".into());
    }
    if !config.enforce_token_auth && !is_test {
        return Err("token authentication cannot be disabled outside isolated tests".into());
    }

    Ok(())
}

pub fn validate_api_bind(
    environment: &str,
    bind: Option<&str>,
    allow_insecure_loopback: bool,
) -> Result<Option<std::net::SocketAddr>, String> {
    let Some(bind) = bind else {
        return Ok(None);
    };
    let address = bind
        .parse::<std::net::SocketAddr>()
        .map_err(|error| format!("invalid ARKA_API_BIND address: {error}"))?;
    if !address.ip().is_loopback() {
        return Err(
            "ARKA_API_BIND must use a loopback address until TLS/mTLS is configured".into(),
        );
    }
    if !allow_insecure_loopback {
        return Err("loopback API binding requires explicit ARKA_API_ALLOW_INSECURE_LOOPBACK=1 in pre-alpha".into());
    }
    if environment.eq_ignore_ascii_case("production") {
        return Err(
            "HTTP API binding is disabled in production until approved TLS/mTLS is configured"
                .into(),
        );
    }
    Ok(Some(address))
}

pub fn validate_key_provider(environment: &str, provider: Option<&str>) -> Result<(), String> {
    let is_test = matches!(
        environment.to_ascii_lowercase().as_str(),
        "unit_testing" | "ci_automation"
    );
    match (
        is_test,
        provider.map(str::trim).filter(|value| !value.is_empty()),
    ) {
        (true, Some("dev")) => Ok(()),
        (true, _) => Err("isolated tests require the explicit dev key provider".into()),
        (false, Some("secure")) => Err(
            "secure key provider is not implemented in this build; production startup is blocked"
                .into(),
        ),
        (false, _) => Err("production requires an approved secure key provider".into()),
    }
}

pub fn validate_socket_parent(path: &Path, allow_insecure_test_mode: bool) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "Unix socket path has no parent directory".to_string())?;
    let metadata = std::fs::symlink_metadata(parent)
        .map_err(|error| format!("Cannot inspect socket directory: {error}"))?;
    if !metadata.file_type().is_dir() || metadata.file_type().is_symlink() {
        return Err("Unix socket parent must be a real directory".into());
    }
    if allow_insecure_test_mode {
        return Ok(());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = metadata.permissions().mode() & 0o7777;
        if mode != 0o750 {
            return Err(format!(
                "Unix socket directory has unsafe permissions: {mode:#o}"
            ));
        }
        let process_uid = std::fs::metadata("/proc/self")
            .map(|value| value.uid())
            .map_err(|error| format!("Cannot inspect process UID: {error}"))?;
        if metadata.uid() != process_uid {
            return Err("Unix socket directory is not owned by the daemon UID".into());
        }
    }

    Ok(())
}

pub fn validate_socket_path(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    use std::os::unix::fs::FileTypeExt;

    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        if metadata.file_type().is_symlink() {
            return Err("Refusing to use a symbolic-link socket path".into());
        }
        if metadata.file_type().is_socket() {
            return Err("Socket path already exists; refusing unsafe replacement".into());
        }
        return Err("Socket path is not a Unix socket".into());
    }
    Ok(())
}
