use crate::errors::GatewayError;
use std::path::Path;

const DEVELOPMENT_ENVIRONMENTS: [&str; 3] = ["local_development", "unit_testing", "ci_automation"];

pub fn validate_provider_config(
    provider: Option<&str>,
    environment: &str,
    allow_mock: bool,
    credential: Option<&str>,
) -> Result<(), GatewayError> {
    let provider = provider
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| GatewayError::ProviderUnavailable("provider is not configured".into()))?;
    let environment = environment.to_ascii_lowercase();
    let is_development = DEVELOPMENT_ENVIRONMENTS.contains(&environment.as_str());

    match provider.to_ascii_lowercase().as_str() {
        "mock" => {
            if !is_development || !allow_mock {
                return Err(GatewayError::ProviderUnavailable(
                    "mock provider requires explicit development opt-in".into(),
                ));
            }
        }
        "openai" | "anthropic" | "ollama" | "local" => {
            if credential.is_none_or(|value| value.trim().is_empty()) {
                return Err(GatewayError::ProviderUnavailable(
                    "configured provider credential is unavailable".into(),
                ));
            }
        }
        other => {
            return Err(GatewayError::ProviderUnavailable(format!(
                "unsupported provider '{}'; no fallback is permitted",
                other
            )));
        }
    }

    Ok(())
}

pub fn validate_socket_parent(
    path: &Path,
    allow_insecure_test_mode: bool,
) -> Result<(), GatewayError> {
    let parent = path
        .parent()
        .ok_or_else(|| GatewayError::IoError("Unix socket path has no parent directory".into()))?;
    let metadata = std::fs::symlink_metadata(parent).map_err(|error| {
        GatewayError::IoError(format!("Cannot inspect socket directory: {}", error))
    })?;
    if !metadata.file_type().is_dir() || metadata.file_type().is_symlink() {
        return Err(GatewayError::IoError(
            "Unix socket parent must be a real directory".into(),
        ));
    }

    if allow_insecure_test_mode {
        return Ok(());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = metadata.permissions().mode() & 0o7777;
        if mode != 0o750 {
            return Err(GatewayError::IoError(format!(
                "Unix socket directory has unsafe permissions: {mode:#o}"
            )));
        }
        let process_uid = std::fs::metadata("/proc/self")
            .map(|proc_metadata| proc_metadata.uid())
            .map_err(|error| {
                GatewayError::IoError(format!("Cannot inspect process UID: {error}"))
            })?;
        if metadata.uid() != process_uid {
            return Err(GatewayError::IoError(
                "Unix socket directory is not owned by the daemon UID".into(),
            ));
        }
    }

    Ok(())
}

pub fn validate_socket_path(path: &Path) -> Result<(), GatewayError> {
    #[cfg(unix)]
    use std::os::unix::fs::FileTypeExt;

    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        if metadata.file_type().is_symlink() {
            return Err(GatewayError::IoError(
                "Refusing to use a symbolic-link socket path".into(),
            ));
        }
        if metadata.file_type().is_socket() {
            return Err(GatewayError::IoError(
                "Socket path already exists; refusing unsafe replacement".into(),
            ));
        }
        return Err(GatewayError::IoError(
            "Socket path is not a Unix socket".into(),
        ));
    }
    Ok(())
}
