use arka_kerneld::runtime::{
    validate_api_bind, validate_kernel_startup, validate_key_provider, validate_socket_parent,
    validate_socket_path, KernelRuntimeConfig,
};
use tempfile::tempdir;

#[test]
fn api_bind_requires_loopback_and_explicit_pre_alpha_opt_in() {
    assert!(validate_api_bind("unit_testing", Some("127.0.0.1:3000"), false).is_err());
    assert!(validate_api_bind("unit_testing", Some("0.0.0.0:3000"), true).is_err());
    assert!(validate_api_bind("production", Some("127.0.0.1:3000"), true).is_err());
    assert_eq!(
        validate_api_bind("unit_testing", Some("127.0.0.1:3000"), true)
            .unwrap()
            .unwrap()
            .to_string(),
        "127.0.0.1:3000"
    );
}

#[test]
fn production_key_provider_is_blocked_until_secure_implementation_exists() {
    assert!(validate_key_provider("production", Some("dev")).is_err());
    assert!(validate_key_provider("production", Some("secure")).is_err());
    assert!(validate_key_provider("unit_testing", Some("dev")).is_ok());
}

#[test]
fn kernel_requires_peer_auth_identity_by_default() {
    let config = KernelRuntimeConfig {
        environment: "production".to_string(),
        allowed_uid: None,
        enforce_peer_auth: true,
        enforce_token_auth: true,
        database_path: Some("/var/lib/arka/kernel.db".to_string()),
        allow_in_memory_storage: false,
        allow_simulated_execution: false,
    };
    assert!(validate_kernel_startup(&config).is_err());
}

#[test]
fn kernel_rejects_ephemeral_storage_without_explicit_test_mode() {
    let config = KernelRuntimeConfig {
        environment: "production".to_string(),
        allowed_uid: Some(1001),
        enforce_peer_auth: true,
        enforce_token_auth: true,
        database_path: None,
        allow_in_memory_storage: true,
        allow_simulated_execution: false,
    };
    assert!(validate_kernel_startup(&config).is_err());
}

#[test]
fn kernel_rejects_simulated_execution_outside_test_mode() {
    let config = KernelRuntimeConfig {
        environment: "production".to_string(),
        allowed_uid: Some(1001),
        enforce_peer_auth: true,
        enforce_token_auth: true,
        database_path: Some("/var/lib/arka/kernel.db".to_string()),
        allow_in_memory_storage: false,
        allow_simulated_execution: true,
    };
    assert!(validate_kernel_startup(&config).is_err());
}

#[test]
fn unsafe_socket_objects_are_rejected_without_unlinking() {
    let directory = tempdir().unwrap();
    let regular_file = directory.path().join("socket");
    std::fs::write(&regular_file, b"preserve").unwrap();
    assert!(validate_socket_path(&regular_file).is_err());
    assert_eq!(std::fs::read(&regular_file).unwrap(), b"preserve");
}

#[test]
fn unsafe_socket_directory_is_rejected() {
    let directory = tempdir().unwrap();
    let socket = directory.path().join("missing.sock");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = std::fs::metadata(directory.path()).unwrap().permissions();
        permissions.set_mode(0o777);
        std::fs::set_permissions(directory.path(), permissions).unwrap();
        assert!(validate_socket_parent(&socket, false).is_err());
    }
}

#[test]
fn kernel_allows_explicit_isolated_test_configuration() {
    let config = KernelRuntimeConfig {
        environment: "unit_testing".to_string(),
        allowed_uid: None,
        enforce_peer_auth: false,
        enforce_token_auth: false,
        database_path: None,
        allow_in_memory_storage: true,
        allow_simulated_execution: true,
    };
    assert!(validate_kernel_startup(&config).is_ok());
}
