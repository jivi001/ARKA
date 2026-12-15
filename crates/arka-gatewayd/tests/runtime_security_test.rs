use arka_gatewayd::runtime::{
    validate_provider_config, validate_socket_parent, validate_socket_path,
};
use std::os::unix::fs::symlink;
use tempfile::tempdir;

#[test]
fn missing_provider_configuration_is_rejected() {
    assert!(validate_provider_config(None, "local_development", false, None).is_err());
}

#[test]
fn mock_provider_requires_explicit_development_opt_in() {
    assert!(validate_provider_config(Some("mock"), "local_development", false, None).is_err());
    assert!(validate_provider_config(Some("mock"), "local_development", true, None).is_ok());
    assert!(validate_provider_config(Some("mock"), "production", true, None).is_err());
}

#[test]
fn unsupported_provider_never_falls_back_to_mock() {
    assert!(
        validate_provider_config(Some("unknown-provider"), "local_development", false, None)
            .is_err()
    );
}

#[test]
fn configured_provider_requires_a_non_empty_credential() {
    assert!(validate_provider_config(Some("openai"), "production", false, None).is_err());
    assert!(validate_provider_config(Some("openai"), "production", false, Some(" ")).is_err());
}

#[test]
fn unsafe_socket_objects_are_rejected_without_unlinking() {
    let directory = tempdir().unwrap();
    let regular_file = directory.path().join("socket");
    std::fs::write(&regular_file, b"preserve").unwrap();
    assert!(validate_socket_path(&regular_file).is_err());
    assert_eq!(std::fs::read(&regular_file).unwrap(), b"preserve");

    let link = directory.path().join("link");
    symlink(&regular_file, &link).unwrap();
    assert!(validate_socket_path(&link).is_err());
    assert!(link.is_symlink());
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
