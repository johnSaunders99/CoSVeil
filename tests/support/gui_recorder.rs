//! Native test companion: records literal argv in the fixture, never a shell script.
fn main() {
    for key in [
        "COSVEIL_PASSPHRASE",
        "COSVEIL_VAULT_OPEN_CMD",
        "COSVEIL_VAULT_SEAL_CMD",
    ] {
        assert!(std::env::var_os(key).is_none());
    }
    let mut args = std::env::args_os().skip(1);
    assert_eq!(args.next().unwrap(), "--repo");
    let repo = std::path::PathBuf::from(args.next().unwrap());
    assert_eq!(args.next().unwrap(), "--cli");
    let cli = std::path::PathBuf::from(args.next().unwrap());
    assert!(args.next().is_none());
    std::fs::write(
        repo.join("receipt"),
        format!("{}\n{}", repo.display(), cli.display()),
    )
    .unwrap();
}
