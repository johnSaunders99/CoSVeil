//! Test-only Git relay. Ordinary calls go to the real Git with stdin intact.
//! Pause the owner's final check-ignore after its temporary rule is visible.
use std::{
    env, fs,
    path::PathBuf,
    process, thread,
    time::{Duration, Instant},
};

fn main() {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.iter().any(|a| a == "check-ignore")
        && fs::read_to_string(".gitignore")
            .unwrap_or_default()
            .lines()
            .any(|s| s == ".cosveil/")
    {
        let gate = PathBuf::from(env::var_os("COSVEIL_TEST_INIT_GATE").unwrap());
        fs::write(gate.join("ready"), b"").unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            match fs::read(gate.join("release")) {
                Ok(action) if action == b"deny" => process::exit(1), // Git: path not ignored
                Ok(action) if action == b"allow" => break,
                _ if Instant::now() >= deadline => process::exit(91),
                _ => thread::sleep(Duration::from_millis(10)),
            }
        }
    }
    let status = process::Command::new(env::var_os("COSVEIL_TEST_REAL_GIT").unwrap())
        .args(args)
        .status()
        .unwrap();
    process::exit(status.code().unwrap_or(92));
}
