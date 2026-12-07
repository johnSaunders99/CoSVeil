use std::{ffi::OsString, path::PathBuf};

pub const HELP: &str = "CoSVeil • Offline companion\n\nUsage: cosveil-gui [--repo DIR] [--cli EXEC]\n       cosveil-gui --help | --version\n\nChoose a local repository. The CLI is resolved beside this executable, then on absolute PATH entries. --cli overrides discovery.";
#[derive(Debug, PartialEq)]
pub enum Startup {
    Help,
    Version,
    Open { repo: PathBuf, cli: Option<PathBuf> },
}

pub fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Startup, &'static str> {
    let mut args = args.into_iter();
    let (mut repo, mut cli) = (None, None);
    while let Some(arg) = args.next() {
        if arg == "--help" || arg == "-h" {
            return Ok(Startup::Help);
        }
        if arg == "--version" || arg == "-V" {
            return Ok(Startup::Version);
        }
        let target = if arg == "--repo" {
            &mut repo
        } else if arg == "--cli" {
            &mut cli
        } else {
            return Err("Unknown argument. See cosveil-gui --help.");
        };
        if target.is_some() {
            return Err("Specify each option only once.");
        }
        let value = args
            .next()
            .filter(|v| !v.is_empty() && !v.to_string_lossy().starts_with("--"))
            .ok_or("Expected a path after --repo or --cli.")?;
        *target = Some(PathBuf::from(value));
    }
    Ok(Startup::Open {
        repo: repo.unwrap_or_else(|| ".".into()),
        cli,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn literal_paths_and_early_exits() {
        let p = |a: &[&str]| parse(a.iter().map(OsString::from));
        assert_eq!(p(&["--version"]), Ok(Startup::Version));
        assert_eq!(p(&["--help"]), Ok(Startup::Help));
        assert_eq!(
            p(&["--cli", "two words", "--repo", "中文"]),
            Ok(Startup::Open {
                repo: "中文".into(),
                cli: Some("two words".into())
            })
        );
        for a in [
            &["--repo"][..],
            &["--bogus"],
            &["--repo", "--cli"],
            &["--repo", ".", "--repo", "x"],
        ] {
            assert!(p(a).is_err());
        }
    }
}
