//! Binary entrypoint for `cosveil`.

fn main() {
    let code = cosveil::cli::run();
    std::process::exit(code);
}
