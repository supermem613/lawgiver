fn main() {
    let outcome = lawgiver_cli::run_from_args(std::env::args().skip(1));
    std::process::exit(outcome.exit_code);
}
