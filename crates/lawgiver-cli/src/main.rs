// Parsing Rust sources is allocation-heavy. Uncached enforce on a 370-file repository took 694 ms
// with the Windows system allocator and 436 ms with mimalloc. Other platforms are not measured, and
// the macOS cross-build has no CommonCrypto header, which mimalloc needs.
#[cfg(windows)]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() {
    let outcome = lawgiver_cli::run_from_args(std::env::args().skip(1));
    std::process::exit(outcome.exit_code);
}
