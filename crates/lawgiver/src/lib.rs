//! Enforce repository laws from Cargo integration tests, without installing the CLI.
//!
//! ```no_run
//! #[test]
//! fn repository_laws() {
//!     lawgiver::enforce_workspace().unwrap();
//! }
//! ```

use std::fmt;
use std::path::Path;
use std::time::Instant;

pub use lawgiver_core::finding::{Finding, Severity};
use lawgiver_laws::dedup::deduplicate_findings;
use perf::{PerfCollector, PerfMode};

#[doc(hidden)]
pub mod engine;
#[doc(hidden)]
pub mod perf;

/// A policy failure retains all findings, including any warnings.
pub enum Error {
    Violations(Vec<Finding>),
    Execution(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Execution(reason) => write!(f, "Lawgiver could not run: {reason}"),
            Self::Violations(findings) => {
                writeln!(f, "Lawgiver found policy violations:")?;
                for item in findings {
                    writeln!(
                        f,
                        "{}:{}:{}: {:?} [{}] {}",
                        item.file, item.line, item.column, item.severity, item.law_id, item.message
                    )?;
                }
                Ok(())
            }
        }
    }
}

// Result::unwrap uses Debug, including in a failed Cargo test.
impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl std::error::Error for Error {}

fn is_personal_policy_dir(root: &Path) -> bool {
    let user = lawgiver_laws::config::default_user_dir();
    let policy = root.join(".lawgiver");
    if policy == user {
        return true;
    }
    match (policy.canonicalize(), user.canonicalize()) {
        (Ok(policy), Ok(user)) => policy == user,
        _ => false,
    }
}

/// Find the nearest repository policy from the test's working directory.
/// Personal laws and caches are not used. The working directory is never changed.
///
/// # Errors
/// Returns an execution error if discovery fails, or the errors from [`enforce_at`].
pub fn enforce_workspace() -> Result<Vec<Finding>, Error> {
    let cwd = std::env::current_dir().map_err(|e| Error::Execution(e.to_string()))?;
    for dir in cwd.ancestors() {
        if is_personal_policy_dir(dir) {
            break;
        }
        if dir.join(".lawgiver/laws").is_dir()
            || dir.join("lawgiver.toml").is_file()
            || dir.join(".lawgiver/lawgiver.toml").is_file()
        {
            return enforce_at(dir);
        }
        if dir.join(".git").exists() {
            break;
        }
    }
    Err(Error::Execution(format!(
        "no repository laws or configuration found from {}",
        cwd.display()
    )))
}

/// Scan an explicit root with repository laws only. Warnings alone are successful.
///
/// # Errors
/// Returns [`Error::Violations`] for error-severity findings or [`Error::Execution`]
/// for invalid paths, configuration, rules, extraction, or evaluation failures.
pub fn enforce_at(root: impl AsRef<Path>) -> Result<Vec<Finding>, Error> {
    let root = root.as_ref();
    if is_personal_policy_dir(root) {
        return Err(Error::Execution(format!(
            "{} would load the personal policy directory",
            root.display()
        )));
    }
    if !root.is_dir() {
        return Err(Error::Execution(format!(
            "not a directory: {}",
            root.display()
        )));
    }
    let mut perf = PerfCollector::new(PerfMode::Off, Instant::now());
    let report = engine::scan(root, &engine::ScanOptions::default(), &mut perf)
        .map_err(|e| Error::Execution(e.to_string()))?;
    if !report.law_errors.is_empty() {
        return Err(Error::Execution(report.law_errors.join("\n")));
    }
    let (findings, _) = deduplicate_findings(report.raw_findings);
    if findings.iter().any(|f| f.severity == Severity::Error) {
        Err(Error::Violations(findings))
    } else {
        Ok(findings)
    }
}
