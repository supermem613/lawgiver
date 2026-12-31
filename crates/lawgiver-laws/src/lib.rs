pub mod config;
pub mod dedup;
pub mod loader;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum LawsError {
    #[error("I/O error at {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("TOML config error in {path}: {message}")]
    Config { path: String, message: String },
    #[error("{path} (law `{law_id}`): invalid @lang `{tag}`: {reason}")]
    InvalidLanguage {
        path: String,
        law_id: String,
        tag: String,
        reason: String,
    },
    #[error("{path} (law `{law_id}`): {message}")]
    InvalidRelation {
        path: String,
        law_id: String,
        message: String,
    },
    #[error("Datalog law error in {path}: {source}")]
    Datalog {
        path: String,
        #[source]
        source: lawgiver_datalog::DatalogError,
    },
}
