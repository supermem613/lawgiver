pub mod cache;
pub mod extractor;
pub mod facts;
pub mod finding;
pub mod graph;
pub mod intern;
pub mod schema;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("cache serialization error: {0}")]
    CacheCodec(String),
    #[error("extraction error for {path}: {message}")]
    Extract { path: String, message: String },
}

pub fn normalize_rel_path(path: &std::path::Path) -> String {
    path.to_string_lossy()
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string()
}

pub fn hash_bytes(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}
