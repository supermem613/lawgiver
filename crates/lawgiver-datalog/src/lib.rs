pub mod ast;
pub mod canonical;
pub mod demand;
pub mod eval;
mod fast_regex;
pub mod parser;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum DatalogError {
    #[error("parse error at line {line}, column {column}: {message}")]
    Parse {
        line: usize,
        column: usize,
        message: String,
    },
    #[error("unstratifiable negative recursion involving predicate `{predicate}`")]
    Unstratifiable { predicate: String },
    #[error("invalid regex pattern `{pattern}`: {message}")]
    InvalidRegex { pattern: String, message: String },
    #[error("unsafe variable `{var}` in law `{law_id}`: variable appears only in negated or filter literal")]
    UnsafeVariable { law_id: String, var: String },
}
