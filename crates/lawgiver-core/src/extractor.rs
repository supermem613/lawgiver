use std::path::Path;

use crate::facts::{RawFact, RelationDomain};
use crate::CoreError;

pub struct ExtractInput<'a> {
    pub rel_path: &'a str,
    pub abs_path: &'a Path,
    pub source: &'a str,
    pub content_hash: &'a str,
}

/// Extensible language or artifact fact extractor.
///
/// Implementing this trait adds a new language to `lawgiver` without modifying
/// the Datalog evaluator, cache layer, law deduplication, or CLI commands.
pub trait Extractor: Send + Sync {
    fn id(&self) -> &str;
    fn version(&self) -> &str;
    fn domain(&self) -> RelationDomain;
    fn language(&self) -> &str;
    fn extensions(&self) -> &[String];
    fn emits(&self) -> &[String];

    /// Language tags matched by a given path (for example `.h` headers match both `cpp` and `c`).
    fn languages_for_path(&self, _rel_path: &str) -> Vec<&str> {
        vec![self.language()]
    }

    fn matches_path(&self, rel_path: &str) -> bool {
        let lower = rel_path.to_ascii_lowercase();
        self.extensions()
            .iter()
            .any(|ext| lower.ends_with(&ext.to_ascii_lowercase()))
    }

    fn extract(&self, input: &ExtractInput<'_>) -> Result<Vec<RawFact>, CoreError>;

    /// Extracts at least every fact whose relation satisfies `needed`.
    ///
    /// Implementations may skip work for other relations, but they may also return extra facts,
    /// so callers must still filter the result. Never write this partial result to a cache that
    /// serves other demands.
    fn extract_needed(
        &self,
        input: &ExtractInput<'_>,
        _needed: &dyn Fn(&str) -> bool,
    ) -> Result<Vec<RawFact>, CoreError> {
        self.extract(input)
    }
}
