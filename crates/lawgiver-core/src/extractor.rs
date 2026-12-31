use std::path::Path;

use crate::facts::{
    FactDatabase, FactValue, RawFact, RawValue, RelationDomain, REL_CALL, REL_DEF, REL_METHOD_CALL,
    REL_STRING_LIT,
};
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

    /// All tags this extractor can emit, independent of the current scan's paths.
    fn language_tags(&self) -> Vec<&str> {
        vec![self.language()]
    }

    /// Language tags matched by a given path (for example `.h` headers match both `cpp` and `c`).
    fn languages_for_path(&self, _rel_path: &str) -> Vec<&str> {
        vec![self.language()]
    }

    fn matches_path(&self, rel_path: &str) -> bool {
        self.extensions().iter().any(|ext| {
            let start = rel_path.len().saturating_sub(ext.len());
            rel_path
                .get(start..)
                .is_some_and(|suffix| suffix.eq_ignore_ascii_case(ext))
        })
    }

    /// Pushes the facts of one file into `facts`, which keeps only the needed relations.
    fn extract(&self, input: &ExtractInput<'_>, facts: &mut FactSink<'_>) -> Result<(), CoreError>;
}

/// Decides from the relation and its row whether the caller can use a fact.
pub type RowFilter<'a> = dyn Fn(&str, &[RawValue]) -> bool + 'a;

/// Source positions that a law can join to `test_context`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct TestContextSites(u8);

impl TestContextSites {
    pub const NONE: Self = Self(0);
    pub const DEFINITIONS: Self = Self(1);
    pub const CALLS: Self = Self(2);
    pub const METHODS: Self = Self(4);
    pub const STRINGS: Self = Self(8);
    pub const ALL: Self = Self::DEFINITIONS
        .union(Self::CALLS)
        .union(Self::METHODS)
        .union(Self::STRINGS);

    pub fn for_relation(name: &str) -> Option<Self> {
        match name {
            REL_DEF => Some(Self::DEFINITIONS),
            REL_CALL => Some(Self::CALLS),
            REL_METHOD_CALL => Some(Self::METHODS),
            REL_STRING_LIT => Some(Self::STRINGS),
            _ => None,
        }
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    pub fn bits(self) -> u8 {
        self.0
    }
}

impl Default for TestContextSites {
    fn default() -> Self {
        Self::ALL
    }
}

/// Collects the facts of one file and keeps only the relations that the caller needs.
///
/// `push` builds a row only when its relation is needed, so extractors need no demand checks of
/// their own. Use `wants` or `wants_beyond` only to skip costly work outside the row.
pub struct FactSink<'n> {
    // `None` keeps every relation.
    needed: Option<&'n dyn Fn(&str) -> bool>,
    keep_row: Option<&'n RowFilter<'n>>,
    keep_callee: Option<&'n dyn Fn(&str) -> bool>,
    test_context_sites: TestContextSites,
    // `needed` can test path globs for every law, so ask it once per relation.
    decided: Vec<(String, bool)>,
    facts: Vec<RawFact>,
    direct: Option<(&'n mut FactDatabase, Vec<FactValue>)>,
}

impl<'n> FactSink<'n> {
    pub fn new(needed: &'n dyn Fn(&str) -> bool) -> Self {
        Self {
            needed: Some(needed),
            ..Self::all()
        }
    }

    /// Keeps every relation.
    pub fn all() -> Self {
        Self {
            needed: None,
            keep_row: None,
            keep_callee: None,
            test_context_sites: TestContextSites::ALL,
            decided: Vec::new(),
            facts: Vec::new(),
            direct: None,
        }
    }

    /// Append subsequent retained rows to `db` instead of buffering them for `into_facts`.
    /// As with `FactDatabase::push_raw_unsorted`, finalize the database before querying.
    pub fn with_database(mut self, db: &'n mut FactDatabase) -> Self {
        self.direct = Some((db, Vec::new()));
        self
    }

    /// Also drops each row of a needed relation for which `keep_row` returns false.
    pub fn with_row_filter(mut self, keep_row: &'n RowFilter<'n>) -> Self {
        self.keep_row = Some(keep_row);
        self
    }

    pub fn with_callee_filter(mut self, keep: &'n dyn Fn(&str) -> bool) -> Self {
        self.keep_callee = Some(keep);
        self
    }

    pub fn with_test_context_sites(mut self, sites: TestContextSites) -> Self {
        self.test_context_sites = sites;
        self
    }

    pub fn test_context_sites(&self) -> TestContextSites {
        if self.wants_any(&[crate::facts::REL_TEST_CONTEXT]) {
            self.test_context_sites
        } else {
            TestContextSites::NONE
        }
    }

    pub fn wants(&mut self, relation: &str) -> bool {
        let Some(needed) = self.needed else {
            return true;
        };
        if let Some((_, wanted)) = self.decided.iter().find(|(known, _)| known == relation) {
            return *wanted;
        }
        let wanted = needed(relation);
        self.decided.push((relation.to_owned(), wanted));
        wanted
    }

    /// Probe an optional family without allocating decision entries on the common negative path.
    pub fn wants_any(&self, relations: &[&str]) -> bool {
        self.needed
            .is_none_or(|needed| relations.iter().any(|relation| needed(relation)))
    }

    /// True when the caller needs a relation from `emits` that is not in `cheap`.
    ///
    /// Extractors pass the relations that need no parse as `cheap`, and skip the parse when this
    /// is false.
    pub fn wants_beyond(&mut self, emits: &[String], cheap: &[&str]) -> bool {
        emits
            .iter()
            .any(|relation| !cheap.contains(&relation.as_str()) && self.wants(relation))
    }

    pub fn push(&mut self, relation: &str, row: impl FnOnce() -> Vec<RawValue>) {
        if self.wants(relation) {
            let row = row();
            // External extractors supply complete rows rather than calling push_call.
            if relation == REL_CALL {
                if let (Some(keep), Some(RawValue::Str(name))) = (self.keep_callee, row.get(3)) {
                    if !keep(name) {
                        return;
                    }
                }
            }
            self.keep(relation, row);
        }
    }

    /// Check the callee before allocating the call row, independently of other call-site facts.
    pub fn push_call(&mut self, callee: &str, row: impl FnOnce() -> Vec<RawValue>) {
        if self.wants(REL_CALL) && self.keep_callee.is_none_or(|keep| keep(callee)) {
            let row = row();
            debug_assert!(matches!(row.get(3), Some(RawValue::Str(name)) if name == callee));
            self.keep(REL_CALL, row);
        }
    }

    #[inline(always)]
    fn keep(&mut self, relation: &str, row: Vec<RawValue>) {
        if self.keep_row.is_none_or(|keep| keep(relation, &row)) {
            if let Some((db, scratch)) = &mut self.direct {
                db.push_parts_unsorted(relation, &row, scratch);
            } else {
                self.facts.push(RawFact::new(relation, row));
            }
        }
    }

    pub fn into_facts(self) -> Vec<RawFact> {
        self.facts
    }
}
