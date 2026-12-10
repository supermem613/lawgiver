pub mod external;
pub mod hook;
pub mod json_facts;
pub mod rust;
pub mod shell;
pub mod text;
pub mod treesitter;
pub mod ts;

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use globset::{Glob, GlobSet, GlobSetBuilder};
use lawgiver_core::cache::{CacheStats, FlatCache};
use lawgiver_core::extractor::{ExtractInput, Extractor};
use lawgiver_core::facts::{
    ColumnSpec, FactDatabase, FileFacts, RawFact, RawValue, RelationDomain, RelationKind,
    RelationScope, DOMAIN_CATALOG, ENGINE_PRODUCER_ID, ENGINE_RELATIONS, RELATION_CATALOG,
    REL_GIT_CHANGED_FILE, REL_GIT_CHANGED_LINE, REL_IMPORT, REL_IMPORT_CYCLE, REL_REPO_FILE,
    REL_SCC,
};
use lawgiver_core::graph::compute_import_sccs;
use lawgiver_core::{hash_bytes, normalize_rel_path, CoreError};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::external::ExternalExtractor;
use crate::hook::hook_extractor_info;
use crate::json_facts::JsonExtractor;
use crate::rust::RustExtractor;
use crate::text::TextExtractor;
use crate::treesitter::{CExtractor, CSharpExtractor, CppExtractor, ScalaExtractor};
use crate::ts::TsExtractor;

const DEFAULT_IGNORED_DIRS: &[&str] = &[
    ".git",
    ".sd",
    ".lawgiver",
    "target",
    "node_modules",
    "dist",
    "build",
    ".next",
    "out",
    "coverage",
    ".turbo",
    ".venv",
    "__pycache__",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalExtractorSpec {
    pub id: String,
    #[serde(default = "default_ext_domain")]
    pub domain: RelationDomain,
    pub language: String,
    pub version: String,
    pub extensions: Vec<String>,
    #[serde(default)]
    pub emits: Vec<String>,
    pub command: Vec<String>,
    #[serde(default)]
    pub work_dir: Option<PathBuf>,
}

fn default_ext_domain() -> RelationDomain {
    RelationDomain::Code
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtractorInfo {
    pub id: String,
    pub domain: RelationDomain,
    pub language: String,
    pub version: String,
    pub extensions: Vec<String>,
    pub emits: Vec<String>,
    pub external: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DomainSummary {
    pub id: RelationDomain,
    pub description: &'static str,
    pub extractors: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RelationCapability {
    pub name: &'static str,
    pub signature: String,
    pub domain: RelationDomain,
    pub scope: RelationScope,
    pub kind: RelationKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub language: Option<&'static str>,
    pub columns: &'static [ColumnSpec],
    pub description: &'static str,
    pub supported_by: Vec<String>,
    pub missing_in: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityMatrix {
    pub domains: Vec<DomainSummary>,
    pub extractors: Vec<ExtractorInfo>,
    pub relations: Vec<RelationCapability>,
}

pub fn builtin_capability_matrix() -> CapabilityMatrix {
    let mut extractors = ExtractorRegistry::with_builtins().list();
    extractors.push(hook_extractor_info());
    build_capability_matrix(&extractors)
}

pub fn build_capability_matrix(extractors: &[ExtractorInfo]) -> CapabilityMatrix {
    let domains = DOMAIN_CATALOG
        .iter()
        .map(|d| {
            let mut ext_ids: Vec<String> = extractors
                .iter()
                .filter(|e| e.domain == d.id)
                .map(|e| e.id.clone())
                .collect();
            if d.id == RelationDomain::Workspace {
                ext_ids.insert(0, ENGINE_PRODUCER_ID.to_owned());
            }
            DomainSummary {
                id: d.id,
                description: d.description,
                extractors: ext_ids,
            }
        })
        .collect();

    let relations = RELATION_CATALOG
        .iter()
        .map(|spec| {
            let (supported_by, missing_in) = if ENGINE_RELATIONS.contains(&spec.name) {
                (vec![ENGINE_PRODUCER_ID.to_owned()], Vec::new())
            } else {
                match spec.scope {
                    RelationScope::Global => {
                        let file_extractors = extractors
                            .iter()
                            .filter(|e| e.domain != RelationDomain::Hook);
                        let mut supported = Vec::new();
                        let mut missing = Vec::new();
                        for ext in file_extractors {
                            if ext.emits.iter().any(|r| r == spec.name) {
                                supported.push(ext.id.clone());
                            } else {
                                missing.push(ext.id.clone());
                            }
                        }
                        (supported, missing)
                    }
                    RelationScope::CrossLanguage => {
                        let mut supported = Vec::new();
                        let mut missing = Vec::new();
                        for ext in extractors.iter().filter(|e| e.domain == spec.domain) {
                            if ext.emits.iter().any(|r| r == spec.name) {
                                supported.push(ext.id.clone());
                            } else {
                                missing.push(ext.id.clone());
                            }
                        }
                        (supported, missing)
                    }
                    RelationScope::LanguageSpecific => {
                        let mut supported = Vec::new();
                        let mut missing = Vec::new();
                        for ext in extractors {
                            let emits_it = ext.emits.iter().any(|r| r == spec.name);
                            if emits_it {
                                supported.push(ext.id.clone());
                            } else if spec.language == Some(ext.language.as_str()) {
                                missing.push(ext.id.clone());
                            }
                        }
                        (supported, missing)
                    }
                }
            };

            RelationCapability {
                name: spec.name,
                signature: spec.signature(),
                domain: spec.domain,
                scope: spec.scope,
                kind: spec.kind,
                language: spec.language,
                columns: spec.columns,
                description: spec.description,
                supported_by,
                missing_in,
            }
        })
        .collect();

    CapabilityMatrix {
        domains,
        extractors: extractors.to_vec(),
        relations,
    }
}

#[derive(Debug, Clone)]
pub struct LawDemand {
    pub lang: Option<String>,
    pub relations: BTreeSet<String>,
}

#[derive(Debug, Clone)]
pub struct ExtractOptions {
    pub exclude_globs: Vec<String>,
    pub use_cache: bool,
    pub max_file_bytes: u64,
    /// When `Some`, extract only files whose extractor satisfies at least one active law's
    /// `@lang` and EDB relation requirements. `None` extracts all recognized files.
    pub law_demands: Option<Vec<LawDemand>>,
}

impl Default for ExtractOptions {
    fn default() -> Self {
        Self {
            exclude_globs: Vec::new(),
            use_cache: true,
            // 4 MiB cap skips generated bundles and binary-like huge text dumps safely.
            max_file_bytes: 4 * 1024 * 1024,
            law_demands: None,
        }
    }
}

fn extractor_needed_for_path(
    extractor: &dyn Extractor,
    rel_path: &str,
    demands: &[LawDemand],
) -> bool {
    let langs = extractor.languages_for_path(rel_path);
    let emits = extractor.emits();
    demands.iter().any(|demand| {
        let lang_ok = match demand.lang.as_deref() {
            None => true,
            Some(req) => langs.contains(&req),
        };
        if !lang_ok {
            return false;
        }
        if emits.is_empty() || demand.relations.is_empty() {
            return true;
        }
        demand.relations.iter().any(|rel| {
            if emits.iter().any(|e| e == rel) {
                return true;
            }
            if (rel == REL_IMPORT_CYCLE || rel == REL_SCC)
                && emits.iter().any(|e| e == REL_IMPORT)
            {
                return true;
            }
            false
        })
    })
}

pub struct ExtractOutput {
    pub db: FactDatabase,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub cache_stats: CacheStats,
    pub languages_seen: Vec<String>,
}

pub struct ExtractorRegistry {
    extractors: Vec<(Arc<dyn Extractor>, bool)>,
}

impl ExtractorRegistry {
    pub fn with_builtins() -> Self {
        let mut registry = Self {
            extractors: Vec::new(),
        };
        registry.register_builtin(Arc::new(RustExtractor::new()));
        registry.register_builtin(Arc::new(TsExtractor::new()));
        registry.register_builtin(Arc::new(CExtractor::new()));
        registry.register_builtin(Arc::new(CppExtractor::new()));
        registry.register_builtin(Arc::new(CSharpExtractor::new()));
        registry.register_builtin(Arc::new(ScalaExtractor::new()));
        registry.register_builtin(Arc::new(TextExtractor::new()));
        registry.register_builtin(Arc::new(JsonExtractor::new()));
        registry
    }

    pub fn register_builtin(&mut self, extractor: Arc<dyn Extractor>) {
        self.extractors.push((extractor, false));
    }

    pub fn register_external(&mut self, spec: ExternalExtractorSpec) -> Result<(), CoreError> {
        let ext = ExternalExtractor::new(spec)?;
        self.extractors.push((Arc::new(ext), true));
        Ok(())
    }

    pub fn list(&self) -> Vec<ExtractorInfo> {
        self.extractors
            .iter()
            .map(|(ext, is_external)| ExtractorInfo {
                id: ext.id().to_owned(),
                domain: ext.domain(),
                language: ext.language().to_owned(),
                version: ext.version().to_owned(),
                extensions: ext.extensions().to_vec(),
                emits: ext.emits().to_vec(),
                external: *is_external,
            })
            .collect()
    }

    pub fn find_for_path(&self, rel_path: &str) -> Option<Arc<dyn Extractor>> {
        // External extractors registered later can override defaults if matching explicitly.
        for (ext, _) in self.extractors.iter().rev() {
            if ext.matches_path(rel_path) {
                return Some(Arc::clone(ext));
            }
        }
        None
    }

    pub fn extract_paths(
        &self,
        repo_root: &Path,
        targets: &[PathBuf],
        cache: Option<&FlatCache>,
        options: &ExtractOptions,
    ) -> Result<ExtractOutput, CoreError> {
        let exclude_set = build_globset(&options.exclude_globs)?;
        let candidate_files = collect_files(repo_root, targets, &exclude_set)?;

        let hits = AtomicUsize::new(0);
        let misses = AtomicUsize::new(0);
        let writes = AtomicUsize::new(0);
        let skipped = AtomicUsize::new(0);

        let per_file: Result<Vec<Option<FileFacts>>, CoreError> = candidate_files
            .par_iter()
            .map(|(abs_path, rel_path)| {
                let Some(extractor) = self.find_for_path(rel_path) else {
                    skipped.fetch_add(1, Ordering::Relaxed);
                    return Ok(None);
                };

                if let Some(demands) = &options.law_demands {
                    if !extractor_needed_for_path(extractor.as_ref(), rel_path, demands) {
                        skipped.fetch_add(1, Ordering::Relaxed);
                        return Ok(None);
                    }
                }

                let meta = match fs::metadata(abs_path) {
                    Ok(m) => m,
                    Err(_) => {
                        skipped.fetch_add(1, Ordering::Relaxed);
                        return Ok(None);
                    }
                };
                if !meta.is_file() || meta.len() > options.max_file_bytes {
                    skipped.fetch_add(1, Ordering::Relaxed);
                    return Ok(None);
                }

                let bytes = fs::read(abs_path)?;
                let Ok(source) = String::from_utf8(bytes) else {
                    skipped.fetch_add(1, Ordering::Relaxed);
                    return Ok(None);
                };
                let content_hash = hash_bytes(source.as_bytes());

                if options.use_cache {
                    if let Some(cache) = cache {
                        if let Some(cached) = cache.get(
                            &content_hash,
                            extractor.id(),
                            extractor.version(),
                            rel_path,
                        ) {
                            hits.fetch_add(1, Ordering::Relaxed);
                            return Ok(Some(cached));
                        }
                    }
                }

                misses.fetch_add(1, Ordering::Relaxed);
                let input = ExtractInput {
                    rel_path,
                    abs_path,
                    source: &source,
                    content_hash: &content_hash,
                };
                let facts = extractor.extract(&input)?;
                let file_facts = FileFacts {
                    path: rel_path.clone(),
                    language: extractor.language().to_owned(),
                    extractor_id: extractor.id().to_owned(),
                    extractor_version: extractor.version().to_owned(),
                    content_hash,
                    facts,
                };
                if options.use_cache {
                    if let Some(cache) = cache {
                        if cache.put(&file_facts).is_ok() {
                            writes.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                Ok(Some(file_facts))
            })
            .collect();

        let extracted = per_file?;
        let mut db = FactDatabase::new();
        let mut files_scanned = 0usize;
        let mut lang_set = std::collections::BTreeSet::new();

        for item in extracted.into_iter().flatten() {
            files_scanned += 1;
            lang_set.insert(item.language.clone());
            db.insert_file_facts(&item);
        }

        // Emit neutral `repo_file(RelPath)` facts only when active laws reference `repo_file`
        // (or when `law_demands` is unrestricted).
        let need_repo_file = match &options.law_demands {
            None => true,
            Some(demands) => demands
                .iter()
                .any(|d| d.relations.is_empty() || d.relations.contains(REL_REPO_FILE)),
        };
        if need_repo_file {
            if targets.is_empty() {
                for (_, rel_path) in &candidate_files {
                    db.insert_raw(&RawFact::new(REL_REPO_FILE, vec![RawValue::str(rel_path)]));
                }
            } else {
                let all_repo_files = collect_files(repo_root, &[], &exclude_set)?;
                for (_, rel_path) in &all_repo_files {
                    db.insert_raw(&RawFact::new(REL_REPO_FILE, vec![RawValue::str(rel_path)]));
                }
            }
        }

        let need_scc = match &options.law_demands {
            None => true,
            Some(demands) => demands.iter().any(|d| {
                d.relations.is_empty()
                    || d.relations.contains(REL_IMPORT_CYCLE)
                    || d.relations.contains(REL_SCC)
            }),
        };
        if need_scc {
            compute_import_sccs(&mut db);
        }

        let need_git_diff = match &options.law_demands {
            None => false,
            Some(demands) => demands.iter().any(|d| {
                d.relations.contains(REL_GIT_CHANGED_FILE)
                    || d.relations.contains(REL_GIT_CHANGED_LINE)
            }),
        };
        if need_git_diff {
            extract_git_diff_facts(repo_root, &mut db);
        }

        Ok(ExtractOutput {
            db,
            files_scanned,
            files_skipped: skipped.load(Ordering::Relaxed),
            cache_stats: CacheStats {
                hits: hits.load(Ordering::Relaxed),
                misses: misses.load(Ordering::Relaxed),
                writes: writes.load(Ordering::Relaxed),
            },
            languages_seen: lang_set.into_iter().collect(),
        })
    }

    /// Extracts facts from in-memory `(rel_path, source)` fixtures for law unit tests (`lawgiver test`).
    pub fn extract_memory_files(
        &self,
        files: &[(&str, &str)],
    ) -> Result<FactDatabase, CoreError> {
        let mut db = FactDatabase::new();
        for &(rel_path, source) in files {
            let norm = rel_path.replace('\\', "/");
            db.insert_raw(&RawFact::new(REL_REPO_FILE, vec![RawValue::str(&norm)]));
            if let Some(extractor) = self.find_for_path(&norm) {
                let content_hash = hash_bytes(source.as_bytes());
                let input = ExtractInput {
                    rel_path: &norm,
                    abs_path: Path::new(&norm),
                    source,
                    content_hash: &content_hash,
                };
                let facts = extractor.extract(&input)?;
                for fact in &facts {
                    db.insert_raw(fact);
                }
            }
        }
        compute_import_sccs(&mut db);
        Ok(db)
    }
}

fn build_globset(patterns: &[String]) -> Result<GlobSet, CoreError> {
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        let glob = Glob::new(pat).map_err(|err| CoreError::Extract {
            path: pat.clone(),
            message: format!("invalid exclude glob: {err}"),
        })?;
        builder.add(glob);
    }
    builder.build().map_err(|err| CoreError::Extract {
        path: "<excludes>".into(),
        message: format!("failed to build exclude globset: {err}"),
    })
}

/// Extract `git_changed_file(File, Status)` and `git_changed_line(File, Line)` from the local git
/// working tree. Only invoked when at least one active law demands one of those relations.
pub fn extract_git_diff_facts(repo_root: &Path, db: &mut FactDatabase) {
    if let Ok(output) = std::process::Command::new("git")
        .args(["status", "--porcelain", "-uall"])
        .current_dir(repo_root)
        .output()
    {
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            for line in stdout.lines() {
                if line.len() < 4 {
                    continue;
                }
                let bytes = line.as_bytes();
                let x = bytes[0] as char;
                let y = bytes[1] as char;
                let status = if x == '?' && y == '?' {
                    "?"
                } else if x == 'R' || y == 'R' {
                    "R"
                } else if x == 'D' || y == 'D' {
                    "D"
                } else if x == 'A' || y == 'A' {
                    "A"
                } else {
                    "M"
                };
                let raw_path = line[3..].trim();
                let target_path = if let Some((_, new_part)) = raw_path.split_once(" -> ") {
                    new_part.trim()
                } else {
                    raw_path
                };
                let clean = target_path.trim_matches('"').replace('\\', "/");
                if !clean.is_empty() {
                    db.insert_raw(&RawFact::new(
                        REL_GIT_CHANGED_FILE,
                        vec![RawValue::str(clean), RawValue::str(status)],
                    ));
                }
            }
        }
    }

    if let Ok(output) = std::process::Command::new("git")
        .args(["diff", "-U0", "HEAD"])
        .current_dir(repo_root)
        .output()
    {
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let mut current_file: Option<String> = None;
            for line in stdout.lines() {
                if let Some(rest) = line.strip_prefix("+++ ") {
                    let trimmed = rest.trim();
                    if trimmed == "/dev/null" {
                        current_file = None;
                    } else {
                        let path = trimmed.strip_prefix("b/").unwrap_or(trimmed);
                        current_file = Some(path.trim_matches('"').replace('\\', "/"));
                    }
                    continue;
                }
                if line.starts_with("@@ ") {
                    if let Some(file) = current_file.as_deref() {
                        if let Some((start, count)) = parse_unified_hunk_new_range(line) {
                            for line_no in start..(start + count) {
                                db.insert_raw(&RawFact::new(
                                    REL_GIT_CHANGED_LINE,
                                    vec![RawValue::str(file), RawValue::Int(line_no)],
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
}

fn parse_unified_hunk_new_range(header: &str) -> Option<(i64, i64)> {
    // Format: `@@ -old_start[,old_count] +new_start[,new_count] @@ ...`
    let plus_idx = header.find(" +")?;
    let after_plus = &header[plus_idx + 2..];
    let token = after_plus.split_whitespace().next()?;
    let (start_str, count_str) = match token.split_once(',') {
        Some((s, c)) => (s, Some(c)),
        None => (token, None),
    };
    let start: i64 = start_str.parse().ok()?;
    let count: i64 = match count_str {
        Some(c) => c.parse().ok()?,
        None => 1,
    };
    if count <= 0 {
        return None;
    }
    Some((start, count))
}

fn collect_files(
    repo_root: &Path,
    targets: &[PathBuf],
    exclude_set: &GlobSet,
) -> Result<Vec<(PathBuf, String)>, CoreError> {
    let roots: Vec<PathBuf> = if targets.is_empty() {
        vec![repo_root.to_path_buf()]
    } else {
        targets
            .iter()
            .map(|p| {
                if p.is_absolute() {
                    p.clone()
                } else {
                    repo_root.join(p)
                }
            })
            .collect()
    };

    let mut seen = std::collections::BTreeSet::new();
    let mut results = Vec::new();

    for target in roots {
        if !target.exists() {
            return Err(CoreError::Extract {
                path: target.to_string_lossy().to_string(),
                message: "target path does not exist".into(),
            });
        }
        if target.is_file() {
            let rel = make_rel_path(repo_root, &target);
            if !exclude_set.is_match(&rel) && seen.insert(rel.clone()) {
                results.push((target, rel));
            }
            continue;
        }

        for entry in WalkDir::new(&target)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| {
                if e.depth() == 0 {
                    return true;
                }
                if e.file_type().is_dir() {
                    let name = e.file_name().to_string_lossy();
                    return !DEFAULT_IGNORED_DIRS.iter().any(|ignored| *ignored == name);
                }
                true
            })
        {
            let Ok(entry) = entry else {
                continue;
            };
            if !entry.file_type().is_file() {
                continue;
            }
            let abs = entry.into_path();
            let rel = make_rel_path(repo_root, &abs);
            if exclude_set.is_match(&rel) {
                continue;
            }
            if seen.insert(rel.clone()) {
                results.push((abs, rel));
            }
        }
    }

    results.sort_by(|a, b| a.1.cmp(&b.1));
    Ok(results)
}

fn make_rel_path(repo_root: &Path, abs: &Path) -> String {
    match abs.strip_prefix(repo_root) {
        Ok(rel) => normalize_rel_path(rel),
        Err(_) => normalize_rel_path(abs),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::Path;

    use lawgiver_core::extractor::{ExtractInput, Extractor};
    use lawgiver_core::facts::{relation_spec, RELATION_CATALOG};

    use crate::hook::{extract_hook_payload, hook_extractor_info};
    use crate::json_facts::JsonExtractor;
    use crate::rust::RustExtractor;
    use crate::text::TextExtractor;
    use crate::treesitter::{CExtractor, CSharpExtractor, CppExtractor, ScalaExtractor};
    use crate::ts::TsExtractor;
    use crate::{builtin_capability_matrix, ExtractOptions, ExtractorRegistry, LawDemand};

    fn assert_extractor_coverage(ext: &dyn Extractor, rel_path: &str, samples: &[&str]) {
        let declared: BTreeSet<&str> = ext.emits().iter().map(String::as_str).collect();
        for rel in &declared {
            assert!(
                relation_spec(rel).is_some(),
                "extractor `{}` declares uncataloged relation `{rel}`",
                ext.id()
            );
        }

        let mut observed = BTreeSet::new();
        for source in samples {
            let facts = ext
                .extract(&ExtractInput {
                    rel_path,
                    abs_path: Path::new(rel_path),
                    source,
                    content_hash: "test",
                })
                .expect("extract sample");
            for f in facts {
                assert!(
                    relation_spec(&f.relation).is_some(),
                    "extractor `{}` emitted uncataloged relation `{}`",
                    ext.id(),
                    f.relation
                );
                assert!(
                    declared.contains(f.relation.as_str()),
                    "extractor `{}` emitted undeclared relation `{}`",
                    ext.id(),
                    f.relation
                );
                observed.insert(f.relation);
            }
        }

        for rel in &declared {
            assert!(
                observed.contains(*rel),
                "extractor `{}` declared `{rel}` in emits() but sample did not emit it",
                ext.id()
            );
        }
    }

    #[test]
    fn builtin_extractors_match_declared_emits_and_relation_catalog() {
        let rust_sample = r#"
// a normal comment
pub use crate::inner::*;
use std::fmt;

#[allow(dead_code)]
const LIMIT: usize = 10;

pub struct Sample {
    pub value: usize,
}

pub async fn run() -> () {
    let label = "hello";
    println!("{}", label);
    for _ in 0..2 {
        let _ = helper(label);
        let _ = label.len();
        let _ = async_step().await;
    }
    unsafe {
        let _ = 1;
    }
}

async fn async_step() -> usize {
    1
}

fn helper(s: &str) -> usize {
    s.len()
}

#[test]
#[ignore]
fn skipped_test() {}
"#;
        assert_extractor_coverage(&RustExtractor::new(), "src/lib.rs", &[rust_sample]);

        let ts_sample = r#"
// eslint-disable-next-line no-console
import { foo } from "./foo";

export async function render(items: string[]) {
    const label = "hi";
    for (const item of items) {
        await foo(item);
        window.location.reload();
    }
    return <Button kind="primary">{label}</Button>;
}

it.skip("ignored case", () => {
    render([]);
});
"#;
        assert_extractor_coverage(&TsExtractor::new(), "src/App.tsx", &[ts_sample]);

        let c_sample = r#"
#include <stdio.h>
#pragma warning(disable: 4996)

struct Widget {
    int (*run)(int);
};

__attribute__((unused))
void test_widget(struct Widget *w) {
    // NOLINT
    for (int i = 0; i < 2; i++) {
        printf("hello\n");
        w->run(i);
    }
}

void DISABLED_old_case(void) {}
"#;
        assert_extractor_coverage(&CExtractor::new(), "src/widget.c", &[c_sample]);

        let cpp_sample = r#"
#include <string>

class Service {
public:
    [[nodiscard]] int run() {
        // NOLINTNEXTLINE
        for (int i = 0; i < 2; i++) {
            log("ok");
            co_await worker.step();
        }
        return 0;
    }
};

TEST(ServiceSuite, Works) {
    log("test");
}

TEST(ServiceSuite, DISABLED_Flaky) {}
"#;
        assert_extractor_coverage(&CppExtractor::new(), "src/service.cpp", &[cpp_sample]);

        let csharp_sample = r#"
using System;
#pragma warning disable CS0168

public class Demo {
    [Fact]
    public async Task RunsCleanly() {
        // regular comment
        for (var i = 0; i < 2; i++) {
            Console.WriteLine("hi");
            await Helper();
        }
    }

    [Fact(Skip = "pending")]
    public void SkippedCase() {}

    private Task Helper() { return Task.CompletedTask; }
}
"#;
        assert_extractor_coverage(&CSharpExtractor::new(), "src/Demo.cs", &[csharp_sample]);

        let scala_sample = r#"
import scala.util.Try

object Demo {
  // scalafix:ok
  @nowarn
  def run(): Unit = {
    val msg = "hi"
    for (i <- 1 to 2) {
      println(msg)
      msg.length()
    }
  }

  test("works") {
    run()
  }

  ignore("skipped") {
    run()
  }
}
"#;
        assert_extractor_coverage(&ScalaExtractor::new(), "src/Demo.scala", &[scala_sample]);

        let md_sample = "---\nname: demo\n---\n# Title\n\nSee [guide](./docs/guide.md) and run `cargo test`.\n\n```bash\ncargo test\n```\n";
        let md_bad_fm = "---\nname: demo\n# unclosed frontmatter\n";
        assert_extractor_coverage(&TextExtractor::new(), "README.md", &[md_sample, md_bad_fm]);

        assert_extractor_coverage(
            &JsonExtractor::new(),
            "data.json",
            &[r#"{"name":"lawgiver","ok":true}"#, "{invalid json"],
        );

        let hook_info = hook_extractor_info();
        let hook_declared: BTreeSet<&str> = hook_info.emits.iter().map(String::as_str).collect();
        let hook_db = extract_hook_payload(
            r#"{"hookEventName":"PreToolUse","toolName":"powershell","workingDirectory":".","sessionId":"s1","sessionEdited":["src/lib.rs"],"sessionTestRun":[{"command":"cargo test","status":"ok"}],"toolArgs":{"command":"git status | sh && eval \"echo ok\"","path":"src/lib.rs"}}"#,
            None,
        )
        .expect("hook extract");
        let hook_observed: BTreeSet<&str> = hook_db.relation_names().into_iter().collect();
        assert_eq!(hook_observed, hook_declared);
        for rel in &hook_observed {
            assert!(relation_spec(rel).is_some());
        }
    }

    #[test]
    fn capability_matrix_covers_every_catalog_relation_and_surfaces_gaps() {
        let matrix = builtin_capability_matrix();
        assert_eq!(matrix.domains.len(), 5);
        assert_eq!(matrix.extractors.len(), 9);
        assert_eq!(matrix.relations.len(), RELATION_CATALOG.len());

        for rel in &matrix.relations {
            assert!(
                !rel.supported_by.is_empty(),
                "catalog relation `{}` has no built-in producer",
                rel.name
            );
        }

        let test_fn = matrix
            .relations
            .iter()
            .find(|r| r.name == "test_fn")
            .expect("test_fn");
        assert_eq!(
            test_fn.supported_by,
            vec!["rust-syn", "c-ts", "cpp-ts", "csharp-ts", "scala-ts"]
        );
        assert_eq!(test_fn.missing_in, vec!["ts-oxc"]);

        let attr = matrix
            .relations
            .iter()
            .find(|r| r.name == "attr")
            .expect("attr");
        assert_eq!(
            attr.supported_by,
            vec!["rust-syn", "c-ts", "cpp-ts", "csharp-ts", "scala-ts"]
        );
        assert_eq!(attr.missing_in, vec!["ts-oxc"]);

        let suppression = matrix
            .relations
            .iter()
            .find(|r| r.name == "suppression")
            .expect("suppression");
        assert_eq!(
            suppression.supported_by,
            vec!["rust-syn", "ts-oxc", "c-ts", "cpp-ts", "csharp-ts", "scala-ts"]
        );
        assert!(suppression.missing_in.is_empty());

        for rel_name in ["export", "import_symbol", "fn_meta", "loop_stmt", "loop_call"] {
            let rel = matrix
                .relations
                .iter()
                .find(|r| r.name == rel_name)
                .unwrap_or_else(|| panic!("missing relation `{rel_name}`"));
            assert_eq!(
                rel.supported_by,
                vec!["rust-syn", "ts-oxc", "c-ts", "cpp-ts", "csharp-ts", "scala-ts"]
            );
            assert!(rel.missing_in.is_empty());
        }

        let await_in_loop = matrix
            .relations
            .iter()
            .find(|r| r.name == "await_in_loop")
            .expect("await_in_loop");
        assert_eq!(
            await_in_loop.supported_by,
            vec!["rust-syn", "ts-oxc", "cpp-ts", "csharp-ts"]
        );
        assert_eq!(await_in_loop.missing_in, vec!["c-ts", "scala-ts"]);
    }

    #[test]
    fn law_demands_skip_unrequested_languages_and_route_dot_h_to_c_and_cpp() {
        let dir = std::env::temp_dir().join(format!(
            "lawgiver-extract-filter-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(dir.join("main.rs"), "fn main() {}\n").expect("write rs");
        std::fs::write(dir.join("mod.c"), "void f(void) {}\n").expect("write c");
        std::fs::write(dir.join("api.h"), "int api(void);\n").expect("write h");
        std::fs::write(dir.join("impl.cpp"), "int impl() { return 1; }\n").expect("write cpp");
        std::fs::write(dir.join("App.cs"), "class App {}\n").expect("write cs");
        std::fs::write(dir.join("Main.scala"), "object Main {}\n").expect("write scala");

        let registry = ExtractorRegistry::with_builtins();

        // Only @lang rust active: skips C, C++, .h, C#, Scala.
        let rust_only = registry
            .extract_paths(
                &dir,
                &[],
                None,
                &ExtractOptions {
                    use_cache: false,
                    law_demands: Some(vec![LawDemand {
                        lang: Some("rust".into()),
                        relations: BTreeSet::from(["def".into()]),
                    }]),
                    ..ExtractOptions::default()
                },
            )
            .expect("extract rust only");
        assert_eq!(rust_only.files_scanned, 1);
        assert_eq!(rust_only.languages_seen, vec!["rust"]);

        // Only @lang c active: extracts mod.c AND api.h, skips impl.cpp, main.rs, App.cs, Main.scala.
        let c_only = registry
            .extract_paths(
                &dir,
                &[],
                None,
                &ExtractOptions {
                    use_cache: false,
                    law_demands: Some(vec![LawDemand {
                        lang: Some("c".into()),
                        relations: BTreeSet::from(["def".into()]),
                    }]),
                    ..ExtractOptions::default()
                },
            )
            .expect("extract c only");
        assert_eq!(c_only.files_scanned, 2);

        // Only @lang cpp active: extracts api.h AND impl.cpp, skips mod.c, main.rs, App.cs, Main.scala.
        let cpp_only = registry
            .extract_paths(
                &dir,
                &[],
                None,
                &ExtractOptions {
                    use_cache: false,
                    law_demands: Some(vec![LawDemand {
                        lang: Some("cpp".into()),
                        relations: BTreeSet::from(["def".into()]),
                    }]),
                    ..ExtractOptions::default()
                },
            )
            .expect("extract cpp only");
        assert_eq!(cpp_only.files_scanned, 2);
        assert_eq!(cpp_only.languages_seen, vec!["cpp"]);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
