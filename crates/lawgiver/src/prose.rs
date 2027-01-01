use lawgiver_datalog::ast::{Literal, StringPredOp, Term};
use lawgiver_datalog::eval::{evaluate_law_with_cache, EvalCache};
use lawgiver_extract::{ExtractorRegistry, LawDemand};
use lawgiver_laws::dedup::{deduplicate_findings, deduplicate_laws, LoadedLaw};
use serde::Serialize;

use crate::engine::{build_law_demands, raw_to_finding};
use crate::{Finding, Severity};

pub struct ProsePolicy {
    laws: Vec<LoadedLaw>,
    demands: Vec<LawDemand>,
    registry: ExtractorRegistry,
    cache: Option<EvalCache>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProseReport {
    pub laws_evaluated: usize,
    pub findings: Vec<Finding>,
}

impl ProsePolicy {
    pub fn new(candidates: Vec<LoadedLaw>) -> Result<Self, String> {
        let laws = deduplicate_laws(candidates).laws;
        if laws.is_empty() {
            return Err("the selected files contain no active laws".into());
        }
        let registry = ExtractorRegistry::with_builtins();
        if registry.find_for_path("draft.md").is_none() {
            return Err("the Markdown extractor is not available".into());
        }
        // A dynamic regex can come from draft text. Do not retain it across requests.
        let cache = (!laws.iter().any(|law| {
            law.program.clauses.iter().flat_map(|c| &c.body).any(|lit| {
                matches!(lit, Literal::StringPred { op: StringPredOp::Matches, right, .. }
                    if !matches!(right, Term::Str(_)))
            })
        }))
        .then(EvalCache::new);
        Ok(Self {
            demands: build_law_demands(&laws),
            laws,
            registry,
            cache,
        })
    }

    pub fn check(&mut self, text: &str) -> Result<ProseReport, String> {
        let db = self
            .registry
            .extract_single_file_for_demands("draft.md", text, &self.demands)
            .map_err(|err| err.to_string())?;
        let mut transient = EvalCache::new();
        let cache = self.cache.as_mut().unwrap_or(&mut transient);
        let mut raw = Vec::new();
        for law in &self.laws {
            let violations = evaluate_law_with_cache(&law.program, &db, cache)
                .map_err(|err| format!("{}: {err}", law.program.id))?;
            raw.extend(violations.into_iter().map(|item| raw_to_finding(law, item)));
        }
        let (mut findings, _) = deduplicate_findings(raw);
        findings.retain(|f| matches!(f.severity, Severity::Error | Severity::Warning));
        Ok(ProseReport {
            laws_evaluated: self.laws.len(),
            findings,
        })
    }
}
