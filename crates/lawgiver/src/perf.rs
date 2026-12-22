use std::time::{Duration, Instant};

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PerfMode {
    Off,
    Summary,
    Verbose,
}

impl PerfMode {
    pub fn enabled(self) -> bool {
        !matches!(self, Self::Off)
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PhaseSample {
    pub name: String,
    pub duration_ms: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LawTiming {
    pub law_id: String,
    pub duration_ms: f64,
    pub findings: usize,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PerfCounts {
    pub files_scanned: usize,
    pub cache_hits: usize,
    pub cache_misses: usize,
    pub cache_writes: usize,
    pub total_facts: usize,
    pub relations: usize,
    pub active_laws: usize,
    pub deduped_laws: usize,
    pub findings: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PerfTrace {
    pub mode: String,
    pub total_ms: f64,
    pub phases: Vec<PhaseSample>,
    pub counts: PerfCounts,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub slowest_laws: Vec<LawTiming>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub all_laws: Vec<LawTiming>,
}

pub struct PerfCollector {
    pub(crate) mode: PerfMode,
    started: Instant,
    phases: Vec<PhaseSample>,
    pub counts: PerfCounts,
    law_timings: Vec<LawTiming>,
}

impl PerfCollector {
    pub fn new(mode: PerfMode, started: Instant) -> Self {
        Self {
            mode,
            started,
            phases: Vec::new(),
            counts: PerfCounts::default(),
            law_timings: Vec::new(),
        }
    }

    pub fn enabled(&self) -> bool {
        self.mode.enabled()
    }

    pub fn record_phase(
        &mut self,
        name: impl Into<String>,
        duration: Duration,
        detail: Option<String>,
    ) {
        if !self.mode.enabled() {
            return;
        }
        self.phases.push(PhaseSample {
            name: name.into(),
            duration_ms: duration_ms(duration),
            detail,
        });
    }

    pub fn set_law_timings(&mut self, timings: Vec<LawTiming>) {
        if !self.mode.enabled() {
            return;
        }
        self.law_timings = timings;
    }

    pub fn finish(mut self) -> Option<PerfTrace> {
        if !self.mode.enabled() {
            return None;
        }
        self.law_timings.sort_by(|a, b| {
            b.duration_ms
                .partial_cmp(&a.duration_ms)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.law_id.cmp(&b.law_id))
        });

        let slowest_laws = self.law_timings.iter().take(5).cloned().collect();
        let all_laws = match self.mode {
            PerfMode::Verbose => self.law_timings,
            _ => Vec::new(),
        };

        Some(PerfTrace {
            mode: match self.mode {
                PerfMode::Off => "off",
                PerfMode::Summary => "summary",
                PerfMode::Verbose => "verbose",
            }
            .into(),
            total_ms: duration_ms(self.started.elapsed()),
            phases: self.phases,
            counts: self.counts,
            slowest_laws,
            all_laws,
        })
    }
}

pub fn duration_ms(d: Duration) -> f64 {
    let micros = d.as_micros() as f64;
    (micros / 10.0).round() / 100.0
}
