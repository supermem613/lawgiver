use std::time::{Duration, Instant};

use serde::Serialize;

use crate::perf::PerfTrace;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ErrorDetail {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JsonEnvelope<T: Serialize> {
    pub ok: bool,
    pub command: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorDetail>,
    pub timing_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub perf: Option<PerfTrace>,
}

impl<T: Serialize> JsonEnvelope<T> {
    pub fn ok(
        command: impl Into<String>,
        data: T,
        started: Instant,
        perf: Option<PerfTrace>,
    ) -> Self {
        Self {
            ok: true,
            command: command.into(),
            data: Some(data),
            error: None,
            timing_ms: elapsed_ms(started),
            perf,
        }
    }

    pub fn err(
        command: impl Into<String>,
        error: ErrorDetail,
        started: Instant,
        perf: Option<PerfTrace>,
    ) -> Self {
        Self {
            ok: false,
            command: command.into(),
            data: None,
            error: Some(error),
            timing_ms: elapsed_ms(started),
            perf,
        }
    }
}

pub fn elapsed_ms(started: Instant) -> u64 {
    ceil_ms(started.elapsed())
}

pub fn ceil_ms(duration: Duration) -> u64 {
    let nanos = duration.as_nanos();
    if nanos == 0 {
        0
    } else {
        nanos.div_ceil(1_000_000) as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ceil_ms_rounds_up_fractional_milliseconds() {
        assert_eq!(ceil_ms(Duration::ZERO), 0);
        assert_eq!(ceil_ms(Duration::from_nanos(1)), 1);
        assert_eq!(ceil_ms(Duration::from_millis(1)), 1);
        assert_eq!(ceil_ms(Duration::from_micros(1_001)), 2);
        assert_eq!(ceil_ms(Duration::from_micros(20_420)), 21);
    }
}
