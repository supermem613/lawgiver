use serde::{Deserialize, Serialize};

/// Default schema version assumed when an existing artifact omits an explicit version field.
/// Kept fixed at 1 even when writers advance to newer schema versions.
pub const LEGACY_DEFAULT_SCHEMA_VERSION: u32 = 1;

/// Current supported schema version for `.dl` law files (`@schema 1`).
pub const LAW_SCHEMA_VERSION: u32 = 1;
/// Current supported schema version for `*.test.toml` test suites (`schema_version = 1`).
pub const TEST_SUITE_SCHEMA_VERSION: u32 = 1;
/// Current supported schema version for `lawgiver.toml` configuration files (`schema_version = 1`).
pub const CONFIG_SCHEMA_VERSION: u32 = 1;
/// Current supported schema version for `.lawgiver/baseline.json` snapshots (`version: 1`).
pub const BASELINE_SCHEMA_VERSION: u32 = 1;
/// Current supported schema version for `.lawgiver/approvals.json` (`schemaVersion: 1`).
pub const APPROVALS_SCHEMA_VERSION: u32 = 1;
/// Current supported schema version for `.lawgiver/session-state.json` (`schemaVersion: 1`).
pub const SESSION_STATE_SCHEMA_VERSION: u32 = 1;
/// Current supported schema version for `.lawgiver/shadow.jsonl` records (`schemaVersion: 1`).
pub const SHADOW_LOG_SCHEMA_VERSION: u32 = 1;
/// Current supported schema version for fact cache keys and `repo.json` backlinks.
pub const CACHE_SCHEMA_VERSION: u32 = 1;
/// Current supported schema version for the fact relation catalog.
pub const FACT_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactVersions {
    pub fact_schema: u32,
    pub law: u32,
    pub test_suite: u32,
    pub config: u32,
    pub baseline: u32,
    pub approvals: u32,
    pub session_state: u32,
    pub shadow_log: u32,
    pub cache: u32,
}

impl ArtifactVersions {
    pub const fn current() -> Self {
        Self {
            fact_schema: FACT_SCHEMA_VERSION,
            law: LAW_SCHEMA_VERSION,
            test_suite: TEST_SUITE_SCHEMA_VERSION,
            config: CONFIG_SCHEMA_VERSION,
            baseline: BASELINE_SCHEMA_VERSION,
            approvals: APPROVALS_SCHEMA_VERSION,
            session_state: SESSION_STATE_SCHEMA_VERSION,
            shadow_log: SHADOW_LOG_SCHEMA_VERSION,
            cache: CACHE_SCHEMA_VERSION,
        }
    }
}

pub const fn legacy_default_schema_version() -> u32 {
    LEGACY_DEFAULT_SCHEMA_VERSION
}

/// Validates an artifact schema version against the supported `1..=max_supported` range.
pub fn validate_schema_version(
    artifact: &str,
    found: u32,
    max_supported: u32,
) -> Result<(), String> {
    if found == 0 {
        return Err(format!(
            "unsupported {artifact} schema version 0; expected 1..={max_supported}"
        ));
    }
    if found > max_supported {
        return Err(format!(
            "unsupported {artifact} schema version {found}; this version of lawgiver supports up to {max_supported} (upgrade lawgiver)"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_supported_and_rejects_zero_or_future_versions() {
        assert!(validate_schema_version("law", 1, LAW_SCHEMA_VERSION).is_ok());

        let zero_err = validate_schema_version("law", 0, LAW_SCHEMA_VERSION)
            .expect_err("version 0 must fail");
        assert!(zero_err.contains("version 0"));

        let future_err = validate_schema_version("test suite", 2, TEST_SUITE_SCHEMA_VERSION)
            .expect_err("future version must fail");
        assert!(future_err.contains("version 2"));
        assert!(future_err.contains("upgrade lawgiver"));

        let versions = ArtifactVersions::current();
        assert_eq!(versions.law, 1);
        assert_eq!(versions.test_suite, 1);
        assert_eq!(versions.config, 1);
        assert_eq!(versions.baseline, 1);
        assert_eq!(versions.approvals, 1);
        assert_eq!(versions.session_state, 1);
        assert_eq!(versions.shadow_log, 1);
        assert_eq!(versions.cache, 1);
        assert_eq!(versions.fact_schema, 1);
    }
}
