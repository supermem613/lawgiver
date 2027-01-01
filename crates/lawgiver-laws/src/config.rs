use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use lawgiver_core::facts::RelationDomain;
use lawgiver_core::finding::{HookDecision, Severity};
use lawgiver_core::schema::{
    legacy_default_schema_version, validate_schema_version, CONFIG_SCHEMA_VERSION,
};
use serde::{Deserialize, Serialize};

use crate::LawsError;

/// Accepts either a single string or a list of strings in TOML `[laws."<id>".params]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ParamValues {
    Single(String),
    List(Vec<String>),
}

impl ParamValues {
    pub fn to_vec(&self) -> Vec<String> {
        match self {
            Self::Single(s) => vec![s.clone()],
            Self::List(list) => list.clone(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LawOverride {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub severity: Option<Severity>,
    #[serde(default)]
    pub decision: Option<HookDecision>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub fix: Option<String>,
    #[serde(default)]
    pub context: Option<String>,
    #[serde(default)]
    pub locked: Option<bool>,
    #[serde(default)]
    pub params: BTreeMap<String, ParamValues>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HooksConfig {
    #[serde(default)]
    pub audit_log: bool,
    #[serde(default)]
    pub audit_log_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalExtractorConfig {
    pub language: String,
    #[serde(default = "default_ext_version")]
    pub version: String,
    #[serde(default = "default_ext_domain")]
    pub domain: RelationDomain,
    pub extensions: Vec<String>,
    #[serde(default)]
    pub emits: Vec<String>,
    pub command: Vec<String>,
}

fn default_ext_version() -> String {
    "1".into()
}

fn default_ext_domain() -> RelationDomain {
    RelationDomain::Code
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LawgiverConfig {
    #[serde(default = "legacy_default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub cache_dir: Option<String>,
    #[serde(default)]
    pub hooks: HooksConfig,
    #[serde(default)]
    pub laws: BTreeMap<String, LawOverride>,
    #[serde(default)]
    pub extractors: BTreeMap<String, ExternalExtractorConfig>,
}

impl Default for LawgiverConfig {
    fn default() -> Self {
        Self {
            schema_version: CONFIG_SCHEMA_VERSION,
            exclude: Vec::new(),
            cache_dir: None,
            hooks: HooksConfig::default(),
            laws: BTreeMap::new(),
            extractors: BTreeMap::new(),
        }
    }
}

impl LawgiverConfig {
    pub fn load_from_file(path: &Path) -> Result<Self, LawsError> {
        let raw = fs::read_to_string(path).map_err(|source| LawsError::Io {
            path: path.to_string_lossy().to_string(),
            source,
        })?;
        let cfg: Self = toml::from_str(&raw).map_err(|err| LawsError::Config {
            path: path.to_string_lossy().to_string(),
            message: err.to_string(),
        })?;
        validate_schema_version("config", cfg.schema_version, CONFIG_SCHEMA_VERSION).map_err(
            |message| LawsError::Config {
                path: path.to_string_lossy().to_string(),
                message,
            },
        )?;
        Ok(cfg)
    }

    pub fn load_optional(path: &Path) -> Result<Option<Self>, LawsError> {
        if !path.exists() {
            return Ok(None);
        }
        Self::load_from_file(path).map(Some)
    }
}

/// Resolves the default user-local cache directory outside any repository.
///
/// Uses `~/.lawgiver/cache` (`%USERPROFILE%\.lawgiver\cache` on Windows,
/// `$HOME/.lawgiver/cache` on Unix).
pub fn default_cache_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(profile) = std::env::var("USERPROFILE") {
            if !profile.trim().is_empty() {
                return PathBuf::from(profile).join(".lawgiver").join("cache");
            }
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home).join(".lawgiver").join("cache");
        }
    }
    std::env::temp_dir().join("lawgiver-cache")
}

/// Resolves the per-user runtime state directory (`~/.lawgiver`).
pub fn default_user_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(profile) = std::env::var("USERPROFILE") {
            if !profile.trim().is_empty() {
                return PathBuf::from(profile).join(".lawgiver");
            }
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home).join(".lawgiver");
        }
    }
    PathBuf::from(".lawgiver")
}

pub fn is_user_state_dir(path: &Path) -> bool {
    let state_dir = default_user_dir();
    state_dir.is_absolute()
        && (path == state_dir
            || path
                .canonicalize()
                .ok()
                .zip(state_dir.canonicalize().ok())
                .is_some_and(|(path, state)| path == state))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_config_file(label: &str, body: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "lawgiver-cfg-test-{label}-{}-{nanos}.toml",
            std::process::id()
        ));
        fs::write(&path, body).expect("write temp config");
        path
    }

    #[test]
    fn validates_config_schema_version() {
        let omitted = temp_config_file("omitted", "exclude = [\"target/**\"]\n");
        let cfg = LawgiverConfig::load_from_file(&omitted).expect("omitted defaults to 1");
        assert_eq!(cfg.schema_version, CONFIG_SCHEMA_VERSION);
        let _ = fs::remove_file(&omitted);

        let v1 = temp_config_file("v1", "schema_version = 1\nexclude = [\"dist/**\"]\n");
        let cfg_v1 = LawgiverConfig::load_from_file(&v1).expect("explicit v1 loads");
        assert_eq!(cfg_v1.schema_version, 1);
        let _ = fs::remove_file(&v1);

        let zero = temp_config_file("v0", "schema_version = 0\n");
        let err_zero = LawgiverConfig::load_from_file(&zero).expect_err("version 0 must fail");
        assert!(err_zero.to_string().contains("version 0"));
        let _ = fs::remove_file(&zero);

        let future = temp_config_file("v2", "schema_version = 2\n");
        let err_future = LawgiverConfig::load_from_file(&future).expect_err("version 2 must fail");
        assert!(err_future.to_string().contains("upgrade lawgiver"));
        let _ = fs::remove_file(&future);
    }
}
