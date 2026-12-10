use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use lawgiver_core::facts::RelationDomain;
use lawgiver_core::finding::Severity;
use serde::{Deserialize, Serialize};

use crate::LawsError;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LawOverride {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub severity: Option<Severity>,
    #[serde(default)]
    pub locked: Option<bool>,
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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LawgiverConfig {
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub cache_dir: Option<String>,
    #[serde(default)]
    pub laws: BTreeMap<String, LawOverride>,
    #[serde(default)]
    pub extractors: BTreeMap<String, ExternalExtractorConfig>,
}

impl LawgiverConfig {
    pub fn load_from_file(path: &Path) -> Result<Self, LawsError> {
        let raw = fs::read_to_string(path).map_err(|source| LawsError::Io {
            path: path.to_string_lossy().to_string(),
            source,
        })?;
        toml::from_str(&raw).map_err(|err| LawsError::Config {
            path: path.to_string_lossy().to_string(),
            message: err.to_string(),
        })
    }

    pub fn load_optional(path: &Path) -> Result<Option<Self>, LawsError> {
        if !path.exists() {
            return Ok(None);
        }
        Self::load_from_file(path).map(Some)
    }
}

/// Resolves the default user-local cache directory outside any git/soda repository.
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

/// Resolves the per-user lawgiver directory (`~/.lawgiver`, holding `laws/` and `lawgiver.toml`).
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
