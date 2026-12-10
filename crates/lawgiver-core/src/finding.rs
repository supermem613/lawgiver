use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
    Info,
}

impl Severity {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "error" => Some(Self::Error),
            "warning" | "warn" => Some(Self::Warning),
            "info" => Some(Self::Info),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LawLayer {
    User,
    Repo,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FindingSite {
    pub file: String,
    pub line: i64,
    pub column: i64,
    pub symbol: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub law_id: String,
    pub severity: Severity,
    pub file: String,
    pub line: i64,
    pub column: i64,
    pub symbol: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    pub layer: LawLayer,
}

impl Finding {
    pub fn site(&self) -> FindingSite {
        FindingSite {
            file: self.file.clone(),
            line: self.line,
            column: self.column,
            symbol: self.symbol.clone(),
        }
    }

    pub fn sort_key(&self) -> (&str, i64, i64, Severity, &str, &str) {
        (
            self.file.as_str(),
            self.line,
            self.column,
            self.severity,
            self.law_id.as_str(),
            self.symbol.as_str(),
        )
    }
}
