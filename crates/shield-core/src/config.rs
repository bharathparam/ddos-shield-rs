use crate::types::PolicyMode;
use serde::{Deserialize, Serialize};
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("Failed to read config file: {0}")]
    Io(#[from] std::io::Error),
    #[error("Failed to parse TOML config: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("Invalid configuration: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct EngineConfig {
    pub mode: PolicyMode,
    pub workers: usize,
    pub max_flows: usize,
    pub queue_capacity: usize,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            mode: PolicyMode::Monitor,
            workers: 4,
            max_flows: 100_000,
            queue_capacity: 16_384,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DetectionConfig {
    pub rules_enabled: bool,
    pub ml_enabled: bool,
}

impl Default for DetectionConfig {
    fn default() -> Self {
        Self {
            rules_enabled: true,
            ml_enabled: true,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MitigationConfig {
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DashboardConfig {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
}

impl Default for DashboardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            host: "127.0.0.1".to_string(),
            port: 9090,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TelemetryConfig {
    pub interval_ms: u64,
    pub retention_hours: u64,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            interval_ms: 1000,
            retention_hours: 24,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ShieldConfig {
    pub engine: EngineConfig,
    pub detection: DetectionConfig,
    pub mitigation: MitigationConfig,
    pub dashboard: DashboardConfig,
    pub telemetry: TelemetryConfig,
}

impl ShieldConfig {
    pub fn from_toml_str(s: &str) -> Result<Self, ConfigError> {
        let cfg: Self = toml::from_str(s)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let content = std::fs::read_to_string(path)?;
        Self::from_toml_str(&content)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.engine.workers == 0 {
            return Err(ConfigError::Validation(
                "engine.workers must be >= 1".into(),
            ));
        }
        if self.engine.max_flows == 0 {
            return Err(ConfigError::Validation(
                "engine.max_flows must be >= 1".into(),
            ));
        }
        if self.engine.queue_capacity == 0 {
            return Err(ConfigError::Validation(
                "engine.queue_capacity must be >= 1".into(),
            ));
        }
        if self.dashboard.enabled && self.dashboard.port == 0 {
            return Err(ConfigError::Validation(
                "dashboard.port must be > 0 when dashboard is enabled".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config_is_valid() {
        let cfg = ShieldConfig::default();
        assert!(cfg.validate().is_ok());
        assert_eq!(cfg.engine.mode, PolicyMode::Monitor);
        assert_eq!(cfg.dashboard.port, 9090);
    }

    #[test]
    fn test_toml_parsing_and_validation() {
        let toml_str = r#"
[engine]
mode = "adaptive"
workers = 2
max_flows = 50000

[detection]
rules_enabled = true
ml_enabled = false

[dashboard]
enabled = true
host = "127.0.0.1"
port = 9091
"#;
        let cfg = ShieldConfig::from_toml_str(toml_str).unwrap();
        assert_eq!(cfg.engine.mode, PolicyMode::Adaptive);
        assert_eq!(cfg.engine.workers, 2);
        assert!(!cfg.detection.ml_enabled);
        assert_eq!(cfg.dashboard.port, 9091);
    }

    #[test]
    fn test_invalid_workers_fails_validation() {
        let toml_str = "[engine]\nworkers = 0\n";
        let err = ShieldConfig::from_toml_str(toml_str).unwrap_err();
        assert!(err.to_string().contains("engine.workers"));
    }
}
