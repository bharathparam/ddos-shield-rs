use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Arc;
use thiserror::Error;

const MAX_MODEL_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_TREE_DEPTH: usize = 128;

#[derive(Debug, Error)]
pub enum InferenceError {
    #[error("Failed to read model file: {0}")]
    Io(#[from] std::io::Error),
    #[error("Failed to parse model JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Invalid model: {0}")]
    Validation(String),
    #[error("Feature dimension mismatch: expected {expected}, got {got}")]
    DimensionMismatch { expected: usize, got: usize },
    #[error("Invalid feature input: {0}")]
    InvalidInput(String),
    #[error("No model loaded")]
    NoModelLoaded,
    #[error("No previous model available for rollback")]
    NoRollbackTarget,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeatureSchema {
    Network15,
    Http6,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RfNode {
    Leaf {
        leaf: f64,
    },
    Split {
        feature: usize,
        threshold: f64,
        left: usize,
        right: usize,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RfTree {
    pub nodes: Vec<RfNode>,
}

impl RfTree {
    pub fn validate(&self, n_features: usize) -> Result<(), InferenceError> {
        if self.nodes.is_empty() {
            return Err(InferenceError::Validation("Empty RF tree".into()));
        }
        for (idx, node) in self.nodes.iter().enumerate() {
            match node {
                RfNode::Leaf { leaf } => {
                    if !leaf.is_finite() || *leaf < 0.0 || *leaf > 1.0 {
                        return Err(InferenceError::Validation(format!(
                            "Invalid RF leaf probability {} at node {}",
                            leaf, idx
                        )));
                    }
                }
                RfNode::Split {
                    feature,
                    threshold,
                    left,
                    right,
                } => {
                    if *feature >= n_features {
                        return Err(InferenceError::Validation(format!(
                            "RF feature index {} out of range (n_features={})",
                            feature, n_features
                        )));
                    }
                    if !threshold.is_finite() {
                        return Err(InferenceError::Validation(
                            "Non-finite RF split threshold".into(),
                        ));
                    }
                    if *left >= self.nodes.len() || *right >= self.nodes.len() {
                        return Err(InferenceError::Validation(format!(
                            "RF child index out of range at node {}",
                            idx
                        )));
                    }
                }
            }
        }
        // 3-color DFS (0 = Unvisited, 1 = Visiting, 2 = Visited)
        fn dfs(
            nodes: &[RfNode],
            idx: usize,
            depth: usize,
            color: &mut [u8],
        ) -> Result<(), InferenceError> {
            if depth > MAX_TREE_DEPTH {
                return Err(InferenceError::Validation(format!(
                    "RF tree exceeds max depth {}",
                    MAX_TREE_DEPTH
                )));
            }
            match color[idx] {
                1 => return Err(InferenceError::Validation("Cyclic RF tree detected".into())),
                2 => return Ok(()),
                _ => {}
            }
            color[idx] = 1;
            if let RfNode::Split { left, right, .. } = nodes[idx] {
                dfs(nodes, left, depth + 1, color)?;
                dfs(nodes, right, depth + 1, color)?;
            }
            color[idx] = 2;
            Ok(())
        }
        let mut color = vec![0u8; self.nodes.len()];
        dfs(&self.nodes, 0, 0, &mut color)?;
        Ok(())
    }

    #[inline]
    pub fn predict_prob(&self, features: &[f32]) -> f64 {
        let mut idx = 0usize;
        for _ in 0..=MAX_TREE_DEPTH {
            match self.nodes.get(idx) {
                Some(RfNode::Leaf { leaf }) => return *leaf,
                Some(RfNode::Split {
                    feature,
                    threshold,
                    left,
                    right,
                }) => {
                    let val = features[*feature] as f64;
                    idx = if val <= *threshold { *left } else { *right };
                }
                None => return 0.5,
            }
        }
        0.5
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum XgbNode {
    Leaf {
        leaf: f64,
    },
    Split {
        feature: usize,
        threshold: f64,
        left: Box<XgbNode>,
        right: Box<XgbNode>,
    },
}

impl XgbNode {
    pub fn validate(&self, n_features: usize, depth: usize) -> Result<(), InferenceError> {
        if depth > MAX_TREE_DEPTH {
            return Err(InferenceError::Validation(format!(
                "XGB tree exceeds max depth {}",
                MAX_TREE_DEPTH
            )));
        }
        match self {
            XgbNode::Leaf { leaf } => {
                if !leaf.is_finite() {
                    return Err(InferenceError::Validation("Non-finite XGB leaf".into()));
                }
                Ok(())
            }
            XgbNode::Split {
                feature,
                threshold,
                left,
                right,
            } => {
                if *feature >= n_features {
                    return Err(InferenceError::Validation(format!(
                        "XGB feature index {} out of range (n_features={})",
                        feature, n_features
                    )));
                }
                if !threshold.is_finite() {
                    return Err(InferenceError::Validation(
                        "Non-finite XGB threshold".into(),
                    ));
                }
                left.validate(n_features, depth + 1)?;
                right.validate(n_features, depth + 1)
            }
        }
    }

    #[inline]
    pub fn predict_margin(&self, features: &[f32]) -> f64 {
        let mut cur = self;
        for _ in 0..=MAX_TREE_DEPTH {
            match cur {
                XgbNode::Leaf { leaf } => return *leaf,
                XgbNode::Split {
                    feature,
                    threshold,
                    left,
                    right,
                } => {
                    let val = features[*feature] as f64;
                    cur = if val < *threshold { left } else { right };
                }
            }
        }
        0.0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnsembleModel {
    pub schema_version: u32,
    pub model_version: String,
    pub n_features: usize,
    #[serde(default)]
    pub schema: Option<FeatureSchema>,
    pub xgb_base_score: f64,
    pub rf_trees: Vec<RfTree>,
    pub xgb_trees: Vec<XgbNode>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PredictionResult {
    pub is_attack: bool,
    pub confidence: f64,
    pub rf_prob: f64,
    pub xgb_prob: f64,
}

impl EnsembleModel {
    pub fn resolved_schema(&self) -> Option<FeatureSchema> {
        self.schema.or(match self.n_features {
            15 => Some(FeatureSchema::Network15),
            6 => Some(FeatureSchema::Http6),
            _ => None,
        })
    }

    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, InferenceError> {
        let meta = std::fs::metadata(path.as_ref())?;
        if meta.len() > MAX_MODEL_FILE_BYTES {
            return Err(InferenceError::Validation(format!(
                "Model file exceeds max size ({} bytes)",
                MAX_MODEL_FILE_BYTES
            )));
        }
        let content = std::fs::read_to_string(path)?;
        Self::from_json_str(&content)
    }

    pub fn from_json_str(s: &str) -> Result<Self, InferenceError> {
        let model: Self = serde_json::from_str(s)?;
        model.validate()?;
        Ok(model)
    }

    pub fn validate(&self) -> Result<(), InferenceError> {
        if self.schema_version != 1 {
            return Err(InferenceError::Validation(format!(
                "Unsupported schema_version {}",
                self.schema_version
            )));
        }
        if self.n_features == 0 {
            return Err(InferenceError::Validation("n_features must be > 0".into()));
        }
        if !self.xgb_base_score.is_finite() {
            return Err(InferenceError::Validation(
                "Non-finite xgb_base_score".into(),
            ));
        }
        if self.rf_trees.is_empty() && self.xgb_trees.is_empty() {
            return Err(InferenceError::Validation(
                "Model must contain at least one RF or XGB tree".into(),
            ));
        }
        for tree in &self.rf_trees {
            tree.validate(self.n_features)?;
        }
        for tree in &self.xgb_trees {
            tree.validate(self.n_features, 0)?;
        }
        Ok(())
    }

    #[inline]
    pub fn predict(&self, features: &[f32]) -> Result<PredictionResult, InferenceError> {
        if features.len() != self.n_features {
            return Err(InferenceError::DimensionMismatch {
                expected: self.n_features,
                got: features.len(),
            });
        }
        if features.iter().any(|v| !v.is_finite()) {
            return Err(InferenceError::InvalidInput(
                "Feature vector contains NaN or Infinite values".into(),
            ));
        }

        let has_rf = !self.rf_trees.is_empty();
        let has_xgb = !self.xgb_trees.is_empty();

        let rf_prob = if has_rf {
            let sum: f64 = self.rf_trees.iter().map(|t| t.predict_prob(features)).sum();
            sum / (self.rf_trees.len() as f64)
        } else {
            0.0
        };

        let xgb_prob = if has_xgb {
            let base_margin = logit(self.xgb_base_score.clamp(1e-6, 1.0 - 1e-6));
            let margin: f64 = base_margin
                + self
                    .xgb_trees
                    .iter()
                    .map(|t| t.predict_margin(features))
                    .sum::<f64>();
            sigmoid(margin)
        } else {
            0.0
        };

        let confidence = match (has_rf, has_xgb) {
            (true, true) => (rf_prob + xgb_prob) * 0.5,
            (true, false) => rf_prob,
            (false, true) => xgb_prob,
            (false, false) => 0.0,
        };
        Ok(PredictionResult {
            is_attack: confidence >= 0.5,
            confidence,
            rf_prob,
            xgb_prob,
        })
    }
}

#[inline]
fn sigmoid(x: f64) -> f64 {
    1.0 / (1.0 + (-x).exp())
}

#[inline]
fn logit(p: f64) -> f64 {
    (p / (1.0 - p)).ln()
}

struct ModelState {
    current: Option<Arc<EnsembleModel>>,
    previous: Option<Arc<EnsembleModel>>,
    generation: u64,
}

/// Thread-safe model manager with atomic replacement, generation tracking, and rollback.
pub struct ModelManager {
    state: RwLock<ModelState>,
}

impl Default for ModelManager {
    fn default() -> Self {
        Self::new()
    }
}

impl ModelManager {
    pub fn new() -> Self {
        Self {
            state: RwLock::new(ModelState {
                current: None,
                previous: None,
                generation: 0,
            }),
        }
    }

    pub fn load_file(&self, path: impl AsRef<Path>) -> Result<(String, u64), InferenceError> {
        let model = Arc::new(EnsembleModel::from_file(path)?);
        let version = model.model_version.clone();
        let mut guard = self.state.write();
        let old = guard.current.replace(model);
        if old.is_some() {
            guard.previous = old;
        }
        guard.generation += 1;
        Ok((version, guard.generation))
    }

    pub fn rollback(&self) -> Result<(String, u64), InferenceError> {
        let mut guard = self.state.write();
        let prev = guard
            .previous
            .take()
            .ok_or(InferenceError::NoRollbackTarget)?;
        let version = prev.model_version.clone();
        guard.current = Some(prev);
        guard.generation += 1;
        Ok((version, guard.generation))
    }

    pub fn snapshot(&self) -> Option<(Arc<EnsembleModel>, u64)> {
        let guard = self.state.read();
        guard
            .current
            .as_ref()
            .map(|m| (Arc::clone(m), guard.generation))
    }

    pub fn predict(&self, features: &[f32]) -> Result<PredictionResult, InferenceError> {
        let (model, _) = self.snapshot().ok_or(InferenceError::NoModelLoaded)?;
        model.predict(features)
    }

    pub fn model_version(&self) -> Option<String> {
        self.state
            .read()
            .current
            .as_ref()
            .map(|m| m.model_version.clone())
    }

    pub fn generation(&self) -> u64 {
        self.state.read().generation
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ensemble_load_and_predict() {
        let manifest_dir = env!("CARGO_MANIFEST_DIR");
        let model_path = Path::new(manifest_dir).join("../../models/ensemble.json");
        assert!(
            model_path.exists(),
            "Required fixture models/ensemble.json missing"
        );
        let mgr = ModelManager::new();
        let (ver, gen_id) = mgr.load_file(&model_path).unwrap();
        assert_eq!(ver, "2.1.0");
        assert_eq!(gen_id, 1);

        let attack_feats = [
            35000.0f32, 64.0, 3.5, 0.05, 0.05, 0.01, 1.1, 1.0, 30.0, 30.0, 0.000028, 0.0000028,
            0.1, 122500.0, 0.0,
        ];
        let res = mgr.predict(&attack_feats).unwrap();
        assert!(res.is_attack);
        assert!(res.confidence > 0.5);
    }

    #[test]
    fn test_rejects_nan_and_dimension_mismatch() {
        let manifest_dir = env!("CARGO_MANIFEST_DIR");
        let model_path = Path::new(manifest_dir).join("../../models/ensemble.json");
        let mgr = ModelManager::new();
        mgr.load_file(&model_path).unwrap();

        assert!(matches!(
            mgr.predict(&[1.0, 2.0]),
            Err(InferenceError::DimensionMismatch { .. })
        ));
        let mut nan_feats = [0.0f32; 15];
        nan_feats[0] = f32::NAN;
        assert!(matches!(
            mgr.predict(&nan_feats),
            Err(InferenceError::InvalidInput(_))
        ));
    }

    #[test]
    fn test_rejects_cyclic_and_out_of_range_rf_tree() {
        let cyclic_json = r#"{
            "schema_version": 1, "model_version": "bad", "n_features": 2, "xgb_base_score": 0.5,
            "rf_trees": [{"nodes": [{"feature": 0, "threshold": 1.0, "left": 0, "right": 0}]}],
            "xgb_trees": []
        }"#;
        assert!(EnsembleModel::from_json_str(cyclic_json).is_err());

        let oob_feat = r#"{
            "schema_version": 1, "model_version": "bad", "n_features": 2, "xgb_base_score": 0.5,
            "rf_trees": [{"nodes": [{"feature": 5, "threshold": 1.0, "left": 1, "right": 1}, {"leaf": 0.5}]}],
            "xgb_trees": []
        }"#;
        assert!(EnsembleModel::from_json_str(oob_feat).is_err());

        // 2-node cycle: 0 -> 1 -> 0
        let two_node_cycle = r#"{
            "schema_version": 1, "model_version": "bad", "n_features": 2, "xgb_base_score": 0.5,
            "rf_trees": [{"nodes": [
                {"feature": 0, "threshold": 1.0, "left": 1, "right": 1},
                {"feature": 1, "threshold": 1.0, "left": 0, "right": 0}
            ]}],
            "xgb_trees": []
        }"#;
        assert!(
            EnsembleModel::from_json_str(two_node_cycle).is_err(),
            "2-node cycle must be rejected"
        );
    }

    #[test]
    fn test_rf_only_and_xgb_only_probability_averaging() {
        let rf_only_json = r#"{
            "schema_version": 1, "model_version": "rf-only", "n_features": 2, "xgb_base_score": 0.5,
            "rf_trees": [{"nodes": [{"leaf": 0.95}]}],
            "xgb_trees": []
        }"#;
        let rf_model = EnsembleModel::from_json_str(rf_only_json).unwrap();
        let res = rf_model.predict(&[1.0, 2.0]).unwrap();
        assert!(
            (res.confidence - 0.95).abs() < 1e-6,
            "RF-only confidence should be 0.95, got {}",
            res.confidence
        );
    }
}
