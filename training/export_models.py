"""Export trained scikit-learn RandomForest and XGBoost models to portable JSON for Rust inference."""

import json
import os
import joblib


def export_rf_tree(tree) -> dict:
    t = tree.tree_
    nodes = []
    for i in range(t.node_count):
        left = int(t.children_left[i])
        right = int(t.children_right[i])
        if left == -1 and right == -1:
            # Leaf: probability of class 1
            val = t.value[i][0]
            total = float(val.sum())
            prob1 = float(val[1] / total) if total > 0 else 0.5
            nodes.append({"leaf": prob1})
        else:
            nodes.append({
                "feature": int(t.feature[i]),
                "threshold": float(t.threshold[i]),
                "left": left,
                "right": right,
            })
    return {"nodes": nodes}


def convert_xgb_node(node: dict) -> dict:
    if "leaf" in node:
        return {"leaf": float(node["leaf"])}
    feat_str = node["split"]
    feat_idx = int(feat_str[1:]) if feat_str.startswith("f") else int(feat_str)
    children = {c["nodeid"]: c for c in node["children"]}
    yes_id = node["yes"]
    no_id = node["no"]
    return {
        "feature": feat_idx,
        "threshold": float(node["split_condition"]),
        "left": convert_xgb_node(children[yes_id]),
        "right": convert_xgb_node(children[no_id]),
    }


def main():
    os.makedirs("models", exist_ok=True)
    rf = joblib.load("ml/models/random_forest.joblib")
    xgb = joblib.load("ml/models/xgboost.joblib")

    rf_trees = [export_rf_tree(est) for est in rf.estimators_]

    booster = xgb.get_booster()
    xgb_dumps = booster.get_dump(dump_format="json")
    xgb_trees = [convert_xgb_node(json.loads(d)) for d in xgb_dumps]

    # Default XGBoost binary:logistic base_score is 0.5 (logit 0.0) if None
    base_score = 0.5 if xgb.base_score is None else float(xgb.base_score)

    payload = {
        "schema_version": 1,
        "model_version": "2.1.0",
        "n_features": int(rf.n_features_in_),
        "xgb_base_score": base_score,
        "rf_trees": rf_trees,
        "xgb_trees": xgb_trees,
    }

    out_path = os.path.join("models", "ensemble.json")
    with open(out_path, "w") as f:
        json.dump(payload, f)
    print(f"Exported {len(rf_trees)} RF trees and {len(xgb_trees)} XGB trees to {out_path}")


if __name__ == "__main__":
    main()
