
from pathlib import Path
from functools import lru_cache
from threading import RLock
import hashlib
import json
import time

import joblib
import numpy as np
import pandas as pd


# =========================================================
# 1. CONFIGURATION
# =========================================================

BASE = Path(__file__).resolve().parents[2]

MODEL_DIR = BASE / "models/experimental/v4"

METADATA_PATH = (
    MODEL_DIR / "typosquatshield_v4_metadata.json"
)

BASE_MODELS = (
    "lr_original",
    "xgb_advanced",
    "v3_optimised",
)

THRESHOLD = 0.5

MODEL_LOCK = RLock()


# =========================================================
# 2. ARTIFACT INTEGRITY
# =========================================================

def sha256(path):

    digest = hashlib.sha256()

    with open(path, "rb") as file:

        for block in iter(
            lambda: file.read(1024 * 1024),
            b"",
        ):
            digest.update(block)

    return digest.hexdigest()


# =========================================================
# 3. LOAD MODEL METADATA
# =========================================================

@lru_cache(maxsize=1)
def load_v4_metadata():

    if not METADATA_PATH.is_file():
        raise FileNotFoundError(
            f"V4 metadata not found: {METADATA_PATH}"
        )

    with open(
        METADATA_PATH,
        "r",
        encoding="utf-8-sig",
    ) as file:

        metadata = json.load(file)

    if metadata["model_version"] != "V4":
        raise ValueError("Incorrect model version.")

    if metadata["experiment"] != "B06_subset_lr":
        raise ValueError("Unexpected V4 experiment.")

    if tuple(metadata["base_models"]) != BASE_MODELS:
        raise ValueError("Base-model ordering mismatch.")

    if tuple(
        metadata["meta_classifier"]["input_order"]
    ) != BASE_MODELS:
        raise ValueError("Meta-classifier ordering mismatch.")

    if float(
        metadata["classification_threshold"]
    ) != THRESHOLD:
        raise ValueError("Unexpected V4 threshold.")

    required = metadata["v3_runtime_input_columns"]

    if len(required) != 461:
        raise ValueError("Expected 461 runtime columns.")

    if len(set(required)) != len(required):
        raise ValueError("Duplicate runtime columns.")

    schemas = metadata["selected_feature_schemas"]

    expected_counts = {
        "lr_original": 42,
        "xgb_advanced": 74,
        "v3_optimised": 461,
    }

    for name, count in expected_counts.items():

        columns = schemas[name]

        if len(columns) != count:
            raise ValueError(
                f"Incorrect feature count for {name}."
            )

        if len(set(columns)) != count:
            raise ValueError(
                f"Duplicate features for {name}."
            )

        if not set(columns).issubset(required):
            raise ValueError(
                f"Invalid feature schema for {name}."
            )

    if list(schemas["meta_classifier"]) != list(BASE_MODELS):
        raise ValueError("Incorrect meta-classifier schema.")

    if metadata["label_mapping"] != {
        "0": "presumed_legitimate",
        "1": "openssf_exact_version_candidate",
    }:
        raise ValueError("Unexpected label mapping.")

    return metadata


# =========================================================
# 4. LOAD EXPORTED MODELS
# =========================================================

@lru_cache(maxsize=1)
def load_v4_models():

    metadata = load_v4_metadata()

    models = {}

    for name in BASE_MODELS + ("meta_classifier",):

        artifact = metadata["artifacts"][name]

        path = MODEL_DIR / artifact["filename"]

        if not path.is_file():
            raise FileNotFoundError(
                f"Model artifact not found: {path}"
            )

        if sha256(path) != artifact["sha256"]:
            raise ValueError(
                f"Artifact integrity check failed: {name}"
            )

        model = joblib.load(path)

        if not np.array_equal(
            model.classes_,
            [0, 1],
        ):
            raise ValueError(
                f"Invalid class ordering: {name}"
            )

        if not hasattr(model, "predict_proba"):
            raise TypeError(
                f"Model cannot generate scores: {name}"
            )

        expected_columns = metadata[
            "selected_feature_schemas"
        ][name]

        # Validate the frozen input schema rather than
        # relying on pipeline-level feature counts.

        expected_counts = {
            "lr_original": 42,
            "xgb_advanced": 74,
            "v3_optimised": 461,
            "meta_classifier": 3,
        }

        if len(expected_columns) != expected_counts[name]:
            raise ValueError(
                f"Metadata feature count mismatch: {name}"
            )

        if name == "meta_classifier":

            if model.n_features_in_ != 3:
                raise ValueError(
                    "Invalid meta-classifier input dimensions."
                )

        models[name] = model

    return models


# =========================================================
# 5. VALIDATE RUNTIME FEATURES
# =========================================================

def validate_v4_features(X):

    metadata = load_v4_metadata()

    if not isinstance(X, pd.DataFrame):
        raise TypeError(
            "V4 model input must be a pandas DataFrame."
        )

    if X.empty:
        raise ValueError("Model input is empty.")

    if not X.columns.is_unique:
        raise ValueError("Duplicate input columns.")

    required = metadata["v3_runtime_input_columns"]

    missing = [
        column
        for column in required
        if column not in X.columns
    ]

    if missing:
        raise ValueError(
            f"Missing V4 input columns: {missing}"
        )

    # Select the frozen runtime schema.
    # Additional offline embedding columns are ignored.
    # Existing numerical transformations are preserved.

    X = X.loc[:, required].copy()

    text_columns = [
        "text_name",
        "text_summary",
    ]

    numeric_columns = [
        column
        for column in required
        if column not in text_columns
    ]

    for column in text_columns:

        if not X[column].map(
            lambda value: isinstance(value, str)
        ).all():

            raise ValueError(
                f"Invalid text values: {column}"
            )

    numeric_values = X[
        numeric_columns
    ].to_numpy(dtype=float)

    if np.isinf(numeric_values).any():
        raise ValueError(
            "Infinite numerical feature values."
        )

    # Missing numerical values are allowed because
    # the fitted pipelines contain preprocessing.

    semantic_columns = metadata["semantic_columns"]

    embeddings = X[
        semantic_columns
    ].to_numpy(dtype=float)

    if embeddings.shape[1] != 384:
        raise ValueError(
            "Incorrect semantic embedding dimensions."
        )

    if not np.isfinite(embeddings).all():
        raise ValueError(
            "Invalid semantic embedding values."
        )

    norms = np.linalg.norm(
        embeddings,
        axis=1,
    )

    if not np.allclose(
        norms,
        1.0,
        atol=1e-4,
        rtol=1e-4,
    ):
        raise ValueError(
            "Semantic embeddings are not normalized."
        )

    return X


# =========================================================
# 6. VALIDATE CLASSIFICATION SCORES
# =========================================================

def validate_scores(scores, expected_records, name):

    scores = np.asarray(
        scores,
        dtype=float,
    )

    if scores.shape != (expected_records,):
        raise ValueError(
            f"Invalid score shape: {name}"
        )

    if not np.isfinite(scores).all():
        raise ValueError(
            f"Non-finite classification scores: {name}"
        )

    if not (
        (scores >= 0.0)
        & (scores <= 1.0)
    ).all():
        raise ValueError(
            f"Scores outside valid range: {name}"
        )

    return scores


# =========================================================
# 7. BATCH ENSEMBLE INFERENCE
# =========================================================

def predict_v4_batch(X):

    start = time.perf_counter()

    metadata = load_v4_metadata()

    X = validate_v4_features(X)

    base_scores = {}
    base_timings = {}

    with MODEL_LOCK:

        models = load_v4_models()

        for name in BASE_MODELS:

            columns = metadata[
                "selected_feature_schemas"
            ][name]

            model_start = time.perf_counter()

            scores = models[name].predict_proba(
                X[columns]
            )[:, 1]

            base_scores[name] = validate_scores(
                scores,
                len(X),
                name,
            )

            base_timings[name] = (
                time.perf_counter() - model_start
            )

        # The order must match the original
        # out-of-fold meta-training matrix.

        Z = np.column_stack([
            base_scores[name]
            for name in BASE_MODELS
        ])

        if Z.shape != (len(X), 3):
            raise ValueError(
                "Incorrect meta-classifier input shape."
            )

        meta_start = time.perf_counter()

        final_scores = models[
            "meta_classifier"
        ].predict_proba(Z)[:, 1]

        final_scores = validate_scores(
            final_scores,
            len(X),
            "v4_ensemble",
        )

        meta_seconds = (
            time.perf_counter() - meta_start
        )

    predicted_labels = (
        final_scores >= THRESHOLD
    ).astype(int)

    return {

        "model_version": "V4",

        "model_experiment": metadata["experiment"],

        "base_scores": base_scores,

        "final_scores": final_scores,

        "predicted_labels": predicted_labels,

        "threshold": THRESHOLD,

        "records": len(X),

        "base_model_seconds": base_timings,

        "meta_classifier_seconds": meta_seconds,

        "inference_seconds": (
            time.perf_counter() - start
        ),
    }


# =========================================================
# 8. SINGLE-PACKAGE INFERENCE
# =========================================================

def predict_v4_features(X):

    if not isinstance(X, pd.DataFrame):
        raise TypeError(
            "Expected a pandas DataFrame."
        )

    if len(X) != 1:
        raise ValueError(
            "Single-package inference requires one row."
        )

    metadata = load_v4_metadata()

    batch = predict_v4_batch(X)

    score = float(
        batch["final_scores"][0]
    )

    predicted_code = int(
        batch["predicted_labels"][0]
    )

    predicted_group = metadata[
        "label_mapping"
    ][str(predicted_code)]

    base_model_scores = {

        name: float(
            batch["base_scores"][name][0]
        )

        for name in BASE_MODELS
    }

    return {

        "model_version": "V4",

        "model": metadata["model"],

        "model_experiment": metadata["experiment"],

        "model_status": "experimental",

        "predicted_candidate_group": predicted_group,

        "predicted_group_code": predicted_code,

        "provisional_group_score": score,

        "openssf_association_score": score,

        "decision_threshold": THRESHOLD,

        "base_model_scores": base_model_scores,

        "base_model_count": len(BASE_MODELS),

        "input_feature_count": 461,

        "base_model_seconds": batch[
            "base_model_seconds"
        ],

        "meta_classifier_seconds": batch[
            "meta_classifier_seconds"
        ],

        "inference_seconds": batch[
            "inference_seconds"
        ],

        "interpretation": (
            "The ensemble score represents association "
            "with the provisional OpenSSF candidate group. "
            "It is not a verified probability of malware "
            "or a final installation-risk advisory."
        ),
    }


# =========================================================
# 9. LIVE METADATA INFERENCE
# =========================================================

def assess_v4_metadata(metadata, references=None):

    from backend.services.v3_feature_service import (
        prepare_v3_live_features,
    )

    start = time.perf_counter()

    prepared = prepare_v3_live_features(
        metadata,
        references=references,
    )

    feature_seconds = (
        time.perf_counter() - start
    )

    prediction = predict_v4_features(
        prepared["model_input"]
    )

    return {

        **prediction,

        "package_name": metadata.get("package_name"),

        "assessment_version": prepared.get(
            "assessment_version"
        ),

        "assessment_cutoff": prepared.get(
            "assessment_cutoff"
        ),

        "feature_status": prepared.get(
            "feature_status"
        ),

        "available_features": prepared.get(
            "available_features",
            [],
        ),

        "missing_features": prepared.get(
            "missing_features",
            [],
        ),

        "feature_extraction_seconds": feature_seconds,

        "total_ml_seconds": (
            time.perf_counter() - start
        ),

        "limitations": list(
            prepared.get("limitations", [])
        ) + [

            "Candidate-group labels remain provisional.",

            "The ensemble score is not a verified "
            "malware probability.",

            "Final installation advice must be generated "
            "by the advisory engine separately.",
        ],
    }


# =========================================================
# 10. SERVICE SELF-CHECK
# =========================================================

if __name__ == "__main__":

    print("=" * 75)
    print("TYPOSQUATSHIELD V4")
    print("RUNTIME INFERENCE SERVICE")
    print("=" * 75)

    start = time.perf_counter()

    metadata = load_v4_metadata()

    print("[PASS] V4 metadata loaded")
    print("Experiment:", metadata["experiment"])
    print("Threshold:", THRESHOLD)
    print("Runtime columns:", len(
        metadata["v3_runtime_input_columns"]
    ))

    models = load_v4_models()

    for name in BASE_MODELS + ("meta_classifier",):

        print(
            f"[PASS] {name}: "
            f"artifact integrity and model schema verified"
        )

    print(
        "Loading seconds:",
        round(time.perf_counter() - start, 4),
    )

    print("[SUCCESS] V4 inference service initialized.")
