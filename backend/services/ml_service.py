
"""
TyposquatShield - Backend ML Integration Service

Connects the verified V4 stacking ensemble to the
existing package assessment API.

The ML prediction represents provisional candidate-group
association, not a verified malware probability.
"""

import math
import time
from datetime import date, datetime

import numpy as np

from backend.services.v4_ml_service import (
    load_v4_metadata,
    load_v4_models,
    predict_v4_features,
)

from backend.services.v3_feature_service import (
    prepare_v3_live_features,
)

from backend.services.reputation_service import (
    calculate_live_reputation,
)


def json_safe(value):
    """Convert runtime values into JSON-compatible values."""

    if isinstance(value, np.generic):
        return json_safe(value.item())

    if isinstance(value, float):
        return value if math.isfinite(value) else None

    if isinstance(value, (datetime, date)):
        return value.isoformat()

    if isinstance(value, dict):
        return {
            str(key): json_safe(item)
            for key, item in value.items()
        }

    if isinstance(value, (list, tuple, np.ndarray)):
        return [json_safe(item) for item in value]

    return value


def load_model():
    """Load the verified V4 ensemble."""

    return load_v4_models()


def assess_with_ml(
    metadata,
    typo_result=None,
    references=None,
):
    """
    Perform V4 candidate-group inference while preserving
    the existing backend response contract.
    """

    if typo_result is None:
        typo_result = {}

    # -------------------------------------------------
    # 1. Preserve exact-reference exclusion
    # -------------------------------------------------

    if typo_result.get("exact_reference_match") is True:

        reputation = calculate_live_reputation(metadata)

        return json_safe({
            "assessment_status": (
                "exact_reference_match_ml_not_applicable"
            ),
            "risk_level": None,
            "ml_prediction": None,
            "feature_status": "not_applicable",
            "missing_features": [],
            "reputation": reputation,
            "limitations": [
                "Package exactly matches the curated reference list.",
                "Exact reference matches were excluded from ML training.",
                "The experimental model was not applied.",
                "Reference-list membership does not guarantee safety.",
                "The final advisory is generated separately.",
            ],
        })

    # -------------------------------------------------
    # 2. Prepare verified runtime features
    # -------------------------------------------------

    start = time.perf_counter()

    prepared = prepare_v3_live_features(
        metadata,
        references=references,
    )

    feature_seconds = time.perf_counter() - start

    X = prepared["model_input"]

    if X.shape != (1, 461):
        raise ValueError(
            f"Unexpected V4 runtime input shape: {X.shape}"
        )

    # -------------------------------------------------
    # 3. Execute V4 ensemble inference
    # -------------------------------------------------

    prediction = predict_v4_features(X)

    prediction["feature_extraction_seconds"] = (
        feature_seconds
    )

    prediction["total_ml_seconds"] = (
        time.perf_counter() - start
    )

    prediction["assessment_version"] = prepared.get(
        "assessment_version"
    )

    prediction["assessment_cutoff"] = prepared.get(
        "assessment_cutoff"
    )

    # -------------------------------------------------
    # 4. Preserve existing API response structure
    # -------------------------------------------------

    limitations = list(
        prepared.get("limitations", [])
    )

    limitations.extend([
        "Model labels represent provisional candidate groups.",
        "The ensemble score is not a verified malware probability.",
        "Live metadata may differ from historical training data.",
        "The ML prediction is supplementary to the final advisory.",
    ])

    result = {
        "assessment_status": "experimental_ml_completed",
        "risk_level": None,
        "ml_prediction": prediction,
        "feature_status": prepared["feature_status"],
        "missing_features": prepared["missing_features"],
        "reputation": prepared["reputation_features"],
        "limitations": list(dict.fromkeys(limitations)),
    }

    return json_safe(result)


if __name__ == "__main__":

    print("=" * 70)
    print("TYPOSQUATSHIELD - BACKEND ML SERVICE")
    print("=" * 70)

    start = time.perf_counter()

    metadata = load_v4_metadata()
    models = load_model()

    print("[PASS] V4 metadata loaded")
    print("Model version:", metadata["model_version"])
    print("Experiment:", metadata["experiment"])

    print(
        "Classification threshold:",
        metadata["classification_threshold"],
    )

    print(
        "Runtime input columns:",
        len(metadata["v3_runtime_input_columns"]),
    )

    for name in models:
        print(f"[PASS] {name} loaded")

    print(
        "Initialization seconds:",
        round(time.perf_counter() - start, 4),
    )

    print("[SUCCESS] Backend V4 ML integration service ready.")
