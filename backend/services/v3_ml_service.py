
from pathlib import Path
from functools import lru_cache
from threading import Lock
import hashlib
import time

import joblib
import numpy as np
import pandas as pd

from backend.services.v3_feature_service import (
    prepare_v3_live_features,
    load_v3_metadata,
)


BASE = Path(__file__).resolve().parents[2]

MODEL_PATH = (
    BASE
    / "models"
    / "experimental"
    / "v3"
    / "typosquatshield_v3.joblib"
)

_model_lock = Lock()


def calculate_sha256(path):
    digest = hashlib.sha256()

    with path.open("rb") as file:
        for chunk in iter(
            lambda: file.read(1024 * 1024),
            b"",
        ):
            digest.update(chunk)

    return digest.hexdigest()


@lru_cache(maxsize=1)
def _load_v3_model():
    schema = load_v3_metadata()

    if not MODEL_PATH.exists():
        raise FileNotFoundError(
            f"V3 model not found: {MODEL_PATH}"
        )

    expected_hash = schema["model_sha256"]
    actual_hash = calculate_sha256(MODEL_PATH)

    if actual_hash != expected_hash:
        raise RuntimeError(
            "V3 model integrity verification failed."
        )

    model = joblib.load(MODEL_PATH)

    if not np.array_equal(
        model.classes_,
        np.array([0, 1]),
    ):
        raise ValueError(
            "Unexpected V3 classifier classes."
        )

    if model.n_features_in_ != 461:
        raise ValueError(
            "Unexpected V3 model feature count."
        )

    if hasattr(model, "feature_names_in_"):
        if list(model.feature_names_in_) != (
            schema["input_columns"]
        ):
            raise ValueError(
                "Model feature ordering mismatch."
            )

    if schema["label_mapping"] != {
        "presumed_legitimate": 0,
        "openssf_exact_version_candidate": 1,
    }:
        raise ValueError(
            "Unexpected model label mapping."
        )

    threshold = float(schema["threshold"])

    if not np.isclose(
        threshold,
        0.475,
        rtol=0,
        atol=1e-12,
    ):
        raise ValueError(
            "Unexpected V3 classification threshold."
        )

    return model


def load_v3_model():
    with _model_lock:
        return _load_v3_model()


def validate_model_input(X):
    schema = load_v3_metadata()

    if not isinstance(X, pd.DataFrame):
        raise TypeError(
            "Model input must be a pandas DataFrame."
        )

    if X.shape != (1, 461):
        raise ValueError(
            f"Invalid model input shape: {X.shape}"
        )

    if list(X.columns) != schema["input_columns"]:
        raise ValueError(
            "Model input columns are not aligned."
        )

    numeric_columns = [
        *schema["numerical_features"],
        schema["semantic_similarity_feature"],
        *schema["semantic_columns"],
    ]

    numeric = X[numeric_columns].to_numpy(
        dtype=float
    )

    if np.isinf(numeric).any():
        raise ValueError(
            "Infinite model input values detected."
        )

    embedding = X[
        schema["semantic_columns"]
    ].to_numpy(dtype=float)

    if not np.isfinite(embedding).all():
        raise ValueError(
            "Invalid semantic embedding."
        )

    np.testing.assert_allclose(
        np.linalg.norm(embedding, axis=1),
        1.0,
        atol=1e-4,
    )

    for column in ["text_name", "text_summary"]:
        if not isinstance(X.iloc[0][column], str):
            raise TypeError(
                f"Invalid text input: {column}"
            )

    if not X.iloc[0]["text_name"].strip():
        raise ValueError(
            "Package name cannot be empty."
        )


def predict_v3_features(X):
    """
    Execute the frozen V3 classifier using
    already prepared model input features.
    """

    schema = load_v3_metadata()

    validate_model_input(X)

    load_start = time.perf_counter()

    model = load_v3_model()

    model_access_seconds = (
        time.perf_counter() - load_start
    )

    threshold = float(schema["threshold"])

    start = time.perf_counter()

    probabilities = model.predict_proba(X)

    inference_seconds = (
        time.perf_counter() - start
    )

    if probabilities.shape != (1, 2):
        raise ValueError(
            "Unexpected prediction output shape."
        )

    if not np.isfinite(probabilities).all():
        raise ValueError(
            "Non-finite prediction scores."
        )

    if (
        (probabilities < 0).any()
        or (probabilities > 1).any()
    ):
        raise ValueError(
            "Prediction scores outside valid range."
        )

    np.testing.assert_allclose(
        probabilities.sum(axis=1),
        1.0,
        atol=1e-8,
    )

    positive_index = int(
        np.flatnonzero(
            model.classes_ == 1
        )[0]
    )

    score = float(
        probabilities[0, positive_index]
    )

    predicted_code = int(
        score >= threshold
    )

    label_mapping = {
        int(code): label
        for label, code in
        schema["label_mapping"].items()
    }

    return {
        "model_version": "V3",

        "model_experiment": schema["model"],

        "predicted_candidate_group":
            label_mapping[predicted_code],

        "predicted_group_code":
            predicted_code,

        "provisional_group_score":
            score,

        "openssf_association_score":
            score,

        "decision_threshold":
            threshold,

        "model_access_seconds":
            model_access_seconds,

        "inference_seconds":
            inference_seconds,

        "inference_ms":
            inference_seconds * 1000,

        "input_feature_count":
            X.shape[1],

        "model_status":
            "experimental",

        "interpretation": (
            "Experimental candidate-group "
            "classification. Not a verified "
            "probability of malware or final "
            "installation-risk advisory."
        ),
    }


def assess_v3_metadata(
    metadata,
    references=None,
):
    """
    Generate runtime features and execute
    the frozen V3 classifier.

    Does not generate a final risk advisory.
    """

    total_start = time.perf_counter()

    feature_start = time.perf_counter()

    prepared = prepare_v3_live_features(
        metadata,
        references=references,
    )

    feature_seconds = (
        time.perf_counter() - feature_start
    )

    prediction = predict_v3_features(
        prepared["model_input"]
    )

    total_seconds = (
        time.perf_counter() - total_start
    )

    return {
        **prediction,

        "package_name":
            metadata.get("package_name"),

        "assessment_version":
            prepared["assessment_version"],

        "assessment_cutoff":
            prepared["assessment_cutoff"],

        "feature_status":
            prepared["feature_status"],

        "available_numerical_features":
            len(prepared["available_features"]),

        "missing_numerical_features":
            prepared["missing_features"],

        "feature_extraction_seconds":
            feature_seconds,

        "feature_extraction_ms":
            feature_seconds * 1000,

        "total_processing_seconds":
            total_seconds,

        "total_processing_ms":
            total_seconds * 1000,

        "limitations":
            prepared["limitations"],
    }


if __name__ == "__main__":
    start = time.perf_counter()

    model = load_v3_model()
    schema = load_v3_metadata()

    elapsed = time.perf_counter() - start

    print("=" * 65)
    print("TYPOSQUATSHIELD V3 - INFERENCE SERVICE")
    print("=" * 65)

    print("Model:", schema["model"])
    print("Classes:", model.classes_)
    print("Input features:", model.n_features_in_)
    print("Threshold:", schema["threshold"])
    print("Model load seconds:", round(elapsed, 4))

    print("[PASS] Model integrity verified")
    print("[PASS] Class mapping verified")
    print("[PASS] Input schema verified")
    print("[SUCCESS] V3 model loaded.")
