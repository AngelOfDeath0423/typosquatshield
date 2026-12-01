
import json
from pathlib import Path
from functools import lru_cache

import numpy as np
import pandas as pd

from backend.services.feature_service import (
    normalize_name,
    version_prerelease_flag,
    calculate_similarity_features,
)

from backend.services.v3_feature_functions import (
    clean_text,
    name_features,
    summary_features,
    version_features,
    text_features,
    prepare_numeric,
)

from backend.services.v3_reputation_service import (
    calculate_v3_reputation,
)

from backend.services.semantic_service import (
    extract_semantic_features,
)


BASE = Path(__file__).resolve().parents[2]

METADATA_PATH = (
    BASE
    / "models"
    / "experimental"
    / "v3"
    / "typosquatshield_v3_metadata.json"
)


@lru_cache(maxsize=1)
def load_v3_metadata():
    if not METADATA_PATH.exists():
        raise FileNotFoundError(
            f"V3 metadata not found: {METADATA_PATH}"
        )

    metadata = json.loads(
        METADATA_PATH.read_text(encoding="utf-8")
    )

    if len(metadata["numerical_features"]) != 74:
        raise ValueError(
            "Unexpected numerical feature schema."
        )

    if len(metadata["semantic_columns"]) != 384:
        raise ValueError(
            "Unexpected semantic feature schema."
        )

    if len(metadata["input_columns"]) != 461:
        raise ValueError(
            "Unexpected total input column count."
        )

    if len(set(metadata["input_columns"])) != 461:
        raise ValueError("Duplicate input columns.")

    return metadata


def prepare_v3_live_features(
    metadata,
    references=None,
):
    """
    Assemble the complete V3 classifier input.

    Reuse validated feature extraction functions
    and reproduce numerical preprocessing.

    This function does not train or execute
    the classifier.
    """

    schema = load_v3_metadata()

    if references is None:
        from scripts.typosquatting_similarity import (
            load_reference_names,
        )

        references = load_reference_names()

    raw_name = clean_text(
        metadata.get("package_name")
    )

    normalized_name = normalize_name(raw_name)

    version = clean_text(
        metadata.get("version")
    )

    raw_summary = metadata.get("summary")

    if raw_summary is None or pd.isna(raw_summary):
        raw_summary = ""
    else:
        raw_summary = str(raw_summary)

    summary = clean_text(raw_summary)

    requires_python = clean_text(
        metadata.get("requires_python")
    )

    if not normalized_name:
        raise ValueError(
            "Package name cannot be empty."
        )

    if not version:
        raise ValueError(
            "Package version cannot be empty."
        )

    # -------------------------------------------------
    # 1. Baseline metadata features
    # -------------------------------------------------

    baseline = {
        "name_length": len(normalized_name),

        "name_separator_count":
            normalized_name.count("-"),

        "name_digit_count": sum(
            c.isdigit()
            for c in normalized_name
        ),

        "version_is_prerelease":
            version_prerelease_flag(version),

        "summary_length": len(summary),

        "summary_word_count":
            len(raw_summary.split()),

        "summary_missing":
            int(not summary),

        "requires_python_missing":
            int(not requires_python),
    }

    # -------------------------------------------------
    # 2. Typosquatting similarity features
    # -------------------------------------------------

    similarity = calculate_similarity_features(
        normalized_name,
        references,
    )

    # -------------------------------------------------
    # 3. Enhanced numerical features
    # -------------------------------------------------

    enhanced = {
    **name_features(raw_name),
    **summary_features(
        summary,
        raw_name,
    ),
    **version_features(version),
}

    # The validity flag was excluded during training.
    enhanced.pop("v2_version_valid", None)

    if len(enhanced) != 24:
        raise ValueError(
            "Unexpected enhanced feature count."
        )

    # -------------------------------------------------
    # 4. Advanced text features
    # -------------------------------------------------

    advanced_text = text_features(
        normalized_name,
        summary,
    )

    if len(advanced_text) != 13:
        raise ValueError(
            "Unexpected advanced text feature count."
        )

    # -------------------------------------------------
    # 5. Version-specific reputation features
    # -------------------------------------------------

    reputation = calculate_v3_reputation(
        metadata
    )

    reputation_features = reputation["features"]

    if len(reputation_features) != 24:
        raise ValueError(
            "Unexpected reputation feature count."
        )

    # -------------------------------------------------
    # 6. Combine the 74 numerical features
    # -------------------------------------------------

    numerical = {
        **baseline,
        **similarity,
        **enhanced,
        **advanced_text,
        **reputation_features,
    }

    expected_numerical = schema[
        "numerical_features"
    ]

    missing = sorted(
        set(expected_numerical) - set(numerical)
    )

    unexpected = sorted(
        set(numerical) - set(expected_numerical)
    )

    if missing or unexpected:
        raise ValueError(
            "Numerical schema mismatch. "
            f"Missing: {missing}; "
            f"Unexpected: {unexpected}"
        )

    if len(numerical) != 74:
        raise ValueError(
            "Expected exactly 74 numerical features."
        )

    # -------------------------------------------------
    # 7. Reproduce numerical preprocessing
    # -------------------------------------------------

    numerical_df = pd.DataFrame(
        [numerical],
        columns=expected_numerical,
    )

    numerical_df = prepare_numeric(
        numerical_df,
        expected_numerical,
    )

    # -------------------------------------------------
    # 8. Semantic features
    # -------------------------------------------------

    semantic = extract_semantic_features(
        normalized_name,
        summary,
    )

    similarity_column = schema[
        "semantic_similarity_feature"
    ]

    semantic_columns = schema[
        "semantic_columns"
    ]

    expected_semantic = {
        similarity_column,
        *semantic_columns,
    }

    if set(semantic) != expected_semantic:
        raise ValueError(
            "Semantic feature schema mismatch."
        )

    semantic_df = pd.DataFrame(
        [semantic]
    )

    semantic_df[semantic_columns] = (
        semantic_df[semantic_columns]
        .astype(np.float32)
    )

    # -------------------------------------------------
    # 9. Raw text for fitted TF-IDF transformers
    # -------------------------------------------------

    text_df = pd.DataFrame([{
        "text_name": normalized_name,
        "text_summary": summary,
    }])

    # -------------------------------------------------
    # 10. Assemble complete classifier input
    # -------------------------------------------------

    X = pd.concat(
        [
            numerical_df,
            semantic_df,
            text_df,
        ],
        axis=1,
    )

    expected_columns = schema["input_columns"]

    if set(X.columns) != set(expected_columns):
        raise ValueError(
            "Final input schema mismatch."
        )

    X = X[expected_columns].copy()

    if X.shape != (1, 461):
        raise ValueError(
            f"Unexpected input shape: {X.shape}"
        )

    numeric_columns = [
        *expected_numerical,
        similarity_column,
        *semantic_columns,
    ]

    values = X[numeric_columns].to_numpy(
        dtype=float
    )

    if np.isinf(values).any():
        raise ValueError(
            "Infinite feature values detected."
        )

    embedding = X[
        semantic_columns
    ].to_numpy(dtype=np.float32)

    if not np.isfinite(embedding).all():
        raise ValueError(
            "Invalid semantic embedding."
        )

    # -------------------------------------------------
    # 11. Feature availability information
    # -------------------------------------------------

    available = [
        feature
        for feature in expected_numerical
        if pd.notna(X.iloc[0][feature])
    ]

    missing_features = [
        feature
        for feature in expected_numerical
        if pd.isna(X.iloc[0][feature])
    ]

    return {
        "model_input": X,

        "raw_numerical_features": numerical,

        "similarity_features": similarity,

        "reputation_features": reputation_features,

        "assessment_version":
            reputation["assessment_version"],

        "assessment_cutoff":
            reputation["assessment_cutoff"],

        "available_features": available,

        "missing_features": missing_features,

        "numerical_feature_count": 74,

        "semantic_feature_count": 385,

        "text_column_count": 2,

        "input_column_count": 461,

        "feature_status": (
            "complete"
            if not missing_features
            else "partial"
        ),

        "limitations": [
            *reputation["limitations"],
            "Candidate-group labels remain provisional.",
            "Semantic similarity does not establish safety.",
            "Feature extraction does not verify malware.",
        ],
    }


if __name__ == "__main__":
    schema = load_v3_metadata()

    print(
        "TYPOSQUATSHIELD V3 - FEATURE SERVICE"
    )

    print(
        "Numerical features:",
        len(schema["numerical_features"]),
    )

    print(
        "Semantic dimensions:",
        len(schema["semantic_columns"]),
    )

    print(
        "Total input columns:",
        len(schema["input_columns"]),
    )

    print("[SUCCESS] V3 feature schema loaded.")
