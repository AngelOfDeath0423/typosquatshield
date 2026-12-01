
import pandas as pd

from backend.services.v3_feature_functions import (
    history_features,
    version_history_features,
)


DAY_SECONDS = 86400


class ReleaseHistoryUnavailable(ValueError):
    """Required version-specific history is unavailable."""


def reconstruct_release_history(metadata):
    version = str(metadata.get("version") or "").strip()

    if not version:
        raise ReleaseHistoryUnavailable(
            "Assessed package version is missing."
        )

    records = metadata.get("release_history") or []

    if not records:
        raise ReleaseHistoryUnavailable(
            "No retained release history is available."
        )

    history = pd.DataFrame(records)

    required = {"version", "first_upload_time"}

    if not required.issubset(history.columns):
        raise ReleaseHistoryUnavailable(
            "Release history has missing columns."
        )

    history = history[
        ["version", "first_upload_time"]
    ].copy()

    history["version"] = (
        history["version"].astype(str).str.strip()
    )

    history["first_upload_time"] = pd.to_datetime(
        history["first_upload_time"],
        utc=True,
        errors="coerce",
        format="mixed",
    )

    history = history.dropna(
        subset=["first_upload_time"]
    )

    history = history[
        history["version"].ne("")
    ]

    # Keep the earliest retained upload per version.
    history = (
        history.sort_values(
            ["first_upload_time", "version"]
        )
        .drop_duplicates(
            subset=["version"],
            keep="first",
        )
        .reset_index(drop=True)
    )

    current = history[
        history["version"].eq(version)
    ]

    if current.empty:
        raise ReleaseHistoryUnavailable(
            f"No first upload timestamp for version {version}."
        )

    cutoff = current.iloc[0]["first_upload_time"]

    # Strictly exclude the assessed release and all
    # releases at or after its first upload timestamp.
    prior = history[
        history["first_upload_time"] < cutoff
    ].copy().reset_index(drop=True)

    if prior["version"].eq(version).any():
        raise ValueError(
            "Assessed version found in prior history."
        )

    if not (
        prior["first_upload_time"] < cutoff
    ).all():
        raise ValueError(
            "Release cutoff violation."
        )

    return prior, cutoff, version


def calculate_v3_reputation(metadata):
    prior, cutoff, version = (
        reconstruct_release_history(metadata)
    )

    prior_count = len(prior)

    if prior_count:
        earliest = prior.iloc[0]["first_upload_time"]
        previous = prior.iloc[-1]["first_upload_time"]

        observed_age = (
            cutoff - earliest
        ).total_seconds() / DAY_SECONDS

        days_since_previous = (
            cutoff - previous
        ).total_seconds() / DAY_SECONDS

        prior_release_span = (
            previous - earliest
        ).total_seconds() / DAY_SECONDS

    else:
        observed_age = None
        days_since_previous = None
        prior_release_span = None

    baseline = {
        "prior_release_count": prior_count,
        "has_prior_history": int(prior_count > 0),
        "observed_package_age_days": observed_age,
    }

    advanced_history = history_features(
        prior,
        cutoff,
    )

    advanced_versions = version_history_features(
        prior,
        version,
    )

    if len(advanced_history) != 13:
        raise ValueError(
            "Unexpected advanced history feature count."
        )

    if len(advanced_versions) != 8:
        raise ValueError(
            "Unexpected version history feature count."
        )

    features = {
        **baseline,
        **advanced_history,
        **advanced_versions,
    }

    if len(features) != 24:
        raise ValueError(
            "Unexpected V3 reputation feature count."
        )

    return {
        "features": features,
        "assessment_version": version,
        "assessment_cutoff": cutoff.isoformat(),
        "prior_release_count": prior_count,
        "days_since_previous_release": (
            days_since_previous
        ),
        "prior_release_span_days": prior_release_span,
        "reputation_status": (
            "version_specific_live_history"
            if prior_count
            else "no_observed_prior_history"
        ),
        "limitations": [
            "Only currently retained PyPI files are available.",
            "Deleted releases may not appear in live history.",
            "Observed age is not verified creation age.",
            "Release history does not establish package safety.",
        ],
    }
