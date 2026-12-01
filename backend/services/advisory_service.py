"""
TyposquatShield - Hybrid Risk Advisory Decision Service

Combines V4 machine learning predictions, name similarity,
package metadata and observed release history.

ML association scores are not verified malware probabilities.
"""

import math


ADVISORY_POLICY_VERSION = "0.4.0"

MIN_ESTABLISHED_RELEASES = 5
MIN_ESTABLISHED_AGE_DAYS = 365
ML_CLASSIFICATION_THRESHOLD = 0.5


def _add_reason(reasons, message):
    if message not in reasons:
        reasons.append(message)


def _safe_number(value):
    """Return a finite numerical value or None."""

    if isinstance(value, bool):
        return None

    try:
        number = float(value)

        if math.isfinite(number):
            return number

    except (TypeError, ValueError, OverflowError):
        pass

    return None


def _build_response(
    risk_level,
    reasons,
    evidence,
    ml_used=False,
):
    """Preserve the existing advisory response contract."""

    return {
        "risk_level": risk_level,
        "advisory_reasons": list(dict.fromkeys(reasons)),
        "advisory_evidence": list(dict.fromkeys(evidence)),
        "advisory_policy_version": ADVISORY_POLICY_VERSION,
        "advisory_basis": (
            "hybrid_ml_rule_based"
            if ml_used
            else "rule_based"
        ),
    }


def generate_advisory(
    metadata_status,
    typo_result,
    metadata=None,
    ml_prediction=None,
    reputation=None,
):
    """
    Generate an explainable pre-installation risk advisory.

    Risk advisory levels:
        Low Risk
        Caution
        High Risk

    Non-risk assessment outcome:
        Not Assessed

    Unavailable packages receive no risk classification,
    but potential typosquatting patterns may still be
    identified and explained.

    The final advisory is distinct from the binary
    machine learning candidate-group classification.

    Name similarity and pattern identification alone
    do not establish malicious intent.
    """

    reasons = []
    evidence = []

    typo_result = typo_result or {}
    metadata = metadata or {}
    reputation = reputation or {}

    potential_typo = bool(
        typo_result.get("potential_typo", False)
    )

    exact_reference = bool(
        typo_result.get("exact_reference_match", False)
    )

    suggestions = typo_result.get("suggestions") or []

    reference_name = None
    pattern_type = None
    pattern_explanation = None

    if suggestions:
        reference_name = suggestions[0].get(
            "reference_package"
        )

        pattern_type = suggestions[0].get(
            "pattern_type"
        )

        pattern_explanation = suggestions[0].get(
            "pattern_explanation"
        )

    # ==================================================
    # 1. UNAVAILABLE PACKAGE
    # ==================================================

    if metadata_status == "not_found":

        evidence.append("package_not_found")

        _add_reason(
            reasons,
            "The requested package was not found on PyPI.",
        )

        if potential_typo and reference_name:
            evidence.append("unavailable_package_with_close_name")

            _add_reason(
                reasons,
                f"Its name closely resembles the curated package '{reference_name}'.",
            )

            if pattern_type:
                _add_reason(
                    reasons,
                    f"Potential typosquatting pattern: {pattern_type}.",
                )

            if pattern_explanation:
                _add_reason(reasons, pattern_explanation)

            _add_reason(
                reasons,
                "Name similarity alone does not establish malicious intent.",
            )

            _add_reason(
                reasons,
                "Verify the intended package name before installation.",
            )

        _add_reason(
            reasons,
            "No risk classification was performed because the requested package is unavailable.",
        )

        _add_reason(
            reasons,
            "Machine learning assessment and static source inspection could not be performed without the required package evidence.",
        )

        return _build_response(
            "Not Assessed",
            reasons,
            evidence,
        )

    # ==================================================
    # 2. UNKNOWN METADATA STATUS
    # ==================================================

    if metadata_status != "available":

        return _build_response(
            "Caution",
            [
                "Package metadata availability is uncertain.",
                "Insufficient evidence is available for assessment.",
            ],
            ["metadata_status_unknown"],
        )

    # ==================================================
    # 3. NAME SIMILARITY
    # ==================================================

    if potential_typo:

        evidence.append("close_name_similarity")

        if reference_name:

            _add_reason(
                reasons,
                (
                    "The package name resembles "
                    f"'{reference_name}' in the curated "
                    "reference list."
                ),
            )

        else:

            _add_reason(
                reasons,
                "A potential package-name similarity concern was identified.",
            )

        if pattern_type:
            _add_reason(
                reasons,
                f"Potential typosquatting pattern: {pattern_type}.",
            )

        if pattern_explanation:
            _add_reason(reasons, pattern_explanation)

        _add_reason(
            reasons,
            "Name similarity alone does not establish malicious intent.",
        )

        _add_reason(
            reasons,
            "Confirm the intended package name before installation.",
        )

    if exact_reference:

        evidence.append("exact_reference_match")

        _add_reason(
            reasons,
            (
                "The package name matches the curated "
                "reference list, but this does not guarantee safety."
            ),
        )

    # ==================================================
    # 4. BASIC METADATA
    # ==================================================

    summary = str(
        metadata.get("summary") or ""
    ).strip()

    project_urls = metadata.get("project_urls") or {}

    has_summary = bool(summary)

    has_project_links = (
        isinstance(project_urls, dict)
        and any(
            isinstance(url, str) and url.strip()
            for url in project_urls.values()
        )
    )

    metadata_complete = (
        has_summary and has_project_links
    )

    if not has_summary:

        evidence.append("missing_summary")

        _add_reason(
            reasons,
            "The package does not provide a summary.",
        )

    if not has_project_links:

        evidence.append("missing_project_links")

        _add_reason(
            reasons,
            "No project links were provided in PyPI metadata.",
        )

    # ==================================================
    # 5. OBSERVED RELEASE HISTORY
    # ==================================================

    prior_release_count = _safe_number(
        reputation.get("prior_release_count")
    )

    observed_age = _safe_number(
        reputation.get("observed_package_age_days")
    )

    if prior_release_count is not None:
        if (
            prior_release_count < 0
            or not prior_release_count.is_integer()
        ):
            prior_release_count = None

    if observed_age is not None:
        if observed_age < 0:
            observed_age = None

    history_available = (
        prior_release_count is not None
        and observed_age is not None
    )

    established_history = (
        history_available
        and prior_release_count >= MIN_ESTABLISHED_RELEASES
        and observed_age >= MIN_ESTABLISHED_AGE_DAYS
    )

    weak_history = (
        history_available
        and not established_history
    )

    if not history_available:

        evidence.append("release_history_unavailable")

        _add_reason(
            reasons,
            "Complete release-history evidence is unavailable.",
        )

    elif established_history:

        evidence.append("established_release_history")

        _add_reason(
            reasons,
            (
                f"The package has {int(prior_release_count)} "
                f"observed prior releases and approximately "
                f"{observed_age / 365.25:.1f} years "
                "of observed release history."
            ),
        )

    else:

        evidence.append("limited_release_history")

        if prior_release_count == 0:

            evidence.append("no_observed_release_history")

            _add_reason(
                reasons,
                "No earlier releases were observed in the available PyPI history.",
            )

        else:

            _add_reason(
                reasons,
                (
                    f"Only {int(prior_release_count)} prior releases "
                    f"and {observed_age:.1f} days of observed "
                    "release history are available."
                ),
            )

        _add_reason(
            reasons,
            "Limited release history increases assessment uncertainty.",
        )

    # ==================================================
    # 6. V4 MACHINE LEARNING EVIDENCE
    # ==================================================

    ml_score = None
    ml_available = False
    elevated_ml = False

    if isinstance(ml_prediction, dict):

        ml_score = _safe_number(
            ml_prediction.get("openssf_association_score")
        )

        if (
            ml_prediction.get("model_version") == "V4"
            and ml_score is not None
            and 0.0 <= ml_score <= 1.0
        ):

            ml_available = True

            elevated_ml = (
                ml_score >= ML_CLASSIFICATION_THRESHOLD
            )

            if elevated_ml:

                evidence.append(
                    "elevated_ml_association"
                )

                _add_reason(
                    reasons,
                    (
                        "The V4 ensemble identified elevated "
                        "association with the provisional OpenSSF "
                        f"candidate group (score: {ml_score:.3f})."
                    ),
                )

            else:

                evidence.append(
                    "low_ml_association"
                )

                _add_reason(
                    reasons,
                    (
                        "The V4 ensemble identified lower "
                        "association with the provisional OpenSSF "
                        f"candidate group (score: {ml_score:.3f})."
                    ),
                )

            _add_reason(
                reasons,
                (
                    "The ML association score is not a "
                    "verified probability of malware."
                ),
            )

    if not ml_available:

        if exact_reference:

            evidence.append(
                "ml_not_applicable_reference_match"
            )

            _add_reason(
                reasons,
                (
                    "ML inference is not applicable to "
                    "exact curated reference-list matches."
                ),
            )

        else:

            evidence.append("ml_evidence_unavailable")

            _add_reason(
                reasons,
                "A valid V4 ML prediction is unavailable.",
            )

    # ==================================================
    # 7. HYBRID ADVISORY DECISION
    # ==================================================

    # Rule A:
    # Multiple concerning indicators.
    if (
        potential_typo
        and elevated_ml
        and weak_history
    ):

        risk_level = "High Risk"

        evidence.append(
            "combined_high_risk_indicators"
        )

        _add_reason(
            reasons,
            (
                "Name similarity, elevated ML association "
                "and limited release history jointly "
                "indicate increased installation risk."
            ),
        )

        _add_reason(
            reasons,
            "Avoid installation until the package identity and origin are verified.",
        )

    # Rule B:
    # Name similarity without sufficient corroboration.
    elif potential_typo:

        risk_level = "Caution"

        _add_reason(
            reasons,
            "Name similarity requires review before installation.",
        )

    # Rule C:
    # Elevated ML association.
    elif elevated_ml:

        risk_level = "Caution"

        if established_history:

            evidence.append(
                "conflicting_ml_reputation_indicators"
            )

            _add_reason(
                reasons,
                (
                    "The elevated ML association conflicts "
                    "with the established release history. "
                    "The available evidence does not justify "
                    "an automatic High Risk advisory."
                ),
            )

        else:

            _add_reason(
                reasons,
                (
                    "Elevated ML association requires further "
                    "review but does not independently establish malware."
                ),
            )

    # Rule D:
    # Missing or limited evidence.
    elif (
        not metadata_complete
        or not established_history
    ):

        risk_level = "Caution"

        _add_reason(
            reasons,
            (
                "Available metadata or release-history "
                "evidence is insufficient for a Low Risk advisory."
            ),
        )

    # Rule E:
    # Exact curated reference match.
    elif exact_reference:

        risk_level = "Low Risk"

        _add_reason(
            reasons,
            (
                "The curated reference match, available "
                "metadata and established release history "
                "provide reassuring indicators."
            ),
        )

    # Rule F:
    # Established package with low ML association.
    elif ml_available and not elevated_ml:

        risk_level = "Low Risk"

        _add_reason(
            reasons,
            (
                "Available metadata, established release "
                "history and lower ML association provide "
                "reassuring indicators."
            ),
        )

    # Rule G:
    # Conservative default.
    else:

        risk_level = "Caution"

        _add_reason(
            reasons,
            "Insufficient evidence is available for a Low Risk advisory.",
        )

    # ==================================================
    # 8. FINAL EXPLANATION
    # ==================================================

    if risk_level == "Low Risk":

        _add_reason(
            reasons,
            (
                "Low Risk does not guarantee package safety. "
                "Review the package source before installation."
            ),
        )

    elif risk_level == "Caution":

        _add_reason(
            reasons,
            "Review the identified indicators before installation.",
        )

    return _build_response(
        risk_level,
        reasons,
        evidence,
        ml_used=ml_available,
    )


if __name__ == "__main__":

    print("=" * 70)
    print("TYPOSQUATSHIELD - HYBRID ADVISORY SERVICE")
    print("=" * 70)

    print("Policy version:", ADVISORY_POLICY_VERSION)

    print(
        "Minimum established releases:",
        MIN_ESTABLISHED_RELEASES,
    )

    print(
        "Minimum established age:",
        MIN_ESTABLISHED_AGE_DAYS,
        "days",
    )

    print(
        "ML classification threshold:",
        ML_CLASSIFICATION_THRESHOLD,
    )

    print("[SUCCESS] Hybrid advisory service loaded.")
