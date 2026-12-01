"""
TyposquatShield static advisory integration.

Static analysis provides supplementary evidence.
It does not independently establish maliciousness.
"""

from copy import deepcopy
from math import isfinite

from scripts.static_feature_extractor import FEATURES


POLICY_VERSION = "0.4.0"

RISK_ORDER = {
    "Low Risk": 0,
    "Caution": 1,
    "High Risk": 2,
}


def valid_count(value):
    if isinstance(value, bool):
        return False

    if not isinstance(value, (int, float)):
        return False

    return (
        isfinite(value)
        and value >= 0
        and value == int(value)
    )


def integrate_static_advisory(
    advisory,
    static_analysis=None,
):
    result = deepcopy(advisory)

    result["advisory_policy_version"] = POLICY_VERSION

    reasons = result.setdefault(
        "advisory_reasons", []
    )

    evidence = result.setdefault(
        "advisory_evidence", []
    )

    def add_evidence(value):
        if value not in evidence:
            evidence.append(value)

    def add_reason(value):
        if value not in reasons:
            reasons.append(value)

    def escalate(level):
        current = result["risk_level"]

        if current not in RISK_ORDER:
            return

        if RISK_ORDER[level] > RISK_ORDER[current]:
            result["risk_level"] = level

    if result["risk_level"] not in RISK_ORDER:
        return result

    if static_analysis is None:
        return result

    if not isinstance(static_analysis, dict):
        add_evidence("static_evidence_invalid")

        add_reason(
            "Static analysis evidence was invalid "
            "and could not be interpreted."
        )

        return result

    status = static_analysis.get("scan_status")

    # Static inspection is optional.
    if status in ("not_scanned", "not_applicable"):
        return result

    # Integrity verification failures.
    if status in ("hash_mismatch", "size_mismatch"):
        add_evidence(
            "static_artifact_integrity_failure"
        )

        add_reason(
            "The downloaded distribution failed "
            "artifact integrity verification. "
            "The artifact should not be trusted "
            "without further investigation."
        )

        escalate("Caution")

        return result

    # Failed or incomplete scans.
    if status != "complete":
        add_evidence(
            "static_analysis_incomplete"
        )

        add_reason(
            "Static source inspection could not be "
            "completed. No safety conclusion can "
            "be drawn from the incomplete scan."
        )

        return result

    features = static_analysis.get("features")

    processed = static_analysis.get(
        "processed_python_files"
    )

    skipped = static_analysis.get(
        "skipped_python_files", 0
    )

    # Validate the scanner output.
    if (
        not isinstance(features, dict)
        or not valid_count(processed)
        or not valid_count(skipped)
        or any(
            not valid_count(features.get(name))
            for name in FEATURES
        )
    ):
        add_evidence("static_evidence_invalid")

        add_reason(
            "Static feature values were missing "
            "or invalid."
        )

        return result

    if (
        skipped > 0
        or features["static_parse_errors"] > 0
        or features["static_python_files"] != processed
        or static_analysis.get("errors")
    ):
        add_evidence("static_analysis_incomplete")

        add_reason(
            "The static inspection contained "
            "incomplete or inconsistent source "
            "coverage."
        )

        return result

    if processed == 0:
        add_evidence("static_no_python_source")

        add_reason(
            "The selected distribution contained "
            "no inspected Python source files. "
            "Static safety could not be assessed."
        )

        return result

    add_evidence("static_analysis_completed")

    process_calls = features[
        "static_process_calls"
    ]

    decode_calls = features[
        "static_decode_calls"
    ]

    encoded_strings = features[
        "static_long_encoded_strings"
    ]

    network_calls = features[
        "static_network_calls"
    ]

    file_calls = features[
        "static_file_calls"
    ]

    if network_calls > 0:
        add_evidence(
            "static_network_operations"
        )

    if file_calls > 0:
        add_evidence(
            "static_file_operations"
        )

    if process_calls > 0:
        add_evidence(
            "static_process_operations"
        )

    if decode_calls > 0:
        add_evidence(
            "static_decoding_operations"
        )

    if encoded_strings > 0:
        add_evidence(
            "static_encoded_string_indicators"
        )

    encoded_decoding = (
        decode_calls > 0
        and encoded_strings > 0
    )

    process_decoding = (
        process_calls > 0
        and decode_calls > 0
    )

    combined_indicators = (
        process_calls > 0
        and decode_calls > 0
        and encoded_strings > 0
    )

    if encoded_decoding:
        add_reason(
            "Static inspection identified decoding "
            "operations and long encoded character "
            "sequences. These indicators warrant "
            "further source-code review."
        )

        add_evidence(
            "static_encoded_decoding_combination"
        )

        escalate("Caution")

    if process_decoding:
        add_reason(
            "Static inspection identified both "
            "process-related operations and decoding "
            "operations within the selected archive."
        )

        add_evidence(
            "static_process_decoding_combination"
        )

        escalate("Caution")

    if combined_indicators:
        add_evidence(
            "static_multiple_concerning_indicators"
        )

        add_reason(
            "Process operations, decoding operations "
            "and potentially encoded strings were "
            "all observed. Their presence does not "
            "establish a connected execution sequence."
        )

        escalate("Caution")

    if not encoded_decoding and not process_decoding:
        add_reason(
            "No configured concerning static indicator "
            "combinations were identified in the "
            "inspected Python source files."
        )

    add_reason(
        "Static inspection covers only the selected "
        "distribution artifact and does not prove "
        "package safety or maliciousness."
    )

    return result


if __name__ == "__main__":
    print("=" * 65)
    print("TYPOSQUATSHIELD - STATIC ADVISORY SERVICE")
    print("=" * 65)
    print(f"Policy version: {POLICY_VERSION}")
    print(f"Supported static features: {len(FEATURES)}")
    print("[SUCCESS] Static advisory service loaded.")