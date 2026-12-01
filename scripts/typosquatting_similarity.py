
from pathlib import Path
import argparse
import json
import re

import pandas as pd
from rapidfuzz.distance import DamerauLevenshtein


BASE = Path(__file__).resolve().parent.parent

REFERENCE_FILE = (
    BASE / "data/legitimate/legitimate_pypi_pilot_100.csv"
)


def normalize_name(name):
    """Normalize according to PyPI name normalization rules."""
    return re.sub(r"[-_.]+", "-", str(name).strip()).lower()


def load_reference_names():
    if not REFERENCE_FILE.exists():
        raise FileNotFoundError(REFERENCE_FILE)

    df = pd.read_csv(
        REFERENCE_FILE,
        dtype=str,
        keep_default_na=False,
        encoding="utf-8-sig",
    )

    column = (
        "normalized_name"
        if "normalized_name" in df.columns
        else "package_name"
    )

    names = {
        normalize_name(name)
        for name in df[column]
        if str(name).strip()
    }

    return sorted(names)


# ==================================================
# TYPOSQUATTING PATTERN IDENTIFICATION
# ==================================================

def identify_typo_pattern(requested, reference):
    """
    Identify the observable name-manipulation pattern
    relative to a curated reference package.

    Pattern identification is explanatory only.
    It does not establish malicious intent or modify
    the existing similarity calculation.
    """

    requested = normalize_name(requested)
    reference = normalize_name(reference)

    def result(code, pattern, explanation):
        return {
            "pattern_code": code,
            "pattern_type": pattern,
            "pattern_explanation": explanation,
        }

    # Exact normalized package identity
    if requested == reference:
        return result(
            "exact_match",
            "Exact match",
            "The normalized package names are identical.",
        )

    # Separator manipulation
    if requested.replace("-", "") == reference.replace("-", ""):
        return result(
            "separator_manipulation",
            "Separator manipulation",
            (
                "The package names differ in the placement "
                "or presence of normalized separators."
            ),
        )

    # Character insertion or duplication
    if len(requested) == len(reference) + 1:

        insertion_positions = [
            i for i in range(len(requested))
            if requested[:i] + requested[i + 1:] == reference
        ]

        if insertion_positions:

            # Duplication takes priority over general insertion
            for i in insertion_positions:

                character = requested[i]

                left_match = (
                    i > 0
                    and requested[i - 1] == character
                )

                right_match = (
                    i + 1 < len(requested)
                    and requested[i + 1] == character
                )

                if left_match or right_match:
                    return result(
                        "character_duplication",
                        "Character duplication",
                        (
                            f"The character '{character}' "
                            "is repeated in the requested "
                            "package name."
                        ),
                    )

            i = insertion_positions[0]
            character = requested[i]

            return result(
                "character_insertion",
                "Character insertion",
                (
                    f"An additional character '{character}' "
                    "appears in the requested package name."
                ),
            )

    # Character omission
    if len(requested) == len(reference) - 1:

        for i in range(len(reference)):

            if reference[:i] + reference[i + 1:] == requested:

                character = reference[i]

                return result(
                    "character_omission",
                    "Character omission",
                    (
                        f"The character '{character}' from "
                        "the reference package name is "
                        "missing in the requested name."
                    ),
                )

    # Equal-length modifications
    if len(requested) == len(reference):

        differences = [
            i for i, (actual, expected) in enumerate(
                zip(requested, reference)
            )
            if actual != expected
        ]

        # Character substitution
        if len(differences) == 1:

            i = differences[0]

            return result(
                "character_substitution",
                "Character substitution",
                (
                    f"The reference character '{reference[i]}' "
                    f"is replaced by '{requested[i]}' "
                    "in the requested package name."
                ),
            )

        # Adjacent character transposition
        if len(differences) == 2:

            first, second = differences

            if (
                second == first + 1
                and requested[first] == reference[second]
                and requested[second] == reference[first]
            ):
                return result(
                    "character_transposition",
                    "Character transposition",
                    (
                        f"The adjacent characters "
                        f"'{reference[first:second + 1]}' "
                        f"appear in reversed order as "
                        f"'{requested[first:second + 1]}'."
                    ),
                )

    # Fallback for more complex differences
    return result(
        "multiple_modifications",
        "Multiple character modifications",
        (
            "The requested package name differs from "
            "the reference through multiple or more "
            "complex character modifications."
        ),
    )


# ==================================================
# PACKAGE NAME SIMILARITY ANALYSIS
# ==================================================

def analyze_package(package_name, references, limit=5):

    requested = normalize_name(package_name)

    if not requested:
        raise ValueError("Package name cannot be empty.")

    if not re.fullmatch(
        r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?",
        requested,
    ):
        raise ValueError("Invalid normalized package name.")

    # Exact names are not typosquatting candidates.
    if requested in references:

        return {
            "requested_package": requested,
            "exact_reference_match": True,
            "potential_typo": False,
            "suggestions": [],
            "explanation": (
                "Exact match in the curated reference list. "
                "This does not guarantee package safety."
            ),
        }

    suggestions = []

    for reference in references:

        distance = DamerauLevenshtein.distance(
            requested,
            reference,
        )

        similarity = DamerauLevenshtein.normalized_similarity(
            requested,
            reference,
        )

        # Preserve the original candidate-generation rule.
        max_distance = 1 if len(reference) <= 5 else 2

        if distance <= max_distance:

            suggestions.append({
                "reference_package": reference,
                "edit_distance": int(distance),
                "similarity": round(float(similarity), 4),
            })

    # Preserve the original ranking logic.
    suggestions.sort(
        key=lambda item: (
            item["edit_distance"],
            -item["similarity"],
            item["reference_package"],
        )
    )

    suggestions = suggestions[:limit]

    # Add explanatory patterns after candidate selection.
    # This does not affect similarity scores or ranking.
    for suggestion in suggestions:

        pattern = identify_typo_pattern(
            requested,
            suggestion["reference_package"],
        )

        suggestion.update(pattern)

    return {
        "requested_package": requested,
        "exact_reference_match": False,
        "potential_typo": bool(suggestions),
        "suggestions": suggestions,
        "explanation": (
            "A potential typosquatting pattern was identified "
            "relative to a curated reference package. "
            "Name similarity alone does not establish "
            "malicious intent."
            if suggestions
            else
            "No close match found in the limited reference list. "
            "This does not imply the package is safe."
        ),
    }


def main():

    parser = argparse.ArgumentParser(
        description="TyposquatShield name similarity checker"
    )

    parser.add_argument(
        "package",
        help="PyPI package name to assess",
    )

    args = parser.parse_args()

    references = load_reference_names()

    result = analyze_package(
        args.package,
        references,
    )

    print("=" * 60)
    print("TYPOSQUATSHIELD - NAME SIMILARITY CHECK")
    print("=" * 60)
    print("Reference packages loaded:", len(references))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
