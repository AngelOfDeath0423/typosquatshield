"""
TyposquatShield V3 runtime feature functions.

Extracted from the validated development feature
engineering scripts to preserve training-runtime parity.

This module does not load training datasets, train
classifiers or write experimental reports.
"""

from collections import Counter
import math
import re
import zlib

import numpy as np
import pandas as pd

from packaging.version import Version, InvalidVersion
from packaging.specifiers import SpecifierSet, InvalidSpecifier

DAY_SECONDS = 86400


def clean_text(value):

    if pd.isna(value):
        return ""

    return str(value).strip()


def entropy(text):

    if not text:
        return 0.0

    counts = Counter(text)
    total = len(text)

    return -sum(
        (count / total) * math.log2(count / total)
        for count in counts.values()
    )


def ratio(count, total):

    return count / total if total else 0.0


def name_features(value):

    name = clean_text(value)
    length = len(name)

    tokens = [
        token
        for token in re.split(r"[-_.]+", name)
        if token
    ]

    digit_sequences = re.findall(r"\d+", name)

    return {
        "v2_name_entropy": entropy(name.lower()),

        "v2_name_unique_char_ratio": ratio(
            len(set(name.lower())), length
        ),

        "v2_name_uppercase_ratio": ratio(
            sum(c.isupper() for c in name), length
        ),

        "v2_name_digit_ratio": ratio(
            sum(c.isdigit() for c in name), length
        ),

        "v2_name_token_count": len(tokens),

        "v2_name_longest_digit_sequence": max(
            [len(x) for x in digit_sequences],
            default=0,
        ),

        "v2_name_starts_digit": int(
            bool(name) and name[0].isdigit()
        ),

        "v2_name_ends_digit": int(
            bool(name) and name[-1].isdigit()
        ),

        "v2_name_repeated_char": int(
            bool(re.search(r"(.)\1{2,}", name.lower()))
        ),
    }


def summary_features(value, package_name):

    summary = clean_text(value)
    name = clean_text(package_name).lower()

    length = len(summary)

    words = re.findall(
        r"\b\w+\b",
        summary.lower(),
    )

    name_pattern = (
        r"(?<![\w-])"
        + re.escape(name)
        + r"(?![\w-])"
    )

    return {
        "v2_summary_entropy": entropy(
            summary.lower()
        ),

        "v2_summary_unique_word_ratio": ratio(
            len(set(words)), len(words)
        ),

        "v2_summary_digit_ratio": ratio(
            sum(c.isdigit() for c in summary),
            length,
        ),

        "v2_summary_uppercase_ratio": ratio(
            sum(c.isupper() for c in summary),
            length,
        ),

        "v2_summary_punctuation_ratio": ratio(
            sum(
                not c.isalnum() and not c.isspace()
                for c in summary
            ),
            length,
        ),

        "v2_summary_has_url": int(
            bool(
                re.search(
                    r"https?://|www\.",
                    summary,
                    re.IGNORECASE,
                )
            )
        ),

        "v2_summary_contains_name": int(
            bool(name)
            and bool(
                re.search(
                    name_pattern,
                    summary.lower(),
                )
            )
        ),

        "v2_summary_mean_word_length": (
            np.mean([len(w) for w in words])
            if words else 0.0
        ),
    }


def version_features(value):

    text = clean_text(value)

    try:

        version = Version(text)

        release = list(version.release)
        padded = release + [0, 0, 0]

        return {
            "v2_version_valid": 1,
            "v2_version_major": padded[0],
            "v2_version_minor": padded[1],
            "v2_version_patch": padded[2],
            "v2_version_components": len(release),
            "v2_version_is_dev": int(
                version.is_devrelease
            ),
            "v2_version_is_post": int(
                version.is_postrelease
            ),
            "v2_version_is_zero_major": int(
                padded[0] == 0
            ),
        }

    except InvalidVersion:

        return {
            "v2_version_valid": 0,
            "v2_version_major": np.nan,
            "v2_version_minor": np.nan,
            "v2_version_patch": np.nan,
            "v2_version_components": np.nan,
            "v2_version_is_dev": np.nan,
            "v2_version_is_post": np.nan,
            "v2_version_is_zero_major": np.nan,
        }


def python_requirement_features(value):

    text = clean_text(value)

    if not text:

        return {
            "v2_python_requirement_valid": np.nan,
            "v2_python_constraint_count": np.nan,
            "v2_python_has_lower_bound": np.nan,
            "v2_python_has_upper_bound": np.nan,
            "v2_python_has_equality": np.nan,
            "v2_python_has_exclusion": np.nan,
        }

    try:

        specifiers = list(SpecifierSet(text))
        operators = [s.operator for s in specifiers]

        return {
            "v2_python_requirement_valid": 1,

            "v2_python_constraint_count": len(
                specifiers
            ),

            "v2_python_has_lower_bound": int(
                any(
                    op in [">", ">=", "~="]
                    for op in operators
                )
            ),

            "v2_python_has_upper_bound": int(
                any(
                    op in ["<", "<=", "~="]
                    for op in operators
                )
            ),

            "v2_python_has_equality": int(
                any(
                    op in ["==", "==="]
                    for op in operators
                )
            ),

            "v2_python_has_exclusion": int(
                "!=" in operators
            ),
        }

    except InvalidSpecifier:

        return {
            "v2_python_requirement_valid": 0,
            "v2_python_constraint_count": np.nan,
            "v2_python_has_lower_bound": np.nan,
            "v2_python_has_upper_bound": np.nan,
            "v2_python_has_equality": np.nan,
            "v2_python_has_exclusion": np.nan,
        }


def safe_ratio(numerator, denominator):

    return (
        numerator / denominator
        if denominator
        else 0.0
    )


def compression_savings(text):

    if not text:
        return 0.0

    raw = text.encode("utf-8")

    compressor = zlib.compressobj(
        level=9,
        wbits=-15,
    )

    compressed = (
        compressor.compress(raw)
        + compressor.flush()
    )

    return 1.0 - len(compressed) / len(raw)


def ngram_entropy(text, n=2):

    grams = [
        text[i:i+n]
        for i in range(len(text) - n + 1)
    ]

    if not grams:
        return 0.0

    counts = Counter(grams)
    total = len(grams)

    return -sum(
        (count / total)
        * math.log2(count / total)
        for count in counts.values()
    )


def repeated_ngram_ratio(text, n=3):

    grams = [
        text[i:i+n]
        for i in range(len(text) - n + 1)
    ]

    return safe_ratio(
        len(grams) - len(set(grams)),
        len(grams),
    )


def text_features(name, summary):

    name = clean_text(name).lower()
    summary = clean_text(summary).lower()

    summary = re.sub(r"\s+", " ", summary)

    words = re.findall(r"\b\w+\b", summary)

    name_tokens = [
        token
        for token in re.split(r"[-_.]+", name)
        if token
    ]

    word_lengths = [len(w) for w in words]

    return {

        "adv_name_compression_savings":
            compression_savings(name),

        "adv_summary_compression_savings":
            compression_savings(summary),

        "adv_name_bigram_entropy":
            ngram_entropy(name, 2),

        "adv_summary_bigram_entropy":
            ngram_entropy(summary, 2),

        "adv_summary_trigram_entropy":
            ngram_entropy(summary, 3),

        "adv_name_repeated_bigram_ratio":
            repeated_ngram_ratio(name, 2),

        "adv_summary_repeated_trigram_ratio":
            repeated_ngram_ratio(summary, 3),

        "adv_summary_non_ascii_ratio":
            safe_ratio(
                sum(ord(c) > 127 for c in summary),
                len(summary),
            ),

        "adv_summary_word_length_std":
            float(np.std(word_lengths))
            if word_lengths else 0.0,

        "adv_summary_longest_word":
            max(word_lengths, default=0),

        "adv_name_longest_token":
            max(
                [len(t) for t in name_tokens],
                default=0,
            ),

        "adv_name_vowel_ratio":
            safe_ratio(
                sum(c in "aeiou" for c in name),
                sum(c.isalpha() for c in name),
            ),

        "adv_name_summary_token_overlap":
            safe_ratio(
                len(set(name_tokens) & set(words)),
                len(set(name_tokens)),
            ),
    }


def history_features(prior, cutoff):

    result = {

        "adv_log_days_since_previous": np.nan,
        "adv_log_prior_release_span": np.nan,
        "adv_log_median_release_interval": np.nan,
        "adv_log_mean_release_interval": np.nan,
        "adv_log_interval_std": np.nan,
        "adv_interval_cv": np.nan,
        "adv_short_interval_ratio": np.nan,
        "adv_daily_interval_ratio": np.nan,
        "adv_release_burstiness": np.nan,
        "adv_log_release_frequency": np.nan,
        "adv_log_releases_last_7_days": 0.0,
        "adv_log_releases_last_30_days": 0.0,
        "adv_log_releases_last_90_days": 0.0,
    }

    if prior.empty:
        return result

    times = prior["first_upload_time"]

    ages = (
        cutoff - times
    ).dt.total_seconds().to_numpy() / DAY_SECONDS

    assert (ages > 0).all()

    result["adv_log_releases_last_7_days"] = (
        np.log1p(np.sum(ages <= 7))
    )

    result["adv_log_releases_last_30_days"] = (
        np.log1p(np.sum(ages <= 30))
    )

    result["adv_log_releases_last_90_days"] = (
        np.log1p(np.sum(ages <= 90))
    )

    previous_interval = float(ages[-1])

    span = float(ages[0] - ages[-1])

    observed_age = float(ages[0])

    # Preserve the original short-age precaution.
    if previous_interval >= 1 / 24:

        result["adv_log_days_since_previous"] = (
            np.log1p(previous_interval)
        )

    if len(prior) >= 2 and span >= 1 / 24:

        result["adv_log_prior_release_span"] = (
            np.log1p(span)
        )

    if observed_age >= 1 / 24:

        result["adv_log_release_frequency"] = (
            np.log1p(
                len(prior) / max(observed_age, 1.0)
            )
        )

    if len(prior) < 2:
        return result

    intervals = -np.diff(ages)

    assert (intervals >= 0).all()

    mean_interval = float(np.mean(intervals))
    std_interval = float(np.std(intervals))

    result.update({

        "adv_log_median_release_interval":
            np.log1p(np.median(intervals)),

        "adv_log_mean_release_interval":
            np.log1p(mean_interval),

        "adv_log_interval_std":
            np.log1p(std_interval),

        "adv_interval_cv":
            safe_ratio(
                std_interval,
                mean_interval,
            ),

        "adv_short_interval_ratio":
            float(np.mean(intervals < 1 / 24)),

        "adv_daily_interval_ratio":
            float(np.mean(intervals <= 1)),

        "adv_release_burstiness":
            safe_ratio(
                std_interval - mean_interval,
                std_interval + mean_interval,
            ),
    })

    return result


def parse_version(value):

    try:
        return Version(clean_text(value))

    except InvalidVersion:
        return None


def version_history_features(prior, current_version):

    result = {

        "adv_version_regression_ratio": np.nan,
        "adv_major_change_ratio": np.nan,
        "adv_same_major_ratio": np.nan,
        "adv_log_current_major_jump": np.nan,
        "adv_log_current_minor_jump": np.nan,
        "adv_log_current_patch_jump": np.nan,
        "adv_current_version_regression": np.nan,
        "adv_log_unique_prior_major_versions": np.nan,
    }

    current = parse_version(current_version)

    versions = [
        parse_version(v)
        for v in prior["version"]
    ]

    versions = [
        v for v in versions
        if v is not None
    ]

    if not versions:
        return result

    majors = [v.major for v in versions]

    result["adv_log_unique_prior_major_versions"] = (
        np.log1p(len(set(majors)))
    )

    if len(versions) >= 2:

        transitions = list(
            zip(versions[:-1], versions[1:])
        )

        result["adv_version_regression_ratio"] = (
            np.mean([
                new < old
                for old, new in transitions
            ])
        )

        result["adv_major_change_ratio"] = (
            np.mean([
                new.major != old.major
                for old, new in transitions
            ])
        )

    if current is not None:

        previous = versions[-1]

        result.update({

            "adv_same_major_ratio":
                np.mean([
                    v.major == current.major
                    for v in versions
                ]),

            "adv_log_current_major_jump":
                np.log1p(
                    abs(current.major - previous.major)
                ),

            "adv_log_current_minor_jump":
                np.log1p(
                    abs(current.minor - previous.minor)
                ),

            "adv_log_current_patch_jump":
                np.log1p(
                    abs(current.micro - previous.micro)
                ),

            "adv_current_version_regression":
                int(current < previous),
        })

    return result


def prepare_numeric(df, features):

    X = df[features].apply(
        pd.to_numeric,
        errors="raise",
    ).copy()

    # Preserve original age sensitivity handling.
    if "observed_package_age_days" in X:

        age = X["observed_package_age_days"]

        X["observed_package_age_days"] = (
            age.mask(age < 1 / 24)
        )

    # Transform the same skewed features used
    # in the previous enhanced experiments.
    log_features = [

        "prior_release_count",

        "observed_package_age_days",

        "v2_version_major",

        "v2_version_minor",

        "v2_version_patch",
    ]

    for feature in log_features:

        if feature in X.columns:

            values = X[feature]

            assert (
                values.dropna() >= 0
            ).all()

            X[feature] = np.log1p(values)

    # Advanced log features were already
    # transformed during feature extraction.
    # Do not apply log1p a second time.

    assert not np.isinf(
        X.to_numpy(dtype=float)
    ).any()

    return X
