
import argparse
import math
import os
import re
import subprocess
import sys
from importlib.metadata import PackageNotFoundError, version

import httpx
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm
from rich.table import Table
from rich.text import Text


DEFAULT_API_URL = os.getenv(
    "TPS_API_URL",
    "https://typosquatshield.thestreamtech.com",
)

console = Console()

STDLIB_MODULES = getattr(
    sys, "stdlib_module_names", frozenset()
)

PACKAGE_NAME_PATTERN = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$"
)

RISK_STYLES = {
    "Low Risk": "bold green",
    "Caution": "bold yellow",
    "High Risk": "bold red",
    "Not Applicable": "bold cyan",
    "Not Assessed": "bold yellow",
}

STATUS_LABELS = {
    "experimental_ml_completed": "ML-assisted risk assessment",
    "exact_reference_match_ml_not_applicable":
        "Curated reference assessment",
    "similarity_only": "Package name and availability assessment",
    "standard_library": "Python standard library",
    "not_found": "Package unavailable",
}

GROUP_LABELS = {
    "openssf_exact_version_candidate":
        "OpenSSF-associated candidate group",
    "presumed_legitimate":
        "Presumed legitimate candidate group",
}

STATIC_STATUS_LABELS = {
    "complete": "Completed",
    "completed": "Completed",
    "partial": "Partially completed",
    "failed": "Scan unsuccessful",
    "not_scanned": "Not scanned",
    "not_requested": "Not requested",
    "skipped": "Skipped",
}

STATIC_FEATURE_LABELS = {
    "static_network_imports": "Network-related imports",
    "static_process_imports": "Process-related imports",
    "static_file_imports": "File-related imports",
    "static_network_calls": "Network-related calls",
    "static_process_calls": "Process-related calls",
    "static_file_calls": "File-related calls",
    "static_decode_calls": "Decoding operations",
    "static_long_encoded_strings": "Long encoded strings",
    "static_parse_errors": "Python parsing errors",
}


def get_cli_version():
    try:
        return version("typosquatshield")
    except PackageNotFoundError:
        return "development"


def safe_text(value):
    """Render external values without terminal markup."""
    if value is None:
        return ""

    return "".join(
        char if char.isprintable() else " "
        for char in str(value)
    )


def safe_number(value):
    if value is None or isinstance(value, bool):
        return None

    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None

    return number if math.isfinite(number) else None


def as_dict(value):
    return value if isinstance(value, dict) else {}


def as_list(value):
    return value if isinstance(value, list) else []


def print_heading(label, style="bold cyan"):
    console.print()
    console.print(Text(label, style=style))


def print_item(value):
    line = Text("  - ", style="cyan")
    line.append(safe_text(value))
    console.print(line)


def display_header():
    console.print()
    console.print(
        Panel.fit(
            "[bold cyan]TYPOSQUATSHIELD[/bold cyan]\n"
            "Pre-installation PyPI Package Risk Advisory",
            border_style="cyan",
        )
    )


def create_summary_table():
    table = Table(
        show_header=False,
        box=None,
        padding=(0, 2),
    )
    table.add_column("Field", style="bold")
    table.add_column("Value")
    return table


def is_standard_library_name(package_name):
    return (
        isinstance(package_name, str)
        and package_name.strip() in STDLIB_MODULES
    )


def is_stdlib_only_result(result, force_pypi=False):
    if force_pypi:
        return False

    context = result.get("assessment_context")

    if context is not None:
        return context == "stdlib"

    # Compatibility with older backend responses.
    return (
        result.get("metadata_status") == "not_found"
        and is_standard_library_name(result.get("package"))
    )


def display_standard_library(result):
    package = safe_text(result.get("package"))

    display_header()

    summary = create_summary_table()
    summary.add_row("Module", Text(package))
    summary.add_row(
        "Status",
        Text("Python Standard Library", style="bold cyan"),
    )
    summary.add_row("Risk Level", "Not Applicable")
    summary.add_row("Installation", "Normally not required")

    console.print(summary)

    print_heading("ASSESSMENT FINDINGS")

    reasons = as_list(result.get("advisory_reasons"))

    if reasons:
        for reason in reasons:
            print_item(reason)
    else:
        print_item(
            f"'{package}' is recognised as a "
            "Python standard-library module."
        )
        print_item(
            "You can normally import it without using pip."
        )

    print_item(
        "Use --pypi if you intend to assess a separate "
        "PyPI distribution with this name."
    )

    console.print()


def display_suggestions(result):
    typo = as_dict(result.get("typosquatting"))
    suggestions = as_list(typo.get("suggestions"))

    if not suggestions:
        return

    print_heading(
        "SIMILAR PACKAGE NAMES",
        style="bold yellow",
    )

    table = Table(show_header=True)
    table.add_column("Suggested Package", style="cyan")
    table.add_column("Edit Distance", justify="center")
    table.add_column("Similarity", justify="right")
    table.add_column("Potential Pattern")

    for item in suggestions:
        if not isinstance(item, dict):
            continue

        similarity = safe_number(item.get("similarity"))

        similarity_text = (
            f"{similarity * 100:.1f}%"
            if similarity is not None
            and 0 <= similarity <= 1
            else "N/A"
        )

        table.add_row(
            Text(safe_text(
                item.get("reference_package", "Unknown")
            )),
            Text(safe_text(item.get("edit_distance", "?"))),
            Text(similarity_text),
            Text(safe_text(item.get("pattern_type") or "Not specified")),
        )

    console.print(table)

    for item in suggestions:
        if isinstance(item, dict) and item.get("pattern_explanation"):
            print_item(f"{safe_text(item.get('reference_package'))}: "
                       f"{safe_text(item['pattern_explanation'])}")

    console.print("[dim]Name similarity alone does not establish malicious intent.[/dim]")


def display_ml_information(result):
    ml = as_dict(result.get("ml_prediction"))

    if not ml:
        return

    print_heading("MACHINE LEARNING ASSESSMENT")

    table = create_summary_table()

    model_version = safe_text(
        ml.get("model_version", "Unknown")
    )

    model_label = (
        "V4 Ensemble"
        if model_version == "V4"
        else model_version
    )

    table.add_row("Model", Text(model_label))

    group = safe_text(
        ml.get("predicted_candidate_group", "Unknown")
    )

    table.add_row(
        "Candidate Group",
        Text(GROUP_LABELS.get(group, group)),
    )

    score = safe_number(
        ml.get("openssf_association_score")
    )

    if score is not None and 0 <= score <= 1:
        table.add_row(
            "Association Score",
            Text(f"{score:.4f}", style="bold"),
        )

    feature_count = ml.get("input_feature_count")

    if feature_count is not None:
        table.add_row(
            "Input Features",
            Text(safe_text(feature_count)),
        )

    console.print(table)

    console.print(
        "[dim]The association score is not a verified "
        "probability of malware.[/dim]"
    )


def display_static_analysis(result, requested=False):
    static = as_dict(result.get("static_analysis"))

    if not requested and not static:
        return

    print_heading("STATIC ANALYSIS")

    if not static:
        print_item(
            "Static analysis information was not returned "
            "by the backend."
        )
        return

    status = safe_text(
        static.get("scan_status", "unknown")
    )

    status_label = STATIC_STATUS_LABELS.get(
        status, status
    )

    table = create_summary_table()

    table.add_row("Scan Status", Text(status_label))

    artifact = static.get("artifact_filename")

    if artifact:
        table.add_row(
            "Inspected Artifact",
            Text(safe_text(artifact)),
        )

    processed = static.get("processed_python_files")

    if processed is not None:
        table.add_row(
            "Python Files Inspected",
            Text(safe_text(processed)),
        )

    console.print(table)

    features = as_dict(static.get("features"))

    if features:
        findings = []

        for key, label in STATIC_FEATURE_LABELS.items():
            count = safe_number(features.get(key))

            if count is not None and count > 0:
                findings.append((label, count))

        if findings:
            console.print()
            console.print(
                "[bold]Observed source-code indicators[/bold]"
            )

            for label, count in findings:
                print_item(f"{label}: {count:g}")

        elif status in {"complete", "completed"}:
            print_item(
                "No positive counts were reported for the "
                "displayed static indicators."
            )

    limitations = as_list(static.get("limitations"))

    if limitations:
        console.print()
        console.print("[bold]Scan limitations[/bold]")

        for limitation in limitations:
            print_item(limitation)

    console.print(
        "[dim]Static indicators may occur in legitimate "
        "software. Static analysis does not establish "
        "whether a package is safe or malicious.[/dim]"
    )


def display_assessment(result, static_requested=False):
    display_header()

    package = safe_text(result.get("package", "Unknown"))
    package_version = result.get("version")
    risk = result.get("risk_level")
    status = safe_text(
        result.get("assessment_status", "Unknown")
    )

    summary = create_summary_table()

    summary.add_row("Package", Text(package))

    availability = result.get("metadata_status")
    availability_labels = {
        "available": "Available",
        "not_found": "Not Found",
        "not_applicable": "Not Applicable",
    }
    summary.add_row(
        "Package Availability",
        Text(availability_labels.get(availability, "Unknown")
             if isinstance(availability, str) else "Unknown"),
    )

    if package_version:
        summary.add_row(
            "Version",
            Text(safe_text(package_version)),
        )

    summary.add_row(
        "Risk Advisory",
        Text(
            safe_text(risk or "Not Assessed"),
            style=RISK_STYLES.get(risk, "white"),
        ),
    )

    summary.add_row(
        "Assessment",
        Text(STATUS_LABELS.get(status, status)),
    )

    policy = result.get("advisory_policy_version")

    if policy:
        summary.add_row(
            "Advisory Policy",
            Text(safe_text(policy)),
        )

    console.print(summary)

    display_suggestions(result)

    reasons = (
        as_list(result.get("advisory_reasons"))
        or as_list(result.get("reasons"))
    )

    if reasons:
        print_heading("ASSESSMENT FINDINGS")

        for reason in reasons:
            print_item(reason)

    display_ml_information(result)

    display_static_analysis(
        result,
        requested=static_requested,
    )

    console.print()
    console.print(
        "[dim]Advisory only. Results do not prove "
        "whether a package contains malware.[/dim]"
    )
    console.print()


def validate_assessment_response(
    result,
    requested_name,
    force_pypi=False,
):
    """Reject malformed or mismatched assessment responses."""

    if not isinstance(result, dict):
        raise ValueError("Expected a JSON object.")

    package = result.get("package")

    if not isinstance(package, str) or not package.strip():
        raise ValueError("Missing package name.")

    if canonicalize_name(package) != canonicalize_name(
        requested_name
    ):
        raise ValueError("Returned package name differs.")

    risk = result.get("risk_level")

    if not isinstance(risk, str) or risk not in RISK_STYLES:
        raise ValueError("Invalid risk advisory.")

    status = result.get("assessment_status")

    if not isinstance(status, str) or not status.strip():
        raise ValueError("Missing assessment status.")

    context = result.get("assessment_context")

    if context is not None and (
        not isinstance(context, str)
        or context not in {"pypi", "stdlib"}
    ):

        raise ValueError("Invalid assessment context.")

    if force_pypi and context == "stdlib":
        raise ValueError("Unexpected standard-library result.")

    if context == "stdlib" and risk != "Not Applicable":
        raise ValueError("Inconsistent standard-library result.")

    if context == "pypi" and risk == "Not Applicable":
        raise ValueError("Inconsistent PyPI result.")

    if risk == "Not Assessed" and result.get("metadata_status") != "not_found":
        raise ValueError("Inconsistent unassessed package result.")

    if (
        result.get("advisory_policy_version") == "0.4.0"
        and context != "stdlib"
        and result.get("metadata_status") == "not_found"
        and risk != "Not Assessed"
    ):
        raise ValueError("Unavailable package must not receive a risk classification.")

    for field in (
        "metadata",
        "typosquatting",
        "ml_prediction",
        "static_analysis",
    ):
        value = result.get(field)

        if value is not None and not isinstance(value, dict):
            raise ValueError(f"Invalid {field} object.")

    for field in ("advisory_reasons", "reasons"):
        value = result.get(field)

        if value is not None and (
            not isinstance(value, list)
            or not all(isinstance(x, str) for x in value)
        ):
            raise ValueError(f"Invalid {field} list.")

    return result


def get_install_target(result):
    """Return an exact requirement only for eligible results."""

    if result.get("risk_level") != "Low Risk":
        return None

    if result.get("metadata_status") != "available":
        return None

    if result.get("assessment_context") == "stdlib":
        return None

    package = result.get("package")
    package_version = result.get("version")

    if not isinstance(package, str):
        return None

    if not isinstance(package_version, str):
        return None

    package = package.strip()
    package_version = package_version.strip()

    if not PACKAGE_NAME_PATTERN.fullmatch(package):
        return None

    try:
        parsed_version = Version(package_version)
    except InvalidVersion:
        return None

    if (
        parsed_version.is_prerelease
        or parsed_version.is_devrelease
    ):
        return None

    metadata = as_dict(result.get("metadata"))
    metadata_name = metadata.get("package_name")

    if not isinstance(metadata_name, str):
        return None

    if canonicalize_name(package) != canonicalize_name(
        metadata_name
    ):
        return None

    return f"{package}=={parsed_version}"


def offer_installation(result, requested_name, no_install):
    if no_install:
        return 0

    target = get_install_target(result)

    if target is None:
        console.print(
            "[dim]Installation was not offered because "
            "the assessment does not meet the CLI's "
            "installation eligibility requirements.[/dim]"
        )
        return 0

    if canonicalize_name(requested_name) != canonicalize_name(
        result["package"]
    ):
        console.print(
            "[yellow]Installation was not offered because "
            "the returned package name differs.[/yellow]"
        )
        return 0

    if not sys.stdin.isatty():
        console.print(
            "[dim]Installation prompt skipped: "
            "non-interactive terminal.[/dim]"
        )
        return 0

    print_heading(
        "OPTIONAL INSTALLATION",
        style="bold green",
    )

    print_item(f"Assessed distribution: {target}")
    print_item(f"Target Python interpreter: {sys.executable}")

    console.print(
        "[yellow]Low Risk does not guarantee safety. "
        "Installing packages may execute third-party code. "
        "Dependencies and the installed artifact may not "
        "have been independently assessed.[/yellow]"
    )

    try:
        confirmed = Confirm.ask(
            "Install this exact version using pip?",
            default=False,
        )
    except (KeyboardInterrupt, EOFError):
        confirmed = False

    if not confirmed:
        console.print(
            "[dim]Installation cancelled. "
            "No pip command was executed.[/dim]"
        )
        return 0

    command = [
        sys.executable,
        "-m",
        "pip",
        "install",
        target,
    ]

    console.print()
    console.print("[cyan]Running pip installation...[/cyan]")

    try:
        completed = subprocess.run(
            command,
            check=False,
            shell=False,
        )
    except OSError as exc:
        console.print(
            "[bold red]Unable to start pip installation.[/bold red]"
        )
        console.print(Text(safe_text(exc)))
        return 3
    except KeyboardInterrupt:
        console.print(
            "[yellow]Installation interrupted. "
            "Check the target environment.[/yellow]"
        )
        return 130

    if completed.returncode != 0:
        console.print(
            "[bold red]pip installation failed.[/bold red]"
        )
        return 3

    console.print(
        "[bold green]pip installation completed "
        "successfully.[/bold green]"
    )

    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        prog="tps",
        description=(
            "TyposquatShield pre-installation "
            "PyPI package risk checker"
        ),
    )

    parser.add_argument(
        "package_name",
        help="PyPI package name to assess",
    )

    parser.add_argument(
        "--api-url",
        default=DEFAULT_API_URL,
        help="TyposquatShield backend URL",
    )

    parser.add_argument(
        "--no-install",
        action="store_true",
        help="Disable the optional pip installation prompt",
    )

    parser.add_argument(
        "--pypi",
        action="store_true",
        help=(
            "Explicitly assess the PyPI distribution, "
            "even if its name matches a standard-library module"
        ),
    )

    parser.add_argument(
        "--static",
        action="store_true",
        help="Include optional static source-code analysis",
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"TyposquatShield {get_cli_version()}",
    )

    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    package_name = args.package_name.strip()

    if (
        not PACKAGE_NAME_PATTERN.fullmatch(package_name)
        or len(package_name) > 214
    ):
        parser.error("Invalid PyPI package name.")

    url = args.api_url.rstrip("/") + "/assess"

    payload = {
        "package_name": package_name,
        "assessment_context": (
            "pypi" if args.pypi else "auto"
        ),
    }

    # Preserve compatibility with older backends when
    # optional static analysis is not requested.
    if args.static:
        payload["include_static_analysis"] = True

    try:
        with console.status(
            "[cyan]Assessing Python package...[/cyan]"
        ):
            response = httpx.post(
                url,
                json=payload,
                timeout=120.0,
            )

        response.raise_for_status()

        result = validate_assessment_response(
            response.json(),
            requested_name=package_name,
            force_pypi=args.pypi,
        )

    except httpx.TimeoutException:
        console.print(
            "[bold red]The assessment request timed out.[/bold red]"
        )
        console.print(
            "The backend may be initializing or temporarily busy. "
            "Try again later."
        )
        return 2

    except httpx.HTTPStatusError as exc:
        console.print(
            "[bold red]API error: "
            f"HTTP {exc.response.status_code}[/bold red]"
        )
        return 2

    except (httpx.RequestError, httpx.InvalidURL):
        console.print(
            "[bold red]Cannot connect to TyposquatShield API."
            "[/bold red]"
        )
        console.print(
            "Check the backend URL, network connection "
            "and service availability."
        )
        return 2

    except ValueError as exc:
        console.print(
            "[bold red]Invalid API response.[/bold red]"
        )
        console.print(Text(safe_text(exc)))
        return 2

    except KeyboardInterrupt:
        console.print("[yellow]Assessment cancelled.[/yellow]")
        return 130

    if is_stdlib_only_result(
        result,
        force_pypi=args.pypi,
    ):
        display_standard_library(result)
        return 0

    display_assessment(
        result,
        static_requested=args.static,
    )

    # Do not offer installation when an explicitly
    # requested static scan has not completed.
    if args.static:
        static = as_dict(result.get("static_analysis"))

        if static.get("scan_status") not in {
            "complete", "completed"
        }:
            console.print(
                "[yellow]Installation was not offered because "
                "the requested static scan did not complete."
                "[/yellow]"
            )
            return 0

    return offer_installation(
        result=result,
        requested_name=package_name,
        no_install=args.no_install,
    )


if __name__ == "__main__":
    sys.exit(main())
