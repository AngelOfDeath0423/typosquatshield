
import copy
import subprocess
import sys
from unittest.mock import Mock

import httpx
import pytest

from cli import main as cli


API_URL = "http://127.0.0.1:8000"


@pytest.fixture
def low_risk():
    return {
        "package": "requests",
        "version": "2.34.2",
        "risk_level": "Low Risk",
        "assessment_status":
            "exact_reference_match_ml_not_applicable",
        "assessment_context": "pypi",
        "metadata_status": "available",
        "metadata": {
            "package_name": "requests",
        },
        "typosquatting": {
            "exact_reference_match": True,
            "potential_typo": False,
            "suggestions": [],
        },
        "advisory_reasons": [
            "Established release history.",
            "Low Risk does not guarantee safety.",
        ],
        "advisory_policy_version": "0.4.0",
        "ml_prediction": None,
        "static_analysis": {
            "scan_status": "not_scanned",
            "processed_python_files": 0,
            "limitations": [
                "Static analysis was not requested."
            ],
        },
    }


@pytest.fixture
def mock_api(monkeypatch):
    def configure(payload, status_code=200):
        response = httpx.Response(
            status_code,
            json=payload,
            request=httpx.Request(
                "POST",
                f"{API_URL}/assess",
            ),
        )

        post = Mock(return_value=response)

        monkeypatch.setattr(
            cli.httpx,
            "post",
            post,
        )

        return post

    return configure


@pytest.fixture
def installation_mocks(monkeypatch):
    confirm = Mock(return_value=False)

    run = Mock(
        return_value=subprocess.CompletedProcess(
            args=[],
            returncode=0,
        )
    )

    monkeypatch.setattr(
        cli.Confirm,
        "ask",
        confirm,
    )

    monkeypatch.setattr(
        cli.subprocess,
        "run",
        run,
    )

    monkeypatch.setattr(
        cli.sys.stdin,
        "isatty",
        lambda: True,
    )

    return confirm, run


# =========================================================
# CLI ARGUMENT TESTS
# =========================================================

def test_help(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--help"])

    assert exc.value.code == 0

    output = capsys.readouterr().out

    assert "--static" in output
    assert "--no-install" in output
    assert "--pypi" in output
    assert "--version" in output


def test_version(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])

    assert exc.value.code == 0
    assert "TyposquatShield" in capsys.readouterr().out


@pytest.mark.parametrize(
    "name",
    [
        "",
        "   ",
        "--invalid",
        "requests>=2",
        "requests;echo",
        "a" * 215,
    ],
)
def test_invalid_package_names(name):
    with pytest.raises(SystemExit) as exc:
        cli.main([name, "--no-install"])

    assert exc.value.code == 2


def test_default_assessment(low_risk, mock_api):
    post = mock_api(low_risk)

    result = cli.main([
        "requests",
        "--api-url", API_URL,
        "--no-install",
    ])

    assert result == 0

    payload = post.call_args.kwargs["json"]

    assert payload["package_name"] == "requests"
    assert payload["assessment_context"] == "auto"

    assert not payload.get(
        "include_static_analysis",
        False,
    )


def test_explicit_pypi(low_risk, mock_api):
    post = mock_api(low_risk)

    result = cli.main([
        "requests",
        "--api-url", API_URL,
        "--pypi",
        "--no-install",
    ])

    assert result == 0

    assert (
        post.call_args.kwargs["json"]
        ["assessment_context"] == "pypi"
    )


def test_static_argument(low_risk, mock_api):
    low_risk["static_analysis"]["scan_status"] = "complete"

    post = mock_api(low_risk)

    result = cli.main([
        "requests",
        "--api-url", API_URL,
        "--static",
        "--no-install",
    ])

    assert result == 0

    assert (
        post.call_args.kwargs["json"]
        ["include_static_analysis"] is True
    )


# =========================================================
# RESPONSE AND PRESENTATION TESTS
# =========================================================

@pytest.mark.parametrize(
    "risk",
    ["Low Risk", "Caution", "High Risk"],
)
def test_risk_display(low_risk, risk, capsys):
    low_risk["risk_level"] = risk

    cli.display_assessment(low_risk)

    output = capsys.readouterr().out

    assert risk in output
    assert "ASSESSMENT FINDINGS" in output
    assert "requests" in output


def test_ml_display(low_risk, capsys):
    low_risk["risk_level"] = "Caution"

    low_risk["assessment_status"] = (
        "experimental_ml_completed"
    )

    low_risk["ml_prediction"] = {
        "model_version": "V4",
        "predicted_candidate_group":
            "openssf_exact_version_candidate",
        "openssf_association_score": 0.919,
        "input_feature_count": 461,
    }

    cli.display_assessment(low_risk)

    output = capsys.readouterr().out

    assert "V4 Ensemble" in output
    assert "0.9190" in output
    assert "461" in output
    assert "not a verified" in output


def test_typo_suggestions(low_risk, capsys):
    low_risk["typosquatting"]["suggestions"] = [
        {
            "reference_package": "requests",
            "edit_distance": 1,
            "similarity": 0.875,
            "pattern_code": "character_transposition",
            "pattern_type": "Character transposition",
            "pattern_explanation": "Adjacent characters are reversed.",
        }
    ]

    cli.display_suggestions(low_risk)

    output = capsys.readouterr().out

    assert "requests" in output
    assert "87.5%" in output
    assert "Character transposition" in output


def test_standard_library(mock_api, capsys):
    response = {
        "package": "os",
        "version": None,
        "risk_level": "Not Applicable",
        "assessment_status": "standard_library",
        "assessment_context": "stdlib",
        "advisory_reasons": [
            "Included in the Python standard library."
        ],
    }

    mock_api(response)

    result = cli.main([
        "os",
        "--api-url", API_URL,
        "--no-install",
    ])

    assert result == 0

    output = capsys.readouterr().out

    assert "Python Standard Library" in output
    assert "Not Applicable" in output


def test_explicit_pypi_not_stdlib():
    response = {
        "package": "os",
        "assessment_context": "pypi",
        "metadata_status": "not_found",
    }

    assert not cli.is_stdlib_only_result(
        response,
        force_pypi=True,
    )


def test_completed_static_scan(low_risk, capsys):
    low_risk["static_analysis"] = {
        "scan_status": "complete",
        "artifact_filename": "requests-2.34.2.tar.gz",
        "processed_python_files": 35,
        "features": {
            "static_network_imports": 41,
            "static_network_calls": 125,
        },
        "limitations": [
            "Only Python source files are inspected."
        ],
    }

    cli.display_static_analysis(
        low_risk,
        requested=True,
    )

    output = capsys.readouterr().out

    assert "Completed" in output
    assert "35" in output
    assert "Network-related imports: 41" in output
    assert "Network-related calls: 125" in output


@pytest.mark.parametrize(
    "status, expected",
    [
        ("failed", "Scan unsuccessful"),
        ("partial", "Partially completed"),
        ("not_scanned", "Not scanned"),
    ],
)
def test_incomplete_static_display(
    low_risk,
    status,
    expected,
    capsys,
):
    low_risk["static_analysis"]["scan_status"] = status

    cli.display_static_analysis(
        low_risk,
        requested=True,
    )

    assert expected in capsys.readouterr().out


def test_external_text_rendered_literally(
    low_risk,
    capsys,
):
    low_risk["advisory_reasons"] = [
        "[bold red]External text[/bold red]"
    ]

    cli.display_assessment(low_risk)

    output = capsys.readouterr().out

    assert "[bold red]External text[/bold red]" in output


# =========================================================
# INSTALLATION ELIGIBILITY TESTS
# =========================================================

def test_valid_install_target(low_risk):
    assert (
        cli.get_install_target(low_risk)
        == "requests==2.34.2"
    )


@pytest.mark.parametrize(
    "risk",
    ["Caution", "High Risk", "Not Applicable", "Not Assessed"],
)
def test_non_low_risk_installation_blocked(
    low_risk,
    risk,
):
    low_risk["risk_level"] = risk

    assert cli.get_install_target(low_risk) is None


def test_unavailable_package_blocked(low_risk):
    low_risk["metadata_status"] = "not_found"

    assert cli.get_install_target(low_risk) is None


@pytest.mark.parametrize(
    "version",
    [
        None,
        "",
        "invalid",
        "2.0rc1",
        "2.0.dev1",
        "2.0;echo",
    ],
)
def test_invalid_install_versions(low_risk, version):
    low_risk["version"] = version

    assert cli.get_install_target(low_risk) is None


def test_invalid_install_name(low_risk):
    low_risk["package"] = "requests;echo"

    assert cli.get_install_target(low_risk) is None


def test_metadata_name_mismatch(low_risk):
    low_risk["metadata"]["package_name"] = "other-package"

    assert cli.get_install_target(low_risk) is None


def test_stdlib_installation_blocked(low_risk):
    low_risk["assessment_context"] = "stdlib"

    assert cli.get_install_target(low_risk) is None


def test_declined_installation(
    low_risk,
    installation_mocks,
):
    confirm, run = installation_mocks

    confirm.return_value = False

    result = cli.offer_installation(
        low_risk,
        "requests",
        False,
    )

    assert result == 0

    confirm.assert_called_once()
    assert confirm.call_args.kwargs["default"] is False

    run.assert_not_called()


def test_confirmed_installation(
    low_risk,
    installation_mocks,
):
    confirm, run = installation_mocks

    confirm.return_value = True

    result = cli.offer_installation(
        low_risk,
        "requests",
        False,
    )

    assert result == 0

    run.assert_called_once_with(
        [
            sys.executable,
            "-m",
            "pip",
            "install",
            "requests==2.34.2",
        ],
        check=False,
        shell=False,
    )


def test_no_install_option(
    low_risk,
    installation_mocks,
):
    confirm, run = installation_mocks

    assert cli.offer_installation(
        low_risk,
        "requests",
        True,
    ) == 0

    confirm.assert_not_called()
    run.assert_not_called()


def test_noninteractive_terminal(
    low_risk,
    installation_mocks,
    monkeypatch,
):
    confirm, run = installation_mocks

    monkeypatch.setattr(
        cli.sys.stdin,
        "isatty",
        lambda: False,
    )

    assert cli.offer_installation(
        low_risk,
        "requests",
        False,
    ) == 0

    confirm.assert_not_called()
    run.assert_not_called()


def test_requested_name_mismatch(
    low_risk,
    installation_mocks,
):
    confirm, run = installation_mocks

    assert cli.offer_installation(
        low_risk,
        "different-package",
        False,
    ) == 0

    confirm.assert_not_called()
    run.assert_not_called()


@pytest.mark.parametrize(
    "status",
    ["failed", "partial", "not_scanned"],
)
def test_incomplete_static_prevents_installation(
    low_risk,
    mock_api,
    installation_mocks,
    status,
):
    confirm, run = installation_mocks

    low_risk["static_analysis"]["scan_status"] = status

    mock_api(low_risk)

    assert cli.main([
        "requests",
        "--api-url", API_URL,
        "--static",
    ]) == 0

    confirm.assert_not_called()
    run.assert_not_called()


def test_pip_failure(
    low_risk,
    installation_mocks,
):
    confirm, run = installation_mocks

    confirm.return_value = True

    run.return_value = subprocess.CompletedProcess(
        args=[],
        returncode=1,
    )

    assert cli.offer_installation(
        low_risk,
        "requests",
        False,
    ) == 3


def test_pip_start_failure(
    low_risk,
    installation_mocks,
):
    confirm, run = installation_mocks

    confirm.return_value = True
    run.side_effect = OSError("pip unavailable")

    assert cli.offer_installation(
        low_risk,
        "requests",
        False,
    ) == 3


def test_confirmation_interrupted(
    low_risk,
    installation_mocks,
):
    confirm, run = installation_mocks

    confirm.side_effect = KeyboardInterrupt()

    assert cli.offer_installation(
        low_risk,
        "requests",
        False,
    ) == 0

    run.assert_not_called()


# =========================================================
# API FAILURE AND RESPONSE VALIDATION TESTS
# =========================================================

def test_backend_unavailable(monkeypatch, capsys):
    post = Mock(
        side_effect=httpx.ConnectError(
            "Connection refused"
        )
    )

    monkeypatch.setattr(cli.httpx, "post", post)

    assert cli.main([
        "requests",
        "--api-url", API_URL,
        "--no-install",
    ]) == 2

    assert "Cannot connect" in capsys.readouterr().out


def test_request_timeout(monkeypatch, capsys):
    post = Mock(
        side_effect=httpx.ReadTimeout(
            "Request timed out"
        )
    )

    monkeypatch.setattr(cli.httpx, "post", post)

    assert cli.main([
        "requests",
        "--api-url", API_URL,
        "--no-install",
    ]) == 2

    assert "timed out" in capsys.readouterr().out


@pytest.mark.parametrize(
    "status",
    [400, 404, 422, 500, 503],
)
def test_http_error(mock_api, status, capsys):
    mock_api(
        {"detail": "Test error"},
        status_code=status,
    )

    assert cli.main([
        "requests",
        "--api-url", API_URL,
        "--no-install",
    ]) == 2

    assert f"HTTP {status}" in capsys.readouterr().out


def test_invalid_json(monkeypatch, capsys):
    response = httpx.Response(
        200,
        content=b"not valid JSON",
        request=httpx.Request(
            "POST",
            f"{API_URL}/assess",
        ),
    )

    monkeypatch.setattr(
        cli.httpx,
        "post",
        Mock(return_value=response),
    )

    assert cli.main([
        "requests",
        "--api-url", API_URL,
        "--no-install",
    ]) == 2

    assert "Invalid API response" in capsys.readouterr().out


@pytest.mark.parametrize(
    "field, value",
    [
        ("package", None),
        ("package", "different-package"),
        ("risk_level", "Unknown Risk"),
        ("risk_level", []),
        ("risk_level", {}),
        ("assessment_status", None),
        ("assessment_context", "unknown"),
        ("assessment_context", []),
        ("metadata", []),
        ("ml_prediction", "invalid"),
        ("static_analysis", []),
        ("advisory_reasons", "invalid"),
        ("advisory_reasons", [123]),
    ],
)
def test_malformed_assessment(
    low_risk,
    mock_api,
    installation_mocks,
    field,
    value,
):
    confirm, run = installation_mocks

    response = copy.deepcopy(low_risk)
    response[field] = value

    mock_api(response)

    assert cli.main([
        "requests",
        "--api-url", API_URL,
    ]) == 2

    confirm.assert_not_called()
    run.assert_not_called()


def test_non_object_response(
    mock_api,
    installation_mocks,
):
    confirm, run = installation_mocks

    mock_api(["invalid", "response"])

    assert cli.main([
        "requests",
        "--api-url", API_URL,
    ]) == 2

    confirm.assert_not_called()
    run.assert_not_called()


def test_not_assessed_response(low_risk, mock_api, capsys):
    low_risk.update(version=None, metadata=None, metadata_status="not_found", risk_level="Not Assessed", assessment_status="similarity_only")
    low_risk["typosquatting"] = {"exact_reference_match": False, "potential_typo": False, "suggestions": []}
    mock_api(low_risk)
    assert cli.main(["requests", "--api-url", API_URL, "--no-install"]) == 0
    assert "Not Assessed" in capsys.readouterr().out
    assert cli.get_install_target(low_risk) is None
