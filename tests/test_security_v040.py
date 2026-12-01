
import hashlib
import io
import tarfile
import zipfile
import urllib.request

import pytest
from fastapi.testclient import TestClient

from backend import main
from scripts import static_archive_scanner as scanner
from scripts import batch_static_feature_extraction as downloader


# ==================================================
# ARCHIVE SECURITY
# ==================================================

def make_wheel(path, members, compression=zipfile.ZIP_STORED):
    with zipfile.ZipFile(path, "w", compression=compression) as archive:
        for name, content in members.items():
            archive.writestr(name, content)
    return path


def make_tar(path, name, content):
    with tarfile.open(path, "w:gz") as archive:
        data = content.encode("utf-8")
        member = tarfile.TarInfo(name)
        member.size = len(data)
        archive.addfile(member, io.BytesIO(data))
    return path


def test_sec01_zip_path_traversal(tmp_path):
    folder = tmp_path / "archives"
    folder.mkdir()

    archive = make_wheel(
        folder / "test.whl",
        {"../outside.py": "print('test')"},
    )

    result = scanner.scan_archive(archive)

    assert result["scan_status"] == "complete"
    assert result["processed_python_files"] == 1
    assert not (tmp_path / "outside.py").exists()
    assert list(folder.iterdir()) == [archive]


def test_sec02_tar_path_traversal(tmp_path):
    folder = tmp_path / "archives"
    folder.mkdir()

    archive = make_tar(
        folder / "test.tar.gz",
        "../outside.py",
        "print('test')",
    )

    result = scanner.scan_archive(archive)

    assert result["scan_status"] == "complete"
    assert result["processed_python_files"] == 1
    assert not (tmp_path / "outside.py").exists()
    assert list(folder.iterdir()) == [archive]


def test_sec03_tar_symbolic_link(tmp_path):
    target = tmp_path / "target.py"
    target.write_text("print('test')", encoding="utf-8")

    archive_path = tmp_path / "test.tar.gz"

    with tarfile.open(archive_path, "w:gz") as archive:
        member = tarfile.TarInfo("linked.py")
        member.type = tarfile.SYMTYPE
        member.linkname = str(target)
        archive.addfile(member)

    result = scanner.scan_archive(archive_path)

    assert result["scan_status"] == "complete"
    assert result["processed_python_files"] == 0


def test_sec04_archive_member_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(scanner, "MAX_MEMBERS", 2)

    archive = make_wheel(
        tmp_path / "test.whl",
        {"a.txt": "a", "b.txt": "b", "c.txt": "c"},
    )

    result = scanner.scan_archive(archive)

    assert result["scan_status"] == "failed"
    assert any(
        "member count limit" in error.lower()
        for error in result["errors"]
    )


def test_sec05_total_declared_size(tmp_path, monkeypatch):
    monkeypatch.setattr(scanner, "MAX_TOTAL_DECLARED_BYTES", 10)

    archive = make_wheel(
        tmp_path / "test.whl",
        {"data.txt": "a" * 20},
    )

    result = scanner.scan_archive(archive)

    assert result["scan_status"] == "failed"
    assert any(
        "declared archive size limit" in error.lower()
        for error in result["errors"]
    )


def test_sec06_compression_ratio(tmp_path, monkeypatch):
    monkeypatch.setattr(scanner, "MAX_COMPRESSION_RATIO", 5)

    archive = make_wheel(
        tmp_path / "test.whl",
        {"data.txt": "a" * 1000},
        compression=zipfile.ZIP_DEFLATED,
    )

    result = scanner.scan_archive(archive)

    assert result["scan_status"] == "failed"
    assert any(
        "compression ratio limit" in error.lower()
        for error in result["errors"]
    )


def test_sec07_compressed_archive_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(scanner, "MAX_ARCHIVE_BYTES", 10)

    archive = make_wheel(
        tmp_path / "test.whl",
        {"test.py": "x = 1"},
    )

    result = scanner.scan_archive(archive)

    assert result["scan_status"] == "failed"
    assert any(
        "compressed archive size limit" in error.lower()
        for error in result["errors"]
    )


def test_sec08_python_file_count(tmp_path, monkeypatch):
    monkeypatch.setattr(scanner, "MAX_PYTHON_FILES", 1)

    archive = make_wheel(
        tmp_path / "test.whl",
        {"a.py": "x = 1", "b.py": "y = 2"},
    )

    result = scanner.scan_archive(archive)

    assert result["scan_status"] == "failed"
    assert result["processed_python_files"] == 1
    assert any(
        "python file count limit" in error.lower()
        for error in result["errors"]
    )


def test_sec09_total_python_source(tmp_path, monkeypatch):
    monkeypatch.setattr(scanner, "MAX_TOTAL_SOURCE_BYTES", 10)

    archive = make_wheel(
        tmp_path / "test.whl",
        {"a.py": "x = 123", "b.py": "y = 456"},
    )

    result = scanner.scan_archive(archive)

    assert result["scan_status"] == "failed"
    assert any(
        "total python source limit" in error.lower()
        for error in result["errors"]
    )



def test_sec10_cooperative_timeout(tmp_path, monkeypatch):
    from types import SimpleNamespace

    archive = make_wheel(
        tmp_path / "test.whl",
        {"test.py": "x = 1"},
    )

    clock_values = iter([100.0, 131.0])

    fake_clock = SimpleNamespace(
        monotonic=lambda: next(clock_values, 131.0)
    )

    monkeypatch.setattr(scanner, "time", fake_clock)

    result = scanner.scan_archive(archive)

    assert result["scan_status"] == "failed"

    assert result["processed_python_files"] == 0

    assert any(
        "time limit" in error.lower()
        for error in result["errors"]
    )





def test_sec11_source_not_executed(tmp_path):
    marker = tmp_path / "execution_marker.txt"

    source = (
        f"with open({str(marker)!r}, 'w') as f:\n"
        "    f.write('executed')\n"
    )

    archive = make_wheel(
        tmp_path / "test.whl",
        {"test.py": source},
    )

    result = scanner.scan_archive(archive)

    assert result["scan_status"] == "complete"
    assert result["processed_python_files"] == 1
    assert result["features"]["static_file_calls"] >= 1
    assert not marker.exists()


def test_sec12_invalid_python_syntax(tmp_path):
    archive = make_wheel(
        tmp_path / "test.whl",
        {"invalid.py": "def broken("},
    )

    result = scanner.scan_archive(archive)

    assert result["scan_status"] == "partial"
    assert result["features"]["static_parse_errors"] == 1


# ==================================================
# ARTIFACT DOWNLOAD SECURITY
# ==================================================

def artifact_row(payload):
    return {
        "download_url":
            "https://files.pythonhosted.org/test.whl",
        "sha256": hashlib.sha256(payload).hexdigest(),
        "size_bytes": len(payload),
    }


def mock_download(monkeypatch, payload):
    class FakeOpener:
        def open(self, request, timeout=None):
            return io.BytesIO(payload)

    monkeypatch.setattr(
        urllib.request,
        "build_opener",
        lambda *args, **kwargs: FakeOpener(),
    )


def test_sec13_hash_mismatch(tmp_path, monkeypatch):
    payload = b"synthetic test content"
    row = artifact_row(payload)
    row["sha256"] = "0" * 64

    mock_download(monkeypatch, payload)

    status, _ = downloader.download_verified(
        row, tmp_path / "test.whl"
    )

    assert status == "hash_mismatch"


def test_sec14_size_mismatch(tmp_path, monkeypatch):
    payload = b"synthetic test content"
    row = artifact_row(payload)
    row["size_bytes"] += 1

    mock_download(monkeypatch, payload)

    status, _ = downloader.download_verified(
        row, tmp_path / "test.whl"
    )

    assert status == "size_mismatch"


def test_sec15_untrusted_host(tmp_path):
    row = artifact_row(b"test")
    row["download_url"] = "https://example.invalid/test.whl"

    destination = tmp_path / "test.whl"

    with pytest.raises(ValueError, match="Unapproved"):
        downloader.download_verified(row, destination)

    assert not destination.exists()


def test_sec16_valid_integrity(tmp_path, monkeypatch):
    payload = b"synthetic test content"
    row = artifact_row(payload)

    mock_download(monkeypatch, payload)

    destination = tmp_path / "test.whl"

    status, _ = downloader.download_verified(row, destination)

    assert status == "verified"
    assert destination.read_bytes() == payload


@pytest.mark.parametrize("url", [
    "http://files.pythonhosted.org/test.whl",
    "https://user@files.pythonhosted.org/test.whl",
    "https://files.pythonhosted.org:443/test.whl",
    "https://files.pythonhosted.org/test.whl#fragment",
    "https://files.pythonhosted.org.example.invalid/test.whl",
])
def test_sec17_invalid_artifact_urls(url):
    with pytest.raises(ValueError):
        downloader.validate_url(url)


def test_sec18_redirect_rejected():
    handler = downloader.NoRedirectHandler()

    with pytest.raises(ValueError, match="Redirects"):
        handler.redirect_request(
            None, None, 302, "Found", {},
            "https://example.invalid/test.whl",
        )


def test_sec19_missing_checksum(tmp_path):
    row = artifact_row(b"test")
    row["sha256"] = ""

    status, _ = downloader.download_verified(
        row, tmp_path / "test.whl"
    )

    assert status == "missing_checksum"


def test_sec20_declared_download_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(downloader, "MAX_DOWNLOAD_BYTES", 5)

    row = artifact_row(b"123456789")

    status, _ = downloader.download_verified(
        row, tmp_path / "test.whl"
    )

    assert status == "too_large"


def test_sec21_streamed_download_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(downloader, "MAX_DOWNLOAD_BYTES", 5)

    payload = b"123456789"
    row = artifact_row(payload)
    row["size_bytes"] = None

    mock_download(monkeypatch, payload)

    status, _ = downloader.download_verified(
        row, tmp_path / "test.whl"
    )

    assert status == "too_large"


# ==================================================
# BACKEND FAILURE RECOVERY
# ==================================================

client = TestClient(main.app)


def simulated_failure(*args, **kwargs):
    raise RuntimeError("Controlled test failure")


def test_sec22_ml_runtime_failure(monkeypatch):
    monkeypatch.setattr(
        main, "load_reference_names", lambda: ["requests"]
    )

    monkeypatch.setattr(
        main,
        "analyze_package",
        lambda *args: {
            "potential_typo": False,
            "exact_reference_match": False,
            "suggestions": [],
        },
    )

    async def fake_metadata(name):
        return {
            "package_name": name,
            "version": "1.0.0",
            "summary": "Synthetic test package",
        }

    monkeypatch.setattr(
        main, "fetch_pypi_metadata", fake_metadata
    )

    monkeypatch.setattr(
        main, "assess_with_ml", simulated_failure
    )

    saved = []

    monkeypatch.setattr(
        main, "save_assessment", lambda result: saved.append(result)
    )

    response = client.post(
        "/assess",
        json={
            "package_name": "synthetic-test-package",
            "assessment_context": "pypi",
        },
    )

    assert response.status_code == 503
    assert response.json()["detail"] == (
        "ML assessment is temporarily unavailable."
    )
    assert "Controlled test failure" not in response.text
    assert saved == []


def test_sec23_database_write_failure(monkeypatch):
    monkeypatch.setattr(
        main, "save_assessment", simulated_failure
    )

    response = client.post(
        "/assess",
        json={"package_name": "os"},
    )

    assert response.status_code == 200
    assert response.json()["risk_level"] == "Not Applicable"
    assert "Controlled test failure" not in response.text


def test_sec24_history_list_failure(monkeypatch):
    monkeypatch.setattr(
        main, "list_assessments", simulated_failure
    )

    response = client.get("/assessments")

    assert response.status_code == 503
    assert response.json()["detail"] == (
        "Assessment history is temporarily unavailable."
    )


def test_sec25_history_detail_failure(monkeypatch):
    monkeypatch.setattr(
        main, "get_assessment", simulated_failure
    )

    response = client.get("/assessments/1")

    assert response.status_code == 503
    assert response.json()["detail"] == (
        "Assessment history is temporarily unavailable."
    )


def test_sec26_backend_available_after_failure(monkeypatch):
    monkeypatch.setattr(
        main, "list_assessments", simulated_failure
    )

    failed_response = client.get("/assessments")
    assert failed_response.status_code == 503

    response = client.get("/")

    assert response.status_code == 200
    assert response.json()["status"] == "running"
