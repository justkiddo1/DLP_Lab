import pytest

from dlp.scanner import ScanStats, find_in_text, scan_path

# Ghép chuỗi để GitHub push protection không tưởng là khóa thật.
AWS = "AKIA" + "QWERTYUIOP123456"
GH = "ghp_" + "a1B2" * 9
JWT = "eyJ" + "hbGciOiJIUzI1NiJ9.eyJ" + "zdWIiOiIxIn0.abc123def"
KEY = "-----BEGIN RSA " + "PRIVATE KEY-----"


@pytest.mark.parametrize("value,rule", [(AWS, "aws_access_key"), (GH, "github_token"),
                                        (JWT, "jwt"), (KEY, "private_key")])
def test_detects(value, rule):
    assert [f.rule_id for f in find_in_text(f"x {value} y")] == [rule]


def test_generic_secret_captures_only_value():
    [f] = find_in_text('DB_PASSWORD="S3cretPass!2026"')
    assert (f.rule_id, f.value) == ("generic_secret", "S3cretPass!2026")


@pytest.mark.parametrize("name", ["SECRET_KEY", "AWS_SECRET_ACCESS_KEY"])
def test_secret_key_variants(name):
    assert [f.rule_id for f in find_in_text(f"{name}=abc123XYZ789")] == ["generic_secret"]


@pytest.mark.parametrize("line", ["password = changeme123", "api_key: your_api_key_1",
                                  "token = get_token_from_env", "password: ********"])
def test_ignores_placeholders(line):
    assert find_in_text(line) == []


@pytest.mark.parametrize("name", [".env", ".env.local", "app.yml"])
def test_scans_config_files(tmp_path, name):
    (tmp_path / name).write_text(f"KEY={AWS}\n")
    assert len(scan_path(tmp_path)) == 1


def test_single_file_read_error_is_recorded(tmp_path, monkeypatch):
    f = tmp_path / "a.txt"
    f.write_text("x")

    def boom(path):
        raise PermissionError("denied")

    monkeypatch.setattr("dlp.scanner.detect_encoding", boom)
    stats = ScanStats()
    assert scan_path(f, stats=stats) == []
    assert len(stats.errors) == 1