"""Partial backend configuration: the difference between proof and a guess."""

import os

from tf_backend_lint.backend_config import parse_backend_config, parse_cli_overrides

PARTIAL = 'terraform {\n  backend "s3" {}\n}\n'


def test_parse_backend_config_reads_quoted_and_bare_values():
    parsed = parse_backend_config(
        '# prod\nbucket       = "acme-terraform-state"\nkey = "apps/prod/terraform.tfstate"\n'
        "encrypt      = true\nuse_lockfile = true\n\n"
    )
    assert parsed == {
        "bucket": "acme-terraform-state",
        "key": "apps/prod/terraform.tfstate",
        "encrypt": "true",
        "use_lockfile": "true",
    }


def test_parse_cli_overrides():
    assert parse_cli_overrides(["bucket=acme", 'key="a/b"', "junk"]) == {"bucket": "acme", "key": "a/b"}


def test_partial_backend_without_config_reports_unverified(example, lint_json):
    code, report, _ = lint_json("--path", example("partial"))
    checks = sorted(f["check"] for f in report["findings"])
    assert checks == ["NO_STATE_LOCKING", "UNENCRYPTED_S3_BACKEND"]
    assert all(f["unverified"] is True for f in report["findings"])
    assert all("cannot verify" in f["message"] for f in report["findings"])
    assert all(f["severity"] == "high" for f in report["findings"]), "severity is unchanged"
    assert code == 1


def test_partial_backend_with_config_is_clean_and_records_the_source(example, lint_json):
    config = os.path.join(example("partial"), "prod.s3.tfbackend")
    code, report, _ = lint_json("--path", example("partial"), "--backend-config", config)
    assert report["findings"] == []
    assert report["summary"]["backend_config"] == [config]
    assert code == 0


def test_inline_override_satisfies_the_block(write_tf, lint_json):
    path = write_tf({"main.tf": PARTIAL})
    code, report, _ = lint_json(
        "--path",
        path,
        "--backend-config",
        "bucket=acme-terraform-state",
        "--backend-config",
        "key=apps/prod/terraform.tfstate",
        "--backend-config",
        "encrypt=true",
        "--backend-config",
        "use_lockfile=true",
    )
    assert report["findings"] == []
    assert code == 0


def test_config_file_that_omits_hardening_is_a_proven_finding(write_tf, lint_json, tmp_path):
    path = write_tf({"main.tf": PARTIAL})
    config = tmp_path / "weak.s3.tfbackend"
    config.write_text(
        'bucket = "acme-terraform-state"\nkey = "apps/prod/terraform.tfstate"\n', encoding="utf-8"
    )
    code, report, _ = lint_json("--path", path, "--backend-config", str(config))
    assert sorted(f["check"] for f in report["findings"]) == [
        "NO_STATE_LOCKING",
        "UNENCRYPTED_S3_BACKEND",
    ]
    assert all(f["unverified"] is False for f in report["findings"]), "bucket+key make it provable"
    assert code == 1


def test_missing_config_file_exits_two(write_tf, run_cli):
    path = write_tf({"main.tf": PARTIAL})
    code, _, err = run_cli("--path", path, "--backend-config", "/nonexistent/prod.s3.tfbackend")
    assert code == 2
    assert "cannot read backend config" in err
