import csv
import io
import json
import os

import pytest

from tf_backend_lint.cli import main

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")

HARDENED = """
terraform {
  backend "s3" {
    bucket       = "acme-terraform-state"
    key          = "platform/prod/terraform.tfstate"
    encrypt      = true
    use_lockfile = true
  }
}
"""


def test_clean_tree_prints_one_line_and_exits_zero(example, run_cli):
    code, out, err = run_cli("--path", example("hardened"))
    assert code == 0
    assert out.strip().startswith("No backend hardening findings")
    assert len(out.strip().splitlines()) == 1
    assert err == ""


def test_table_output_has_a_row_per_finding_and_a_tally(example, run_cli):
    code, out, _ = run_cli("--path", example("unencrypted"))
    assert code == 1
    assert "SEVERITY" in out.splitlines()[0]
    assert sum(1 for line in out.splitlines() if "HIGH" in line) == 2
    assert "2 finding(s) (high 2)" in out


def test_verbose_prints_evidence(example, run_cli):
    code, out, _ = run_cli("--path", example("shared-key"), "--verbose")
    assert code == 1
    assert "SHARED_STATE_KEY" in out
    assert "bucket: acme-terraform-state" in out
    assert "also:" in out


def test_json_shape(example, run_cli):
    code, out, _ = run_cli("--path", example("unencrypted"), "--format", "json")
    report = json.loads(out)
    assert code == 1
    assert report["tool"] == "tf-backend-hardening-lint"
    assert report["summary"]["files"] == 1
    assert report["summary"]["backends"] == 1
    assert report["summary"]["counts"] == {"high": 2}
    first = report["findings"][0]
    assert set(first) >= {"check", "severity", "file", "line", "message", "unverified", "title"}


def test_csv_output_parses(example, run_cli):
    code, out, _ = run_cli("--path", example("unencrypted"), "--format", "csv")
    rows = list(csv.DictReader(io.StringIO(out)))
    assert code == 1
    assert len(rows) == 2
    assert rows[0]["severity"] == "high"
    assert rows[0]["backend_type"] == "s3"


def test_sarif_output_is_valid_sarif(example, run_cli):
    code, out, _ = run_cli("--path", example("unencrypted"), "--format", "sarif")
    sarif = json.loads(out)
    assert code == 1
    assert sarif["version"] == "2.1.0"
    run_block = sarif["runs"][0]
    assert run_block["tool"]["driver"]["name"] == "tf-backend-hardening-lint"
    assert len(run_block["tool"]["driver"]["rules"]) == 10
    assert {r["level"] for r in run_block["results"]} == {"error"}
    assert run_block["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 4


def test_stdin_is_linted(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO(HARDENED.replace("    encrypt      = true\n", "")))
    code = main(["--path", "-", "--format", "json"])
    report = json.loads(capsys.readouterr().out)
    assert code == 1
    assert [f["check"] for f in report["findings"]] == ["UNENCRYPTED_S3_BACKEND"]
    assert report["findings"][0]["file"] == "<stdin>"


def test_unparseable_file_warns_and_still_lints_the_rest(write_tf, run_cli):
    broken = open(os.path.join(FIXTURES, "broken", "unclosed.tf"), encoding="utf-8").read()
    path = write_tf({"broken.tf": broken, "good.tf": HARDENED.replace("encrypt      = true", "")})
    code, out, err = run_cli("--path", path)
    assert code == 1
    assert "skipped unparseable file" in err
    assert "unclosed block" in err
    assert "UNENCRYPTED_S3_BACKEND" in out


def test_no_tf_file_exits_two(tmp_path, run_cli):
    code, _, err = run_cli("--path", str(tmp_path))
    assert code == 2
    assert "no .tf file found" in err


def test_unreadable_path_exits_two(run_cli):
    code, _, err = run_cli("--path", "/nope/not/here")
    assert code == 2
    assert "no such path" in err


def test_unknown_check_id_exits_two(example, run_cli):
    code, _, err = run_cli("--path", example("hardened"), "--only", "NOT_A_CHECK")
    assert code == 2
    assert "unknown check id" in err


def test_fail_on_controls_the_exit_code(example, run_cli):
    code, _, _ = run_cli("--path", example("local-backend"), "--fail-on", "medium")
    assert code == 1
    code, _, _ = run_cli("--path", example("local-backend"), "--fail-on", "high")
    assert code == 0
    code, _, _ = run_cli("--path", example("unencrypted"), "--fail-on", "none")
    assert code == 0


def test_exclude_glob_skips_files(write_tf, run_cli):
    path = write_tf({"main.tf": HARDENED.replace("encrypt      = true", ""), "ok.tf": HARDENED})
    code, out, _ = run_cli("--path", path)
    assert code == 1
    code, out, _ = run_cli("--path", path, "--exclude", "main.tf")
    assert code == 0
    assert "No backend hardening findings in 1 file(s)" in out


def test_list_checks_prints_every_id(run_cli):
    code, out, _ = run_cli("--list-checks")
    assert code == 0
    assert len(out.strip().splitlines()) == 10
    assert "UNENCRYPTED_S3_BACKEND" in out


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as exit_info:
        main(["--version"])
    assert exit_info.value.code == 0
    assert "0.1.0" in capsys.readouterr().out


def test_whole_examples_tree_is_deterministic(example, run_cli):
    first = run_cli("--path", example(""), "--format", "json")
    second = run_cli("--path", example(""), "--format", "json")
    assert first == second
    code, out, _ = first
    assert code == 1
    report = json.loads(out)
    assert report["summary"]["directories"] >= 10
    assert len(report["findings"]) >= 8
