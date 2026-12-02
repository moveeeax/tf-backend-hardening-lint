"""Table-driven checks over the committed examples, plus the clearing case for each one.

Every check gets both halves: the finding it must produce, and the edit that must make it
go away. A linter that only proves it fires is a linter nobody can trust to go quiet.
"""

import pytest

from tf_backend_lint.checks import run
from tf_backend_lint.model import build

HARDENED = """
terraform {
  backend "s3" {
    bucket       = "acme-terraform-state"
    key          = "platform/prod/terraform.tfstate"
    region       = "eu-central-1"
    encrypt      = true
    use_lockfile = true
  }
}
"""


def findings_for(sources, **kwargs):
    """Run the checks straight over source strings, no files involved."""
    return run(build(sources), **kwargs)


def ids(findings):
    """Check ids of a findings list, accepting either Finding objects or JSON dicts."""
    return sorted(f["check"] if isinstance(f, dict) else f.check for f in findings)


def test_checks_run_without_touching_the_filesystem():
    findings = findings_for({"envs/prod/main.tf": HARDENED.replace("encrypt      = true", "")})
    assert ids(findings) == ["UNENCRYPTED_S3_BACKEND"]
    assert findings[0].file == "envs/prod/main.tf"
    assert findings[0].directory == "envs/prod"
    assert findings[0].severity == "high"


@pytest.mark.parametrize(
    "directory,expected",
    [
        ("hardened", []),
        ("unencrypted", ["NO_STATE_LOCKING", "UNENCRYPTED_S3_BACKEND"]),
        ("no-locking", ["NO_STATE_LOCKING"]),
        ("local-backend", ["LOCAL_BACKEND_IN_MODULE"]),
        ("missing-backend", ["MISSING_BACKEND"]),
        ("unversioned-bucket", ["UNVERSIONED_BACKEND_BUCKET"]),
        ("tricky", []),
        ("interpolated-vars", []),
        (
            "hardcoded-credentials",
            ["HARDCODED_BACKEND_CREDENTIALS", "HARDCODED_BACKEND_CREDENTIALS"],
        ),
        ("shared-key", ["SHARED_STATE_KEY"]),
    ],
)
def test_examples_produce_exactly_their_findings(example, lint_json, directory, expected):
    code, report, _ = lint_json("--path", example(directory))
    assert sorted(f["check"] for f in report["findings"]) == expected
    assert code == (1 if any(f["severity"] == "high" for f in report["findings"]) else 0)


def test_unencrypted_example_reports_the_backend_line(example, lint_json):
    _, report, _ = lint_json("--path", example("unencrypted"))
    assert {f["line"] for f in report["findings"]} == {4}
    assert all(f["backend_type"] == "s3" for f in report["findings"])
    assert all(f["unverified"] is False for f in report["findings"])


def test_adding_encrypt_and_lockfile_clears_both(write_tf, lint_json):
    bad = write_tf({"main.tf": HARDENED.replace("    encrypt      = true\n", "").replace(
        "    use_lockfile = true\n", ""
    )}, subdir="bad")
    good = write_tf({"main.tf": HARDENED}, subdir="good")
    _, bad_report, _ = lint_json("--path", bad)
    _, good_report, _ = lint_json("--path", good)
    assert ids(bad_report["findings"]) == ["NO_STATE_LOCKING", "UNENCRYPTED_S3_BACKEND"]
    assert good_report["findings"] == []


def test_kms_key_id_counts_as_encryption(write_tf, lint_json):
    source = HARDENED.replace("encrypt      = true", 'kms_key_id   = "arn:aws:kms:eu-central-1:1:key/x"')
    _, report, _ = lint_json("--path", write_tf({"main.tf": source}))
    assert ids(report["findings"]) == []


def test_dynamodb_table_counts_as_locking(write_tf, lint_json):
    source = HARDENED.replace("use_lockfile = true", 'dynamodb_table = "tf-locks"')
    _, report, _ = lint_json("--path", write_tf({"main.tf": source}))
    assert ids(report["findings"]) == []


def test_shared_key_names_both_files_and_clears_on_a_different_key(example, lint_json, write_tf):
    _, report, _ = lint_json("--path", example("shared-key"))
    shared = [f for f in report["findings"] if f["check"] == "SHARED_STATE_KEY"]
    assert len(shared) == 1
    assert shared[0]["related"], "the other directory must be named"
    assert shared[0]["evidence"]["key"] == "platform/terraform.tfstate"

    root = write_tf(
        {
            "a/main.tf": HARDENED,
            "b/main.tf": HARDENED.replace("platform/prod", "platform/staging"),
        }
    )
    _, fixed, _ = lint_json("--path", root)
    assert ids(fixed["findings"]) == []


def test_same_bucket_different_key_is_not_a_finding(write_tf, lint_json):
    root = write_tf(
        {
            "a/main.tf": HARDENED,
            "b/main.tf": HARDENED.replace("platform/prod", "platform/dev"),
        }
    )
    _, report, _ = lint_json("--path", root)
    assert ids(report["findings"]) == []


def test_key_without_env_separation(write_tf, lint_json):
    flat = HARDENED.replace("platform/prod/terraform.tfstate", "terraform.tfstate")
    _, report, _ = lint_json("--path", write_tf({"main.tf": flat}))
    assert ids(report["findings"]) == ["KEY_WITHOUT_ENV_SEPARATION"]

    workspace = HARDENED.replace("platform/prod/terraform.tfstate", "${terraform.workspace}.tfstate")
    _, clean, _ = lint_json("--path", write_tf({"main.tf": workspace}, subdir="ws"))
    assert ids(clean["findings"]) == []


def test_versioning_resource_clears_unversioned_bucket(write_tf, lint_json):
    bucket = """
resource "aws_s3_bucket" "state" {
  bucket = "acme-terraform-state"
}
"""
    versioning = """
resource "aws_s3_bucket_versioning" "state" {
  bucket = aws_s3_bucket.state.id

  versioning_configuration {
    status = "Enabled"
  }
}
"""
    _, report, _ = lint_json("--path", write_tf({"main.tf": HARDENED + bucket}, subdir="bad"))
    assert ids(report["findings"]) == ["UNVERSIONED_BACKEND_BUCKET"]

    _, fixed, _ = lint_json(
        "--path", write_tf({"main.tf": HARDENED + bucket + versioning}, subdir="good")
    )
    assert ids(fixed["findings"]) == []


def test_suspended_versioning_is_still_a_finding(write_tf, lint_json):
    source = (
        HARDENED
        + """
resource "aws_s3_bucket" "state" {
  bucket = "acme-terraform-state"
}

resource "aws_s3_bucket_versioning" "state" {
  bucket = aws_s3_bucket.state.id

  versioning_configuration {
    status = "Suspended"
  }
}
"""
    )
    _, report, _ = lint_json("--path", write_tf({"main.tf": source}))
    assert ids(report["findings"]) == ["UNVERSIONED_BACKEND_BUCKET"]


def test_inline_versioning_block_counts(write_tf, lint_json):
    source = (
        HARDENED
        + """
resource "aws_s3_bucket" "state" {
  bucket = "acme-terraform-state"

  versioning {
    enabled = true
  }
}
"""
    )
    _, report, _ = lint_json("--path", write_tf({"main.tf": source}))
    assert ids(report["findings"]) == []


def test_bucket_not_declared_in_the_tree_is_not_guessed_at(write_tf, lint_json):
    _, report, _ = lint_json("--path", write_tf({"main.tf": HARDENED}))
    assert ids(report["findings"]) == []


def test_variable_default_resolves_for_the_bucket(write_tf, lint_json):
    source = """
variable "state_bucket" {
  default = "acme-var-state"
}

terraform {
  backend "s3" {
    bucket       = var.state_bucket
    key          = "platform/prod/terraform.tfstate"
    encrypt      = true
    use_lockfile = true
  }
}

resource "aws_s3_bucket" "state" {
  bucket = "acme-var-state"
}
"""
    _, report, _ = lint_json("--path", write_tf({"main.tf": source}))
    finding = report["findings"][0]
    assert finding["check"] == "UNVERSIONED_BACKEND_BUCKET"
    assert finding["evidence"]["bucket"] == "acme-var-state"


def test_unresolvable_bucket_says_nothing(write_tf, lint_json):
    source = """
terraform {
  backend "s3" {
    bucket       = local.state_bucket
    key          = "platform/prod/terraform.tfstate"
    encrypt      = true
    use_lockfile = true
  }
}

resource "aws_s3_bucket" "state" {
  bucket = "whatever-it-is"
}
"""
    _, report, _ = lint_json("--path", write_tf({"main.tf": source}))
    assert ids(report["findings"]) == []


def test_local_backend_without_resources_is_fine(write_tf, lint_json):
    source = 'terraform {\n  backend "local" {\n    path = "terraform.tfstate"\n  }\n}\n'
    _, report, _ = lint_json("--path", write_tf({"main.tf": source}))
    assert ids(report["findings"]) == []


def test_module_without_provider_is_not_missing_a_backend(write_tf, lint_json):
    source = 'resource "aws_sqs_queue" "q" {\n  name = "q"\n}\n'
    _, report, _ = lint_json("--path", write_tf({"main.tf": source}))
    assert ids(report["findings"]) == []


def test_redundant_lock_config_is_off_by_default(write_tf, lint_json):
    source = HARDENED.replace("use_lockfile = true", 'dynamodb_table = "tf-locks"\n    use_lockfile = true')
    path = write_tf({"main.tf": source})
    _, default, _ = lint_json("--path", path)
    assert ids(default["findings"]) == []
    _, opted_in, _ = lint_json("--path", path, "--include-redundant")
    assert ids(opted_in["findings"]) == ["REDUNDANT_DYNAMODB_TABLE"]


def test_lock_table_not_declared_only_fires_when_tables_exist(write_tf, lint_json):
    source = (
        HARDENED.replace("use_lockfile = true", 'dynamodb_table = "tf-locks"')
        + """
resource "aws_dynamodb_table" "other" {
  name     = "sessions"
  hash_key = "id"
}
"""
    )
    _, report, _ = lint_json("--path", write_tf({"main.tf": source}))
    assert ids(report["findings"]) == ["LOCK_TABLE_NOT_DECLARED"]


def test_declared_lock_table_clears_the_check(write_tf, lint_json):
    source = (
        HARDENED.replace("use_lockfile = true", 'dynamodb_table = "tf-locks"')
        + """
resource "aws_dynamodb_table" "locks" {
  name     = "tf-locks"
  hash_key = "LockID"
}
"""
    )
    _, report, _ = lint_json("--path", write_tf({"main.tf": source}))
    assert ids(report["findings"]) == []


def test_severity_floor_and_only_skip(example, run_cli):
    code, out, _ = run_cli("--path", example("unencrypted"), "--only", "NO_STATE_LOCKING")
    assert code == 1
    assert "UNENCRYPTED_S3_BACKEND" not in out
    assert "NO_STATE_LOCKING" in out

    code, out, _ = run_cli("--path", example("local-backend"), "--severity", "high")
    assert code == 0
    assert "No backend hardening findings" in out

    code, out, _ = run_cli(
        "--path", example("unencrypted"), "--skip", "NO_STATE_LOCKING,UNENCRYPTED_S3_BACKEND"
    )
    assert code == 0
