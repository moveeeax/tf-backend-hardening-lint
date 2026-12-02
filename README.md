# tf-backend-hardening-lint

[![ci](https://github.com/moveeeax/tf-backend-hardening-lint/actions/workflows/ci.yml/badge.svg)](https://github.com/moveeeax/tf-backend-hardening-lint/actions/workflows/ci.yml)
[![python](https://img.shields.io/badge/python-3.11%20%7C%203.12-blue)](https://www.python.org/)
[![license](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Lint the Terraform `backend` block — the four lines that decide whether a lost state file is a
five-minute restore or an archaeology project. `terraform validate` accepts an S3 backend with no
encryption, no locking and a key named `terraform.tfstate` shared by prod and staging. This catches
that from the HCL text: no `terraform init`, no AWS credentials, no network, no state read.

```console
$ tf-backend-hardening-lint --path examples/unencrypted
SEVERITY  CHECK                   LOCATION                        DETAIL
--------  ----------------------  ------------------------------  -------
HIGH      NO_STATE_LOCKING        examples/unencrypted/main.tf:4  s3 backend has neither dynamodb_table nor use_lockfile = true, so two concurrent applies will overwrite each other's state
HIGH      UNENCRYPTED_S3_BACKEND  examples/unencrypted/main.tf:4  s3 backend has neither encrypt = true nor kms_key_id, so the state object is written without server-side encryption

2 finding(s) (high 2) in 1 file(s), 1 directory(ies).
```

## Install

```bash
pip install git+https://github.com/moveeeax/tf-backend-hardening-lint
```

Or run it straight from a clone, with nothing installed — the package is standard library only:

```bash
python -m tf_backend_lint --path ./terraform
```

## Checks

| id | severity | what it means |
| --- | --- | --- |
| `UNENCRYPTED_S3_BACKEND` | high | s3 backend with neither `encrypt = true` nor `kms_key_id` |
| `NO_STATE_LOCKING` | high | s3 backend with neither `dynamodb_table` nor `use_lockfile = true` |
| `SHARED_STATE_KEY` | high | two directories declare the same `bucket` + `key` |
| `UNVERSIONED_BACKEND_BUCKET` | high | the backend bucket is declared in the scanned tree without versioning |
| `HARDCODED_BACKEND_CREDENTIALS` | high | literal `access_key` / `secret_key` / `token` in the backend block |
| `LOCAL_BACKEND_IN_MODULE` | medium | `backend "local"` in a directory that declares real resources |
| `KEY_WITHOUT_ENV_SEPARATION` | medium | `key` with no path segment and no workspace/environment token |
| `MISSING_BACKEND` | medium | a directory with a provider and resources and no backend at all |
| `LOCK_TABLE_NOT_DECLARED` | low | `dynamodb_table` named, no matching `aws_dynamodb_table` in the tree |
| `REDUNDANT_DYNAMODB_TABLE` | info | both `dynamodb_table` and `use_lockfile = true` (needs `--include-redundant`) |

`tf-backend-hardening-lint --list-checks` prints the same table from the binary.

## How it works

1. **Strip, don't guess.** Comments and heredoc bodies are blanked in place, keeping byte offsets, so
   a commented-out backend is not a finding and reported line numbers still match the file.
2. **Brace matching, not line regex.** `terraform { backend "s3" { ... } }` is nested two levels deep
   and its arguments are routinely multi-line, so the file is split into real blocks with arguments
   kept as raw expressions.
3. **Build the whole model first.** Every backend, `cloud` block, resource and variable default across
   every scanned file, because half the interesting findings are cross-file: a key reused by two
   directories, a bucket declared three files away, a bucket name that only exists as a variable
   default (resolved one level deep).
4. **Then run pure checks.** One function per check id over the frozen model. A check that cannot
   prove something says so instead of asserting it.

### Partial backend configuration is first-class

Plenty of real backends are deliberately incomplete, with `bucket` and `key` injected by
`terraform init -backend-config=`. A linter that ignores that either lies or goes silent. Pass the
file and every argument it supplies is recorded, with its source:

```console
$ tf-backend-hardening-lint --path examples/partial
HIGH  UNENCRYPTED_S3_BACKEND  examples/partial/main.tf:7  [unverified] cannot verify encryption: encrypt is absent and this is a partial backend configuration (missing bucket, key); pass the matching file with --backend-config to prove it

$ tf-backend-hardening-lint --path examples/partial --backend-config examples/partial/prod.s3.tfbackend
No backend hardening findings in 1 file(s) across 1 directory(ies).
```

Inline overrides work the same way: `--backend-config bucket=acme-tfstate`.

## Usage

```bash
# everything under ./terraform
tf-backend-hardening-lint --path ./terraform

# one environment, with its partial config, failing the build on high only
tf-backend-hardening-lint --path ./envs --backend-config envs/prod/prod.s3.tfbackend --fail-on high

# two checks, as SARIF, for code scanning
tf-backend-hardening-lint --path . --format sarif \
  --only UNENCRYPTED_S3_BACKEND,NO_STATE_LOCKING > tf-backend.sarif

# one file, or a pipe
tf-backend-hardening-lint --path backend.tf
cat backend.tf | tf-backend-hardening-lint --path -
```

Flags: `--path` (repeatable, `-` for stdin), `--exclude GLOB`, `--backend-config FILE|KEY=VALUE`,
`--format table|json|csv|sarif`, `--severity` (report floor), `--fail-on high|medium|low|none`,
`--only`/`--skip` by check id, `--include-redundant`, `--verbose`, `--list-checks`.

### Exit codes

| code | meaning |
| --- | --- |
| 0 | nothing at or above `--fail-on` |
| 1 | at least one finding at or above `--fail-on` |
| 2 | the lint could not run: unreadable path, no `.tf` file, unknown check id, missing backend-config file |

An unparseable file is a warning on stderr, not a crash: the rest of the tree is still linted and the
exit code is driven by the findings.

## CI and pre-commit

GitHub Actions:

```yaml
- name: Lint Terraform backends
  run: |
    pip install git+https://github.com/moveeeax/tf-backend-hardening-lint
    tf-backend-hardening-lint --path . --fail-on high
```

`.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/moveeeax/tf-backend-hardening-lint
    rev: v0.1.0
    hooks:
      - id: tf-backend-hardening-lint
```

## Examples

`examples/` is the test corpus, one directory per situation: `hardened` (clean), `unencrypted`,
`no-locking`, `shared-key/{prod,staging}`, `local-backend`, `missing-backend`, `unversioned-bucket`,
`partial` (+ its `.tfbackend`), `interpolated-vars`, `hardcoded-credentials` (placeholder values) and
`tricky` (a commented-out backend and one inside a heredoc, both correctly ignored).

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest -q
ruff check .
```

## License

MIT
