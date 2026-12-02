"""The checks. Pure functions over a built model, one function per check id.

Two rules hold everywhere in this file. A check never guesses: if an argument resolves to
an expression the parser cannot prove, the check either says nothing or says explicitly
that it could not verify it. And a check never reports the same fact twice — a missing
backend is MISSING_BACKEND, an explicit local one is LOCAL_BACKEND_IN_MODULE, never both.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .backend_config import is_partial, partial_reason
from .model import CREDENTIAL_ARGS, Backend, Model

SEVERITY_ORDER = {"high": 3, "medium": 2, "low": 1, "info": 0}

ENV_TOKENS = (
    "terraform.workspace",
    "workspace",
    "env",
    "environment",
    "stage",
    "prod",
    "production",
    "staging",
    "dev",
    "test",
    "qa",
    "sandbox",
)

CHECK_SEVERITY = {
    "UNENCRYPTED_S3_BACKEND": "high",
    "NO_STATE_LOCKING": "high",
    "SHARED_STATE_KEY": "high",
    "UNVERSIONED_BACKEND_BUCKET": "high",
    "HARDCODED_BACKEND_CREDENTIALS": "high",
    "LOCAL_BACKEND_IN_MODULE": "medium",
    "KEY_WITHOUT_ENV_SEPARATION": "medium",
    "MISSING_BACKEND": "medium",
    "LOCK_TABLE_NOT_DECLARED": "low",
    "REDUNDANT_DYNAMODB_TABLE": "info",
}

CHECK_TITLES = {
    "UNENCRYPTED_S3_BACKEND": "S3 backend writes state without server-side encryption",
    "NO_STATE_LOCKING": "S3 backend has no state locking",
    "SHARED_STATE_KEY": "Two directories write state to the same bucket and key",
    "UNVERSIONED_BACKEND_BUCKET": "Backend bucket is declared without versioning",
    "HARDCODED_BACKEND_CREDENTIALS": "Credentials are hardcoded in the backend block",
    "LOCAL_BACKEND_IN_MODULE": "Local backend next to real resources",
    "KEY_WITHOUT_ENV_SEPARATION": "State key has no environment separation",
    "MISSING_BACKEND": "Root module has no backend block",
    "LOCK_TABLE_NOT_DECLARED": "Lock table is named but not declared in the scanned tree",
    "REDUNDANT_DYNAMODB_TABLE": "Both dynamodb_table and use_lockfile are set",
}

DEFAULT_OFF = ("REDUNDANT_DYNAMODB_TABLE",)


@dataclass
class Finding:
    check: str
    severity: str
    file: str
    line: int
    message: str
    argument: Optional[str] = None
    backend_type: Optional[str] = None
    directory: Optional[str] = None
    unverified: bool = False
    related: List[str] = field(default_factory=list)
    evidence: Dict[str, str] = field(default_factory=dict)

    @property
    def title(self) -> str:
        return CHECK_TITLES.get(self.check, self.check)

    def as_dict(self) -> Dict:
        return {
            "check": self.check,
            "title": self.title,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
            "directory": self.directory,
            "backend_type": self.backend_type,
            "argument": self.argument,
            "message": self.message,
            "unverified": self.unverified,
            "related": self.related,
            "evidence": self.evidence,
        }


def _finding(check: str, backend: Backend, message: str, **kwargs) -> Finding:
    return Finding(
        check=check,
        severity=CHECK_SEVERITY[check],
        file=backend.file,
        line=backend.line,
        message=message,
        backend_type=backend.type,
        directory=backend.directory,
        **kwargs,
    )


def check_unencrypted_s3_backend(model: Model) -> List[Finding]:
    out = []
    for backend in model.backends:
        if backend.type != "s3":
            continue
        if backend.truthy("encrypt") or backend.has("kms_key_id") or backend.has("sse_customer_key"):
            continue
        if is_partial(backend):
            out.append(
                _finding(
                    "UNENCRYPTED_S3_BACKEND",
                    backend,
                    "cannot verify encryption: encrypt is absent and this is a partial "
                    f"backend configuration (missing {', '.join(partial_reason(backend))}); "
                    "pass the matching file with --backend-config to prove it",
                    argument="encrypt",
                    unverified=True,
                )
            )
            continue
        out.append(
            _finding(
                "UNENCRYPTED_S3_BACKEND",
                backend,
                "s3 backend has neither encrypt = true nor kms_key_id, so the state object "
                "is written without server-side encryption",
                argument="encrypt",
            )
        )
    return out


def check_no_state_locking(model: Model) -> List[Finding]:
    out = []
    for backend in model.backends:
        if backend.type != "s3":
            continue
        if backend.has("dynamodb_table") or backend.truthy("use_lockfile"):
            continue
        if is_partial(backend):
            out.append(
                _finding(
                    "NO_STATE_LOCKING",
                    backend,
                    "cannot verify locking: neither dynamodb_table nor use_lockfile is in "
                    "the block and this is a partial backend configuration; pass the "
                    "matching file with --backend-config to prove it",
                    argument="dynamodb_table",
                    unverified=True,
                )
            )
            continue
        out.append(
            _finding(
                "NO_STATE_LOCKING",
                backend,
                "s3 backend has neither dynamodb_table nor use_lockfile = true, so two "
                "concurrent applies will overwrite each other's state",
                argument="dynamodb_table",
            )
        )
    return out


def check_hardcoded_backend_credentials(model: Model) -> List[Finding]:
    out = []
    for backend in model.backends:
        for name in CREDENTIAL_ARGS:
            value = backend.args.get(name)
            if value is None or value.kind != "string":
                continue
            literal = value.literal or ""
            if not literal:
                continue
            out.append(
                Finding(
                    check="HARDCODED_BACKEND_CREDENTIALS",
                    severity=CHECK_SEVERITY["HARDCODED_BACKEND_CREDENTIALS"],
                    file=backend.file,
                    line=value.line,
                    message=f"{name} is a literal string inside the backend block; it ends up "
                    "in version control and in every .terraform/terraform.tfstate copy",
                    argument=name,
                    backend_type=backend.type,
                    directory=backend.directory,
                    evidence={"length": str(len(literal))},
                )
            )
    return out


def check_local_backend_in_module(model: Model) -> List[Finding]:
    out = []
    for backend in model.backends:
        if backend.type != "local":
            continue
        if not model.dir_has_resources(backend.directory):
            continue
        out.append(
            _finding(
                "LOCAL_BACKEND_IN_MODULE",
                backend,
                "local backend in a directory that declares real resources: the state lives "
                "on whichever machine ran apply last, and two pipelines cannot share it",
            )
        )
    return out


def check_missing_backend(model: Model) -> List[Finding]:
    out = []
    for directory in model.directories:
        if model.dir_backends(directory) or model.dir_cloud(directory):
            continue
        if not (model.dir_has_resources(directory) and model.dir_has_provider(directory)):
            continue
        resources = [r for r in model.resources if r.directory == directory]
        anchor = min(resources, key=lambda r: (r.file, r.line))
        out.append(
            Finding(
                check="MISSING_BACKEND",
                severity=CHECK_SEVERITY["MISSING_BACKEND"],
                file=anchor.file,
                line=anchor.line,
                message=f"{directory} declares a provider and {len(resources)} resource(s) but no "
                "backend block, so state defaults to a local terraform.tfstate",
                directory=directory,
                evidence={"resources": str(len(resources))},
            )
        )
    return out


def check_shared_state_key(model: Model) -> List[Finding]:
    groups: Dict[tuple, List[Backend]] = {}
    for backend in model.backends:
        if backend.type != "s3":
            continue
        bucket = _resolved(model, backend, "bucket")
        key = _resolved(model, backend, "key")
        if not bucket or not key:
            continue
        groups.setdefault((bucket, key), []).append(backend)
    out = []
    for (bucket, key), backends in sorted(groups.items()):
        directories = {b.directory for b in backends}
        if len(directories) < 2:
            continue
        ordered = sorted(backends, key=lambda b: (b.file, b.line))
        first = ordered[0]
        others = ", ".join(f"{b.file}:{b.line}" for b in ordered[1:])
        out.append(
            _finding(
                "SHARED_STATE_KEY",
                first,
                f"bucket {bucket} and key {key} are declared by {len(directories)} "
                f"directories (also at {others}): these configurations write to one state "
                "object, so whichever applies last owns it",
                argument="key",
                related=[b.file for b in ordered[1:]],
                evidence={"bucket": bucket, "key": key},
            )
        )
    return out


def check_key_without_env_separation(model: Model) -> List[Finding]:
    out = []
    for backend in model.backends:
        if backend.type != "s3":
            continue
        raw = backend.raw("key")
        key = _resolved(model, backend, "key")
        if not backend.has("key"):
            continue
        haystack = f"{raw} {key or ''}".lower()
        if "/" in (key or raw):
            continue
        if any(token in haystack for token in ENV_TOKENS):
            continue
        if key is None and "${" in raw:
            continue
        out.append(
            _finding(
                "KEY_WITHOUT_ENV_SEPARATION",
                backend,
                f"state key {key or raw.strip()} has no path segment and no workspace or "
                "environment token, so a forgotten -backend-config points staging at the "
                "same object as prod",
                argument="key",
                evidence={"key": key or raw.strip()},
            )
        )
    return out


def check_unversioned_backend_bucket(model: Model) -> List[Finding]:
    buckets = _declared_buckets(model)
    out = []
    for backend in model.backends:
        if backend.type != "s3":
            continue
        name = _resolved(model, backend, "bucket")
        if not name or name not in buckets:
            continue
        resource = buckets[name]
        if _versioning_enabled(model, resource):
            continue
        out.append(
            _finding(
                "UNVERSIONED_BACKEND_BUCKET",
                backend,
                f"backend bucket {name} is declared in this tree "
                f"({resource.file}:{resource.line}) with no versioning, so a corrupted or "
                "truncated state push has nothing to roll back to",
                argument="bucket",
                related=[resource.file],
                evidence={"bucket": name, "resource": resource.address},
            )
        )
    return out


def check_lock_table_not_declared(model: Model) -> List[Finding]:
    tables = set()
    for resource in model.resources_of("aws_dynamodb_table"):
        literal = model.resolve(resource.block.args.get("name"))
        if literal:
            tables.add(literal)
        tables.add(resource.address)
    out = []
    for backend in model.backends:
        if backend.type != "s3" or not backend.has("dynamodb_table"):
            continue
        if backend.source_of("dynamodb_table") != backend.file:
            continue
        name = _resolved(model, backend, "dynamodb_table")
        if name is None or name in tables:
            continue
        if not model.resources_of("aws_dynamodb_table"):
            continue
        out.append(
            _finding(
                "LOCK_TABLE_NOT_DECLARED",
                backend,
                f"lock table {name} is referenced by the backend but no aws_dynamodb_table "
                "with that name is declared in the scanned tree",
                argument="dynamodb_table",
                evidence={"table": name},
            )
        )
    return out


def check_redundant_dynamodb_table(model: Model) -> List[Finding]:
    out = []
    for backend in model.backends:
        if backend.type != "s3":
            continue
        if backend.has("dynamodb_table") and backend.truthy("use_lockfile"):
            out.append(
                _finding(
                    "REDUNDANT_DYNAMODB_TABLE",
                    backend,
                    "both dynamodb_table and use_lockfile = true are set; S3 native locking "
                    "makes the table redundant once every writer is on Terraform 1.10+",
                    argument="use_lockfile",
                )
            )
    return out


CHECKS = {
    "UNENCRYPTED_S3_BACKEND": check_unencrypted_s3_backend,
    "NO_STATE_LOCKING": check_no_state_locking,
    "HARDCODED_BACKEND_CREDENTIALS": check_hardcoded_backend_credentials,
    "LOCAL_BACKEND_IN_MODULE": check_local_backend_in_module,
    "MISSING_BACKEND": check_missing_backend,
    "SHARED_STATE_KEY": check_shared_state_key,
    "KEY_WITHOUT_ENV_SEPARATION": check_key_without_env_separation,
    "UNVERSIONED_BACKEND_BUCKET": check_unversioned_backend_bucket,
    "LOCK_TABLE_NOT_DECLARED": check_lock_table_not_declared,
    "REDUNDANT_DYNAMODB_TABLE": check_redundant_dynamodb_table,
}


def run(
    model: Model,
    only: List[str] = (),
    skip: List[str] = (),
    severity_floor: str = "info",
    include_redundant: bool = False,
) -> List[Finding]:
    enabled = []
    for check in CHECKS:
        if only and check not in only:
            continue
        if check in skip:
            continue
        if check in DEFAULT_OFF and not include_redundant and check not in (only or ()):
            continue
        enabled.append(check)
    findings: List[Finding] = []
    for check in enabled:
        findings.extend(CHECKS[check](model))
    floor = SEVERITY_ORDER[severity_floor]
    findings = [f for f in findings if SEVERITY_ORDER[f.severity] >= floor]
    return sorted(
        findings,
        key=lambda f: (-SEVERITY_ORDER[f.severity], f.file, f.line, f.check),
    )


def worst(findings: List[Finding]) -> Optional[str]:
    if not findings:
        return None
    return max(findings, key=lambda f: SEVERITY_ORDER[f.severity]).severity


def _resolved(model: Model, backend: Backend, name: str) -> Optional[str]:
    if name in backend.args:
        return model.resolve(backend.args[name])
    return backend.supplied_values.get(name)


def _declared_buckets(model: Model):
    buckets = {}
    for resource in model.resources_of("aws_s3_bucket"):
        literal = model.resolve(resource.block.args.get("bucket"))
        if literal:
            buckets[literal] = resource
    return buckets


def _versioning_enabled(model: Model, resource) -> bool:
    inline = resource.block.first("versioning")
    if inline is not None:
        enabled = inline.args.get("enabled")
        if enabled is None or enabled.is_true:
            return True
    address = resource.address
    name_literal = model.resolve(resource.block.args.get("bucket"))
    for versioning in model.resources_of("aws_s3_bucket_versioning"):
        target = versioning.block.args.get("bucket")
        if target is None:
            continue
        raw = target.raw
        matches = address in raw or (name_literal and model.resolve(target) == name_literal)
        if not matches:
            continue
        config = versioning.block.first("versioning_configuration")
        status = None
        if config is not None:
            status = model.resolve(config.args.get("status"))
        if status is None or str(status).lower() == "enabled":
            return True
    return False


def normalize_ids(raw: str) -> List[str]:
    """Split a comma/space separated --only/--skip value and validate every id."""
    if not raw:
        return []
    ids = [part for part in re.split(r"[,\s]+", raw.strip()) if part]
    unknown = [i for i in ids if i.upper() not in CHECKS]
    if unknown:
        raise ValueError("unknown check id(s): " + ", ".join(unknown))
    return [i.upper() for i in ids]


def relative(path: str) -> str:
    try:
        return os.path.relpath(path)
    except ValueError:
        return path
