"""Command line entry point.

Exit codes are the contract: 0 nothing at or above --fail-on, 1 something, 2 the lint
could not run (unreadable path, no .tf file, bad flag). A traceback is never an answer.
"""

from __future__ import annotations

import argparse
import os
import sys
from typing import Dict, List

from . import __version__
from .backend_config import apply, parse_cli_overrides
from .checks import CHECKS, SEVERITY_ORDER, normalize_ids, run
from .model import build, discover
from .report import explain, render

SEVERITIES = ("high", "medium", "low", "info")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tf-backend-hardening-lint",
        description="Lint Terraform backend and state configuration from the HCL text: "
        "no terraform init, no credentials, no network.",
    )
    parser.add_argument(
        "--path",
        action="append",
        default=[],
        metavar="PATH",
        help="directory or .tf file to lint (repeatable). Use - to read HCL from stdin. "
        "Defaults to the working directory.",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="skip files matching this glob (repeatable)",
    )
    parser.add_argument(
        "--backend-config",
        action="append",
        default=[],
        metavar="FILE|KEY=VALUE",
        help="partial backend configuration file (*.tfbackend, *.hcl) or inline key=value "
        "override, exactly like terraform init -backend-config (repeatable)",
    )
    parser.add_argument("--format", choices=("table", "json", "csv", "sarif"), default="table")
    parser.add_argument(
        "--severity",
        choices=SEVERITIES,
        default="info",
        help="report nothing below this severity (default: info)",
    )
    parser.add_argument(
        "--fail-on",
        choices=SEVERITIES + ("none",),
        default="high",
        help="exit 1 when a finding at this severity or above is present (default: high)",
    )
    parser.add_argument("--only", default="", metavar="IDS", help="run only these check ids")
    parser.add_argument("--skip", default="", metavar="IDS", help="skip these check ids")
    parser.add_argument(
        "--include-redundant",
        action="store_true",
        help="also report informational redundancy checks (REDUNDANT_DYNAMODB_TABLE)",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="print each finding in long form with its evidence instead of a table row",
    )
    parser.add_argument("--list-checks", action="store_true", help="print every check id and exit")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def _read_sources(paths: List[str], exclude: List[str]) -> Dict[str, str]:
    sources: Dict[str, str] = {}
    if "-" in paths:
        sources["<stdin>"] = sys.stdin.read()
        paths = [p for p in paths if p != "-"]
    if paths:
        for filename in discover(paths, exclude):
            with open(filename, "r", encoding="utf-8") as handle:
                sources[os.path.relpath(filename)] = handle.read()
    return sources


def main(argv: List[str] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_checks:
        from .checks import CHECK_SEVERITY, CHECK_TITLES

        for check in sorted(CHECKS):
            print(f"{check:32} {CHECK_SEVERITY[check]:7} {CHECK_TITLES[check]}")
        return 0

    try:
        only = normalize_ids(args.only)
        skip = normalize_ids(args.skip)
    except ValueError as exc:
        print(f"tf-backend-hardening-lint: {exc}", file=sys.stderr)
        return 2

    paths = args.path or ["."]
    try:
        sources = _read_sources(paths, args.exclude)
    except FileNotFoundError as exc:
        print(f"tf-backend-hardening-lint: no such path: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"tf-backend-hardening-lint: cannot read input: {exc}", file=sys.stderr)
        return 2

    if not sources:
        print(
            "tf-backend-hardening-lint: no .tf file found in " + ", ".join(paths),
            file=sys.stderr,
        )
        return 2

    model = build(sources)
    for error in model.parse_errors:
        print(f"tf-backend-hardening-lint: warning: skipped unparseable file {error}", file=sys.stderr)

    config_files = [c for c in args.backend_config if "=" not in c or os.path.exists(c)]
    inline = parse_cli_overrides([c for c in args.backend_config if c not in config_files])
    try:
        apply(model, config_files, inline)
    except OSError as exc:
        print(f"tf-backend-hardening-lint: cannot read backend config: {exc}", file=sys.stderr)
        return 2

    findings = run(
        model,
        only=only,
        skip=skip,
        severity_floor=args.severity,
        include_redundant=args.include_redundant,
    )

    counts = {sev: sum(1 for f in findings if f.severity == sev) for sev in SEVERITIES}
    summary = {
        "files": len(model.files),
        "directories": len(model.directories),
        "backends": len(model.backends),
        "skipped_files": len(model.parse_errors),
        "counts": {k: v for k, v in counts.items() if v},
        "backend_config": config_files,
    }

    if args.verbose and args.format == "table" and findings:
        print(explain(findings))
    else:
        print(render(findings, args.format, summary))

    if args.fail_on == "none":
        return 0
    floor = SEVERITY_ORDER[args.fail_on]
    return 1 if any(SEVERITY_ORDER[f.severity] >= floor for f in findings) else 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
