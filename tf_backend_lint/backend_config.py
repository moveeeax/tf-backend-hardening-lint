"""Partial backend configuration files (`-backend-config=prod.s3.tfbackend`).

Half of all real S3 backends are deliberately incomplete in the HCL, with bucket and key
injected at init time. A linter that ignores that either lies ("no bucket!") or has to go
silent. So the files are first-class input: pass them with --backend-config and every
argument they supply is recorded, with the file that supplied it, before the checks run.
"""

from __future__ import annotations

import os
import re
from typing import Dict, List, Tuple

from .model import Backend, Model

_ARG = re.compile(r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?)\s*$')


def parse_backend_config(text: str) -> Dict[str, str]:
    """Read `name = value` lines. Values keep their raw form minus surrounding quotes."""
    out: Dict[str, str] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            continue
        match = _ARG.match(line)
        if not match:
            continue
        name, raw = match.group(1), match.group(2)
        raw = raw.split("#", 1)[0].strip() if not raw.startswith('"') else raw
        if raw.startswith('"') and raw.endswith('"') and len(raw) >= 2:
            raw = raw[1:-1]
        out[name] = raw
    return out


def parse_cli_overrides(pairs: List[str]) -> Dict[str, str]:
    """Read `-backend-config=key=value` style inline overrides."""
    out: Dict[str, str] = {}
    for pair in pairs:
        if "=" not in pair:
            continue
        name, _, raw = pair.partition("=")
        out[name.strip()] = raw.strip().strip('"')
    return out


def apply(model: Model, config_files: List[str], inline: Dict[str, str] = None) -> List[str]:
    """Merge backend-config input into the model. Returns the files actually read.

    A config file is attached to the backends in its own directory when there are any;
    otherwise it is attached to every incomplete backend in the scan, since that is what
    `terraform init -backend-config=` does from whichever directory you run it in.
    """
    read: List[str] = []
    for path in config_files or []:
        with open(path, "r", encoding="utf-8") as handle:
            values = parse_backend_config(handle.read())
        read.append(path)
        directory = os.path.dirname(path) or "."
        targets = [b for b in model.backends if b.directory == directory]
        if not targets:
            targets = [b for b in model.backends if is_partial(b)]
        for backend in targets:
            for name, value in values.items():
                if name in backend.args:
                    continue
                backend.supplied[name] = path
                backend.supplied_values[name] = value
    for name, value in (inline or {}).items():
        for backend in model.backends:
            if name in backend.args:
                continue
            backend.supplied[name] = "<command line>"
            backend.supplied_values[name] = value
    return read


def is_partial(backend: Backend) -> bool:
    """True when the block cannot stand on its own, so init must be supplying the rest."""
    if backend.type != "s3":
        return not backend.args
    return not (backend.has("bucket") and backend.has("key"))


def partial_reason(backend: Backend) -> Tuple[str, ...]:
    missing = [name for name in ("bucket", "key") if not backend.has(name)]
    return tuple(missing)
