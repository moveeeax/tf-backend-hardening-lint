"""The model the checks run against.

Everything is collected before a single check runs, because half the interesting findings
are cross-file: a key reused by two directories, a backend pointing at a bucket declared
three files away, a bucket name that only exists as a variable default.
"""

from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .hcl import Block, HCLSyntaxError, Value, parse

BACKEND_TYPES = ("s3", "local", "gcs", "azurerm", "http", "consul", "kubernetes", "pg", "oss")
CREDENTIAL_ARGS = ("access_key", "secret_key", "token", "secret_access_key")


@dataclass
class Backend:
    file: str
    directory: str
    type: str
    line: int
    args: Dict[str, Value] = field(default_factory=dict)
    supplied: Dict[str, str] = field(default_factory=dict)
    supplied_values: Dict[str, str] = field(default_factory=dict)

    def has(self, name: str) -> bool:
        return name in self.args or name in self.supplied

    def raw(self, name: str) -> str:
        if name in self.args:
            return self.args[name].raw
        return self.supplied_values.get(name, "")

    def truthy(self, name: str) -> bool:
        if name in self.args:
            return self.args[name].is_true
        return str(self.supplied_values.get(name, "")).strip().strip('"').lower() == "true"

    def source_of(self, name: str) -> Optional[str]:
        """Which file proved this argument: the .tf file itself or a backend-config file."""
        if name in self.args:
            return self.file
        return self.supplied.get(name)

    @property
    def declared_args(self) -> List[str]:
        return sorted(set(self.args) | set(self.supplied))


@dataclass
class Resource:
    file: str
    directory: str
    type: str
    name: str
    line: int
    block: Block

    @property
    def address(self) -> str:
        return f"{self.type}.{self.name}"


@dataclass
class Model:
    backends: List[Backend] = field(default_factory=list)
    cloud_blocks: List[Backend] = field(default_factory=list)
    resources: List[Resource] = field(default_factory=list)
    variables: Dict[str, Value] = field(default_factory=dict)
    providers: Dict[str, List[str]] = field(default_factory=dict)
    files: List[str] = field(default_factory=list)
    parse_errors: List[str] = field(default_factory=list)

    @property
    def directories(self) -> List[str]:
        return sorted({os.path.dirname(f) or "." for f in self.files})

    def dir_has_resources(self, directory: str) -> bool:
        return any(r.directory == directory for r in self.resources)

    def dir_has_provider(self, directory: str) -> bool:
        return directory in self.providers

    def dir_backends(self, directory: str) -> List[Backend]:
        return [b for b in self.backends if b.directory == directory]

    def dir_cloud(self, directory: str) -> List[Backend]:
        return [b for b in self.cloud_blocks if b.directory == directory]

    def resources_of(self, rtype: str) -> List[Resource]:
        return [r for r in self.resources if r.type == rtype]

    def resolve(self, value: Optional[Value]) -> Optional[str]:
        """Resolve an expression to a string, following `var.x` defaults one level deep.

        Returns None when the value cannot be proven, which every check treats as
        "say nothing" rather than "assume the worst".
        """
        if value is None:
            return None
        kind = value.kind
        if kind == "string":
            return value.literal
        if kind == "ref":
            return self._var_default(value.raw.strip())
        if kind == "interp":
            return self._interpolate(value.raw.strip()[1:-1])
        return None

    def _var_default(self, ref: str) -> Optional[str]:
        if not ref.startswith("var."):
            return None
        default = self.variables.get(ref[4:])
        if default is None:
            return None
        return default.literal if default.kind == "string" else None

    def _interpolate(self, body: str) -> Optional[str]:
        out = []
        i = 0
        while i < len(body):
            if body.startswith("${", i):
                stop = body.find("}", i)
                if stop < 0:
                    return None
                inner = body[i + 2 : stop].strip()
                resolved = self._var_default(inner)
                if resolved is None:
                    return None
                out.append(resolved)
                i = stop + 1
                continue
            out.append(body[i])
            i += 1
        return "".join(out)


def discover(paths: List[str], exclude: List[str] = ()) -> List[str]:
    """Expand paths into a sorted list of .tf files, honouring --exclude globs."""
    found: List[str] = []
    for path in paths:
        if os.path.isdir(path):
            for root, dirs, names in os.walk(path):
                dirs[:] = [d for d in sorted(dirs) if d not in (".git", ".terraform")]
                for name in sorted(names):
                    if name.endswith(".tf"):
                        found.append(os.path.join(root, name))
        elif os.path.isfile(path):
            found.append(path)
        else:
            raise FileNotFoundError(path)
    kept = []
    for f in found:
        rel = os.path.relpath(f)
        if any(fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(os.path.basename(f), g) for g in exclude):
            continue
        kept.append(f)
    return sorted(dict.fromkeys(kept))


def build(sources: Dict[str, str]) -> Model:
    """Build the model from a {filename: source} mapping."""
    model = Model()
    for filename in sorted(sources):
        text = sources[filename]
        directory = os.path.dirname(filename) or "."
        try:
            blocks = parse(text)
        except HCLSyntaxError as exc:
            model.parse_errors.append(f"{filename}: {exc}")
            continue
        model.files.append(filename)
        for block in blocks:
            if block.type == "terraform":
                _collect_terraform(model, block, filename, directory)
            elif block.type == "resource" and len(block.labels) >= 2:
                model.resources.append(
                    Resource(filename, directory, block.labels[0], block.labels[1], block.line, block)
                )
            elif block.type == "variable" and block.labels:
                if "default" in block.args:
                    model.variables.setdefault(block.labels[0], block.args["default"])
            elif block.type == "provider" and block.labels:
                model.providers.setdefault(directory, []).append(block.labels[0])
    return model


def _collect_terraform(model: Model, block: Block, filename: str, directory: str) -> None:
    for inner in block.blocks:
        if inner.type == "backend":
            btype = inner.labels[0] if inner.labels else ""
            model.backends.append(
                Backend(filename, directory, btype, inner.line, dict(inner.args))
            )
        elif inner.type == "cloud":
            model.cloud_blocks.append(
                Backend(filename, directory, "cloud", inner.line, dict(inner.args))
            )
