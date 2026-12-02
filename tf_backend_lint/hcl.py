"""Text-level HCL reader.

Terraform's backend block is nested two levels deep and its arguments are routinely
multi-line, so a line regex is the wrong tool. This module strips comments and heredoc
bodies first (keeping byte offsets, so line numbers stay true), then splits blocks by
brace matching and reads arguments as raw expressions that the model layer classifies.

Nothing here understands Terraform semantics: no interpolation evaluation, no provider
knowledge, no file loading. That keeps the parser testable on strings.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Tuple

__all__ = ["HCLSyntaxError", "Block", "Value", "parse", "strip_noise"]

_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_.\-]*")
_HEREDOC = re.compile(r"<<[-~]?[ \t]*([A-Za-z_][A-Za-z0-9_]*)")


class HCLSyntaxError(ValueError):
    """Raised when braces or quotes do not close. The caller skips the file and warns."""


@dataclass(frozen=True)
class Value:
    """One argument expression, kept raw so the checks can tell apart kinds of value."""

    raw: str
    line: int

    @property
    def kind(self) -> str:
        raw = self.raw.strip()
        if not raw:
            return "unknown"
        if raw.startswith("<<"):
            return "heredoc"
        if raw.startswith('"') and raw.endswith('"') and len(raw) >= 2:
            return "interp" if "${" in raw else "string"
        if raw in ("true", "false"):
            return "bool"
        if re.fullmatch(r"-?\d+(\.\d+)?", raw):
            return "number"
        if raw.startswith("[") or raw.startswith("{"):
            return "collection"
        if _IDENT.fullmatch(raw):
            return "ref"
        return "unknown"

    @property
    def literal(self):
        """The string/bool/number value when the expression is a plain literal."""
        kind = self.kind
        raw = self.raw.strip()
        if kind == "string":
            return _unescape(raw[1:-1])
        if kind == "bool":
            return raw == "true"
        if kind == "number":
            return float(raw) if "." in raw else int(raw)
        return None

    @property
    def is_true(self) -> bool:
        return self.literal is True or (self.kind == "string" and self.literal == "true")

    def refs(self) -> List[str]:
        """Every `a.b.c` style reference in the expression, inside or outside `${}`."""
        return _IDENT.findall(self.raw)


@dataclass
class Block:
    type: str
    labels: List[str] = field(default_factory=list)
    line: int = 0
    args: Dict[str, Value] = field(default_factory=dict)
    blocks: List["Block"] = field(default_factory=list)

    @property
    def address(self) -> str:
        return ".".join([self.type, *self.labels])

    def find(self, btype: str, label: str = None) -> List["Block"]:
        out = []
        for b in self.blocks:
            if b.type != btype:
                continue
            if label is not None and (not b.labels or b.labels[0] != label):
                continue
            out.append(b)
        return out

    def first(self, btype: str, label: str = None):
        found = self.find(btype, label)
        return found[0] if found else None


def _unescape(text: str) -> str:
    return (
        text.replace("\\n", "\n")
        .replace("\\t", "\t")
        .replace('\\"', '"')
        .replace("\\\\", "\\")
    )


def strip_noise(text: str) -> str:
    """Blank comments and heredoc bodies in place, preserving length and newlines.

    Preserving length is the point: every line number reported later is computed from an
    offset into this string, so it has to line up with the original file.
    """
    out = list(text)
    length = len(text)

    def blank(start: int, stop: int) -> None:
        for k in range(start, min(stop, length)):
            if out[k] != "\n":
                out[k] = " "

    i = 0
    while i < length:
        char = text[i]
        if char == '"':
            i = _end_of_string(text, i, length, strict=False)
            continue
        if char == "#" or (char == "/" and text.startswith("//", i)):
            stop = text.find("\n", i)
            stop = length if stop < 0 else stop
            blank(i, stop)
            i = stop
            continue
        if text.startswith("/*", i):
            stop = text.find("*/", i + 2)
            stop = length if stop < 0 else stop + 2
            blank(i, stop)
            i = stop
            continue
        if text.startswith("<<", i):
            match = _HEREDOC.match(text, i)
            if match:
                tag = match.group(1)
                body_start = match.end()
                closer = re.compile(r"^[ \t]*" + re.escape(tag) + r"[ \t]*$", re.M)
                found = closer.search(text, body_start)
                stop = found.end() if found else length
                blank(body_start, stop)
                i = stop
                continue
        i += 1
    return "".join(out)


def _end_of_string(text: str, start: int, length: int, strict: bool = True) -> int:
    """Index just past the closing quote of the string opening at `start`."""
    i = start + 1
    while i < length:
        if text[i] == "\\":
            i += 2
            continue
        if text[i] == '"':
            return i + 1
        if text[i] == "\n":
            break
        i += 1
    if strict:
        raise HCLSyntaxError(f"unterminated string at offset {start}")
    return min(i + 1, length)


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _match_brace(text: str, open_at: int, end: int) -> int:
    """Index just past the `}` matching the `{` at `open_at`."""
    depth = 0
    i = open_at
    while i < end:
        char = text[i]
        if char == '"':
            i = _end_of_string(text, i, end)
            continue
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    raise HCLSyntaxError(f"unclosed block opened at line {_line_of(text, open_at)}")


def _read_value(text: str, start: int, end: int) -> Tuple[str, int]:
    """Read one argument expression: up to a newline at bracket depth zero."""
    i = start
    depth = 0
    while i < end and text[i] in " \t":
        i += 1
    begin = i
    while i < end:
        char = text[i]
        if char == '"':
            i = _end_of_string(text, i, end)
            continue
        if char in "([{":
            depth += 1
        elif char in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif char == "\n" and depth == 0:
            break
        i += 1
    return text[begin:i], i


def _parse_items(text: str, start: int, end: int) -> Tuple[Dict[str, Value], List[Block]]:
    args: Dict[str, Value] = {}
    blocks: List[Block] = []
    i = start
    while i < end:
        char = text[i]
        if char in " \t\r\n,;":
            i += 1
            continue
        head: List[str] = []
        line = _line_of(text, i)
        while i < end:
            if text[i] in " \t":
                i += 1
                continue
            if text[i] == '"':
                stop = _end_of_string(text, i, end)
                head.append(text[i + 1 : stop - 1])
                i = stop
                continue
            match = _IDENT.match(text, i)
            if match and match.end() <= end:
                head.append(match.group(0))
                i = match.end()
                continue
            break
        if i >= end:
            break
        if text[i] == "=" and not text.startswith("==", i):
            raw, i = _read_value(text, i + 1, end)
            if head:
                args[head[0]] = Value(raw.strip(), line)
            continue
        if text[i] == "{":
            stop = _match_brace(text, i, end)
            inner_args, inner_blocks = _parse_items(text, i + 1, stop - 1)
            blocks.append(
                Block(
                    type=head[0] if head else "",
                    labels=head[1:],
                    line=line,
                    args=inner_args,
                    blocks=inner_blocks,
                )
            )
            i = stop
            continue
        i += 1
    return args, blocks


def parse(text: str) -> List[Block]:
    """Parse HCL source into top-level blocks. Raises HCLSyntaxError on unbalanced input."""
    clean = strip_noise(text)
    _, blocks = _parse_items(clean, 0, len(clean))
    return blocks
