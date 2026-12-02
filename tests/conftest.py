import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tf_backend_lint import cli  # noqa: E402

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLES = os.path.join(REPO_ROOT, "examples")
FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")


@pytest.fixture
def example():
    def _path(name):
        return os.path.join(EXAMPLES, name)

    return _path


@pytest.fixture
def run_cli(capsys):
    """Run the CLI in-process and hand back (exit code, stdout, stderr)."""

    def _run(*argv):
        code = cli.main(list(argv))
        captured = capsys.readouterr()
        return code, captured.out, captured.err

    return _run


@pytest.fixture
def lint_json(run_cli):
    """Lint paths and return the parsed JSON report."""
    import json

    def _lint(*argv):
        code, out, err = run_cli("--format", "json", "--severity", "info", *argv)
        return code, json.loads(out), err

    return _lint


@pytest.fixture
def write_tf(tmp_path):
    """Write HCL into a temp directory and return the directory path as a string."""

    def _write(files, subdir="."):
        root = tmp_path / subdir
        for name, body in files.items():
            target = root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(body, encoding="utf-8")
        return str(root)

    return _write
