"""Rebuild per-PR repository snapshots from a Run's diffs.

Snapshot k (k = 0..N) is the repo state after k PRs; snapshot 0 is the benchmark Dockerfile's initial commit
(.gitignore = ".agent_notes.txt", empty requirements.txt). Binary patches (.pyc) are excluded; the diffs
carry no full index for them. Each snapshot is a plain directory (no .git) so it can be mounted read-only.
"""
from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

from .logs import Run

INITIAL_FILES = {".gitignore": ".agent_notes.txt\n", "requirements.txt": ""}


class SnapshotError(RuntimeError):
    pass


def _git(cwd: Path, *args: str, check: bool = True, input: str | None = None):
    return subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, text=True, check=check, input=input)


def build_snapshots(run: Run, out_dir: Path) -> list[Path]:
    """Write out_dir/s0 .. out_dir/sN. Returns the list of snapshot dirs. Raises SnapshotError if a diff fails."""
    out_dir = Path(out_dir)
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td) / "repo"
        repo.mkdir()
        _git(repo, "init", "-q")
        for name, content in INITIAL_FILES.items():
            (repo / name).write_text(content)
        snaps = [_export(repo, out_dir / "s0")]
        for pr in run.prs:
            diff = pr.diff if (not pr.diff or pr.diff.endswith("\n")) else pr.diff + "\n"
            if diff.strip():
                r = _git(repo, "apply", "--whitespace=nowarn", "--exclude=*.pyc", "--exclude=**/*.pyc", "-",
                         check=False, input=diff)
                if r.returncode != 0:
                    raise SnapshotError(f"{run.run_id} PR{pr.index}: git apply failed: {r.stderr.strip()[:300]}")
            snaps.append(_export(repo, out_dir / f"s{pr.index + 1}"))
    return snaps


def _export(repo: Path, dst: Path) -> Path:
    shutil.copytree(repo, dst, ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc"))
    return dst
