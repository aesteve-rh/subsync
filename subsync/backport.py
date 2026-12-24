# SPDX-License-Identifier: GPL-3.0-or-later
"""Apply commits with git-backport."""

import re
import subprocess
from collections.abc import Sequence
from pathlib import Path

import pygit2

from .log import SubsyncError, log

URL = "https://github.com/mripard/git-backport"

# git-backport keeps its queue here, inside the git dir
STATE_FILE = Path("git-backport") / "state.json"
# where the running sync started, for subsync continue to add the CVE lines
BASE_FILE = Path("subsync-base")

# The interface subsync relies on, checked by identify()
USAGE_RE = re.compile(r"^Usage: \S*git-backport commit ", re.MULTILINE)
OPTIONS = ("--remote", "--ref", "--jira")  # what command() passes
PENDING = ("resume", "list", "abort")  # what BackportError tells the user to run


class BackportError(SubsyncError):
    pass


def _help(path: str, *args: str) -> str:
    """The --help output of PATH ARGS, empty if it fails.

    Only ever --help: the kernel tools repo script of the same name reads
    other words as commit ids, but stops at --help before doing anything.
    """
    try:
        result = subprocess.run(
            [path, *args, "--help"], capture_output=True, text=True, timeout=10, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        raise BackportError(f"{path} does not run: {e}") from e
    return result.stdout if result.returncode == 0 else ""


def identify(path: str) -> str:
    """The version of the git-backport at PATH, if it has what subsync uses.

    Checks the commit subcommand, every option command() passes and the
    pending subcommands, not just the name: the kernel tools repo has an
    unrelated script also called git-backport.
    """
    commit = _help(path, "commit")
    if not USAGE_RE.search(commit):
        raise BackportError(
            f"{path} has no commit subcommand, so it is not {URL} "
            "(the kernel tools repo has a script of the same name), put the right one first in PATH"
        )
    missing = [o for o in OPTIONS if not re.search(rf"(?<![\w-]){o}(?![\w-])", commit)]
    pending_help = _help(path, "pending")
    missing += [
        f"pending {c}" for c in PENDING if not re.search(rf"^\s+{c}\s", pending_help, re.MULTILINE)
    ]
    if missing:
        raise BackportError(f"{path} lacks {', '.join(missing)}, update it from {URL}")
    # identified, so --version is safe to run now
    version = subprocess.run(
        [path, "--version"], capture_output=True, text=True, timeout=10, check=False
    ).stdout.strip()
    return version or "unknown version"


def pending(repo: pygit2.Repository) -> str | None:
    """Why git-backport cannot start now, or None."""
    git_dir = Path(repo.path)
    if (git_dir / STATE_FILE).exists():
        return "git-backport has pending patches, run: git-backport pending resume (or abort)"
    if (git_dir / "rebase-apply").exists():
        return "a git am is in progress, finish it with git am --continue or --abort"
    return None


def command(shas: Sequence[str], remote: str, ref: str, jira_url: str) -> list[str]:
    # git-backport defaults to origin/main, so remote and ref are always explicit
    return ["git-backport", "commit", "--remote", remote, "--ref", ref, "--jira", jira_url, *shas]


STOPPED = (
    "git-backport stopped, most likely on a conflict. Resolve it, git add the\n"
    "files, then run subsync continue (git-backport pending list shows the queue)."
)


def _run(cmd: list[str]) -> None:
    log.debug("%s", " ".join(cmd))
    if subprocess.run(cmd, check=False).returncode:
        raise BackportError(STOPPED)


def backport(
    repo: pygit2.Repository, shas: Sequence[str], remote: str, ref: str, jira_url: str
) -> pygit2.Oid:
    """Apply SHAS in order on the current branch and return where it started.

    git-backport prints its own progress. The start is kept until forget()
    so that resume() can return it after a conflict.
    """
    base = repo.head.peel(pygit2.Commit).id
    (Path(repo.path) / BASE_FILE).write_text(f"{base}\n")
    _run(command(shas, remote, ref, jira_url))
    return base


def resume(repo: pygit2.Repository) -> pygit2.Oid:
    """Finish the git am of the conflict and apply the rest of the queue.

    Returns where the sync started.
    """
    git_dir = Path(repo.path)
    try:
        base = pygit2.Oid(hex=(git_dir / BASE_FILE).read_text().strip())
    except FileNotFoundError as e:
        raise BackportError("no stopped subsync sync to continue") from e
    am = ["git", "-C", repo.workdir, "am", "--continue"]
    if (git_dir / "rebase-apply").exists() and subprocess.run(am, check=False).returncode:
        raise BackportError("git am --continue failed, resolve the conflict first")
    # git-backport drops the head of its queue as applied, so after a
    # git am --skip the commit is left out, as with git am alone
    if (git_dir / STATE_FILE).exists():
        _run(["git-backport", "pending", "resume"])
    return base


def forget(repo: pygit2.Repository) -> None:
    """Drop the start of the sync, once its CVE lines are added."""
    (Path(repo.path) / BASE_FILE).unlink(missing_ok=True)
