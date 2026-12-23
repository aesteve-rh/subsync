# SPDX-License-Identifier: GPL-3.0-or-later
"""Apply commits with git-backport."""

import subprocess
from collections.abc import Sequence
from pathlib import Path

import pygit2

# git-backport keeps its queue here, inside the git dir
STATE_FILE = Path("git-backport") / "state.json"


class BackportError(Exception):
    pass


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
    return ["git-backport", "commit", "--remote", remote, "--ref", ref, "-j", jira_url, *shas]


def backport(shas: Sequence[str], remote: str, ref: str, jira_url: str) -> None:
    """Apply SHAS in order on the current branch; git-backport prints its own progress."""
    result = subprocess.run(command(shas, remote, ref, jira_url), check=False)
    if result.returncode:
        raise BackportError(
            "git-backport stopped, most likely on a conflict. The remaining commits are\n"
            "queued: resolve the conflict, run git am --continue, then\n"
            "git-backport pending resume (git-backport pending list shows the queue)."
        )
