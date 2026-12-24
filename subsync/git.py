# SPDX-License-Identifier: GPL-3.0-or-later
"""Read only queries on a local repository."""

import subprocess
from collections.abc import Iterable

import pygit2

from .log import log


class Git:
    """A local repository: the git CLI for history and diffs, which libgit2
    is much slower at on the kernel tree, pygit2 for single objects."""

    def __init__(self, path: str) -> None:
        self.path = path
        self.repo = pygit2.Repository(path)

    def run(self, *args: str, input: str | None = None) -> str:
        log.debug("git %s", " ".join(args))
        return subprocess.run(
            ["git", "-C", self.path, *args],
            input=input,
            capture_output=True,
            text=True,
            check=True,
        ).stdout

    def rev_list(self, *args: str) -> list[str]:
        return self.run("rev-list", *args).split()

    def resolve(self, rev: str) -> str | None:
        """The full sha of the commit REV names, None if there is none."""
        try:
            return str(self.repo.revparse_single(rev).peel(pygit2.Commit).id)
        except (KeyError, ValueError):  # ValueError: ambiguous, or not a commit
            return None

    def merge_base(self, a: str, b: str) -> str:
        return self.run("merge-base", a, b).strip()

    def quoted(self, shas: Iterable[str], span: str) -> set[str]:
        """Which of SHAS a commit message in SPAN mentions, like the
        "commit <sha>" line of a backport. One pass over SPAN."""
        shas = list(shas)
        greps = [f"--grep={sha}" for sha in shas]
        text = self.run("log", "-F", "--format=%B", *greps, span) if shas else ""
        return {sha for sha in shas if sha in text}

    def message(self, sha: str) -> str:
        """The commit message of SHA, empty if it is not a local commit."""
        try:
            return self.repo[sha].peel(pygit2.Commit).message
        except KeyError:
            return ""

    def is_ancestor(self, sha: str, rev: str) -> bool:
        """Whether SHA is REV or reachable from it, False if it is not local."""
        top = self.repo.revparse_single(rev).peel(pygit2.Commit).id
        try:  # descendant_of is False for the commit itself
            return str(top) == sha or self.repo.descendant_of(top, sha)
        except pygit2.GitError:  # not a local commit
            return False

    def changed_files(self, shas: Iterable[str]) -> dict[str, list[str]]:
        """sha -> paths it changes."""
        files: dict[str, list[str]] = {}
        sha = ""
        for line in self.run("show", "--name-only", "--format=%x00%H", *shas).splitlines():
            if line.startswith("\0"):
                sha = line[1:]
                files[sha] = []
            elif line:
                files[sha].append(line)
        return files

    def patch_ids(self, shas: Iterable[str]) -> dict[str, str]:
        """sha -> stable patch id; commits with an empty patch have none."""
        out = self.run("patch-id", "--stable", input=self.run("show", *shas))
        return {sha: pid for pid, sha in (line.split() for line in out.splitlines())}
