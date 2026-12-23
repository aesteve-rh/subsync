# SPDX-License-Identifier: GPL-3.0-or-later
import subprocess
from pathlib import Path

from conftest import commit, git

from subsync.git import Git


def test_git(repo: Path) -> None:
    base = git(repo, "rev-parse", "HEAD")
    (repo / "a.c").write_text("a\n")
    (repo / "b.c").write_text("b\n")
    git(repo, "add", "a.c", "b.c")
    two = commit(repo, "two files\n\nbody")
    empty = commit(repo, "empty")

    g = Git(str(repo))
    assert g.rev_list("--reverse", "HEAD") == [base, two, empty]
    assert g.message(two) == "two files\n\nbody\n"
    assert g.message("e" * 40) == ""  # not fetched
    assert g.changed_files([two, empty]) == {two: ["a.c", "b.c"], empty: []}
    ids = g.patch_ids([two, empty])
    assert list(ids) == [two]  # an empty patch has no patch id
    expected = subprocess.run(
        ["git", "-C", str(repo), "patch-id", "--stable"],
        input=git(repo, "show", two) + "\n",
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()[0]
    assert ids[two] == expected
