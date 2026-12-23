# SPDX-License-Identifier: GPL-3.0-or-later
import subprocess
from pathlib import Path

import pygit2
import pytest
from conftest import COMMIT_HELP, GIT_BACKPORT, commit, git, tool

from subsync.backport import (
    BASE_FILE,
    OPTIONS,
    BackportError,
    backport,
    command,
    forget,
    identify,
    pending,
    resume,
)


def test_command() -> None:
    assert command(["a" * 40, "b" * 40], "upstream", "master", "https://x/RHEL-1") == [
        "git-backport", "commit", "--remote", "upstream", "--ref", "master",
        "--jira", "https://x/RHEL-1", "a" * 40, "b" * 40,
    ]  # fmt: skip
    # every option command() passes is one identify() checks for
    assert all(o in command(["a" * 40], "r", "m", "j") for o in OPTIONS)


def test_identify(git_backport: str) -> None:
    assert identify(git_backport) == "git-backport 0.2.0"


def test_identify_unknown_version(tmp_path: Path) -> None:
    quiet = tool(tmp_path / "quiet", GIT_BACKPORT.replace('echo "git-backport 0.2.0"', ":"))
    assert identify(quiet) == "unknown version"


@pytest.mark.parametrize(
    "old, new, missing",
    [
        ("--ref ", "--rev ", "--ref"),
        ("--remote ", "--remotes ", "--remote"),  # a longer option does not count
        ("  resume", "  restart", "pending resume"),
    ],
)
def test_identify_old_build(tmp_path: Path, old: str, new: str, missing: str) -> None:
    path = tool(tmp_path / "old", GIT_BACKPORT.replace(old, new))
    with pytest.raises(BackportError, match=f"lacks {missing}, update it"):
        identify(path)


def test_identify_tools_script(tmp_path: Path) -> None:
    """Like the tools repo script: usage for any --help, anything else acts on commits."""
    acted = tmp_path / "acted"
    script = tool(
        tmp_path / "script",
        f'case "$*" in *--help) echo "This script takes a text file list";;\n'
        f'*) echo "$*" >> {acted};;\nesac',
    )
    with pytest.raises(BackportError, match="no commit subcommand"):
        identify(script)
    assert not acted.exists()  # never called with anything but --help


def test_identify_help_fails(tmp_path: Path) -> None:
    failing = tool(tmp_path / "failing", f'cat <<"E"\n{COMMIT_HELP}E\nexit 2')
    with pytest.raises(BackportError, match="no commit subcommand"):
        identify(failing)
    with pytest.raises(BackportError, match="does not run"):
        identify(str(tmp_path / "missing"))


def test_pending(repo: Path) -> None:
    r = pygit2.Repository(str(repo))
    assert pending(r) is None
    (repo / ".git" / "rebase-apply").mkdir()
    assert "git am is in progress" in (pending(r) or "")
    (repo / ".git" / "git-backport").mkdir()
    (repo / ".git" / "git-backport" / "state.json").touch()
    assert "pending resume" in (pending(r) or "")


def subjects(repo: Path, n: int) -> list[str]:
    return git(repo, "log", "--format=%s", f"-{n}").split("\n")[::-1]


def test_backport(repo: Path, git_backport: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(repo)
    r = pygit2.Repository(str(repo))
    start = r.head.target
    assert backport(r, ["a" * 40, "b" * 40], "upstream", "master", "https://x/RHEL-1") == start
    assert subjects(repo, 2) == [f"backport {'a' * 40}", f"backport {'b' * 40}"]
    assert "JIRA: https://x/RHEL-1\n" in git(repo, "log", "-1", "--format=%B")
    forget(r)
    assert not (repo / ".git" / BASE_FILE).exists()


def test_resume(repo: Path, git_backport: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(repo)
    r = pygit2.Repository(str(repo))
    with pytest.raises(BackportError, match="no stopped subsync sync"):
        resume(r)

    start = r.head.target
    monkeypatch.setenv("FAIL", f"{'b' * 40} {'d' * 40}")
    shas = [c * 40 for c in "abcde"]
    with pytest.raises(BackportError, match="then run subsync continue"):
        backport(r, shas, "upstream", "master", "https://x/RHEL-1")
    assert subjects(repo, 1) == [f"backport {'a' * 40}"]

    commit(repo, "resolved b")  # what git am --continue would do
    with pytest.raises(BackportError, match="then run subsync continue"):
        resume(r)  # stops again at d
    commit(repo, "resolved d")
    assert resume(r) == start
    assert subjects(repo, 5) == [
        f"backport {'a' * 40}", "resolved b", f"backport {'c' * 40}", "resolved d",
        f"backport {'e' * 40}",
    ]  # fmt: skip
    assert pending(r) is None
    assert "JIRA: https://x/RHEL-1\n" in git(repo, "log", "-1", "--format=%B")


def test_resume_git_am(repo: Path, git_backport: str) -> None:
    """A real git am -3 conflict: resume runs git am --continue first."""
    (repo / "f").write_text("base\n")
    git(repo, "add", "f")
    commit(repo, "f")
    (repo / "f").write_text("theirs\n")
    patch = repo.parent / "p.patch"
    git(repo, "commit", "-q", "-am", "theirs")
    patch.write_text(git(repo, "format-patch", "-1", "--stdout") + "\n")
    git(repo, "reset", "-q", "--hard", "HEAD~1")
    (repo / "f").write_text("ours\n")
    git(repo, "commit", "-q", "-am", "ours")
    r = pygit2.Repository(str(repo))
    (repo / ".git" / BASE_FILE).write_text(f"{r.head.target}\n")
    assert subprocess.run(["git", "-C", str(repo), "am", "-3", "-q", str(patch)],
                          capture_output=True, check=False).returncode  # fmt: skip

    with pytest.raises(BackportError, match="git am --continue failed"):
        resume(r)  # still unresolved
    (repo / "f").write_text("resolved\n")
    git(repo, "add", "f")
    resume(r)
    assert subjects(repo, 2) == ["ours", "theirs"]
    assert (repo / "f").read_text() == "resolved\n"
