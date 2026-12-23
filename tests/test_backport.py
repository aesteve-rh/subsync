# SPDX-License-Identifier: GPL-3.0-or-later
from pathlib import Path

import pygit2
import pytest
from conftest import COMMIT_HELP, GIT_BACKPORT, git, tool

from subsync.backport import OPTIONS, BackportError, backport, command, identify, pending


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


def test_backport(repo: Path, git_backport: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(repo)
    backport(["a" * 40, "b" * 40], "upstream", "master", "https://x/RHEL-1")
    assert git(repo, "log", "--format=%s", "-2") == f"backport {'b' * 40}\nbackport {'a' * 40}"
    assert "JIRA: https://x/RHEL-1\n" in git(repo, "log", "-1", "--format=%B")

    monkeypatch.setenv("FAIL", "1")
    with pytest.raises(BackportError, match="git-backport pending resume"):
        backport(["c" * 40], "upstream", "master", "https://x/RHEL-1")
