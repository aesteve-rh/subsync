# SPDX-License-Identifier: GPL-3.0-or-later
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import click
import pygit2
import pytest
from conftest import LINUX, Kernel, commit, git, tool
from pygit2.enums import ConfigLevel

from subsync.checks import (
    CheckError,
    Preflight,
    doctor,
    local_preflight,
    preflight,
)
from subsync.kerneloscope import KerneloscopeError


@pytest.fixture
def pf(kernel: Kernel) -> Preflight:
    """A preflight on the kernel repo, repository already resolved."""
    pf = Preflight(tag="v1", path=str(kernel.path))
    pf.check_repo()
    return pf


def test_all_pass(
    kernel: Kernel,
    git_backport: str,
    owners_file: Path,
    vulns_dir: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pf = Preflight(
        tag="v1",
        jira="RHEL-1",
        vulns=str(vulns_dir),
        owners=str(owners_file),
        path=str(kernel.path),
    )
    results = {r.name: r for r in pf.run()}
    assert [r for r in results.values() if not r.ok] == []
    assert results["git-backport"].detail == f"git-backport 0.2.0, {git_backport}"
    assert results["kerneloscope tree"].detail == "rhel-10.4 (from origin/main)"
    assert results["owners.yaml"].detail == f"2 subsystems, {owners_file}"
    assert results["vulns repo"].detail == "1 CVEs, not a git clone, cannot tell its age"
    assert results["jira ticket"].detail == "https://redhat.atlassian.net/browse/RHEL-1"

    ctx = preflight(pf)
    assert (ctx.branch, ctx.tree, ctx.tag, ctx.workdir) == (
        "work",
        "rhel-10.4",
        "v1",
        pf.path + "/",
    )
    assert ctx.owners is not None and ctx.cves is not None

    assert doctor(pf) is False
    assert "✓ kerneloscope tree: rhel-10.4" in capsys.readouterr().out


def test_plan_checks_only_what_plan_needs() -> None:
    names = [c.name for c in Preflight(apply=False, need_owners=False).checks()]
    assert names == ["git", "repository", "remote upstream", "upstream/master", "kerneloscope tree"]


def test_failures_are_collected(kernel: Kernel, capsys: pytest.CaptureFixture[str]) -> None:
    pf = Preflight(tag="v9", tree="nope", path=str(kernel.path), apply=False, need_owners=False)
    with pytest.raises(click.ClickException) as e:
        preflight(pf)
    assert e.value.message == (
        "preflight failed:\n"
        "  tag v9: refs/tags/v9 not found, run: git fetch upstream --tags\n"
        "  kerneloscope tree: kerneloscope knows no tree nope"
    )
    assert doctor(pf) is True
    assert "✗ tag v9" in capsys.readouterr().out


def test_repo(tmp_path: Path, repo: Path) -> None:
    (tmp_path / "empty").mkdir()
    with pytest.raises(CheckError, match="is not in a git repository"):
        Preflight(path=str(tmp_path / "empty")).check_repo()
    git(repo, "checkout", "-q", "--detach")
    with pytest.raises(CheckError, match="detached HEAD"):
        Preflight(path=str(repo)).check_repo()
    with pytest.raises(CheckError, match="no repository"):
        Preflight().check_clean()  # checks that need the repo, without it


def test_clean(repo: Path) -> None:
    (repo / "f").write_text("1")
    git(repo, "add", "f")
    commit(repo, "f")
    (repo / "untracked").write_text("")
    pf = Preflight(path=str(repo))
    pf.check_repo()
    assert pf.check_clean() == "no tracked changes"
    (repo / "f").write_text("2")
    with pytest.raises(CheckError, match="tracked changes present"):
        pf.check_clean()


@pytest.fixture
def no_user_config(tmp_path: Path) -> Iterator[None]:
    """libgit2 reads the user's config files itself, whatever GIT_CONFIG_GLOBAL says."""
    levels = (ConfigLevel.GLOBAL, ConfigLevel.XDG, ConfigLevel.SYSTEM)
    saved = [pygit2.settings.search_path[level] for level in levels]
    for level in levels:
        pygit2.settings.search_path[level] = str(tmp_path)
    yield
    for level, path in zip(levels, saved):
        pygit2.settings.search_path[level] = path


def test_identity(repo: Path, no_user_config: None) -> None:
    pf = Preflight(path=str(repo))
    pf.check_repo()
    assert pf.check_identity() == "t <t@t>"
    git(repo, "config", "--unset", "user.email")
    pf.check_repo()  # reopen, so the config is read again
    with pytest.raises(CheckError, match="user.email not set"):
        pf.check_identity()


def test_remote_and_ref(pf: Preflight) -> None:
    assert pf.check_remote() == LINUX
    assert pf.check_ref().startswith("@ ")
    pf.remote, pf.ref = "nope", "nope"
    with pytest.raises(CheckError, match="no remote named nope"):
        pf.check_remote()
    with pytest.raises(CheckError, match="run: git fetch nope"):
        pf.check_ref()


def test_local_ref(pf: Preflight, kernel: Kernel) -> None:
    assert pf.check_local_ref() == "contains upstream/master"
    git(kernel.path, "commit", "-q", "--allow-empty", "-m", "ahead")  # on work, not master
    git(kernel.path, "branch", "-f", "master", "upstream/master~1")
    with pytest.raises(CheckError, match="behind upstream/master, run: git branch -f master"):
        pf.check_local_ref()
    git(kernel.path, "branch", "-D", "master")
    with pytest.raises(CheckError, match="missing \\(git-backport needs it\\)"):
        pf.check_local_ref()


@pytest.mark.parametrize("tag", ["v9", "v7..3"])  # missing, or not even a valid ref name
def test_tag(pf: Preflight, tag: str) -> None:
    assert pf.check_tag().startswith("@ ")
    pf.tag = tag
    with pytest.raises(CheckError, match="not found, run: git fetch upstream --tags"):
        pf.check_tag()


def test_tree(pf: Preflight, kernel: Kernel) -> None:
    assert pf.check_tree() == "rhel-10.4 (from origin/main)"
    pf.tree_override = "audit"
    assert pf.check_tree() == "audit"
    assert pf.tree == "audit"


@pytest.mark.parametrize(
    "setup, message",
    [
        (["branch", "--unset-upstream"], "branch work tracks nothing, pass --tree"),
        (["branch", "--set-upstream-to", "master"], "master is not a remote branch"),
        (["remote", "set-url", "origin", LINUX], "no kerneloscope tree matches origin/main"),
    ],
)
def test_tree_not_inferred(pf: Preflight, kernel: Kernel, setup: list[str], message: str) -> None:
    git(kernel.path, *setup)
    with pytest.raises(CheckError, match=message):
        pf.check_tree()


def test_tree_errors(pf: Preflight, kernel: Kernel) -> None:
    pf.branch = "gone"
    with pytest.raises(CheckError, match="not on a local branch"):
        pf.check_tree()

    def down(**_: Any) -> None:
        raise KerneloscopeError("cannot connect")

    kernel.kscope.responses["get_trees"] = down
    del pf.kerneloscope.__dict__["trees"]  # forget the cached answer
    with pytest.raises(CheckError, match="cannot connect \\(server unreachable"):
        pf.check_tree()


def test_owners(tmp_path: Path) -> None:
    with pytest.raises(CheckError, match="pass --owners or SUBSYNC_OWNERS"):
        Preflight(owners=str(tmp_path / "missing.yaml")).check_owners()


def test_vulns(tmp_path: Path, repo: Path, vulns_dir: Path) -> None:
    with pytest.raises(CheckError, match="not set, pass --vulns"):
        Preflight().check_vulns()
    with pytest.raises(CheckError, match="cannot read"):
        Preflight(vulns=str(tmp_path / "missing")).check_vulns()

    git(tmp_path, "init", "-q", str(vulns_dir))
    git(vulns_dir, "add", ".")
    git(vulns_dir, "commit", "-q", "-m", "fresh")
    assert Preflight(vulns=str(vulns_dir)).check_vulns() == "1 CVEs, updated 0 days ago"


def test_vulns_stale(tmp_path: Path, vulns_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    git(tmp_path, "init", "-q", str(vulns_dir))
    git(vulns_dir, "add", ".")
    monkeypatch.setenv("GIT_COMMITTER_DATE", f"{int(time.time()) - 30 * 86400} +0000")
    git(vulns_dir, "commit", "-q", "-m", "old")
    assert Preflight(vulns=str(vulns_dir)).check_vulns() == (
        f"1 CVEs, updated 30 days ago, run: git -C {vulns_dir} pull"
    )


@pytest.mark.parametrize(
    "ticket, message",
    [
        ("rhel-1", "bad Jira ticket ID"),
        ("RHEL1", "bad Jira ticket ID"),
        ("RHEL-1x", "bad Jira ticket ID"),
        ("VROOM-62186", "VROOM-62186 is not a RHEL ticket, backports reference one"),
    ],
)
def test_jira(ticket: str, message: str) -> None:
    assert Preflight(jira="RHEL-339843").check_jira().endswith("/browse/RHEL-339843")
    with pytest.raises(CheckError, match=message):
        Preflight(jira=ticket).check_jira()


def test_git_backport(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(CheckError, match="git-backport not found in PATH"):
        Preflight().check_git_backport()
    tool(tmp_path / "git-backport", 'echo "This script takes a text file list"')
    with pytest.raises(CheckError, match="no commit subcommand"):
        Preflight().check_git_backport()


def test_context_needs_a_successful_run(pf: Preflight) -> None:
    with pytest.raises(RuntimeError, match="before a successful preflight"):
        Preflight().context()
    pf.check_tree()
    pf.tag = None  # applying a plan file needs no tag
    assert pf.context().tag is None


def test_local_preflight(kernel: Kernel, vulns_dir: Path, git_backport: str) -> None:
    ctx = local_preflight(Preflight(vulns=str(vulns_dir), path=str(kernel.path)))
    assert ctx.branch == "work"
    assert ctx.cves.lookup(kernel.sha["path"]) == ["CVE-2024-1"]
    with pytest.raises(click.ClickException, match="vulns repo: not set"):
        local_preflight(Preflight(path=str(kernel.path)))
    (kernel.path / ".git" / "rebase-apply").mkdir()
    with pytest.raises(click.ClickException, match="no backport in progress: a git am is in"):
        local_preflight(Preflight(vulns=str(vulns_dir), path=str(kernel.path)))
    # which is what continue expects, given git-backport
    pf = Preflight(vulns=str(vulns_dir), path=str(kernel.path))
    assert local_preflight(pf, resume=True).branch == "work"
    assert [r.name for r in pf.run(pf.local_checks(resume=True))][1] == "git-backport"
