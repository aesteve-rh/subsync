# SPDX-License-Identifier: GPL-3.0-or-later
from collections.abc import Callable
from pathlib import Path

import pygit2
import pytest
from conftest import commit, git

from subsync.cve import Vulns
from subsync.rewrite import RewriteError, add_cve_lines, upstream_sha, with_cves

A, B = "a" * 40, "b" * 40


def backport_message(title: str, sha: str, cves: tuple[str, ...] = ()) -> str:
    """A commit message the way mripard's git-backport writes it."""
    cve_lines = "".join(f"CVE: {c}\n" for c in cves)
    return (
        f"{title}\n\nJIRA: https://x/RHEL-1\n{cve_lines}"
        f"Upstream Status: https://github.com/torvalds/linux.git master\n\n"
        f"commit {sha}\nAuthor: a <a@a>\n\n    {title}\n\n"
        f"    Upstream Status: quoted text, not a header\n"
    )


def script_message(title: str, sha: str, cves: tuple[str, ...] = (), status: bool = True) -> str:
    """A commit message the way the kernel tools repo git-backport script writes it."""
    cve_lines = "".join(f"CVE: {c}\n" for c in cves)
    status_block = "Upstream Status: https://github.com/torvalds/linux.git\n\n" if status else ""
    return (
        f"{title}\n\nJIRA: https://x/RHEL-1\n{cve_lines}\n{status_block}"
        f"commit {sha}\nAuthor: a <a@a>\n\n    {title}\n"
    )


def test_with_cves() -> None:
    msg = backport_message("can: fix", A)
    assert upstream_sha(msg) == A
    tagged = with_cves(msg, ["CVE-2024-1", "CVE-2024-2"])
    # same lines and place as git-backport --cve
    assert tagged == backport_message("can: fix", A, ("CVE-2024-1", "CVE-2024-2"))
    assert with_cves(tagged, ["CVE-2024-1", "CVE-2024-2"]) == tagged  # idempotent
    # a CVE line git-backport already wrote is kept, only the missing one is added
    partial = backport_message("can: fix", A, ("CVE-2024-1",))
    assert with_cves(partial, ["CVE-2024-1", "CVE-2024-2"]) == tagged


def test_with_cves_not_a_backport() -> None:
    assert with_cves("plain\n\nbody\n", ["CVE-2024-1"]) == "plain\n\nbody\n"
    assert upstream_sha("plain\n") is None


@pytest.mark.parametrize("status", [True, False])  # Upstream Status: only with -t or -T
def test_with_cves_tools_script(status: bool) -> None:
    tagged = with_cves(script_message("can: fix", A, status=status), ["CVE-2024-1"])
    # same place as the script's own -c option
    assert tagged == script_message("can: fix", A, ("CVE-2024-1",), status)
    assert with_cves(tagged, ["CVE-2024-1"]) == tagged


@pytest.fixture
def vulns(make_vulns: Callable[[dict[str, list[str]]], Path]) -> Vulns:
    return Vulns(make_vulns({"CVE-2024-9999": [B]}))


def test_add_cve_lines(repo: Path, vulns: Vulns) -> None:
    base = git(repo, "rev-parse", "HEAD")
    untouched = commit(repo, backport_message("no cve", A))
    commit(repo, backport_message("has cve", B))
    head = commit(repo, "redhat: not a backport")

    r = pygit2.Repository(str(repo))
    report = add_cve_lines(r, "work", pygit2.Oid(hex=base), vulns)
    assert report.tagged == {B: ["CVE-2024-9999"]}
    assert len(report.unknown) == 1
    new_head = git(repo, "rev-parse", "HEAD")
    assert new_head != head
    assert "CVE: CVE-2024-9999\nUpstream Status:" in git(repo, "log", "-1", "--format=%B", "HEAD~1")
    assert git(repo, "rev-parse", "HEAD~2") == untouched  # before the change, same sha
    assert git(repo, "rev-parse", "HEAD^{tree}") == git(repo, "rev-parse", f"{head}^{{tree}}")
    assert "subsync: add CVE lines to 1 commits" in git(repo, "reflog", "-1", "work")

    # again: nothing to do, nothing moves
    report = add_cve_lines(r, "work", pygit2.Oid(hex=base), vulns)
    assert report.tagged == {}
    assert git(repo, "rev-parse", "HEAD") == new_head


def test_add_cve_lines_empty_range(repo: Path, vulns: Vulns) -> None:
    head = git(repo, "rev-parse", "HEAD")
    report = add_cve_lines(pygit2.Repository(str(repo)), "work", pygit2.Oid(hex=head), vulns)
    assert report.tagged == {} and report.unknown == []


def test_add_cve_lines_refuses(repo: Path, vulns: Vulns) -> None:
    base = git(repo, "rev-parse", "HEAD")
    git(repo, "checkout", "-q", "-b", "side")
    side = commit(repo, "side")
    git(repo, "checkout", "-q", "work")
    commit(repo, backport_message("has cve", B))
    r = pygit2.Repository(str(repo))
    with pytest.raises(RewriteError, match="is not an ancestor of work"):
        add_cve_lines(r, "work", pygit2.Oid(hex=side), vulns)

    git(repo, "merge", "-q", "--no-ff", "-m", "merge side", "side")
    with pytest.raises(RewriteError, match="rewrite it by hand"):
        add_cve_lines(r, "work", pygit2.Oid(hex=base), vulns)
