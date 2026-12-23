# SPDX-License-Identifier: GPL-3.0-or-later
"""Sanity tests. Run: PYTHONPATH=. python3 tests/test_subsync.py (or pytest)."""

import os
import subprocess
import tempfile

import pygit2

from subsync import checks
from subsync.backport import OPTIONS, BackportError, command, identify, pending
from subsync.collect import load_excluded
from subsync.cve import Vulns, VulnsError
from subsync.kerneloscope import infer_tree, repo_major
from subsync.owners import glob_to_regex, paths_to_regex
from subsync.rewrite import add_cve_lines, upstream_sha, with_cves

MIRRORS = "https://gitlab.cee.redhat.com/kmaint/mirrors"
TREES = {
    "audit": {"url": "https://git.kernel.org/pub/scm/linux/kernel/git/pcmoore/audit.git#main"},
    "rhel-10-ivos-qualcomm": {"url": f"{MIRRORS}/kernel-rhel10.git#main-ivos-qualcomm"},
    "rhel-10.4": {"url": f"{MIRRORS}/kernel-rhel10.git#main"},
    "rhel-9.10": {"url": f"{MIRRORS}/kernel-rhel9.git#main"},
}
CS10 = "git@gitlab.com:redhat/centos-stream/src/kernel/centos-stream-10.git"


def test_repo_major() -> None:
    assert repo_major(CS10) == 10
    assert repo_major("https://gitlab.com/redhat/rhel/src/kernel/rhel-10.git") == 10
    assert repo_major(f"{MIRRORS}/kernel-rhel9.git") == 9
    assert repo_major("https://github.com/torvalds/linux.git") is None


def test_infer_tree() -> None:
    assert infer_tree(TREES, CS10, "main-ivos-qualcomm") == "rhel-10-ivos-qualcomm"
    assert infer_tree(TREES, CS10, "main") == "rhel-10.4"  # not rhel-9.10
    assert infer_tree(TREES, CS10, "main-aie-nv") is None
    assert infer_tree(TREES, "https://github.com/torvalds/linux.git", "main") is None


def test_glob_to_regex() -> None:
    assert glob_to_regex("net/can/") == "^net/can/"
    assert glob_to_regex("include/uapi/linux/can.h") == "^include/uapi/linux/can\\.h$"
    assert glob_to_regex("drivers/net/can/*.c") == "^drivers/net/can/[^/]*\\.c$"
    # devicetree names carry a vendor prefix with a comma (owners.yaml has these)
    assert (
        glob_to_regex("Documentation/devicetree/bindings/net/fsl,enetc*.yaml")
        == "^Documentation/devicetree/bindings/net/fsl,enetc[^/]*\\.yaml$"
    )


def test_paths_to_regex() -> None:
    with tempfile.TemporaryDirectory() as d:
        os.makedirs(os.path.join(d, "net/can"))
        # directory without trailing slash still matches everything below it
        assert (
            paths_to_regex(["net/can", "include/linux/can.h"], d)
            == "^include/linux/can\\.h$|^net/can/"
        )


def test_load_excluded() -> None:
    with tempfile.NamedTemporaryFile("w", suffix=".excludes", delete=False) as f:
        f.write(
            "[all]\naaa\n\n[rhel-10.2]\nbbb\n\n[rhel-10.5]\nccc\n\n"
            "[rhel-9.4]\nddd\n\n[rhel-10-ivos-qualcomm]\neee\n"
        )
    try:
        assert load_excluded("rhel-10.4", f.name) == {"aaa", "bbb"}
        assert load_excluded("rhel-10-ivos-qualcomm", f.name) == {"aaa", "eee"}
    finally:
        os.unlink(f.name)


def test_vulns() -> None:
    a, b, c = "a" * 40, "b" * 40, "c" * 40
    with tempfile.TemporaryDirectory() as d:
        year = os.path.join(d, "cve", "published", "2024")
        os.makedirs(year)
        for cve, shas in {
            "CVE-2024-38547": [a],
            "CVE-2024-5670": [a, b],  # several fix commits, sorts first by number
            "CVE-2024-100": [c],
        }.items():
            with open(os.path.join(year, f"{cve}.sha1"), "w") as f:
                f.write("\n".join(shas) + "\n")
        vulns = Vulns(d)
        assert vulns.lookup(a) == ["CVE-2024-5670", "CVE-2024-38547"]
        assert vulns.lookup(b) == ["CVE-2024-5670"]
        assert vulns.lookup("d" * 40) == []
        assert len(vulns) == 3
    try:
        Vulns("/nonexistent")
        raise AssertionError("expected VulnsError")
    except VulnsError:
        pass


def test_backport_command() -> None:
    assert command(["a" * 40, "b" * 40], "upstream", "master", "https://x/RHEL-1") == [
        "git-backport", "commit", "--remote", "upstream", "--ref", "master",
        "--jira", "https://x/RHEL-1", "a" * 40, "b" * 40,
    ]  # fmt: skip
    # every option command() passes is one identify() checks for
    assert all(o in command(["a" * 40], "r", "m", "j") for o in OPTIONS)


COMMIT_HELP = """Backport a commit by hash

Usage: git-backport commit [OPTIONS] --jira <JIRA> <HASHES>...

Options:
      --remote <REMOTE>  Git remote name or URL to a git repository [default: origin]
      --ref <REF_NAME>   Git reference name to backport from [default: main]
  -j, --jira <JIRA>
"""
PENDING_HELP = """Usage: git-backport pending <COMMAND>

Commands:
  abort   Abort pending patches
  list    List pending patches
  resume  Resume pending patches
"""


def _fake_tool(d: str, name: str, script: str) -> str:
    path = os.path.join(d, name)
    with open(path, "w") as f:
        f.write(f"#!/bin/sh\n{script}\n")
    os.chmod(path, 0o755)
    return path


def test_identify() -> None:
    with tempfile.TemporaryDirectory() as d:
        good = _fake_tool(
            d,
            "good",
            f'case "$*" in\n"commit --help") cat <<"E"\n{COMMIT_HELP}E\n;;\n'
            f'"pending --help") cat <<"E"\n{PENDING_HELP}E\n;;\n'
            '"--version") echo "git-backport 0.2.0";;\nesac',
        )
        assert identify(good) == "git-backport 0.2.0"

        # an older or different build without --ref
        old = _fake_tool(d, "old", f'cat <<"E"\n{COMMIT_HELP.replace("--ref", "--rev")}E')
        try:
            identify(old)
            raise AssertionError("expected BackportError")
        except BackportError as e:
            assert "lacks --ref" in str(e)

        # like the tools repo script: usage for any --help, anything else acts on commits
        acted = os.path.join(d, "acted")
        script = _fake_tool(
            d,
            "script",
            f'case "$*" in *--help) echo "This script takes a text file list";;\n'
            f'*) echo "$*" >> {acted};;\nesac',
        )
        try:
            identify(script)
            raise AssertionError("expected BackportError")
        except BackportError as e:
            assert "no commit subcommand" in str(e)
        assert not os.path.exists(acted)  # never called with anything but --help


def _git(cwd: str, *args: str) -> str:
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}  # fmt: skip
    return subprocess.run(
        ["git", "-C", cwd, *args], env=env, capture_output=True, text=True, check=True
    ).stdout.strip()


def test_local_ref_and_pending() -> None:
    with tempfile.TemporaryDirectory() as d:
        _git(d, "init", "-q", "-b", "work")
        _git(d, "commit", "-q", "--allow-empty", "-m", "one")
        one = _git(d, "rev-parse", "HEAD")
        _git(d, "commit", "-q", "--allow-empty", "-m", "two")
        two = _git(d, "rev-parse", "HEAD")
        pf = checks.Preflight(path=d)
        pf.check_repo()
        assert pf.repo is not None

        # no local master: git-backport would refuse every commit
        _git(d, "update-ref", "refs/remotes/upstream/master", two)
        try:
            pf.check_local_ref()
            raise AssertionError("expected CheckError")
        except checks.CheckError as e:
            assert "missing" in str(e)
        # behind upstream/master
        _git(d, "branch", "master", one)
        try:
            pf.check_local_ref()
            raise AssertionError("expected CheckError")
        except checks.CheckError as e:
            assert "behind" in str(e)
        # up to date, or ahead
        _git(d, "branch", "-f", "master", two)
        assert pf.check_local_ref() == "contains upstream/master"

        # an invalid ref name is a failed check, not a traceback
        pf.tag = "v7..3"
        try:
            pf.check_tag()
            raise AssertionError("expected CheckError")
        except checks.CheckError as e:
            assert "not found" in str(e)

        # tracking a local branch: no remote to infer the tree from
        _git(d, "branch", "--set-upstream-to", "master")
        pf.kerneloscope.trees = {}  # skip the server
        try:
            pf.check_tree()
            raise AssertionError("expected CheckError")
        except checks.CheckError as e:
            assert "not a remote branch" in str(e)

        assert pending(pf.repo) is None
        state = os.path.join(pf.repo.path, "git-backport")
        os.makedirs(state)
        open(os.path.join(state, "state.json"), "w").close()
        assert "pending resume" in (pending(pf.repo) or "")


def _backport_message(title: str, sha: str, cves: tuple[str, ...] = ()) -> str:
    """A commit message the way git-backport writes it."""
    cve_lines = "".join(f"CVE: {c}\n" for c in cves)
    return (
        f"{title}\n\nJIRA: https://x/RHEL-1\n{cve_lines}"
        f"Upstream Status: https://github.com/torvalds/linux.git master\n\n"
        f"commit {sha}\nAuthor: a <a@a>\n\n    {title}\n\n"
        f"    Upstream Status: quoted text, not a header\n"
    )


def test_with_cves() -> None:
    a = "a" * 40
    msg = _backport_message("can: fix", a)
    assert upstream_sha(msg) == a
    tagged = with_cves(msg, ["CVE-2024-1", "CVE-2024-2"])
    # same lines and place as git-backport --cve
    assert tagged == _backport_message("can: fix", a, ("CVE-2024-1", "CVE-2024-2"))
    assert with_cves(tagged, ["CVE-2024-1", "CVE-2024-2"]) == tagged  # idempotent
    # a CVE line git-backport already wrote is kept, only the missing one is added
    partial = _backport_message("can: fix", a, ("CVE-2024-1",))
    assert with_cves(partial, ["CVE-2024-1", "CVE-2024-2"]) == tagged
    # not a backport
    assert with_cves("plain\n\nbody\n", ["CVE-2024-1"]) == "plain\n\nbody\n"
    assert upstream_sha("plain\n") is None


def _script_message(title: str, sha: str, cves: tuple[str, ...] = (), status: bool = True) -> str:
    """A commit message the way the kernel tools repo git-backport script writes it."""
    cve_lines = "".join(f"CVE: {c}\n" for c in cves)
    status_block = "Upstream Status: https://github.com/torvalds/linux.git\n\n" if status else ""
    return (
        f"{title}\n\nJIRA: https://x/RHEL-1\n{cve_lines}\n{status_block}"
        f"commit {sha}\nAuthor: a <a@a>\n\n    {title}\n"
    )


def test_with_cves_tools_script() -> None:
    a = "a" * 40
    for status in (True, False):  # Upstream Status: only with -t or -T
        msg = _script_message("can: fix", a, status=status)
        tagged = with_cves(msg, ["CVE-2024-1"])
        # same place as the script's own -c option
        assert tagged == _script_message("can: fix", a, ("CVE-2024-1",), status)
        assert with_cves(tagged, ["CVE-2024-1"]) == tagged


def test_add_cve_lines() -> None:
    a, b = "a" * 40, "b" * 40
    with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as v:
        year = os.path.join(v, "cve", "published", "2024")
        os.makedirs(year)
        with open(os.path.join(year, "CVE-2024-9999.sha1"), "w") as f:
            f.write(f"{b}\n")
        vulns = Vulns(v)

        _git(d, "init", "-q", "-b", "work")
        _git(d, "commit", "-q", "--allow-empty", "-m", "base")
        base = _git(d, "rev-parse", "HEAD")
        _git(d, "commit", "-q", "--allow-empty", "-m", _backport_message("no cve", a))
        untouched = _git(d, "rev-parse", "HEAD")
        _git(d, "commit", "-q", "--allow-empty", "-m", _backport_message("has cve", b))
        _git(d, "commit", "-q", "--allow-empty", "-m", "redhat: not a backport")
        head = _git(d, "rev-parse", "HEAD")

        repo = pygit2.Repository(d)
        report = add_cve_lines(repo, "work", pygit2.Oid(hex=base), vulns)
        assert report.tagged == {b: ["CVE-2024-9999"]}
        assert len(report.unknown) == 1
        new_head = _git(d, "rev-parse", "HEAD")
        assert new_head != head
        assert "CVE: CVE-2024-9999\nUpstream Status:" in _git(
            d, "log", "-1", "--format=%B", "HEAD~1"
        )
        assert _git(d, "rev-parse", "HEAD~2") == untouched  # before the change, same sha
        assert _git(d, "rev-parse", "HEAD^{tree}") == _git(d, "rev-parse", f"{head}^{{tree}}")

        # again: nothing to do, nothing moves
        report = add_cve_lines(repo, "work", pygit2.Oid(hex=base), vulns)
        assert report.tagged == {}
        assert _git(d, "rev-parse", "HEAD") == new_head


def test_jira_url() -> None:
    assert checks.jira_url("RHEL-317768") == "https://redhat.atlassian.net/browse/RHEL-317768"


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_"):
            fn()
    print("ok")
