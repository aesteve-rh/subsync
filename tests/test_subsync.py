# SPDX-License-Identifier: GPL-3.0-or-later
"""Sanity tests. Run: PYTHONPATH=. python3 tests/test_subsync.py (or pytest)."""

import os
import subprocess
import tempfile

from subsync import checks
from subsync.backport import command, pending
from subsync.collect import load_excluded
from subsync.cve import Vulns, VulnsError
from subsync.kerneloscope import infer_tree, repo_major
from subsync.owners import glob_to_regex, paths_to_regex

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
        "-j", "https://x/RHEL-1", "a" * 40, "b" * 40,
    ]  # fmt: skip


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
        pf.kerneloscope._trees = {}  # skip the server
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


def test_jira_url() -> None:
    assert checks.jira_url("RHEL-317768") == "https://redhat.atlassian.net/browse/RHEL-317768"


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_"):
            fn()
    print("ok")
