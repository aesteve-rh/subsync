# SPDX-License-Identifier: GPL-3.0-or-later
"""Shared fixtures: scratch repos, a vulns index, a fake kerneloscope and git-backport."""

import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from subsync import checks
from subsync.kerneloscope import Kerneloscope, Row

MIRRORS = "https://gitlab.cee.redhat.com/kmaint/mirrors"
CS10 = "https://gitlab.com/redhat/centos-stream/src/kernel/centos-stream-10.git"
LINUX = "https://github.com/torvalds/linux.git"
TREES = [
    {"name": "audit", "url": "https://git.kernel.org/pub/scm/linux/kernel/git/audit.git#main"},
    {"name": "rhel-10-ivos-qualcomm", "url": f"{MIRRORS}/kernel-rhel10.git#main-ivos-qualcomm"},
    {"name": "rhel-10.4", "url": f"{MIRRORS}/kernel-rhel10.git#main"},
    {"name": "rhel-9.10", "url": f"{MIRRORS}/kernel-rhel9.git#main"},
]  # fmt: skip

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

# Answers --help like mripard's tool; commit writes an empty backport per
# hash, in its header layout. It stops like on a conflict at any hash in
# $FAIL, leaving it and the rest queued for pending resume, which drops the
# head of the queue as applied by hand and applies the rest.
GIT_BACKPORT = f"""#!/bin/sh
state="$(git rev-parse --git-dir)/git-backport/state.json"
apply() {{
    for s; do
        case " $FAIL " in *" $s "*)
            mkdir -p "${{state%/*}}"; printf '%s\\n' "$jira" "$@" > "$state"; exit 101;;
        esac
        printf 'backport %s\\n\\nJIRA: %s\\nUpstream Status: {LINUX} master\\n\\ncommit %s\\n' \\
            "$s" "$jira" "$s" | git commit -q --allow-empty -F -
        shift
    done
}}
case "$*" in
"commit --help") cat <<"E"
{COMMIT_HELP}E
;;
"pending --help") cat <<"E"
{PENDING_HELP}E
;;
"--version") echo "git-backport 0.2.0";;
"pending resume")
    jira=$(head -1 "$state"); set -- $(tail -n +3 "$state"); rm "$state"; apply "$@";;
commit*)
    jira=$7; shift 7; apply "$@";;
esac
"""


def git(cwd: str | Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(cwd), *args], capture_output=True, text=True, check=True
    ).stdout.strip()


def commit(cwd: str | Path, message: str) -> str:
    git(cwd, "commit", "-q", "--allow-empty", "-m", message)
    return git(cwd, "rev-parse", "HEAD")


def tool(path: Path, script: str) -> str:
    """An executable shell script at PATH."""
    path.write_text(script if script.startswith("#!") else f"#!/bin/sh\n{script}\n")
    path.chmod(0o755)
    return str(path)


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Same identity everywhere, no user config, no user excludes."""
    for who in ("AUTHOR", "COMMITTER"):
        monkeypatch.setenv(f"GIT_{who}_NAME", "t")
        monkeypatch.setenv(f"GIT_{who}_EMAIL", "t@t")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", "/dev/null")
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    for var in ("SUBSYNC_OWNERS", "SUBSYNC_VULNS"):
        monkeypatch.delenv(var, raising=False)


class FakeKerneloscope(Kerneloscope):
    """Canned answers per method, a value or a function of the call's arguments.

    Every method returns a single page, as call_list stops at an empty one.
    """

    def __init__(self, responses: dict[str, Any]) -> None:
        super().__init__("fake://")
        self.responses = responses
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def call(self, name: str, **kwargs: Any) -> Any:
        self.calls.append((name, kwargs))
        if "next" in kwargs:
            return []
        answer = self.responses[name]
        return answer(**kwargs) if callable(answer) else answer


@pytest.fixture
def make_vulns(tmp_path: Path) -> Callable[[dict[str, list[str]]], Path]:
    """A vulns repo layout with the given CVE -> fix shas."""

    def make(cves: dict[str, list[str]]) -> Path:
        root = tmp_path / "vulns"
        for cve, shas in cves.items():
            year = root / "cve" / "published" / cve.split("-")[1]
            year.mkdir(parents=True, exist_ok=True)
            (year / f"{cve}.sha1").write_text("\n".join(shas) + "\n")
        return root

    return make


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """An empty repo on branch work, with one commit."""
    path = tmp_path / "repo"
    git(tmp_path, "init", "-q", "-b", "work", str(path))
    git(path, "config", "user.name", "t")
    git(path, "config", "user.email", "t@t")
    commit(path, "base")
    return path


@pytest.fixture
def git_backport(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    """The fake git-backport, first in PATH."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    path = tool(bin_dir / "git-backport", GIT_BACKPORT)
    monkeypatch.setenv("PATH", f"{bin_dir}:{Path('/usr/bin')}:{Path('/bin')}")
    return path


@dataclass
class Kernel:
    """A downstream repo with upstream history, and what kerneloscope says about it."""

    path: Path
    sha: dict[str, str]  # name -> full sha
    kscope: FakeKerneloscope

    def row(self, name: str, **fields: Any) -> Row:
        sha = self.sha.get(name, name)
        row: Row = {"commit": sha, "subject": name, "trees": ["linux"]}
        row.update(fields)  # type: ignore[typeddict-item]
        return row


@pytest.fixture
def kernel(repo: Path, monkeypatch: pytest.MonkeyPatch) -> Kernel:
    """Upstream: reverted, partial, path (tag v1), postfix, posttag, sibling, fix, fix2, mention.

    Branch work tracks origin/main of a centos-stream-10 remote (tree
    rhel-10.4); upstream/master and the local master hold the upstream
    history. Pre-tag commits are on the paths; kerneloscope reports a
    series sibling, a fix of path, a fix of the partial backport, a
    mention, a fix not fetched yet and one not in mainline.
    """
    base = git(repo, "rev-parse", "HEAD")
    git(repo, "remote", "add", "origin", CS10)
    git(repo, "remote", "add", "upstream", LINUX)
    git(repo, "update-ref", "refs/remotes/origin/main", base)
    git(repo, "branch", "-q", "--set-upstream-to", "origin/main")

    git(repo, "checkout", "-q", "-b", "master")
    sha = {}
    for name in ("reverted", "partial", "path"):
        sha[name] = commit(repo, f"can: {name}")
    git(repo, "tag", "v1")
    sha["postfix"] = commit(repo, f'can: postfix\n\nFixes: {sha["path"][:12]} ("can: path")')
    for name in ("posttag", "sibling", "fix", "fix2", "mention"):
        sha[name] = commit(repo, f"can: {name}")
    git(repo, "update-ref", "refs/remotes/upstream/master", "HEAD")
    git(repo, "checkout", "-q", "work")
    sha["unfetched"], sha["next"] = "e" * 40, "d" * 40

    k = Kernel(repo, sha, FakeKerneloscope({}))
    pre_tag = [
        k.row("reverted", merge=False, is_reverted=True),
        k.row("partial", merge=False, is_partial=True),
        k.row("path", merge=False),
        k.row("f" * 40, merge=True),
    ]
    post_tag = [k.row(n, merge=False) for n in ("postfix", "posttag")]
    k.kscope.responses = {
        "get_trees": TREES,
        "commit_list": lambda top=None, **_: pre_tag if top else pre_tag + post_tag,
        "get_missing_series": [
            k.row("sibling", added=True, included=False),
            k.row("path", added=False, included=True),
        ],
        "get_missing_fixes": [
            k.row("path", kind="x", fixes=[sha["fix"]]),  # full shas, like the server
            k.row("partial", kind="x", fixes=[sha["fix2"]]),
            k.row("fix", kind="f"),
            k.row("fix2", kind="f"),
            k.row("mention", kind=""),
            k.row("unfetched", kind="f"),
            k.row("next", kind="r", trees=["linux-next"]),
        ],
    }
    monkeypatch.setattr(checks, "Kerneloscope", lambda: k.kscope)
    return k


@pytest.fixture
def vulns_dir(kernel: Kernel, make_vulns: Callable[[dict[str, list[str]]], Path]) -> Path:
    """One CVE, fixed by the path commit."""
    return make_vulns({"CVE-2024-1": [kernel.sha["path"]]})


@pytest.fixture
def owners_file(tmp_path: Path) -> Path:
    path = tmp_path / "owners.yaml"
    path.write_text(
        "subsystems:\n"
        "  - labels: {name: CAN}\n"
        "    paths:\n"
        "      includes: [net/can/, include/linux/can.h]\n"
        "      includeRegexes: ['^drivers/net/can/.*']\n"
        "      excludes: [net/can/old/]\n"
        "  - labels: {name: Empty}\n"
    )
    return path
