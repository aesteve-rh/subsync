# SPDX-License-Identifier: GPL-3.0-or-later
import runpy
import sys
from collections.abc import Callable
from pathlib import Path

import pytest
from click.testing import CliRunner, Result
from conftest import Kernel, commit, git

from subsync.cli import cli

Run = Callable[..., Result]


@pytest.fixture
def run(kernel: Kernel, monkeypatch: pytest.MonkeyPatch) -> Run:
    """subsync with ARGS in the kernel repo."""
    monkeypatch.chdir(kernel.path)

    def run(*args: str, input: str | None = None) -> Result:
        return CliRunner().invoke(cli, list(args), input=input)

    return run


@pytest.fixture
def plan_args(owners_file: Path) -> list[str]:
    return ["--tag", "v1", "--owners", str(owners_file), "CAN"]


@pytest.fixture
def sync_args(plan_args: list[str], vulns_dir: Path, git_backport: str) -> list[str]:
    return [*plan_args, "--vulns", str(vulns_dir), "-j", "RHEL-1"]


def short(k: Kernel, name: str) -> str:
    return k.sha[name][:12]


def test_plan(run: Run, kernel: Kernel, plan_args: list[str]) -> None:
    r = run("plan", *plan_args)
    assert r.exit_code == 0, r.output
    lines = r.stdout.splitlines()
    assert lines[0] == "CAN on rhel-10.4: up to v1, plus mainline fixes in upstream/master"
    assert [line for line in lines if line.startswith(("apply", "review", "skip"))] == [
        "apply (3)",
        "review (6)",
        "skip (2)",
    ]
    assert (
        f"  {short(kernel, 'fix2')} fix      fix2  "
        f"[fixes {short(kernel, 'partial')}; fixes a commit under review]"
    ) in lines
    calls = dict(kernel.kscope.calls)
    assert calls["commit_list"]["path"] == "^drivers/net/can/.*|^include/linux/can\\.h$|^net/can/"
    assert calls["commit_list"]["excl"] == "^net/can/old/"


def test_plan_ids(run: Run, kernel: Kernel, plan_args: list[str]) -> None:
    r = run("plan", "--ids", *plan_args)
    assert r.stdout.split() == [kernel.sha[n] for n in ("path", "postfix", "fix")]


def test_plan_vulns(run: Run, kernel: Kernel, plan_args: list[str], vulns_dir: Path) -> None:
    r = run("plan", "--vulns", str(vulns_dir), *plan_args)
    assert "apply (3, 1 fixing CVEs)" in r.output
    assert f"  {short(kernel, 'path')} path     path  [CVE-2024-1]" in r.output


def test_plan_paths(run: Run, kernel: Kernel, plan_args: list[str]) -> None:
    # paths alone need no owners.yaml
    assert run("plan", "--tag", "v1", "-p", "net/can").exit_code == 0
    assert dict(kernel.kscope.calls)["commit_list"]["path"] == "^net/can$"
    # and add to the labels' paths
    run("plan", "-p", "net/can", *plan_args)
    assert dict(kernel.kscope.calls)["commit_list"]["path"].endswith("|^net/can/|^net/can$")


@pytest.mark.parametrize(
    "args, message",
    [
        (["CAN"], "--tag is required"),
        (["--tag", "v1"], "give subsystem LABELS and/or --path"),
        (["--tag", "v1", "Empty"], "no paths for Empty in owners.yaml, use --path"),
        (["--tag", "v1", "Nope"], 'subsystem label "Nope" not found'),
        (["--tag", "v1", "--tree", "nope", "CAN"], "kerneloscope knows no tree nope"),
    ],
)
def test_plan_errors(run: Run, owners_file: Path, args: list[str], message: str) -> None:
    r = run("plan", "--owners", str(owners_file), *args)
    assert r.exit_code == 1
    assert message in r.output
    assert "Traceback" not in r.output


def test_output_streams(run: Run, kernel: Kernel, plan_args: list[str]) -> None:
    # data alone on stdout, what happens meanwhile on stderr
    r = run("plan", *plan_args)
    assert r.stdout.startswith("CAN on rhel-10.4")
    assert r.stderr.splitlines() == [
        "Asking kerneloscope for the commits on the paths up to v1",
        "  4 not in rhel-10.4",
        "Asking kerneloscope for the commits on the paths after v1",
        "  2 in upstream/master",
        "Asking kerneloscope for the rest of their upstream series",
        "Asking kerneloscope for missing fixes and reverts",
    ]
    r = run("plan", "--owners", plan_args[3], "--tag", "v1")
    assert r.stdout == "" and r.stderr == "ERROR: give subsystem LABELS and/or --path\n"
    # debug lines only with -v
    assert "git rev-list" not in run("plan", *plan_args).output
    r = run("-v", "plan", *plan_args)
    assert r.stderr.startswith("git rev-list ") and r.stdout.startswith("CAN on")


def test_git_errors_are_clean(run: Run, kernel: Kernel, plan_args: list[str]) -> None:
    kernel.kscope.responses["get_trees"] = [{"name": "rhel-10.4", "url": "", "origin": "0" * 40}]
    r = run("plan", "--tree", "rhel-10.4", *plan_args)
    assert r.exit_code == 1
    assert "rev-list --topo-order --reverse" in r.output and "failed: fatal:" in r.output


def test_sync(run: Run, kernel: Kernel, sync_args: list[str]) -> None:
    r = run("sync", "-y", *sync_args)
    assert r.exit_code == 0, r.output
    assert "CAN on rhel-10.4: 3 commits to apply (1 fixing CVEs) on branch work, under RHEL-1" in (
        r.output
    )
    assert "Applied 3 commits.\n" in r.output
    assert f"Added CVE lines to 1 commits:\n  {short(kernel, 'path')} CVE-2024-1\n" in r.output
    assert "6 commits are left for review" in r.output
    log = git(kernel.path, "log", "--format=%s", "origin/main..")
    assert log.split("\n") == [f"backport {kernel.sha[n]}" for n in ("fix", "postfix", "path")]
    assert (
        "JIRA: https://redhat.atlassian.net/browse/RHEL-1\nCVE: CVE-2024-1\nUpstream Status:"
        in git(kernel.path, "log", "-1", "--format=%B", "HEAD~2")
    )


def test_sync_declined(run: Run, kernel: Kernel, sync_args: list[str]) -> None:
    head = git(kernel.path, "rev-parse", "HEAD")
    r = run("sync", *sync_args, input="n\n")
    assert r.exit_code == 1 and "Aborted" in r.output
    assert git(kernel.path, "rev-parse", "HEAD") == head


def test_sync_nothing_to_apply(run: Run, kernel: Kernel, sync_args: list[str]) -> None:
    for method in ("commit_list", "get_missing_series", "get_missing_fixes"):
        kernel.kscope.responses[method] = []
    r = run("sync", "-y", *sync_args)
    assert r.exit_code == 1 and "nothing to apply, see subsync plan" in r.output


def test_plan_file(
    run: Run, kernel: Kernel, plan_args: list[str], vulns_dir: Path, git_backport: str
) -> None:
    path = kernel.path / "can.plan"
    r = run("plan", "-o", str(path), *plan_args)
    assert r.exit_code == 0, r.output
    text = path.read_text()
    assert text.startswith("# CAN on rhel-10.4: up to v1, plus mainline fixes in upstream/master")
    # promote fix2 from review, apply fix before postfix, delete path
    entries = {line.split()[1]: line for line in text.splitlines() if line[:1].isalpha()}
    sha = {n: short(kernel, n) for n in ("fix2", "fix", "postfix", "path")}
    entries[sha["fix2"]] = entries[sha["fix2"]].replace("review", "apply ", 1)
    first = [entries.pop(sha["fix2"]), entries.pop(sha["fix"]), entries.pop(sha["postfix"])]
    del entries[sha["path"]]
    path.write_text("\n".join(first + list(entries.values())) + "\n")

    # no labels or tag: the plan file is the selection
    r = run("sync", "-y", "--plan", str(path), "--vulns", str(vulns_dir), "-j", "RHEL-1")
    assert r.exit_code == 0, r.output
    assert f"{path} on rhel-10.4: 3 commits to apply (0 fixing CVEs)" in r.output
    assert "5 commits are left for review" in r.output
    log = git(kernel.path, "log", "--format=%s", "origin/main..")
    # newest first: applied in the file's order
    assert log.split("\n") == [f"backport {kernel.sha[n]}" for n in ("postfix", "fix", "fix2")]


@pytest.mark.parametrize(
    "content, message",
    [
        ("apply " + "e" * 12, f"{'e' * 12} in PLAN is not a local commit, fetch upstream"),
        ("pick 123456789abc", "PLAN:1: want <apply|review|skip> <sha>, got: pick"),
        ("# all deleted", "nothing to apply"),
    ],
)
def test_plan_file_errors(
    run: Run, kernel: Kernel, vulns_dir: Path, git_backport: str, content: str, message: str
) -> None:
    path = kernel.path / "can.plan"
    path.write_text(content + "\n")
    r = run("sync", "-y", "--plan", str(path), "--vulns", str(vulns_dir), "-j", "RHEL-1")
    assert r.exit_code == 1
    assert message.replace("PLAN", str(path)) in r.output


def test_conflict_then_continue(
    run: Run, kernel: Kernel, sync_args: list[str], vulns_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FAIL", kernel.sha["postfix"])
    r = run("sync", "-y", *sync_args)
    assert r.exit_code == 1 and "then run subsync continue" in r.output
    # path is applied, but its CVE line waits for the end of the sync
    assert "CVE:" not in git(kernel.path, "log", "-1", "--format=%B")

    commit(kernel.path, f"resolved\n\ncommit {kernel.sha['postfix']}")
    r = run("continue", "--vulns", str(vulns_dir))
    assert r.exit_code == 0, r.output
    assert r.output == (
        "Applied the remaining commits.\n"
        f"Added CVE lines to 1 commits:\n  {short(kernel, 'path')} CVE-2024-1\n"
    )
    log = git(kernel.path, "log", "--format=%s", "origin/main..")
    assert log.split("\n") == [
        "backport " + kernel.sha["fix"],
        "resolved",
        "backport " + kernel.sha["path"],
    ]
    assert run("cve", "--vulns", str(vulns_dir)).output == "No CVE lines to add.\n"
    r = run("continue", "--vulns", str(vulns_dir))
    assert r.exit_code == 1 and "no stopped subsync sync to continue" in r.output


def test_cve_base(run: Run, kernel: Kernel, vulns_dir: Path) -> None:
    for i in range(11):
        commit(kernel.path, f"redhat: {i}")
    r = run("cve", "--vulns", str(vulns_dir), "HEAD~11")
    assert "No CVE lines to add.\n11 commits quote no upstream commit, left alone: " in r.output
    assert r.output.endswith(" ...\n")

    r = run("cve", "--vulns", str(vulns_dir), "nope")
    assert r.exit_code == 1 and "unknown revision nope" in r.output
    git(kernel.path, "branch", "--unset-upstream")
    r = run("cve", "--vulns", str(vulns_dir))
    assert r.exit_code == 1 and "branch work tracks nothing, pass BASE" in r.output


def test_cve_unrelated_upstream(run: Run, kernel: Kernel, vulns_dir: Path) -> None:
    git(kernel.path, "checkout", "-q", "--orphan", "lonely")
    commit(kernel.path, "lonely")
    git(kernel.path, "branch", "-q", "--set-upstream-to", "origin/main")
    r = run("cve", "--vulns", str(vulns_dir))
    assert r.exit_code == 1 and "lonely and origin/main share no history" in r.output


def test_doctor(run: Run, sync_args: list[str], owners_file: Path, vulns_dir: Path) -> None:
    r = run("doctor", "--tag", "v1", "--owners", str(owners_file), "--vulns", str(vulns_dir))
    assert r.exit_code == 0, r.output
    assert "✓ git-backport: git-backport 0.2.0" in r.output
    r = run("doctor", "--owners", str(owners_file))
    assert r.exit_code == 1 and "✗ vulns repo: not set" in r.output


def test_main(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(sys, "argv", ["subsync", "--version"])
    with pytest.raises(SystemExit) as e:
        runpy.run_module("subsync", run_name="__main__")
    assert e.value.code == 0
    assert capsys.readouterr().out.startswith("subsync, version ")
