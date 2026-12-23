# SPDX-License-Identifier: GPL-3.0-or-later
from pathlib import Path

import pytest
from conftest import Kernel, commit, git

from subsync.collect import Collector, Status, excludes_path, load_excluded

EXCLUDES = (
    "[all]\naaa\n\n[rhel-10.2]\nbbb\n\n[rhel-10.5]\nccc\n\n"
    "[rhel-9.4]\nddd\n\n[rhel-10-ivos-qualcomm]\neee\n"
)


@pytest.mark.parametrize(
    "tree, excluded",
    [
        ("rhel-10.4", {"aaa", "bbb"}),  # its own major, up to its own version
        ("rhel-10-ivos-qualcomm", {"aaa", "eee"}),  # exact name only
    ],
)
def test_load_excluded(tmp_path: Path, tree: str, excluded: set[str]) -> None:
    path = tmp_path / "x.excludes"
    path.write_text(EXCLUDES)
    assert load_excluded(tree, path) == excluded


def test_excludes_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert excludes_path() == tmp_path / "config" / "subsys-commits.excludes"
    monkeypatch.delenv("XDG_CONFIG_HOME")
    assert excludes_path() == Path.home() / ".config" / "subsys-commits.excludes"
    assert load_excluded("rhel-10.4", tmp_path / "missing") == set()


def test_status_prints_as_value() -> None:
    assert str(Status.APPLY) == "apply"
    assert f"{Status.REVIEW}" == "review"


def collect(k: Kernel, **kwargs: object) -> list[tuple[str, str, str, str]]:
    """(name, status, source, reason) of each candidate, in plan order."""
    names = {sha: name for name, sha in k.sha.items()}
    cands = Collector(
        kscope=k.kscope,
        repo_path=str(k.path),
        tree="rhel-10.4",
        tag="v1",
        remote="upstream",
        ref="master",
        include="^net/can/",
        **kwargs,  # type: ignore[arg-type]
    ).collect()
    return [(names[c.sha], str(c.status), c.source, c.reason) for c in cands]


PLAN = [
    ("reverted", "review", "path", "reverted upstream"),
    ("partial", "review", "path", "partially backported already"),
    ("path", "apply", "path", ""),
    ("postfix", "apply", "postfix", ""),
    ("posttag", "review", "posttag", "after the tag, no Fixes: tag"),
    ("sibling", "review", "series", "series sibling"),
    ("fix", "apply", "fix", ""),
    ("fix2", "review", "fix", "fixes a commit under review"),
    ("mention", "review", "mention", "mentions a candidate"),
    ("unfetched", "skip", "fix", "not in local upstream/master, fetch it"),
    ("next", "skip", "revert", "not in mainline yet (linux-next)"),
]


def test_collect(kernel: Kernel) -> None:
    assert collect(kernel) == PLAN
    calls = {name: kwargs for name, kwargs in kernel.kscope.calls}
    assert calls["commit_list"]["path"] == "^net/can/"
    # series are looked up for what the paths selected, fixes for that plus the series
    pre_series = [kernel.sha[n] for n in ("reverted", "partial", "path", "postfix", "posttag")]
    assert calls["get_missing_series"]["commits"] == pre_series
    assert calls["get_missing_fixes"]["commits"] == [*pre_series, kernel.sha["sibling"]]


def test_collect_links_fixes(kernel: Kernel) -> None:
    cands = {
        c.sha: c
        for c in Collector(
            kscope=kernel.kscope,
            repo_path=str(kernel.path),
            tree="rhel-10.4",
            tag="v1",
            remote="upstream",
            ref="master",
            include="^net/can/",
        ).collect()
    }
    sha = kernel.sha
    assert cands[sha["path"]].fixed_by == [sha["fix"]]
    assert cands[sha["fix"]].fixes == [sha["path"]]
    assert cands[sha["fix2"]].fixes == [sha["partial"]]
    assert cands[sha["path"]].short == sha["path"][:12]


def test_collect_with_series(kernel: Kernel) -> None:
    assert ("sibling", "apply", "series", "") in collect(kernel, with_series=True)


def test_collect_excluded(kernel: Kernel) -> None:
    plan = collect(kernel, excluded=[kernel.sha["path"][:8]])
    assert ("path", "skip", "path", "excluded (subsys-commits.excludes)") in plan
    # nothing it fixes is applied any more, so its fix goes to review
    assert ("fix", "review", "fix", "fixes a commit under review") in plan


def test_collect_skips_duplicate_patches(kernel: Kernel) -> None:
    """The same patch merged twice upstream: only the first copy is applied."""
    p = kernel.path
    git(p, "checkout", "-q", "master")
    # all titled "can: dup"; undo removes the file so dup2 adds it again, empty changes nothing
    for name, content in (
        ("dup1", "x\n"),
        ("undo", None),
        ("dup2", "x\n"),
        ("lookalike", "y\n"),
        ("empty", "y\n"),
    ):
        if content is None:
            git(p, "rm", "-q", "dup.c")
        else:
            (p / "dup.c").write_text(content)
            git(p, "add", "dup.c")
        kernel.sha[name] = commit(p, "can: dup\n\nFixes: 123456789abc")
    git(p, "update-ref", "refs/remotes/upstream/master", "HEAD")
    git(p, "checkout", "-q", "work")

    names = ("dup1", "dup2", "lookalike", "empty")
    rows = [kernel.row(n, merge=False, subject="can: dup") for n in names]
    old = kernel.kscope.responses["commit_list"]
    kernel.kscope.responses["commit_list"] = lambda top=None, **kw: (
        old(top=top) + ([] if top else rows)
    )
    plan = {name: (status, reason) for name, status, _, reason in collect(kernel)}
    assert plan["dup1"] == ("apply", "")
    assert plan["dup2"] == ("skip", f"same patch as {kernel.sha['dup1'][:12]}")
    assert plan["lookalike"] == ("apply", "")
    assert plan["empty"] == ("apply", "")


def test_collect_from_tree_origin(kernel: Kernel) -> None:
    """Only upstream commits since the tree's origin count as fetched."""
    origin = git(kernel.path, "rev-parse", "upstream/master~7")  # partial
    kernel.kscope.responses["get_trees"] = [{"name": "rhel-10.4", "url": "", "origin": origin}]
    plan = collect(kernel)
    assert [p[:2] for p in plan[-4:]] == [
        ("reverted", "skip"),  # unordered, so last, in the order they were found
        ("partial", "skip"),
        ("unfetched", "skip"),
        ("next", "skip"),
    ]
