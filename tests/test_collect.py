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


def collector(k: Kernel, **kwargs: object) -> Collector:
    return Collector(
        kscope=k.kscope,
        repo_path=str(k.path),
        tree="rhel-10.4",
        tag="v1",
        remote="upstream",
        ref="master",
        include="^net/can/",
        **kwargs,  # type: ignore[arg-type]
    )


def collect(k: Kernel, **kwargs: object) -> list[tuple[str, str, str, str]]:
    """(name, status, source, reason) of each candidate, in plan order."""
    names = {sha: name for name, sha in k.sha.items()}
    return [
        (names[c.sha], str(c.status), c.source, c.reason) for c in collector(k, **kwargs).collect()
    ]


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


Change = tuple[str, str, dict[str, str | None]]  # name, message, path -> content (None: remove)


def add_upstream(
    k: Kernel, changes: list[Change], *, pre_tag: bool = False, listed: tuple[str, ...] = ()
) -> None:
    """Commit CHANGES to upstream/master; kerneloscope lists them on the paths.

    pre_tag moves the tag past them, so they come up to it. listed limits
    which ones kerneloscope lists (default all).
    """
    p = k.path
    git(p, "checkout", "-q", "master")
    for name, message, files in changes:
        for path, content in files.items():
            if content is None:
                git(p, "rm", "-q", path)
            else:
                (p / path).parent.mkdir(parents=True, exist_ok=True)
                (p / path).write_text(content)
                git(p, "add", path)
        k.sha[name] = commit(p, message)
    git(p, "update-ref", "refs/remotes/upstream/master", "HEAD")
    if pre_tag:
        git(p, "tag", "-f", "v1")
    git(p, "checkout", "-q", "work")

    subjects = {name: message.split("\n")[0] for name, message, _ in changes}
    rows = [k.row(n, merge=False, subject=subjects[n]) for n in listed or subjects]
    k.kscope.responses["commit_list"] = k.kscope.responses["commit_list"] + rows


def test_collect_skips_duplicate_patches(kernel: Kernel) -> None:
    """The same patch merged twice upstream: only the first copy is applied."""
    # undo removes the file so dup2 adds it again, empty changes nothing
    msg = "can: dup\n\nFixes: 123456789abc"
    add_upstream(
        kernel,
        [
            ("dup1", msg, {"dup.c": "x\n"}),
            ("undo", msg, {"dup.c": None}),
            ("dup2", msg, {"dup.c": "x\n"}),
            ("lookalike", msg, {"dup.c": "y\n"}),
            ("empty", msg, {"dup.c": "y\n"}),
        ],
        listed=("dup1", "dup2", "lookalike", "empty"),
    )
    plan = {name: (status, reason) for name, status, _, reason in collect(kernel)}
    assert plan["dup1"] == ("apply", "")
    assert plan["dup2"] == ("skip", f"same patch as {kernel.sha['dup1'][:12]}")
    assert plan["lookalike"] == ("apply", "")
    assert plan["empty"] == ("apply", "")


def files(n: int, where: str) -> dict[str, str | None]:
    return {f"{where}/f{i}.c": f"{where}\n" for i in range(n)}


def test_collect_reviews_treewide(kernel: Kernel) -> None:
    """Selected by its paths but mostly changing the rest of the tree."""
    msg = "{}\n\nFixes: 123456789abc"
    add_upstream(
        kernel,
        [
            (
                "treewide",
                msg.format("treewide: convert"),
                {**files(20, "a"), **files(1, "net/can/a")},
            ),
            ("headers", msg.format("can: headers"), {**files(19, "b"), **files(1, "net/can/b")}),
            ("core", msg.format("can: core"), {**files(20, "c"), **files(21, "net/can/c")}),
            (
                "excluded",
                msg.format("can: old"),
                {**files(20, "net/can/old"), **files(1, "net/can/d")},
            ),
            ("treewide_fix", "x: fix the conversion", {}),
        ],
        listed=("treewide", "headers", "core", "excluded"),
    )
    kernel.kscope.responses["get_missing_fixes"] += [
        kernel.row("treewide", kind="x", fixes=[kernel.sha["treewide_fix"]]),
        kernel.row("treewide_fix", kind="f"),
    ]
    plan = {
        name: (status, reason)
        for name, status, _, reason in collect(kernel, exclude="^net/can/old/")
    }
    assert plan["treewide"] == ("review", "treewide, 20 files outside the paths")
    assert plan["treewide_fix"] == ("review", "fixes a commit under review")
    assert plan["headers"] == ("apply", "")  # below the threshold
    assert plan["core"] == ("apply", "")  # more inside than outside
    # excluded paths count as outside
    assert plan["excluded"] == ("review", "treewide, 20 files outside the paths")


def test_collect_skips_reverts_of_unapplied(kernel: Kernel) -> None:
    sha = kernel.sha
    add_upstream(
        kernel,
        [
            ("revert", f'Revert "can: partial"\n\nThis reverts commit {sha["partial"]}.', {}),
            ("revert_ok", f'Revert "can: path"\n\nThis reverts commit {sha["path"][:12]}.', {}),
        ],
        pre_tag=True,
    )
    plan = {name: (status, reason) for name, status, _, reason in collect(kernel)}
    assert plan["revert"] == ("skip", f"reverts {sha['partial'][:12]}, which is not applied")
    assert plan["revert_ok"] == ("apply", "")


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


def test_collect_notes_fixes_of_commits_the_tree_lacks(kernel: Kernel) -> None:
    p = kernel.path
    fork = git(p, "merge-base", "work", "upstream/master")
    git(p, "checkout", "-q", "master")
    board = commit(p, "arm64: dts: board")  # off the paths, not in the tree
    backported = commit(p, "arm64: dts: other board")
    git(p, "update-ref", "refs/remotes/upstream/master", "HEAD")
    git(p, "checkout", "-q", "work")
    commit(p, f"arm64: dts: other board\n\ncommit {backported}")  # the tree's backport
    add_upstream(
        kernel,
        [
            ("fix_board", f'can: fix board\n\nFixes: {board[:12]} ("arm64: dts: board")', {}),
            ("fix_backported", f'can: fix other\n\nFixes: {backported[:12]} ("x")', {}),
            ("fix_old", f'can: fix old\n\nFixes: {fork[:12]} ("base")', {}),
            ("fix_path", f'can: fix path\n\nFixes: {kernel.sha["path"][:12]} ("can: path")', {}),
        ],
    )
    names = {sha: name for name, sha in kernel.sha.items()}
    cands = {names[c.sha]: c for c in collector(kernel).collect()}
    assert cands["fix_board"].lacks == [board]
    assert cands["fix_board"].notes == f"fixes {board[:12]}, not in the tree"
    # backported, before the fork, or in the plan: nothing to note
    assert not any(cands[n].lacks for n in ("fix_backported", "fix_old", "fix_path"))
