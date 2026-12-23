# SPDX-License-Identifier: GPL-3.0-or-later
from pathlib import Path

import pytest

from subsync.collect import Candidate, Status
from subsync.planfile import PlanError, read, write

A, B, C = "a" * 40, "b" * 40, "c" * 40


def test_round_trip(tmp_path: Path) -> None:
    cands = [
        Candidate(A, "can: path", "path", ["linux"], cves=["CVE-2024-1"]),
        Candidate(B, "can: fix #2", "fix", ["linux"], Status.REVIEW, "fixes a commit under review"),
        Candidate(C, "can: next", "fix", ["linux-next"], Status.SKIP, "not in mainline yet"),
    ]
    path = tmp_path / "can.plan"
    write(path, cands, "can on rhel-10.4: up to v7.3")
    text = path.read_text()
    assert text.startswith("# can on rhel-10.4: up to v7.3\n#\n")
    assert f"apply  {A[:12]} can: path  # CVE-2024-1\n" in text
    assert f"review {B[:12]} can: fix #2  # fixes a commit under review\n" in text
    assert read(path) == [(Status.APPLY, A[:12]), (Status.REVIEW, B[:12]), (Status.SKIP, C[:12])]


def test_edited(tmp_path: Path) -> None:
    path = tmp_path / "can.plan"
    path.write_text(f"# title\n\nreview {A}\n  \napply {B[:7]} subject # notes\nskip {C}  #\n")
    assert read(path) == [(Status.REVIEW, A), (Status.APPLY, B[:7]), (Status.SKIP, C)]


@pytest.mark.parametrize(
    "line",
    [f"pick {A[:12]} subject", f"apply {A[:6]} too short", "apply", f"apply{A[:12]}"],
)
def test_bad_line(tmp_path: Path, line: str) -> None:
    path = tmp_path / "can.plan"
    path.write_text(f"# title\napply {A[:12]}\n{line}\n")
    with pytest.raises(PlanError, match=f"can.plan:3: want <apply|review|skip> <sha>, got: {line}"):
        read(path)


def test_io_errors(tmp_path: Path) -> None:
    with pytest.raises(PlanError, match="cannot read the plan"):
        read(tmp_path / "missing.plan")
    with pytest.raises(PlanError, match="cannot write the plan"):
        write(tmp_path / "missing" / "dir.plan", [], "title")
