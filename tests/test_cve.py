# SPDX-License-Identifier: GPL-3.0-or-later
from collections.abc import Callable
from pathlib import Path

import pytest

from subsync.cve import Vulns, VulnsError

A, B, C = "a" * 40, "b" * 40, "c" * 40


def test_lookup(make_vulns: Callable[[dict[str, list[str]]], Path]) -> None:
    vulns = Vulns(
        make_vulns(
            {
                "CVE-2024-38547": [A],
                "CVE-2024-5670": [A, B],  # several fix commits, sorts first by number
                "CVE-2023-100": [C],
            }
        )
    )
    assert vulns.lookup(A) == ["CVE-2024-5670", "CVE-2024-38547"]
    assert vulns.lookup(B) == ["CVE-2024-5670"]
    assert vulns.lookup("d" * 40) == []
    assert len(vulns) == 3


def test_not_a_vulns_repo(tmp_path: Path) -> None:
    with pytest.raises(VulnsError):
        Vulns(tmp_path / "nonexistent")
