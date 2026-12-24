# SPDX-License-Identifier: GPL-3.0-or-later
"""CVE lookup in a local clone of the kernel vulns repo."""

from pathlib import Path

from .log import SubsyncError

VULNS_URL = "https://git.kernel.org/pub/scm/linux/security/vulns.git"


class VulnsError(SubsyncError):
    pass


def _cve_key(path: Path) -> tuple[int, int]:
    """CVE-2024-5670 sorts before CVE-2024-38547."""
    _, year, num = path.stem.split("-")
    return int(year), int(num)


class Vulns:
    """Upstream fix sha to CVE IDs, from cve/published/<year>/CVE-*.sha1.

    A CVE may be fixed by several commits (one sha per line), and a few
    commits fix several CVEs, so each sha maps to a list.
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        published = self.path / "cve" / "published"
        self.cves: dict[str, list[str]] = {}
        try:
            # iterdir, unlike glob, fails on a missing directory instead of finding nothing
            files = [f for year in published.iterdir() for f in year.glob("CVE-*.sha1")]
            for f in sorted(files, key=_cve_key):
                for sha in f.read_text().split():
                    self.cves.setdefault(sha, []).append(f.stem)
        except OSError as e:
            raise VulnsError(
                f"cannot read {published} ({e.strerror}), "
                f"is {self.path} a vulns clone ({VULNS_URL})?"
            ) from e

    def __len__(self) -> int:
        """Number of published CVEs."""
        return len({cve for cves in self.cves.values() for cve in cves})

    def lookup(self, sha: str) -> list[str]:
        return self.cves.get(sha, [])
