# SPDX-License-Identifier: GPL-3.0-or-later
"""CVE lookup in a local clone of the kernel vulns repo."""

from pathlib import Path

VULNS_URL = "https://git.kernel.org/pub/scm/linux/security/vulns.git"


class VulnsError(Exception):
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
        if not published.is_dir():
            raise VulnsError(f"{published} missing, is {self.path} a vulns clone ({VULNS_URL})?")
        self.cves: dict[str, list[str]] = {}
        for f in sorted(published.glob("*/CVE-*.sha1"), key=_cve_key):
            for sha in f.read_text().split():
                self.cves.setdefault(sha, []).append(f.stem)

    def __len__(self) -> int:
        """Number of published CVEs."""
        return len({cve for cves in self.cves.values() for cve in cves})

    def lookup(self, sha: str) -> list[str]:
        return self.cves.get(sha, [])
