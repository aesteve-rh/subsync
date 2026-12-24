# SPDX-License-Identifier: GPL-3.0-or-later
"""Add CVE lines to backports already on the branch.

Backports start with a header block, then quote the upstream commit:

    <subject>

    JIRA: https://...
    CVE: CVE-2024-56651          <- what this module adds
    Upstream Status: <url> <ref>

    commit <upstream sha>
    ...

The CVE lines go right after the last JIRA:, Bugzilla: or CVE: line of the
header. That is where both tools named git-backport put them: mripard's
(--cve, followed by Upstream Status:) and the kernel tools repo script
(-c, followed by a blank line, and Upstream Status: only with -t). CVE
lines already present are kept and not repeated, so this is safe to run
again, and harmless on commits either tool tagged itself.
"""

import re
from dataclasses import dataclass, field

import pygit2
from pygit2.enums import SortMode

from .cve import Vulns
from .log import SubsyncError

UPSTREAM_RE = re.compile(r"^commit ([0-9a-f]{40})$", re.MULTILINE)
CVE = "CVE: "
TRACKERS = ("JIRA:", "Bugzilla:", "CVE:")  # the CVE lines go after the last of these


class RewriteError(SubsyncError):
    pass


@dataclass
class Report:
    tagged: dict[str, list[str]] = field(default_factory=dict)  # upstream sha -> CVEs added
    unknown: list[str] = field(default_factory=list)  # short shas with no "commit <sha>" line


def upstream_sha(message: str) -> str | None:
    """The upstream commit a git-backport backport quotes."""
    m = UPSTREAM_RE.search(message)
    return m.group(1) if m else None


def with_cves(message: str, cves: list[str]) -> str:
    """MESSAGE with a CVE line for each of CVES it does not carry yet."""
    lines = message.split("\n")
    # only look at the header, before the quoted upstream commit
    m = UPSTREAM_RE.search(message)
    header = lines[: message.count("\n", 0, m.start())] if m else lines
    try:
        at = max(i for i, line in enumerate(header) if line.startswith(TRACKERS)) + 1
    except ValueError:
        return message  # no JIRA: or Bugzilla: header, not a backport, leave it alone
    present = {line[len(CVE) :].strip() for line in header if line.startswith(CVE)}
    missing = [f"{CVE}{cve}" for cve in cves if cve not in present]
    return "\n".join(lines[:at] + missing + lines[at:])


def add_cve_lines(repo: pygit2.Repository, branch: str, base: pygit2.Oid, vulns: Vulns) -> Report:
    """Add CVE lines to the commits in BASE..BRANCH and move BRANCH.

    Commits keep their tree, author and committer, so only the messages
    change, the worktree and index stay as they are, and running it again
    gives the same shas. Commits that need no change keep their sha too.
    """
    ref = repo.references[f"refs/heads/{branch}"]
    head = ref.peel(pygit2.Commit).id
    if head != base and not repo.descendant_of(head, base):
        raise RewriteError(f"{str(base)[:12]} is not an ancestor of {branch}")

    walker = repo.walk(head, SortMode.TOPOLOGICAL | SortMode.REVERSE)
    walker.hide(base)
    report = Report()
    new: dict[pygit2.Oid, pygit2.Oid] = {}  # old commit -> rewritten commit
    for commit in walker:
        if len(commit.parent_ids) > 1:
            raise RewriteError(f"merge {commit.short_id} in the range, rewrite it by hand")
        message = commit.message
        sha = upstream_sha(message)
        if sha is None:
            report.unknown.append(commit.short_id)
        elif cves := vulns.lookup(sha):
            message = with_cves(message, cves)
            if message != commit.message:
                report.tagged[sha] = [c for c in cves if f"{CVE}{c}" not in commit.message]
        parents = [new.get(p, p) for p in commit.parent_ids]
        if message != commit.message or parents != commit.parent_ids:
            new[commit.id] = repo.create_commit(
                None, commit.author, commit.committer, message, commit.tree_id, parents
            )
    if head in new:
        ref.set_target(new[head], f"subsync: add CVE lines to {len(report.tagged)} commits")
    return report
