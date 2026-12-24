# SPDX-License-Identifier: GPL-3.0-or-later
# Collection logic based on subsys-commits.py from the kernel utils tools repo,
# (c) 2022 Red Hat, Inc.; author: Jiri Benc <jbenc@redhat.com>
"""Build the list of upstream commits to backport for a subsystem."""

import configparser
import os
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path

from .git import Git
from .kerneloscope import Kerneloscope, Row
from .log import log


class Status(str, Enum):
    """What happens to a candidate. A str, so it prints as its value."""

    APPLY = "apply"
    REVIEW = "review"
    SKIP = "skip"

    def __str__(self) -> str:  # str(Status.APPLY) is "apply", on every Python version
        return self.value


FIXES_RE = re.compile(r"^Fixes:", re.MULTILINE)
FIXES_TARGET_RE = re.compile(r"^Fixes:\s*([0-9a-f]{8,40})", re.MULTILINE)
REVERTS_RE = re.compile(r"^This reverts commit ([0-9a-f]{12,40})", re.MULTILINE)

# A commit selected by its paths is treewide, and goes to review, when it
# touches more files outside the paths than inside, and at least this many.
TREEWIDE_FILES = 20

# get_missing_fixes kind -> (source, status, reason); other kinds are ignored
FIX_KINDS: dict[str, tuple[str, Status, str]] = {
    "f": ("fix", Status.APPLY, ""),
    "r": ("revert", Status.APPLY, ""),
    "": ("mention", Status.REVIEW, "mentions a candidate"),
}


@dataclass
class Candidate:
    sha: str
    subject: str
    source: str  # path, postfix, posttag, series, fix, revert, mention
    trees: list[str]
    status: Status = Status.APPLY
    reason: str = ""
    fixed_by: list[str] = field(default_factory=list)  # shas fixing this commit
    fixes: list[str] = field(default_factory=list)  # candidate shas this commit fixes
    cves: list[str] = field(default_factory=list)  # CVE IDs this commit fixes
    lacks: list[str] = field(default_factory=list)  # Fixes: targets in neither tree nor plan

    @property
    def short(self) -> str:
        return self.sha[:12]

    @property
    def notes(self) -> str:
        """CVEs, what it fixes and why it is not applied, for the plan."""
        notes = [*self.cves]
        if self.fixes:
            notes.append("fixes " + ", ".join(s[:12] for s in self.fixes))
        if self.lacks:
            notes.append("fixes " + ", ".join(s[:12] for s in self.lacks) + ", not in the tree")
        if self.reason:
            notes.append(self.reason)
        return "; ".join(notes)


def excludes_path() -> Path:
    """The exclude list shared with subsys-commits.py."""
    base = os.environ.get("XDG_CONFIG_HOME") or "~/.config"
    return Path(base).expanduser() / "subsys-commits.excludes"


def _version(name: str) -> tuple[int, ...] | None:
    m = re.fullmatch(r"rhel-(\d+(?:\.\d+)*)", name)
    return tuple(int(x) for x in m.group(1).split(".")) if m else None


def load_excluded(tree: str, path: str | Path | None = None) -> set[str]:
    """Excluded sha prefixes for TREE, with subsys-commits.py semantics.

    Sections: "all", the exact tree name, and numbered releases of the same
    major up to the tree's own version (rhel-10.2 applies to rhel-10.4).
    """
    cfg = configparser.ConfigParser(allow_no_value=True, default_section="")
    cfg.read(path or excludes_path())
    mine = _version(tree)
    excluded: set[str] = set()
    for sect in cfg.sections():
        v = _version(sect)
        if sect in ("all", tree) or (v and mine and v[0] == mine[0] and v <= mine):
            excluded.update(cfg[sect].keys())
    return excluded


class Collector:
    """Collect candidates from kerneloscope and classify them.

    apply:  commits on the paths up to TAG, mainline fixes merged after TAG
            (Fixes: tag), missing fixes and reverts of anything applied
    review: partial backports, commits reverted upstream, series siblings
            (unless with_series), mentions, post tag commits without Fixes:,
            treewide commits that mostly change files outside the paths
    skip:   excluded, not in mainline yet, not in the local REMOTE/REF, second
            copies of a patch merged twice, reverts of commits not applied
    """

    def __init__(
        self,
        *,
        kscope: Kerneloscope,
        repo_path: str,
        tree: str,
        tag: str,
        remote: str,
        ref: str,
        include: str | None,
        exclude: str | None = None,
        excluded: Iterable[str] = (),
        with_series: bool = False,
    ) -> None:
        self.k = kscope
        self.git = Git(repo_path)
        self.tree, self.tag = tree, tag
        self.upstream = f"{remote}/{ref}"
        self.include, self.exclude = include, exclude
        self.excluded = tuple(excluded)
        self.with_series = with_series
        self.cands: dict[str, Candidate] = {}  # sha -> Candidate, insertion ordered

    def _is_excluded(self, sha: str) -> bool:
        return any(sha.startswith(e) for e in self.excluded)

    def _add(
        self, row: Row, source: str, status: Status = Status.APPLY, reason: str = ""
    ) -> Candidate | None:
        sha = row["commit"]
        if row.get("merge") or sha in self.cands:
            return None
        cand = Candidate(sha, row["subject"], source, row["trees"], status, reason)
        if self._is_excluded(sha):
            cand.status, cand.reason = Status.SKIP, "excluded (subsys-commits.excludes)"
        self.cands[sha] = cand
        return cand

    def _path_commits(self) -> list[Row]:
        """Upstream commits on the paths that the tree lacks, up to the newest."""
        return self.k.call_list(
            "commit_list",
            tree_special="UPSTREAM",
            notin=self.tree,
            path=self.include,
            excl=self.exclude,
            options=["partial"],
            commit_with_subject=True,
        )

    def _demote_orphan_fixes(self) -> None:
        """A fix is only applied if something it fixes is applied too."""
        targets: dict[str, list[str]] = {}  # fix short sha -> shas it fixes
        for cand in self.cands.values():
            for fix in cand.fixed_by:  # full shas, short ones would match too
                targets.setdefault(fix[:12], []).append(cand.sha)
        for cand in self.cands.values():
            cand.fixes = targets.get(cand.short, [])
        changed = True
        while changed:  # fixes of fixes: propagate until stable
            changed = False
            for cand in self.cands.values():
                if cand.source not in ("fix", "revert") or cand.status != Status.APPLY:
                    continue
                fixed = [self.cands[t] for t in targets.get(cand.short, ()) if t in self.cands]
                if fixed and not any(f.status == Status.APPLY for f in fixed):
                    cand.status, cand.reason = Status.REVIEW, "fixes a commit under review"
                    changed = True

    def _selected(self) -> list[str]:
        return [c.sha for c in self.cands.values() if c.status != Status.SKIP]

    def _since_origin(self, rev: str) -> str:
        """REV, limited to what came after the tree's upstream origin."""
        origin = self.k.trees[self.tree].get("origin")
        return f"{origin}..{rev}" if origin else rev

    def _topo_order(self) -> dict[str, int]:
        """Position of each local upstream commit since the tree base, oldest first."""
        commits = self.git.rev_list("--topo-order", "--reverse", self._since_origin(self.upstream))
        return {sha: i for i, sha in enumerate(commits)}

    def _add_path_commits(self) -> None:
        """Commits on the paths: up to the tag they apply, after it mainline
        fixes apply and the rest is reviewed.

        One kerneloscope query, split locally: asking for the commits up to
        the tag would return a subset of the same list.
        """
        log.info("Asking kerneloscope for the commits on the paths")
        rows = self._path_commits()
        up_to_tag = set(self.git.rev_list(self._since_origin(self.tag)))
        post_tag = set(self.git.rev_list(f"{self.tag}..{self.upstream}"))
        pre, post = [], []
        for row in rows:
            if row["commit"] in post_tag:
                post.append(row)
            # before the tree's origin, rare: skipped later, as not fetched
            elif row["commit"] in up_to_tag or self.git.is_ancestor(row["commit"], self.tag):
                pre.append(row)
            # else after the local upstream ref, kerneloscope being ahead of it
        log.info("  %d up to %s, %d after it in %s", len(pre), self.tag, len(post), self.upstream)
        for row in pre:
            cand = self._add(row, "path")
            if cand and row.get("is_partial"):
                cand.status, cand.reason = Status.REVIEW, "partially backported already"
            elif cand and row.get("is_reverted"):
                cand.status, cand.reason = Status.REVIEW, "reverted upstream"
        for row in post:  # merges are left out by _add
            if FIXES_RE.search(self.git.message(row["commit"])):
                self._add(row, "postfix")
            else:
                self._add(row, "posttag", Status.REVIEW, "after the tag, no Fixes: tag")

    def _inside(self, path: str) -> bool:
        return bool(
            self.include
            and re.search(self.include, path)
            and not (self.exclude and re.search(self.exclude, path))
        )

    def _review_treewide(self) -> None:
        """Commits selected by their paths that mostly change the rest of the tree.

        A tree wide API conversion touches the subsystem too, but is not a
        subsystem change. Their fixes follow them to review.
        """
        by_path = [
            c
            for c in self.cands.values()
            if c.source in ("path", "postfix") and c.status == Status.APPLY
        ]
        if not by_path:
            return
        files = self.git.changed_files(c.sha for c in by_path)
        for cand in by_path:
            inside = sum(map(self._inside, files.get(cand.sha, [])))
            outside = len(files.get(cand.sha, [])) - inside
            if outside >= TREEWIDE_FILES and outside > inside:
                cand.status = Status.REVIEW
                cand.reason = f"treewide, {outside} files outside the paths"

    def _skip_unapplied_reverts(self) -> None:
        """A revert of a candidate that is not applied would revert nothing."""
        by_short = {c.short: c for c in self.cands.values()}
        for cand in self.cands.values():
            if cand.status != Status.APPLY:
                continue
            m = REVERTS_RE.search(self.git.message(cand.sha))
            reverted = m and by_short.get(m.group(1)[:12])
            if reverted and reverted.status != Status.APPLY:
                cand.status = Status.SKIP
                cand.reason = f"reverts {reverted.short}, which is not applied"

    def _add_series(self) -> None:
        """Other commits of upstream series that are already selected in part."""
        log.info("Asking kerneloscope for the rest of their upstream series")
        for row in self.k.rows(
            "get_missing_series",
            tree=self.tree,
            commits=self._selected(),
            commit_with_subject=True,
        ):
            if row["added"] and not row["included"]:
                if self.with_series:
                    self._add(row, "series")
                else:
                    self._add(row, "series", Status.REVIEW, "series sibling")

    def _add_fixes(self) -> None:
        """Missing fixes, reverts and mentions of anything selected."""
        log.info("Asking kerneloscope for missing fixes and reverts")
        for row in self.k.rows(
            "get_missing_fixes",
            tree=self.tree,
            commits=self._selected(),
            commit_with_subject=True,
        ):
            if row["kind"] in FIX_KINDS:
                self._add(row, *FIX_KINDS[row["kind"]])
            existing = self.cands.get(row["commit"])
            if existing:
                existing.fixed_by = row.get("fixes", [])
        self._demote_orphan_fixes()

    def _skip_unfetchable(self, order: dict[str, int]) -> None:
        """Anything git-backport cannot fetch from the upstream ref is skipped."""
        for cand in self.cands.values():
            if cand.status == Status.SKIP:
                continue
            if "linux" not in cand.trees:
                cand.status, cand.reason = (
                    Status.SKIP,
                    f"not in mainline yet ({', '.join(cand.trees)})",
                )
            elif cand.sha not in order:
                cand.status, cand.reason = Status.SKIP, f"not in local {self.upstream}, fetch it"

    def _skip_duplicates(self, order: dict[str, int]) -> None:
        """The same patch merged upstream twice, through two trees.

        git am -3 would skip the second copy as already applied, so the plan
        skips it too and counts only what is really applied. Only commits
        sharing a subject are compared, which keeps it to a few.
        """
        by_subject: dict[str, list[Candidate]] = {}
        for cand in self.cands.values():
            if cand.status == Status.APPLY:
                by_subject.setdefault(cand.subject, []).append(cand)
        same = sorted(
            (c for group in by_subject.values() if len(group) > 1 for c in group),
            key=lambda c: order[c.sha],
        )
        if not same:
            return
        ids = self.git.patch_ids(c.sha for c in same)
        first: dict[str, Candidate] = {}  # patch id -> first commit with it
        for cand in same:
            pid = ids.get(cand.sha)
            if pid is None:  # empty patch, nothing to compare
                continue
            if pid in first:
                cand.status, cand.reason = Status.SKIP, f"same patch as {first[pid].short}"
            else:
                first[pid] = cand

    def _note_missing_targets(self) -> None:
        """Note the Fixes: targets that neither the tree nor the plan has.

        The target may be needed too, or the fix may only matter with it;
        the review decides. The tree has a target if the current branch
        forked from upstream after it, or backported it since (a backport
        quotes its upstream sha).
        """
        targets: dict[str, list[Candidate]] = {}  # full sha -> candidates fixing it
        for cand in self.cands.values():
            if cand.status == Status.SKIP:
                continue
            for short in FIXES_TARGET_RE.findall(self.git.message(cand.sha)):
                sha = self.git.resolve(short)
                if sha and sha not in self.cands:
                    targets.setdefault(sha, []).append(cand)
        if not targets:
            return
        log.info("Checking which Fixes: targets the tree lacks")
        fork = self.git.merge_base("HEAD", self.upstream)
        lacking = {sha for sha in targets if not self.git.is_ancestor(sha, fork)}
        lacking -= self.git.quoted(lacking, f"{fork}..HEAD")
        for sha in lacking:
            for cand in targets[sha]:
                cand.lacks.append(sha)

    def collect(self) -> list[Candidate]:
        order = self._topo_order()
        # order matters: series and fixes are looked up for what is selected so far
        self._add_path_commits()
        self._review_treewide()  # before the fixes, so its fixes follow it to review
        self._add_series()
        self._add_fixes()
        self._skip_unapplied_reverts()
        self._skip_unfetchable(order)
        self._skip_duplicates(order)
        self._note_missing_targets()
        return sorted(self.cands.values(), key=lambda c: order.get(c.sha, len(order)))
