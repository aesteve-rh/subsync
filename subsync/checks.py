# SPDX-License-Identifier: GPL-3.0-or-later
"""Preflight checks: dependencies, repo state, refs, kerneloscope tree, vulns repo."""

import re
import shutil
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import NamedTuple

import click
import pygit2

from . import config
from .backport import BackportError, identify, pending
from .cve import VULNS_URL, Vulns, VulnsError
from .kerneloscope import Kerneloscope, KerneloscopeError, infer_tree
from .log import SubsyncError
from .owners import Owners, OwnersError


class Check(NamedTuple):
    name: str
    fn: Callable[[], str]  # returns a detail string or raises CheckError


class Result(NamedTuple):
    name: str
    ok: bool
    detail: str  # the detail string, or the error


class CheckError(SubsyncError):
    """A failed check."""


@dataclass(frozen=True)
class Context:
    """What a successful preflight resolved, for the commands to work with."""

    repo: pygit2.Repository
    workdir: str
    branch: str
    remote: str
    ref: str
    tag: str | None  # not needed to apply a plan file
    tree: str  # kerneloscope tree name
    kerneloscope: Kerneloscope
    owners: Owners | None  # loaded only when labels are given
    cves: Vulns | None  # loaded only when a vulns repo is given


@dataclass(frozen=True)
class LocalContext:
    """What the repository only checks resolved: no upstream, no kerneloscope."""

    repo: pygit2.Repository
    branch: str
    cves: Vulns


def jira_url(ticket: str) -> str:
    return config.JIRA_URL.format(ticket=ticket)


class Preflight:
    """Runs every check, collecting all failures instead of stopping at the first."""

    def __init__(
        self,
        *,
        remote: str = config.DEFAULT_REMOTE,
        ref: str = config.DEFAULT_REF,
        tag: str | None = None,
        tree: str | None = None,
        jira: str | None = None,
        vulns: str | None = None,
        owners: str | None = None,
        need_owners: bool = True,
        apply: bool = True,
        path: str = ".",
    ) -> None:
        self.apply = apply  # False: read only use (plan), skip apply checks
        self.remote, self.ref, self.tag = remote, ref, tag
        self.tree_override, self.jira, self.vulns = tree, jira, vulns
        self.owners_path, self.need_owners = owners, need_owners
        self.path = path
        self.repo: pygit2.Repository | None = None
        self.branch: str | None = None
        self.tree: str | None = None  # resolved kerneloscope tree name
        self.owners: Owners | None = None  # loaded owners.yaml
        self.cves: Vulns | None = None  # loaded vulns index
        self.kerneloscope = Kerneloscope()

    def checks(self) -> list[Check]:
        checks = [Check("git", lambda: self._binary("git"))]
        if self.apply:
            checks.append(Check("git-backport", self.check_git_backport))
        checks.append(Check("repository", self.check_repo))
        if self.apply:
            checks.append(Check("git identity", self.check_identity))
            checks.append(Check("clean worktree", self.check_clean))
            checks.append(Check("no backport in progress", self.check_not_pending))
        checks.append(Check(f"remote {self.remote}", self.check_remote))
        checks.append(Check(f"{self.remote}/{self.ref}", self.check_ref))
        if self.apply:
            checks.append(Check(f"local branch {self.ref}", self.check_local_ref))
        if self.tag:
            checks.append(Check(f"tag {self.tag}", self.check_tag))
        checks.append(Check("kerneloscope tree", self.check_tree))
        if self.need_owners:
            checks.append(Check("owners.yaml", self.check_owners))
        if self.apply or self.vulns:  # optional for plan
            checks.append(Check("vulns repo", self.check_vulns))
        if self.jira:
            checks.append(Check("jira ticket", self.check_jira))
        return checks

    def local_checks(self, resume: bool = False) -> list[Check]:
        """For working on commits already on the branch, or, with RESUME,
        finishing a sync stopped in the middle."""
        if resume:
            middle = Check("git-backport", self.check_git_backport)
        else:
            middle = Check("no backport in progress", self.check_not_pending)
        return [Check("repository", self.check_repo), middle, Check("vulns repo", self.check_vulns)]

    def run(self, checks: list[Check] | None = None) -> list[Result]:
        results = []
        for check in self.checks() if checks is None else checks:
            try:
                results.append(Result(check.name, True, check.fn()))
            except CheckError as e:
                results.append(Result(check.name, False, str(e)))
        return results

    def context(self) -> Context:
        """The resolved state. Only valid once run() reported no failure."""
        if self.repo is None or not self.repo.workdir or not self.branch or not self.tree:
            raise RuntimeError("context() before a successful preflight")
        return Context(
            repo=self.repo,
            workdir=self.repo.workdir,
            branch=self.branch,
            remote=self.remote,
            ref=self.ref,
            tag=self.tag,
            tree=self.tree,
            kerneloscope=self.kerneloscope,
            owners=self.owners,
            cves=self.cves,
        )

    # individual checks: return a detail string or raise CheckError

    @staticmethod
    def _binary(name: str) -> str:
        path = shutil.which(name)
        if not path:
            raise CheckError(f"{name} not found in PATH")
        return path

    def check_git_backport(self) -> str:
        """mripard's git-backport, with the interface subsync drives.

        The kernel tools repo script of the same name takes other arguments
        and, given ours, writes diffs to /tmp and exits 0 without applying
        anything, so the name alone proves nothing.
        """
        path = self._binary("git-backport")
        try:
            return f"{identify(path)}, {path}"
        except BackportError as e:
            raise CheckError(str(e)) from e

    def _repo(self) -> pygit2.Repository:
        if self.repo is None:
            raise CheckError("no repository")
        return self.repo

    def check_repo(self) -> str:
        found = pygit2.discover_repository(self.path)
        if not found:
            raise CheckError(f"{Path(self.path).resolve()} is not in a git repository")
        self.repo = pygit2.Repository(found)
        if self.repo.head_is_detached:
            raise CheckError("detached HEAD, checkout a branch first")
        self.branch = self.repo.head.shorthand
        return f"branch {self.branch}"

    def check_identity(self) -> str:
        cfg = self._repo().config
        try:
            return f"{cfg['user.name']} <{cfg['user.email']}>"
        except KeyError as e:
            raise CheckError("user.name / user.email not set (git-backport needs both)") from e

    def check_clean(self) -> str:
        if self._repo().status(untracked_files="no"):
            raise CheckError("tracked changes present, commit or stash first")
        return "no tracked changes"

    def check_remote(self) -> str:
        try:
            url = self._repo().remotes[self.remote].url
        except KeyError as e:
            raise CheckError(f"no remote named {self.remote}") from e
        if url is None:
            raise CheckError(f"remote {self.remote} has no URL")
        return url

    def _commit(self, refname: str, missing: str) -> pygit2.Commit:
        """The commit REFNAME points to; MISSING is the error if it does not resolve."""
        try:
            return self._repo().references[refname].peel(pygit2.Commit)
        except (KeyError, ValueError) as e:  # ValueError: invalid ref name, e.g. --tag v7..3
            raise CheckError(missing) from e

    def _short(self, refname: str, hint: str) -> str:
        return str(self._commit(refname, f"{refname} not found, {hint}").id)[:12]

    def check_ref(self) -> str:
        sha = self._short(f"refs/remotes/{self.remote}/{self.ref}", f"run: git fetch {self.remote}")
        return f"@ {sha}"

    def check_not_pending(self) -> str:
        reason = pending(self._repo())
        if reason:
            raise CheckError(reason)
        return "none"

    def check_local_ref(self) -> str:
        """git-backport checks commits against the local branch named REF.

        It must contain REMOTE/REF, which is where the plan takes commits from.
        """
        hint = f"run: git branch -f {self.ref} {self.remote}/{self.ref}"
        local = self._commit(f"refs/heads/{self.ref}", f"missing (git-backport needs it), {hint}")
        remote = self._commit(
            f"refs/remotes/{self.remote}/{self.ref}",
            f"cannot compare, {self.remote}/{self.ref} missing",
        )
        if local.id != remote.id and not self._repo().descendant_of(local.id, remote.id):
            raise CheckError(f"behind {self.remote}/{self.ref}, {hint}")
        return f"contains {self.remote}/{self.ref}"

    def check_tag(self) -> str:
        sha = self._short(f"refs/tags/{self.tag}", f"run: git fetch {self.remote} --tags")
        return f"@ {sha}"

    def check_tree(self) -> str:
        try:
            trees = self.kerneloscope.trees
        except KerneloscopeError as e:
            raise CheckError(f"{e} (server unreachable? VPN?)") from e
        if self.tree_override:
            if self.tree_override not in trees:
                raise CheckError(f"kerneloscope knows no tree {self.tree_override}")
            self.tree = self.tree_override
            return self.tree
        repo = self._repo()
        try:
            upstream = repo.branches.local[self.branch or ""].upstream
        except (KeyError, ValueError) as e:
            raise CheckError("not on a local branch, pass --tree") from e
        if upstream is None:  # pygit2 has no exception for this, only None
            raise CheckError(f"branch {self.branch} tracks nothing, pass --tree")
        try:
            remote_name = upstream.remote_name
            url = repo.remotes[remote_name].url or ""
        except (KeyError, ValueError) as e:  # ValueError: tracks a local branch
            raise CheckError(f"{upstream.branch_name} is not a remote branch, pass --tree") from e
        remote_branch = upstream.branch_name.removeprefix(remote_name + "/")
        self.tree = infer_tree(trees, url, remote_branch)
        if not self.tree:
            raise CheckError(
                f"no kerneloscope tree matches {upstream.branch_name} ({url}), pass --tree"
            )
        return f"{self.tree} (from {upstream.branch_name})"

    def check_owners(self) -> str:
        try:
            self.owners = Owners(self.owners_path)
        except OwnersError as e:
            raise CheckError(f"{e}, pass --owners or SUBSYNC_OWNERS") from e
        source = self.owners_path or "downloaded from the documentation repo"
        return f"{len(self.owners.data['subsystems'])} subsystems, {source}"

    def check_vulns(self) -> str:
        if not self.vulns:
            raise CheckError(f"not set, pass --vulns or SUBSYNC_VULNS (clone {VULNS_URL})")
        try:
            self.cves = Vulns(self.vulns)
        except VulnsError as e:
            raise CheckError(str(e)) from e
        try:
            head = pygit2.Repository(self.vulns).head.peel(pygit2.Commit)
        except pygit2.GitError:
            return f"{len(self.cves)} CVEs, not a git clone, cannot tell its age"
        days = int((time.time() - head.commit_time) // 86400)
        stale = f", run: git -C {self.vulns} pull" if days > 7 else ""
        return f"{len(self.cves)} CVEs, updated {days} days ago{stale}"

    def check_jira(self) -> str:
        """The backports go to RHEL trees, whose commits reference RHEL tickets."""
        if not self.jira or not re.fullmatch(r"[A-Z]+-\d+", self.jira):
            raise CheckError(f"bad Jira ticket ID {self.jira} (want e.g. RHEL-317768)")
        if not self.jira.startswith("RHEL-"):
            raise CheckError(f"{self.jira} is not a RHEL ticket, backports reference one")
        return jira_url(self.jira)


def _raise_failed(results: list[Result]) -> None:
    """Raise SubsyncError listing every failed check."""
    failed = [r for r in results if not r.ok]
    if failed:
        msg = "\n".join(f"  {r.name}: {r.detail}" for r in failed)
        raise SubsyncError(f"preflight failed:\n{msg}")


def preflight(pf: Preflight) -> Context:
    """Run every check and return the resolved context."""
    _raise_failed(pf.run())
    return pf.context()


def local_preflight(pf: Preflight, resume: bool = False) -> LocalContext:
    """Run the repository only checks and return what they resolved."""
    _raise_failed(pf.run(pf.local_checks(resume)))
    if pf.repo is None or not pf.branch or pf.cves is None:
        raise RuntimeError("local checks passed without resolving the repository")
    return LocalContext(repo=pf.repo, branch=pf.branch, cves=pf.cves)


def doctor(pf: Preflight) -> bool:
    """Print check results; return True if any failed."""
    results = pf.run()
    for r in results:
        mark = click.style("✓", fg="green") if r.ok else click.style("✗", fg="red")
        click.echo(f"{mark} {r.name}: {r.detail}")
    return any(not r.ok for r in results)
