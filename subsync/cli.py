# SPDX-License-Identifier: GPL-3.0-or-later
"""subsync CLI."""

import subprocess
from collections.abc import Callable
from typing import Any, TypeVar

import click
import pygit2

from . import __version__, checks, config, planfile
from .backport import BackportError, backport, forget, resume
from .collect import Candidate, Collector, Status, load_excluded
from .kerneloscope import KerneloscopeError
from .log import SubsyncError, log, setup
from .owners import OwnersError, paths_to_regex
from .planfile import PlanError
from .rewrite import Report, RewriteError, add_cve_lines

F = TypeVar("F", bound=Callable[..., Any])


def _options(options: list[Callable[[F], F]]) -> Callable[[F], F]:
    def decorator(fn: F) -> F:
        for option in reversed(options):
            fn = option(fn)
        return fn

    return decorator


_common = _options(
    [
        click.option(
            "--remote",
            default=config.DEFAULT_REMOTE,
            show_default=True,
            help="Upstream git remote.",
        ),
        click.option(
            "--ref", default=config.DEFAULT_REF, show_default=True, help="Upstream git ref."
        ),
        click.option("--tag", help="Target upstream tag, e.g. v7.3."),
        click.option(
            "--tree", help="kerneloscope tree (default: inferred from the tracked branch)."
        ),
        click.option(
            "--owners",
            envvar="SUBSYNC_OWNERS",
            type=click.Path(dir_okay=False),
            help="Local owners.yaml (default: download) [env: SUBSYNC_OWNERS].",
        ),
    ]
)

_vulns = click.option(
    "--vulns",
    envvar="SUBSYNC_VULNS",
    type=click.Path(file_okay=False),
    help="Local clone of the kernel vulns repo, to tag CVE fixes [env: SUBSYNC_VULNS].",
)

_selection = _options(
    [
        click.argument("labels", nargs=-1),
        click.option(
            "-p",
            "--path",
            "paths",
            multiple=True,
            help="Subsystem path, repeatable. Alternative or addition to LABELS.",
        ),
        click.option(
            "--series",
            is_flag=True,
            help="Apply whole upstream series instead of listing siblings for review.",
        ),
    ]
)


class _Group(click.Group):
    """Turns expected failures from any subcommand into a clean error message.

    Anything else is a bug and keeps its traceback.
    """

    def invoke(self, ctx: click.Context) -> Any:
        try:
            return super().invoke(ctx)
        except (BackportError, OwnersError, KerneloscopeError, RewriteError, PlanError) as e:
            raise SubsyncError(str(e)) from e
        except subprocess.CalledProcessError as e:
            stderr = e.stderr.strip() if isinstance(e.stderr, str) else ""
            raise SubsyncError(f"{' '.join(e.cmd)} failed: {stderr}") from e


def _collect(
    ctx: checks.Context, labels: tuple[str, ...], paths: tuple[str, ...], series: bool
) -> list[Candidate]:
    include: str | None = None
    exclude: str | None = None
    if ctx.owners:  # loaded exactly when labels are given
        include, exclude = ctx.owners.includes(labels), ctx.owners.excludes(labels)
    if paths:
        extra = paths_to_regex(paths, ctx.workdir)
        include = f"{include}|{extra}" if include else extra
    if include is None:
        # no path filter would make kerneloscope return the whole tree
        raise SubsyncError(f"no paths for {' '.join(labels)} in owners.yaml, use --path")
    assert ctx.tag  # _require_selection checked it
    cands = Collector(
        kscope=ctx.kerneloscope,
        repo_path=ctx.workdir,
        tree=ctx.tree,
        tag=ctx.tag,
        remote=ctx.remote,
        ref=ctx.ref,
        include=include,
        exclude=exclude,
        excluded=load_excluded(ctx.tree),
        with_series=series,
    ).collect()
    if ctx.cves:
        for c in cands:
            c.cves = ctx.cves.lookup(c.sha)
    return cands


def _title(what: str, ctx: checks.Context) -> str:
    return f"{what} on {ctx.tree}: up to {ctx.tag}, plus mainline fixes in {ctx.remote}/{ctx.ref}"


def _print_plan(cands: list[Candidate], what: str, ctx: checks.Context) -> None:
    click.echo(_title(what, ctx))
    for status in Status:
        group = [c for c in cands if c.status == status]
        cves = sum(1 for c in group if c.cves)
        count = f"{len(group)}, {cves} fixing CVEs" if ctx.cves else f"{len(group)}"
        click.secho(f"\n{status} ({count})", bold=True)
        for c in group:
            note = f"  [{c.notes}]" if c.notes else ""
            click.echo(f"  {c.short} {c.source:8} {c.subject}{note}")


def _print_report(report: Report) -> None:
    if report.tagged:
        log.info("Added CVE lines to %d commits:", len(report.tagged))
        for sha, cves in report.tagged.items():
            log.info("  %s %s", sha[:12], ", ".join(cves))
    else:
        log.info("No CVE lines to add.")
    if report.unknown:
        shown = " ".join(report.unknown[:10]) + (" ..." if len(report.unknown) > 10 else "")
        log.info("%d commits quote no upstream commit, left alone: %s", len(report.unknown), shown)


def _resolve(ctx: checks.Context, sha: str, plan_file: str) -> str:
    """The full sha of a plan file entry."""
    try:
        return str(ctx.repo.revparse_single(sha).peel(pygit2.Commit).id)
    except (KeyError, ValueError) as e:  # ValueError: ambiguous or not a commit
        raise SubsyncError(f"{sha} in {plan_file} is not a local commit, fetch {ctx.remote}") from e


def _require_selection(tag: str | None, labels: tuple[str, ...], paths: tuple[str, ...]) -> None:
    if not tag:
        raise SubsyncError("--tag is required")
    if not labels and not paths:
        raise SubsyncError("give subsystem LABELS and/or --path")


@click.group(cls=_Group)
@click.version_option(__version__)
@click.option(
    "-v", "--verbose", is_flag=True, help="Also show kerneloscope calls and git commands."
)
def cli(verbose: bool) -> None:
    """Sync a kernel subsystem to an upstream tag.

    Builds the backport list for a subsystem (owners.yaml LABELS and/or
    paths) up to TAG, plus mainline fixes, missing fixes and series siblings
    found via kerneloscope, then applies it with git-backport under a Jira
    ticket.
    """
    setup(verbose)


@cli.command()
@_common
@_vulns
def doctor(
    remote: str, ref: str, tag: str | None, tree: str | None, owners: str | None, vulns: str | None
) -> None:
    """Check the environment and dependencies."""
    pf = checks.Preflight(remote=remote, ref=ref, tag=tag, tree=tree, vulns=vulns, owners=owners)
    raise SystemExit(1 if checks.doctor(pf) else 0)


@cli.command()
@_common
@_vulns
@_selection
@click.option("--ids", is_flag=True, help="Print only the full shas to apply, in order.")
@click.option(
    "-o",
    "--output",
    type=click.Path(dir_okay=False),
    help="Also write the plan to this file, to edit and apply with sync --plan.",
)
def plan(
    remote: str,
    ref: str,
    tag: str | None,
    tree: str | None,
    owners: str | None,
    vulns: str | None,
    labels: tuple[str, ...],
    paths: tuple[str, ...],
    series: bool,
    ids: bool,
    output: str | None,
) -> None:
    """Show what would be backported, without touching the tree."""
    _require_selection(tag, labels, paths)
    pf = checks.Preflight(
        remote=remote,
        ref=ref,
        tag=tag,
        tree=tree,
        owners=owners,
        vulns=vulns,
        need_owners=bool(labels),
        apply=False,
    )
    ctx = checks.preflight(pf)
    cands = _collect(ctx, labels, paths, series)
    if output:
        planfile.write(output, cands, _title(" ".join(labels + paths), ctx))
    if ids:
        for c in cands:
            if c.status == Status.APPLY:
                click.echo(c.sha)
        return
    _print_plan(cands, " ".join(labels + paths), ctx)


@cli.command()
@_common
@_vulns
@_selection
@click.option("-j", "--jira", required=True, help="Jira ticket ID, e.g. RHEL-317768.")
@click.option("-y", "--yes", is_flag=True, help="Apply without asking for confirmation.")
@click.option(
    "--plan",
    "plan_file",
    type=click.Path(dir_okay=False),
    help="Apply this plan file (from plan -o) instead of building the plan.",
)
def sync(
    remote: str,
    ref: str,
    tag: str | None,
    tree: str | None,
    owners: str | None,
    vulns: str | None,
    labels: tuple[str, ...],
    paths: tuple[str, ...],
    series: bool,
    jira: str,
    yes: bool,
    plan_file: str | None,
) -> None:
    """Apply the plan to the current branch with git-backport, under JIRA."""
    if not plan_file:
        _require_selection(tag, labels, paths)
    pf = checks.Preflight(
        remote=remote,
        ref=ref,
        tag=tag,
        tree=tree,
        jira=jira,
        vulns=vulns,
        owners=owners,
        need_owners=bool(labels) and not plan_file,
    )
    ctx = checks.preflight(pf)
    if plan_file:
        what = plan_file
        entries = planfile.read(plan_file)
        shas = [_resolve(ctx, sha, plan_file) for s, sha in entries if s == Status.APPLY]
        review = sum(1 for s, _ in entries if s == Status.REVIEW)
    else:
        what = " ".join(labels + paths)
        cands = _collect(ctx, labels, paths, series)
        shas = [c.sha for c in cands if c.status == Status.APPLY]
        review = sum(1 for c in cands if c.status == Status.REVIEW)
    if not shas:
        raise SubsyncError("nothing to apply, see subsync plan")
    cves = sum(1 for sha in shas if ctx.cves and ctx.cves.lookup(sha))
    log.info(
        "%s on %s: %d commits to apply (%d fixing CVEs) on branch %s, under %s",
        what,
        ctx.tree,
        len(shas),
        cves,
        ctx.branch,
        jira,
    )
    if not yes:
        click.confirm("Apply?", abort=True)
    base = backport(ctx.repo, shas, ctx.remote, ctx.ref, checks.jira_url(jira))
    log.info("Applied %d commits.", len(shas))
    if ctx.cves:  # sync requires a vulns repo, so always set here
        _print_report(add_cve_lines(ctx.repo, ctx.branch, base, ctx.cves))
    forget(ctx.repo)
    if review:
        log.info("%d commits are left for review, see subsync plan.", review)


@cli.command("continue")
@_vulns
def continue_(vulns: str | None) -> None:
    """Finish a sync that stopped on a conflict, once it is resolved.

    Runs git am --continue, applies the rest of the queue with
    git-backport, and adds the CVE lines to everything the sync applied.
    Run it again after each conflict it stops on.
    """
    ctx = checks.local_preflight(checks.Preflight(vulns=vulns), resume=True)
    base = resume(ctx.repo)
    log.info("Applied the remaining commits.")
    _print_report(add_cve_lines(ctx.repo, ctx.branch, base, ctx.cves))
    forget(ctx.repo)


@cli.command()
@_vulns
@click.argument("base", required=False)
def cve(vulns: str | None, base: str | None) -> None:
    """Add CVE lines to the backports in BASE..HEAD.

    BASE defaults to where the current branch forked from the branch it
    tracks. For backports applied without subsync sync; commits that
    already carry their CVE lines are left as they are.
    """
    ctx = checks.local_preflight(checks.Preflight(vulns=vulns))
    head = ctx.repo.head.peel(pygit2.Commit).id
    if base is None:
        upstream = ctx.repo.branches.local[ctx.branch].upstream
        if upstream is None:  # pygit2 has no exception for this, only None
            raise SubsyncError(f"branch {ctx.branch} tracks nothing, pass BASE")
        fork = ctx.repo.merge_base(head, upstream.peel(pygit2.Commit).id)
        if fork is None:
            raise SubsyncError(f"{ctx.branch} and {upstream.branch_name} share no history")
        base_id = fork
    else:
        try:
            base_id = ctx.repo.revparse_single(base).peel(pygit2.Commit).id
        except (KeyError, ValueError) as e:
            raise SubsyncError(f"unknown revision {base}") from e
    _print_report(add_cve_lines(ctx.repo, ctx.branch, base_id, ctx.cves))
