# SPDX-License-Identifier: GPL-3.0-or-later
"""subsync CLI."""

import subprocess
from collections.abc import Callable
from typing import Any, TypeVar

import click

from . import __version__, checks, config
from .backport import BackportError, backport
from .collect import APPLY, REVIEW, SKIP, Candidate, Collector, load_excluded
from .kerneloscope import KerneloscopeError
from .owners import OwnersError, paths_to_regex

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
        except (BackportError, OwnersError, KerneloscopeError) as e:
            raise click.ClickException(str(e)) from e
        except subprocess.CalledProcessError as e:
            stderr = e.stderr.strip() if isinstance(e.stderr, str) else ""
            raise click.ClickException(f"{' '.join(e.cmd)} failed: {stderr}") from e


def _collect(
    pf: checks.Preflight, labels: tuple[str, ...], paths: tuple[str, ...], series: bool
) -> list[Candidate]:
    # preflight passed, so these are all resolved
    assert pf.repo is not None and pf.repo.workdir and pf.tree and pf.tag
    include: str | None = None
    exclude: str | None = None
    if labels:
        assert pf.owners is not None
        include, exclude = pf.owners.includes(labels), pf.owners.excludes(labels)
    if paths:
        extra = paths_to_regex(paths, pf.repo.workdir)
        include = f"{include}|{extra}" if include else extra
    if include is None:
        # no path filter would make kerneloscope return the whole tree
        raise click.ClickException(f"no paths for {' '.join(labels)} in owners.yaml, use --path")
    cands = Collector(
        kscope=pf.kerneloscope,
        repo_path=pf.repo.workdir,
        tree=pf.tree,
        tag=pf.tag,
        remote=pf.remote,
        ref=pf.ref,
        include=include,
        exclude=exclude,
        excluded=load_excluded(pf.tree),
        with_series=series,
    ).collect()
    if pf.cves:
        for c in cands:
            c.cves = pf.cves.lookup(c.sha)
    return cands


def _print_plan(cands: list[Candidate], what: str, pf: checks.Preflight) -> None:
    click.echo(f"{what} on {pf.tree}: up to {pf.tag}, plus mainline fixes in {pf.remote}/{pf.ref}")
    for status in (APPLY, REVIEW, SKIP):
        group = [c for c in cands if c.status == status]
        cves = sum(1 for c in group if c.cves)
        count = f"{len(group)}, {cves} fixing CVEs" if pf.cves else f"{len(group)}"
        click.secho(f"\n{status} ({count})", bold=True)
        for c in group:
            notes = [*c.cves]
            if c.fixes:
                notes.append("fixes " + ", ".join(s[:12] for s in c.fixes))
            if c.reason:
                notes.append(c.reason)
            note = f"  [{'; '.join(notes)}]" if notes else ""
            click.echo(f"  {c.short} {c.source:8} {c.subject}{note}")


def _require_selection(tag: str | None, labels: tuple[str, ...], paths: tuple[str, ...]) -> None:
    if not tag:
        raise click.ClickException("--tag is required")
    if not labels and not paths:
        raise click.ClickException("give subsystem LABELS and/or --path")


@click.group(cls=_Group)
@click.version_option(__version__)
def cli() -> None:
    """Sync a kernel subsystem to an upstream tag.

    Builds the backport list for a subsystem (owners.yaml LABELS and/or
    paths) up to TAG, plus mainline fixes, missing fixes and series siblings
    found via kerneloscope, then applies it with git-backport under a Jira
    ticket.
    """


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
    checks.preflight(pf)
    cands = _collect(pf, labels, paths, series)
    if ids:
        for c in cands:
            if c.status == APPLY:
                click.echo(c.sha)
        return
    _print_plan(cands, " ".join(labels + paths), pf)


@cli.command()
@_common
@_vulns
@_selection
@click.option("-j", "--jira", required=True, help="Jira ticket ID, e.g. RHEL-317768.")
@click.option("-y", "--yes", is_flag=True, help="Apply without asking for confirmation.")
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
) -> None:
    """Apply the plan to the current branch with git-backport, under JIRA."""
    _require_selection(tag, labels, paths)
    pf = checks.Preflight(
        remote=remote,
        ref=ref,
        tag=tag,
        tree=tree,
        jira=jira,
        vulns=vulns,
        owners=owners,
        need_owners=bool(labels),
    )
    checks.preflight(pf)
    cands = _collect(pf, labels, paths, series)
    shas = [c.sha for c in cands if c.status == APPLY]
    review = sum(1 for c in cands if c.status == REVIEW)
    if not shas:
        raise click.ClickException("nothing to apply, see subsync plan")
    cves = sum(1 for c in cands if c.status == APPLY and c.cves)
    click.echo(
        f"{' '.join(labels + paths)} on {pf.tree}: {len(shas)} commits to apply "
        f"({cves} fixing CVEs) on branch {pf.branch}, under {jira}"
    )
    if not yes:
        click.confirm("Apply?", abort=True)
    backport(shas, pf.remote, pf.ref, checks.jira_url(jira))
    click.echo(f"Applied {len(shas)} commits.")
    if review:
        click.echo(f"{review} commits are left for review, see subsync plan.")
