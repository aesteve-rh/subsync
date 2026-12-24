# subsync

Sync a kernel subsystem to an upstream tag.

subsync brings a subsystem in a RHEL kernel tree up to a given upstream
release. It builds the list of upstream commits needed:

1. The upstream commits on the subsystem paths, up to the target tag, that
   are not in the RHEL tree yet
2. Mainline fixes for those paths merged after the tag (commits with a
   `Fixes:` tag in `<tag>..upstream/master`)
3. Missing fixes and reverts of everything selected, plus upstream series
   siblings for review
4. The CVE IDs fixed by each commit, from the kernel vulns repo

and applies it to the current branch with git-backport, under a Jira
ticket, adding a `CVE:` line to each backport that fixes a CVE.

The collection logic is ported from
[subsys-commits.py](https://gitlab.com/redhat/centos-stream/src/kernel/utils/tools/-/blob/main/docs/subsys-commits.md)
by Jiri Benc.

## Dependencies

| Dependency | Source | Notes |
|------------|--------|-------|
| kerneloscope server | [kerneloscope](https://gitlab.cee.redhat.com/kernel-review/kerneloscope) | Queried over its JSON RPC API, so the CLI is not needed. Internal, VPN required. |
| owners.yaml | [kernel documentation repo](https://gitlab.com/redhat/centos-stream/src/kernel/documentation) | Maps subsystem labels to paths. Downloaded on each run, or point `--owners` / `SUBSYNC_OWNERS` at `info/owners.yaml` in a local clone. |
| [vulns](https://git.kernel.org/pub/scm/linux/security/vulns.git) | `git clone` | Kernel CNA data: maps each CVE to its upstream fix commits. Point subsync at it with `--vulns` or `SUBSYNC_VULNS`. |
| [git-backport](https://github.com/mripard/git-backport) | `cargo install --path .` in a clone | Applies the commits for `sync`, with `git am -3`, adding the `JIRA:` and `Upstream Status:` headers. Needs `user.name` and `user.email` set in git. The kernel tools repo has an unrelated script also called `git-backport`, with other options; this one must come first in `PATH`, which the preflight checks. |
| git | distro | |
| Python ≥ 3.10 with [click](https://click.palletsprojects.com/), [pygit2](https://www.pygit2.org/), [PyYAML](https://pyyaml.org/) | see [Install](#install) | |

`subsync doctor` checks all of these.

## Install

From PyPI, as `kernel-subsync` (the command is still `subsync`), with pipx,
which keeps it in its own environment:

```bash
pipx install kernel-subsync
```

From a clone, in a virtual environment, which keeps the dependencies out of
the system Python:

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e .
```

`subsync` is then available while the venv is active. The editable install
(`-e`) picks up changes to the sources without reinstalling.

To use the distro packages instead of downloading them from PyPI:

```bash
sudo dnf install python3-click python3-pygit2 python3-pyyaml
python3 -m venv --system-site-packages .venv
. .venv/bin/activate
pip install -e . --no-deps
```

## Usage

Run subsync from the RHEL kernel tree, with the upstream remote fetched
(`git fetch upstream --tags`).

```bash
export SUBSYNC_VULNS=~/src/vulns
export SUBSYNC_OWNERS=~/src/documentation/info/owners.yaml   # optional

# check the environment
subsync doctor --tag v7.3

# what would a CAN update to v7.3 bring?
subsync plan --tag v7.3 can

# plain paths work too, alone or added to labels
subsync plan --tag v7.3 -p net/can -p include/linux/can

# only the shas to apply, in order
subsync plan --tag v7.3 can --ids

# apply the plan to the current branch under a Jira ticket
subsync sync --tag v7.3 can -j RHEL-317768

# or write the plan to a file, edit it, and apply exactly that
subsync plan --tag v7.3 can -o can.plan
subsync sync --plan can.plan -j RHEL-317768

# after resolving a conflict, apply the rest of the sync
subsync continue

# add CVE lines to backports already on the branch
subsync cve
```

| Option | Default | Meaning |
|--------|---------|---------|
| `LABELS` | | owners.yaml subsystem labels, e.g. `can`. |
| `-p`, `--path` | | Subsystem path, repeatable. Alternative or addition to labels. |
| `--remote`, `--ref` | `upstream`, `master` | Upstream source. Override for a stable tree, for example. |
| `--tag` | | Target upstream release tag. |
| `--tree` | inferred | kerneloscope tree name. See [Tree inference](#tree-inference). |
| `--series` | off | Apply whole upstream series instead of listing siblings for review. |
| `--owners` | download | Local owners.yaml. |
| `--vulns` | `$SUBSYNC_VULNS` | Local clone of the vulns repo. Adds CVE IDs to the plan. Required by `sync`, `continue` and `cve`. |
| `-j`, `--jira` | | `sync`: Jira ticket ID, rendered as `https://redhat.atlassian.net/browse/<ID>`. |
| `-y`, `--yes` | off | `sync`: apply without asking for confirmation. |
| `-o`, `--output` | | `plan`: also write the plan to this file. |
| `--plan` | | `sync`: apply this plan file instead of building the plan; labels, paths and `--tag` are then not needed. |
| `-v`, `--verbose` | off | Before the subcommand (`subsync -v plan ...`): also show kerneloscope calls and git commands. |

Note: stdout carries only data, i.e., the plan, `--ids`, and the `doctor` checks,
to read or pipe. What subsync does meanwhile, like each kerneloscope query,
goes to stderr, with warnings and errors as `ERROR: message`.

## The plan

`subsync plan` sorts every candidate into three groups, in topological
order (the order they would be applied in):

* **apply**: commits on the paths up to the tag (`path`), mainline fixes
  merged after it (`postfix`), and missing fixes and reverts of anything
  applied (`fix`, `revert`)
* **review**: partial backports, commits reverted upstream, series siblings,
  commits that only mention a candidate, commits after the tag without a
  `Fixes:` tag, treewide commits (20 or more files outside the paths, and
  more outside than inside), and fixes of commits under review
* **skip**: commits not in mainline yet, not in the local `upstream/master`,
  listed in the exclude file, reverts of commits that are not applied, and
  the same patch merged a second time under another sha

```
can on rhel-10.4: up to v7.3, plus mainline fixes in upstream/master

apply (297, 50 fixing CVEs)
  9ad86d377ef4 path     can: hi311x: hi3110_can_ist(): fix potential use-after-free  [CVE-2024-56651]
  a8c695005bfe path     can: j1939: j1939_session_new(): fix skb reference counting  [CVE-2024-56645]
  ...
```

Each line shows the short sha, where the commit comes from and its
subject, followed by notes: the CVE IDs it fixes (with `--vulns`), the
candidates it fixes, and why it is under review or skipped.

`fixes <sha>, not in the tree` marks a commit whose `Fixes:` target is in
neither the plan nor the tree: the current branch forked from upstream
before it, and no commit on the branch since quotes it. The target may be
needed too, or the fix may only matter with it, so check those by hand.

The exclude file is shared with subsys-commits.py:
`~/.config/subsys-commits.excludes` (`subsys-commits.py --exclude` writes
it). Sections `[all]`, `[<tree name>]` and `[rhel-X.Y]` apply as they do
there.

## Applying

`subsync sync` builds the same plan, shows how many commits it will apply,
asks for confirmation, and hands the **apply** group to git-backport in
one batch, in plan order. Once they are applied, it adds the `CVE:` lines
(see [CVE lines](#cve-lines)). Commits under review are not applied.

To decide on them first, write the plan to a file with `subsync plan -o
FILE`:

```
# can on rhel-10.4: up to v7.3, plus mainline fixes in upstream/master
#
# <action> <sha> <subject>  # notes
# Actions: apply, review, skip. sync --plan applies the apply lines, in
# this order; change an action, or delete a line, to change the plan.
apply  9ad86d377ef4 can: hi311x: hi3110_can_ist(): fix potential use-after-free  # CVE-2024-56651
review 1a2b3c4d5e6f can: dev: add a helper  # partially backported already
```

Edit it like a rebase todo list, then `subsync sync --plan FILE -j <ID>`
applies the **apply** lines in the file's order. The file is the whole
selection: no labels, paths or `--tag`, and kerneloscope is not queried
again. Any sha in it must be a local commit.

git-backport takes the commits from the local branch named like `--ref`
(`master` by default), so that branch must contain `<remote>/<ref>`.
The preflight checks it and suggests the command to update it:

```bash
git branch -f master upstream/master
```

When a commit does not apply cleanly, git-backport stops with the
conflict in the worktree and keeps the remaining commits queued. Resolve
it and go on with `subsync continue`, which runs `git am --continue`,
applies the rest of the queue, and adds the CVE lines to everything the
sync applied. If another commit conflicts, it stops again; repeat.

```bash
# resolve the conflict, git add the files, then
subsync continue

# or drop that commit and go on
git am --skip
subsync continue

# see what is left, or give up on the rest
git-backport pending list
git am --abort && git-backport pending abort
```

## CVE lines

subsync indexes `cve/published/<year>/CVE-*.sha1` in the vulns repo,
mapping each upstream fix commit to its CVE IDs. A CVE can have several
fix commits, and a commit can fix several CVEs, so a commit may show more
than one ID. Keep the clone current with `git pull`; `doctor` reports its
age.

Each backport quotes its upstream commit (`commit <sha>`), so subsync
knows which CVEs it fixes and adds one line for each, right after the last
`JIRA:`, `Bugzilla:` or `CVE:` line of the header:

```
can: isotp: check the frame type, not just the length

JIRA: https://redhat.atlassian.net/browse/RHEL-317768
CVE: CVE-2026-143424
Upstream Status: https://github.com/torvalds/linux.git master
```

`sync` and `continue` add them on their own. For backports applied
without subsync, `subsync cve [BASE]` does this for the commits in
`BASE..HEAD`. BASE defaults to where the current branch forked from the
branch it tracks.
Only the messages change: trees, authors and committers stay, so the
worktree is not touched. The lines go where both tools named git-backport
write their own, so `subsync cve` also works on backports made with the
kernel tools repo script. CVE lines already present, written by hand or by
either tool, are kept and not repeated, and commits that need no change
keep their sha, so running it again changes nothing. Commits that quote no
upstream commit are listed and left alone. The previous branch tip stays
in the reflog (`git reflog <branch>`).

## Tree inference

subsync derives the kerneloscope tree from the upstream branch the current
branch tracks: the remote URL gives the RHEL major version
(`centos-stream-10.git` or `rhel-10.git` give 10) and the tracked branch
name must match the branch of a kerneloscope tree. A branch tracking
`main-ivos-qualcomm` in `centos-stream-10.git` matches the tree whose URL is
`kernel-rhel10.git#main-ivos-qualcomm`, that is `rhel-10-ivos-qualcomm`.
Branches that track nothing, or track a repo kerneloscope does not know,
need `--tree`.

## Checks

`doctor`, and the preflight in `plan`, verify:

* `git` in `PATH`
* inside a git repository, on a branch
* `<remote>/<ref>` and `refs/tags/<tag>` exist locally (with fetch hints)
* kerneloscope reachable and the tree resolves
* owners.yaml readable
* vulns repo present, with CVE count and age

`doctor` and the preflight in `sync` also check what applying needs:

* [git-backport](https://github.com/mripard/git-backport) in `PATH`
* git `user.name` and `user.email` set
* no tracked changes in the worktree
* no git-backport queue or `git am` in progress
* the local `<ref>` branch contains `<remote>/<ref>`
* the Jira (RHEL) ticker ID is well formed (`sync` only)

`cve` works on the local branch only, so it checks just the repository, that
no git-backport queue or `git am` is in progress, and the vulns repo.
`continue` checks the repository, git-backport and the vulns repo.

## Development

Install with the development tools (pytest, mypy, ruff) in the venv:

```bash
pip install -e '.[dev]'
```

```bash
# tests, with a coverage report
pytest --cov --cov-report=term-missing

# type check (strict, settings in pyproject.toml)
mypy subsync/ tests/

# format and lint
ruff format subsync/ tests/
ruff check subsync/ tests/
```

### Releasing

`.github/workflows/release.yml` publishes to PyPI with trusted publishing:
set `__version__` in `subsync/__init__.py`, then tag and push the tag.

```bash
git tag v0.2.0
git push origin v0.2.0
```

The workflow runs the tests, checks that the tag matches the version, and
publishes. Running it by hand from the Actions tab publishes to TestPyPI
instead, to try a release first.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE). Parts are based on
subsys-commits.py, GPL-2.0-or-later, (c) 2022 Red Hat, Inc.
