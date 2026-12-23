# subsync

Sync a kernel subsystem to an upstream tag.

subsync automates full subsystem updates, bringing a subsystem in a RHEL
kernel tree up to a given upstream release:

1. Ask kerneloscope for the upstream commits on the subsystem paths, up to
   the target tag, that are not in the RHEL tree yet
2. Add mainline fixes for those paths merged after the tag (commits with a
   `Fixes:` tag in `<tag>..upstream/master`)
3. Add missing fixes and reverts of everything selected, and list upstream
   series siblings for review
4. Apply the ordered batch with git-backport, tracked under a Jira ticket
5. Tag CVE fixes with a `CVE:` line (see [CVE tagging](#cve-tagging))

The collection logic (steps 1 and 3) is ported from
[subsys-commits.py](https://gitlab.com/redhat/centos-stream/src/kernel/utils/tools/-/blob/main/docs/subsys-commits.md)
by Jiri Benc.

## Status

* `subsync plan`: done. Prints what would be backported.
* `subsync sync`: runs the preflight checks only; applying and CVE tagging
  are work in progress.

## Dependencies

| Dependency | Source | Notes |
|------------|--------|-------|
| kerneloscope server | [kerneloscope](https://gitlab.cee.redhat.com/kernel-review/kerneloscope) | Queried over its JSON RPC API, so the CLI is not needed. Internal, VPN required. |
| [git-backport](https://github.com/mripard/git-backport) | `cargo build --release` | Applies commits with `git am -3` and writes the `JIRA:` and `Upstream Status:` headers. Needs `user.name` and `user.email` set in git. MIT licensed. |
| owners.yaml | [kernel documentation repo](https://gitlab.com/redhat/centos-stream/src/kernel/documentation) | Maps subsystem labels to paths. Downloaded on each run, or point `--owners` / `SUBSYNC_OWNERS` at `info/owners.yaml` in a local clone. |
| [vulns](https://git.kernel.org/pub/scm/linux/security/vulns.git) | `git clone` | Kernel CNA data: maps each CVE to its upstream fix commit. Point subsync at it with `--vulns` or `SUBSYNC_VULNS`. |
| git | distro | |
| Python ≥ 3.10 with [click](https://click.palletsprojects.com/), [pygit2](https://www.pygit2.org/), [PyYAML](https://pyyaml.org/) | `pip install -e .` or `dnf install python3-click python3-pygit2 python3-pyyaml` | |

`subsync doctor` checks all of these.

## Install

```bash
pip install -e .
```

## Usage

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

# full sync (once the apply step lands)
subsync sync --tag v7.3 can -j RHEL-317768
```

| Option | Default | Meaning |
|--------|---------|---------|
| `LABELS` | | owners.yaml subsystem labels, e.g. `can`. |
| `-p`, `--path` | | Subsystem path, repeatable. Alternative or addition to labels. |
| `--remote`, `--ref` | `upstream`, `master` | Upstream source. Override for a stable tree, for example. Always passed explicitly to git-backport, whose own defaults are `origin` and `main`. |
| `--tag` | | Target upstream release tag. |
| `--tree` | inferred | kerneloscope tree name. See [Tree inference](#tree-inference). |
| `--series` | off | Apply whole upstream series instead of listing siblings for review. |
| `--owners` | download | Local owners.yaml. |
| `--vulns` | `$SUBSYNC_VULNS` | Local clone of the vulns repo. |
| `-j`, `--jira` | | Jira ticket ID, rendered as `https://redhat.atlassian.net/browse/<ID>`. |

## The plan

`subsync plan` sorts every candidate into three groups, in topological
order (the order they would be applied in):

* **apply**: commits on the paths up to the tag (`path`), mainline fixes
  merged after it (`postfix`), and missing fixes and reverts of anything
  applied (`fix`, `revert`)
* **review**: partial backports, commits reverted upstream, series siblings,
  commits that only mention a candidate, commits after the tag without a
  `Fixes:` tag, and fixes of commits under review
* **skip**: commits not in mainline yet, not in the local `upstream/master`,
  or listed in the exclude file

The exclude file is shared with subsys-commits.py:
`~/.config/subsys-commits.excludes` (`subsys-commits.py --exclude` writes
it). Sections `[all]`, `[<tree name>]` and `[rhel-X.Y]` apply as they do
there.

## Tree inference

subsync derives the kerneloscope tree from the upstream branch the current
branch tracks: the remote URL gives the RHEL major version
(`centos-stream-10.git` or `rhel-10.git` give 10) and the tracked branch
name must match the branch of a kerneloscope tree. A branch tracking
`main-ivos-qualcomm` in `centos-stream-10.git` matches the tree whose URL is
`kernel-rhel10.git#main-ivos-qualcomm`, that is `rhel-10-ivos-qualcomm`.
Branches that track nothing, or track a repo kerneloscope does not know,
need `--tree`.

## CVE tagging

Planned. git-backport quotes each upstream commit with
`git show --format=medium`, so every backport carries a `commit <sha>` line.
After applying, subsync looks each sha up in the vulns repo
(`cve/published/<year>/CVE-*.sha1`) and inserts `CVE: CVE-YYYY-NNNNN` right
after the `JIRA:` line, which is where RHEL kernel commits keep it.

The rewrite uses pygit2: same trees and authors, new messages, branch ref
moved at the end. The worktree is never touched, and the step is idempotent,
so it can run again after `git-backport pending resume`.

A `--cve` option for git-backport is proposed upstream. Once it lands,
subsync can pass the CVEs while applying and the rewrite is only needed for
commits applied without them.

## Checks

`doctor`, and the preflight in `plan` and `sync`, verify:

* `git` and `git-backport` in `PATH`
* inside a git repository, on a branch, git identity set, no tracked changes
* `<remote>/<ref>` and `refs/tags/<tag>` exist locally (with fetch hints)
* kerneloscope reachable and the tree resolves
* owners.yaml readable
* vulns repo present, with CVE count and age
* Jira ticket ID well formed

`plan` is read only and skips the checks only needed to apply (git-backport,
identity, clean worktree, vulns).

## Tests

```bash
PYTHONPATH=. python3 tests/test_subsync.py   # or: python3 -m pytest tests/

# type check (strict, settings in pyproject.toml)
uvx --with click --with pygit2 --with types-PyYAML mypy subsync/ tests/

# format
uvx ruff format subsync/ tests/
```

## License

GPL-3.0-or-later. See [LICENSE](LICENSE). Parts are based on
subsys-commits.py, GPL-2.0-or-later, (c) 2022 Red Hat, Inc.
