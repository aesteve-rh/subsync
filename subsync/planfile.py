# SPDX-License-Identifier: GPL-3.0-or-later
"""Plan files: the plan as a list to edit, then apply with sync --plan.

One line per commit, oldest first, like a git rebase todo list:

    apply  a4123ffab9ec mailbox: mpfs: support new, syscon based, ...
    review 4dd10fbbeb9c treewide: Convert ...  # treewide, 5933 files ...

sync --plan applies the apply lines, in the order of the file. Changing an
action or deleting a line changes the plan; what follows the sha is only
there to read.
"""

import re
from pathlib import Path

from .collect import Candidate, Status
from .log import SubsyncError

HELP = """\
#
# <action> <sha> <subject>  # notes
# Actions: apply, review, skip. sync --plan applies the apply lines, in
# this order; change an action, or delete a line, to change the plan.
"""
LINE_RE = re.compile(rf"({'|'.join(s.value for s in Status)})\s+([0-9a-f]{{7,40}})(?:\s|$)")


class PlanError(SubsyncError):
    pass


def write(path: str | Path, cands: list[Candidate], title: str) -> None:
    lines = [f"# {title}", HELP]
    for c in cands:
        note = f"  # {c.notes}" if c.notes else ""
        lines.append(f"{c.status!s:6} {c.short} {c.subject}{note}")
    try:
        Path(path).write_text("\n".join(lines) + "\n")
    except OSError as e:
        raise PlanError(f"cannot write the plan: {e}") from e


def read(path: str | Path) -> list[tuple[Status, str]]:
    """(action, sha) of each line, in order."""
    try:
        text = Path(path).read_text()
    except OSError as e:
        raise PlanError(f"cannot read the plan: {e}") from e
    plan = []
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        m = LINE_RE.match(line)
        if not m:
            raise PlanError(f"{path}:{n}: want <apply|review|skip> <sha>, got: {line}")
        plan.append((Status(m.group(1)), m.group(2)))
    return plan
