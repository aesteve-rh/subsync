# SPDX-License-Identifier: GPL-3.0-or-later
# Based on subsys-commits.py from the kernel utils tools repo,
# (c) 2022 Red Hat, Inc.; author: Jiri Benc <jbenc@redhat.com>
"""Subsystem paths: owners.yaml labels and plain paths, as kerneloscope regexes."""

import urllib.error
import urllib.request
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import yaml

from .log import SubsyncError

OWNERS_URL = (
    "https://gitlab.com/redhat/centos-stream/src/kernel/documentation"
    "/-/raw/main/info/owners.yaml?inline=false"
)


class OwnersError(SubsyncError):
    pass


def glob_to_regex(pattern: str) -> str:
    """Translate a shell glob to a regex kerneloscope accepts.

    fnmatch.translate cannot be used: its output is not understood by
    kerneloscope. A trailing slash means "anything below this directory".
    """
    result: list[str] = []
    group: list[str] | None = None
    for p in pattern:
        if group is not None:
            if p == "]":
                if not group:
                    raise OwnersError(f'cannot translate "{pattern}": empty groups not supported')
                result.append(f"[{''.join(group)}]")
                group = None
                continue
            if not p.isalnum() and p not in "._-,":
                raise OwnersError(f'cannot translate "{pattern}": bad character "{p}" in a group')
            group.append(p)
            continue
        match p:
            case "[":
                group = []
            case "?":
                result.append(".")
            case "*":
                result.append("[^/]*")
            case ".":
                result.append("\\.")
            case _ if not p.isalnum() and p not in "_-/,":
                raise OwnersError(f'cannot translate "{pattern}": bad character "{p}"')
            case _:
                result.append(p)
    regex = "".join(result)
    return f"^{regex}" if regex.endswith("/") else f"^{regex}$"


def paths_to_regex(paths: Iterable[str], worktree: str | Path = ".") -> str | None:
    """Plain paths to one regex; directories match everything below them."""
    regexes = set()
    for path in paths:
        path = path.rstrip("/")
        if (Path(worktree) / path).is_dir():
            path += "/"
        regexes.add(glob_to_regex(path))
    return "|".join(sorted(regexes)) or None


class Owners:
    """Subsystem label to include/exclude regexes, from owners.yaml."""

    def __init__(self, path: str | None = None) -> None:
        try:
            if path:
                with open(path) as f:
                    self.data: dict[str, Any] = yaml.safe_load(f)
            else:
                with urllib.request.urlopen(OWNERS_URL, timeout=60) as resp:
                    self.data = yaml.safe_load(resp)
        except (OSError, urllib.error.URLError) as e:
            raise OwnersError(f"cannot read owners.yaml: {e}") from e
        except yaml.YAMLError as e:
            raise OwnersError(f"cannot parse owners.yaml: {e}") from e

    def _path_sections(self, label: str) -> list[dict[str, Any]]:
        entries = [e for e in self.data["subsystems"] if e.get("labels", {}).get("name") == label]
        if not entries:
            raise OwnersError(f'subsystem label "{label}" not found in owners.yaml')
        return [e["paths"] for e in entries if e.get("paths")]

    def includes(self, labels: Iterable[str]) -> str | None:
        regexes: set[str] = set()
        for label in labels:
            for paths in self._path_sections(label):
                regexes.update(glob_to_regex(i) for i in paths.get("includes") or ())
                regexes.update(paths.get("includeRegexes") or ())
        return "|".join(sorted(regexes)) or None

    def excludes(self, labels: Iterable[str]) -> str | None:
        regexes: set[str] = set()
        for label in labels:
            for paths in self._path_sections(label):
                regexes.update(glob_to_regex(i) for i in paths.get("excludes") or ())
        return "|".join(sorted(regexes)) or None
