# SPDX-License-Identifier: GPL-3.0-or-later
# RPC client based on subsys-commits.py from the kernel utils tools repo,
# (c) 2022 Red Hat, Inc.; author: Jiri Benc <jbenc@redhat.com>
"""kerneloscope JSON RPC client, plus tree inference."""

import json
import re
import time
import urllib.error
import urllib.request
from functools import cached_property
from typing import Any, TypedDict

from .log import SubsyncError, log

SERVER = "https://kerneloscope.engineering.redhat.com/rpc"
TIMEOUT = 60  # seconds per request; a half open VPN otherwise hangs forever

Trees = dict[str, dict[str, str]]  # tree name -> {"url", "type", "origin"?}


class _RowBase(TypedDict):
    commit: str  # full sha
    subject: str
    trees: list[str]  # trees the commit is in, "linux" for mainline


class Row(_RowBase, total=False):
    """One commit record. Which optional fields are set depends on the method."""

    merge: bool
    is_partial: bool  # commit_list: partially backported already
    is_reverted: bool  # commit_list: reverted upstream
    added: bool  # get_missing_series: not in the tree yet
    included: bool  # get_missing_series: already selected
    kind: str  # get_missing_fixes: "f" fix, "r" revert, "" mention, ...
    fixes: list[str]  # get_missing_fixes: full shas of the commits fixing this one


class KerneloscopeError(SubsyncError):
    pass


class Kerneloscope:
    def __init__(self, server: str = SERVER) -> None:
        self.server = server

    def call(self, name: str, **kwargs: Any) -> Any:
        data = json.dumps({k: v for k, v in kwargs.items() if v is not None}).encode()
        req = urllib.request.Request(
            f"{self.server}/{name}/",
            data=data,
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        log.debug("kerneloscope %s %s", name, data.decode())
        start = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
                result = json.load(resp)
        except urllib.error.HTTPError as e:  # subclass of URLError, catch first
            raise KerneloscopeError(f"kerneloscope server returned error: {e}") from e
        except (urllib.error.URLError, TimeoutError) as e:
            raise KerneloscopeError(f"cannot connect to kerneloscope, are you on VPN? {e}") from e
        if "error" in result:
            raise KerneloscopeError(f"kerneloscope server returned error: {result['error']}")
        if "result" not in result:
            raise KerneloscopeError("unknown kerneloscope server response")
        log.debug("kerneloscope %s answered in %.1fs", name, time.monotonic() - start)
        return result["result"]

    def rows(self, name: str, **kwargs: Any) -> list[Row]:
        """Call a method that returns all its commit records in one response."""
        rows: list[Row] = self.call(name, **kwargs)
        return rows

    def call_list(self, name: str, next_field: str = "commit", **kwargs: Any) -> list[Row]:
        """Call a paginated method and return all pages."""
        result: list[Row] = []
        while True:
            page = self.call(name, **kwargs)
            if not page:
                return result
            result.extend(page)
            kwargs["next"] = page[-1][next_field]

    @cached_property
    def trees(self) -> Trees:
        """All trees kerneloscope knows, fetched once."""
        return {t["name"]: t for t in self.call("get_trees")}


def repo_major(url: str) -> int | None:
    """RHEL major version from a repo URL: centos-stream-10, rhel-10 or kernel-rhel10 give 10."""
    m = re.search(r"(?:centos-stream|rhel)-?(\d+)(?:\.git)?/?$", url)
    return int(m.group(1)) if m else None


def infer_tree(trees: Trees, remote_url: str, branch: str) -> str | None:
    """Match a tracked upstream (remote URL, branch) to a kerneloscope tree.

    A tree matches when its repo URL has the same RHEL major and its branch
    has the same name, e.g. centos-stream-10.git main-ivos-qualcomm matches
    kernel-rhel10.git#main-ivos-qualcomm (rhel-10-ivos-qualcomm).
    """
    major = repo_major(remote_url)
    if major is None:
        return None
    for name, tree in trees.items():
        repo, _, ref = tree["url"].partition("#")
        if ref == branch and repo_major(repo) == major:
            return name
    return None
