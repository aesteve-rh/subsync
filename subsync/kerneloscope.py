# SPDX-License-Identifier: GPL-3.0-or-later
# RPC client based on subsys-commits.py from the kernel utils tools repo,
# (c) 2022 Red Hat, Inc.; author: Jiri Benc <jbenc@redhat.com>
"""kerneloscope JSON RPC client, plus tree inference."""

import json
import re
import urllib.error
import urllib.request
from functools import cached_property
from typing import Any

SERVER = "https://kerneloscope.engineering.redhat.com/rpc"
TIMEOUT = 60  # seconds per request; a half open VPN otherwise hangs forever

Row = dict[str, Any]  # one commit (or tree) record from the server
Trees = dict[str, dict[str, str]]  # tree name -> {"url", "type", "origin"?}


class KerneloscopeError(Exception):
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
        return result["result"]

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
