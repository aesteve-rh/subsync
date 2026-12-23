# SPDX-License-Identifier: GPL-3.0-or-later
import io
import json
import urllib.error
import urllib.request
from email.message import Message
from typing import Any

import pytest
from conftest import CS10, MIRRORS, TREES

from subsync.kerneloscope import Kerneloscope, KerneloscopeError, infer_tree, repo_major


@pytest.mark.parametrize(
    "url, major",
    [
        (CS10, 10),
        ("git@gitlab.com:redhat/centos-stream/src/kernel/centos-stream-10.git", 10),
        ("https://gitlab.com/redhat/rhel/src/kernel/rhel-10.git", 10),
        (f"{MIRRORS}/kernel-rhel9.git", 9),
        ("https://github.com/torvalds/linux.git", None),
    ],
)
def test_repo_major(url: str, major: int | None) -> None:
    assert repo_major(url) == major


@pytest.mark.parametrize(
    "url, branch, tree",
    [
        (CS10, "main-ivos-qualcomm", "rhel-10-ivos-qualcomm"),
        (CS10, "main", "rhel-10.4"),  # not rhel-9.10
        (CS10, "main-aie-nv", None),
        ("https://github.com/torvalds/linux.git", "main", None),
    ],
)
def test_infer_tree(url: str, branch: str, tree: str | None) -> None:
    assert infer_tree({t["name"]: t for t in TREES}, url, branch) == tree


class Server:
    """Stands in for urlopen: answers in order, records the requests."""

    def __init__(self) -> None:
        self.answers: list[Any] = []
        self.requests: list[urllib.request.Request] = []

    def urlopen(self, req: urllib.request.Request, timeout: int) -> io.BytesIO:
        self.requests.append(req)
        answer = self.answers.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        return io.BytesIO(json.dumps(answer).encode())

    def sent(self, i: int) -> Any:
        data = self.requests[i].data
        assert isinstance(data, bytes)
        return json.loads(data)


@pytest.fixture
def server(monkeypatch: pytest.MonkeyPatch) -> Server:
    s = Server()
    monkeypatch.setattr(urllib.request, "urlopen", s.urlopen)
    return s


def test_call(server: Server) -> None:
    server.answers = [{"result": ["x"]}]
    assert Kerneloscope("https://k/rpc").call("commit_list", path="^net/", excl=None) == ["x"]
    assert server.requests[0].full_url == "https://k/rpc/commit_list/"
    assert server.sent(0) == {"path": "^net/"}  # None arguments are left out


def test_call_list_pages(server: Server) -> None:
    server.answers = [{"result": [{"commit": "a"}]}, {"result": [{"commit": "b"}]}, {"result": []}]
    rows = Kerneloscope().call_list("commit_list", path="^net/")
    assert [r["commit"] for r in rows] == ["a", "b"]
    assert server.sent(1) == {"path": "^net/", "next": "a"}
    assert server.sent(2)["next"] == "b"


def test_trees_fetched_once(server: Server) -> None:
    server.answers = [{"result": TREES}]
    k = Kerneloscope()
    assert k.trees["rhel-10.4"]["url"].endswith("#main")
    assert "audit" in k.trees
    assert len(server.requests) == 1


@pytest.mark.parametrize(
    "answer, message",
    [
        (urllib.error.HTTPError("u", 500, "boom", Message(), None), "server returned error: HTTP"),
        (urllib.error.URLError("down"), "are you on VPN?"),
        (TimeoutError("slow"), "are you on VPN?"),
        ({"error": "bad tree"}, "server returned error: bad tree"),
        ({}, "unknown kerneloscope server response"),
    ],
)
def test_call_errors(server: Server, answer: Any, message: str) -> None:
    server.answers = [answer]
    with pytest.raises(KerneloscopeError, match=message):
        Kerneloscope().call("get_trees")
