# SPDX-License-Identifier: GPL-3.0-or-later
import io
import urllib.request
from pathlib import Path

import pytest

from subsync.owners import Owners, OwnersError, glob_to_regex, paths_to_regex


@pytest.mark.parametrize(
    "glob, regex",
    [
        ("net/can/", "^net/can/"),
        ("include/uapi/linux/can.h", "^include/uapi/linux/can\\.h$"),
        ("drivers/net/can/*.c", "^drivers/net/can/[^/]*\\.c$"),
        ("drivers/net/can/m_can/m_can?.c", "^drivers/net/can/m_can/m_can.\\.c$"),
        ("arch/arm64/boot/dts/[ab]*/", "^arch/arm64/boot/dts/[ab][^/]*/"),
        # devicetree names carry a vendor prefix with a comma (owners.yaml has these)
        (
            "Documentation/devicetree/bindings/net/fsl,enetc*.yaml",
            "^Documentation/devicetree/bindings/net/fsl,enetc[^/]*\\.yaml$",
        ),
    ],
)
def test_glob_to_regex(glob: str, regex: str) -> None:
    assert glob_to_regex(glob) == regex


@pytest.mark.parametrize(
    "glob, message",
    [
        ("net/[]", "empty groups"),
        ("net/[a/]", 'bad character "/" in a group'),
        ("net/a b", 'bad character " "'),
    ],
)
def test_glob_to_regex_rejects(glob: str, message: str) -> None:
    with pytest.raises(OwnersError, match=message):
        glob_to_regex(glob)


def test_paths_to_regex(tmp_path: Path) -> None:
    (tmp_path / "net/can").mkdir(parents=True)
    # a directory without trailing slash still matches everything below it
    assert (
        paths_to_regex(["net/can", "include/linux/can.h"], tmp_path)
        == "^include/linux/can\\.h$|^net/can/"
    )
    assert paths_to_regex([], tmp_path) is None


def test_owners(owners_file: Path) -> None:
    owners = Owners(str(owners_file))
    assert owners.includes(["CAN"]) == "^drivers/net/can/.*|^include/linux/can\\.h$|^net/can/"
    assert owners.excludes(["CAN"]) == "^net/can/old/"
    assert owners.includes(["Empty"]) is None  # a label without paths
    assert owners.excludes(["Empty"]) is None
    with pytest.raises(OwnersError, match='label "Nope" not found'):
        owners.includes(["Nope"])


def test_owners_download(owners_file: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        urllib.request, "urlopen", lambda url, timeout: io.BytesIO(owners_file.read_bytes())
    )
    assert Owners().excludes(["CAN"]) == "^net/can/old/"


def test_owners_errors(tmp_path: Path) -> None:
    with pytest.raises(OwnersError, match="cannot read"):
        Owners(str(tmp_path / "missing.yaml"))
    bad = tmp_path / "bad.yaml"
    bad.write_text("subsystems: [")
    with pytest.raises(OwnersError, match="cannot parse"):
        Owners(str(bad))
