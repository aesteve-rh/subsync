# SPDX-License-Identifier: GPL-3.0-or-later
"""Output, like automotive-image-builder: info and debug messages plain,
warnings and errors as LEVEL: message.

All of it goes to stderr, so that stdout carries only data, like the plan
or --ids, which stays on click.echo and can be piped.
"""

import logging
import sys
from typing import IO, Any

import click

log = logging.getLogger("subsync")


class _Formatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        msg = record.getMessage()
        return f"{record.levelname}: {msg}" if record.levelno >= logging.WARNING else msg


def setup(verbose: bool = False) -> None:
    """Send the log to the stderr of this run.

    Called per invocation, not at import: click's test runner swaps
    sys.stderr for each run.
    """
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(_Formatter())
    log.handlers = [handler]
    log.setLevel(logging.DEBUG if verbose else logging.INFO)


class SubsyncError(click.ClickException):
    """An expected failure: logged as ERROR: message, exit status 1."""

    def show(self, file: IO[Any] | None = None) -> None:
        log.error(self.format_message())
