# SPDX-License-Identifier: GPL-3.0-or-later
"""Output, like automotive-image-builder: info and debug messages plain,
warnings and errors as LEVEL: message.

All of it goes to stderr, so that stdout carries only data, like the plan
or --ids, which stays on click.echo and can be piped.
"""

import logging
import sys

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


class SubsyncError(Exception):
    """Base of the expected failures, which the CLI shows as ERROR: message.

    Anything else is a bug and keeps its traceback.
    """
