# SPDX-License-Identifier: GPL-3.0-or-later
"""Static defaults."""

JIRA_URL = "https://redhat.atlassian.net/browse/{ticket}"

# git-backport's own defaults are origin/main, so subsync must always pass
# these explicitly.
DEFAULT_REMOTE = "upstream"
DEFAULT_REF = "master"
