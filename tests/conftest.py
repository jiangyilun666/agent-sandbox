"""Test-only explicit authorization for logical-only execution.

The test host is Windows, so Linux namespace mitigation is unavailable.  The
production default remains fail-closed; these tests exercise the logical layer
with the same explicit authorization an operator would use.
"""

from __future__ import annotations

import os

os.environ.setdefault("AGENT_SANDBOX_ALLOW_DEGRADED", "1")
