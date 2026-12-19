"""Puts tests/ on the import path for the shared harness (tests/harness.py)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

# Live scripts against a running proxy and the real API (they need CHUTES_API_KEY); run
# them directly, not under pytest.
collect_ignore = ["test_claude_api.py", "test_responses_api.py"]
