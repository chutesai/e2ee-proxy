"""Puts tests/ on the import path for the shared harness (tests/harness.py)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
