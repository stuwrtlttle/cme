#!/usr/bin/env python3
"""Executable launcher for the repository checkout and test container."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from cme_guard.__main__ import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
