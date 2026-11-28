"""The canary-law engine, run through pytest (the full 44-assertion proof:
exact manifests on both fixture twins, determinism, consent wall, redaction,
poison screen, skipped law). The same engine backs `selftest`."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tests_canary import canary_assertions  # noqa: E402


def test_canary_assertions_all_green():
    assert canary_assertions(verbose=False) is True
