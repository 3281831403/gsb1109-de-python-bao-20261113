"""Shared constants for the release ledger tests.

Lives directly under ``tests/`` (which is on ``pythonpath``) under a unique
module name so the import does not collide with the root ``conftest.py``.
"""

from __future__ import annotations

from release_ledger.ledger import DEFAULT_REQUIRED_EVIDENCE

FULL_EVIDENCE = set(DEFAULT_REQUIRED_EVIDENCE)
PARTIAL_EVIDENCE = {"provenance", "test_report"}
