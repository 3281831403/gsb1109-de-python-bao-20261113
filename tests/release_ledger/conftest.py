"""Shared fixtures for the release ledger tests."""

from __future__ import annotations

import pytest

from release_ledger import ReleaseLedger


@pytest.fixture
def ledger() -> ReleaseLedger:
    return ReleaseLedger()


@pytest.fixture
def authority(ledger: ReleaseLedger) -> str:
    ledger.register_authority("release-board")
    return "release-board"


@pytest.fixture
def other_authority(ledger: ReleaseLedger) -> str:
    ledger.register_authority("secondary-board")
    return "secondary-board"
