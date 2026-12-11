"""Append-only JSONL audit journal.

The journal is the durable source of truth.  Every state transition is
appended here *before* the in-memory state is updated, and a ledger can be
reconstructed purely by replaying the file.  Entries are never rewritten or
deleted.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from release_ledger.model import AuditEvent


class Journal:
    """A line-delimited JSON journal, optionally backed by a file."""

    def __init__(self, path: str | Path | None = None) -> None:
        self._path = Path(path) if path is not None else None
        self._events: list[AuditEvent] = []
        if self._path is not None and self._path.exists():
            self._load()

    def _load(self) -> None:
        assert self._path is not None  # guaranteed by caller
        with self._path.open("r", encoding="utf-8") as stream:
            for line_no, line in enumerate(stream, start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError as exc:
                    msg = f"corrupt journal entry on line {line_no}: {exc}"
                    raise ValueError(msg) from exc
                self._events.append(
                    AuditEvent(
                        seq=int(record["seq"]),
                        at=str(record["at"]),
                        event_type=str(record["event_type"]),
                        payload=dict(record["payload"]),
                    )
                )

    def append(
        self, seq: int, at: str, event_type: str, payload: dict[str, Any]
    ) -> AuditEvent:
        """Append one event and return the immutable :class:`AuditEvent`."""
        event = AuditEvent(seq=seq, at=at, event_type=event_type, payload=payload)
        record = {
            "seq": event.seq,
            "at": event.at,
            "event_type": event.event_type,
            "payload": event.payload,
        }
        if self._path is not None:
            with self._path.open("a", encoding="utf-8") as stream:
                stream.write(json.dumps(record, sort_keys=True) + "\n")
                stream.flush()
        self._events.append(event)
        return event

    @property
    def events(self) -> tuple[AuditEvent, ...]:
        """All journaled events in append order."""
        return tuple(self._events)

    @property
    def next_seq(self) -> int:
        """Sequence number the next appended event will receive."""
        if not self._events:
            return 0
        return self._events[-1].seq + 1
