"""Content identity helpers.

The identity of a good is derived solely from its bytes.  Two builds that
share a version label but differ by a single byte have different digests and
are therefore different goods; label equality is never treated as identity.
"""

from __future__ import annotations

import hashlib
from pathlib import Path


def content_digest(data: bytes | bytearray | Path) -> str:
    """Return the SHA-256 content digest of ``data``.

    Accepts raw bytes or a filesystem path (the file is read in chunks so
    large artifacts do not need to fit in memory).  The digest is returned as
    a lowercase hex string, prefixed with ``sha256:``.

    >>> content_digest(b"hello world")
    'sha256:b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9'
    """
    hasher = hashlib.sha256()
    if isinstance(data, Path):
        with data.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                hasher.update(chunk)
    else:
        hasher.update(bytes(data))
    return f"sha256:{hasher.hexdigest()}"
