"""Append-only, hash-chained audit log (one JSON entry per line)."""
import hashlib
import json
import threading
from pathlib import Path

GENESIS = "0" * 64


def _hash(record: dict, prev: str) -> str:
    body = json.dumps({"record": record, "prev_hash": prev}, sort_keys=True)
    return hashlib.sha256(body.encode()).hexdigest()


class AuditLog:
    def __init__(self, path):
        self.path = Path(path)
        self._lock = threading.Lock()
        entries = self.entries()
        # Cached so that appending does not re-read the whole file.
        self._last = entries[-1]["hash"] if entries else GENESIS

    def entries(self) -> list[dict]:
        if not self.path.exists():
            return []
        return [json.loads(line) for line in self.path.read_text().splitlines()]

    def append(self, record: dict) -> None:
        with self._lock:
            entry = {"record": record, "prev_hash": self._last,
                     "hash": _hash(record, self._last)}
            with self.path.open("a") as f:
                f.write(json.dumps(entry) + "\n")
            self._last = entry["hash"]

    def verify(self) -> int | None:
        """Return None if the chain is intact, else the first broken index."""
        prev = GENESIS
        for i, e in enumerate(self.entries()):
            if e["prev_hash"] != prev or e["hash"] != _hash(e["record"], prev):
                return i
            prev = e["hash"]
        return None
