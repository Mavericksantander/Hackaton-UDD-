"""Cadena de evidencia: JSONL append-only, cada entrada encadenada por hash a la anterior (I11).

entry_hash = sha256(prev_hash + JSON canónico de la entrada sin entry_hash)
Los argumentos no se guardan en claro: solo su digest.
"""
from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any, Iterator

from ..schemas import now_iso
from .canonical import canonical, sha256_hex

GENESIS = "0" * 64


class Journal:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._lock = threading.Lock()
        self._seq, self._last = 0, GENESIS
        for e in self.entries():  # retoma la cadena si el archivo ya existe
            self._seq, self._last = int(e.get("seq", 0)), str(e.get("entry_hash", GENESIS))

    @staticmethod
    def _hash(entry: dict[str, Any]) -> str:
        body = {k: v for k, v in entry.items() if k not in ("entry_hash", "sig")}
        return sha256_hex(str(entry.get("prev_hash", "")) + canonical(body))

    def append(self, event: str, **fields: Any) -> str:
        with self._lock:
            entry = {"seq": self._seq + 1, "ts": now_iso(), "event": event,
                     **{k: v for k, v in fields.items() if v is not None}, "prev_hash": self._last}
            entry["entry_hash"] = self._hash(entry)
            with self.path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
            self._seq, self._last = entry["seq"], entry["entry_hash"]
            return entry["entry_hash"]

    def entries(self) -> Iterator[dict[str, Any]]:
        if not self.path.exists():
            return
        with self.path.open(encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    yield json.loads(line)

    def verify(self) -> tuple[bool, int | None]:
        """(True, None) si la cadena está intacta; (False, seq) en la primera entrada que no cuadra."""
        prev, expected_seq = GENESIS, 1
        try:
            for e in self.entries():
                seq = e.get("seq")
                if seq != expected_seq or e.get("prev_hash") != prev or self._hash(e) != e.get("entry_hash"):
                    return False, seq if isinstance(seq, int) else expected_seq
                prev, expected_seq = e["entry_hash"], expected_seq + 1
        except (json.JSONDecodeError, KeyError, TypeError):
            return False, expected_seq
        return True, None

    def __len__(self) -> int:
        return self._seq
