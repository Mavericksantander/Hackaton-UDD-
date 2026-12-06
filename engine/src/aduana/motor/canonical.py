"""Forma canónica, normalización y hashes: la base de todo lo que el motor compara o firma."""
from __future__ import annotations

import hashlib
import json
import unicodedata
from typing import Any


def canonical(obj: Any) -> str:
    """JSON determinista: mismas entradas, mismos bytes, mismo hash."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def normalize_str(s: str) -> str:
    """I5: NFKC (convierte espacios raros, letras de ancho completo, etc.) y quita caracteres de formato (Cf)."""
    s = unicodedata.normalize("NFKC", s)
    return "".join(ch for ch in s if unicodedata.category(ch) != "Cf")


def normalize(value: Any) -> Any:
    """Normaliza recursivamente strings, llaves incluidas."""
    if isinstance(value, str):
        return normalize_str(value)
    if isinstance(value, dict):
        return {normalize_str(str(k)): normalize(v) for k, v in value.items()}
    if isinstance(value, list):
        return [normalize(v) for v in value]
    return value
