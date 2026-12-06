from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

ENGINE_ROOT = Path(__file__).resolve().parents[2]


@dataclass
class Settings:
    data_dir: Path = field(default_factory=lambda: Path(os.getenv("ADUANA_DATA_DIR", ENGINE_ROOT / "data")))
    policy_dir: Path = field(default_factory=lambda: Path(os.getenv("ADUANA_POLICY_DIR", ENGINE_ROOT / "policies")))
    # Sin CROMA_API_KEY el motor corre con conectores simulados (demo/pruebas sin red).
    offline: bool = field(default_factory=lambda: not os.getenv("CROMA_API_KEY") or os.getenv("ADUANA_OFFLINE") == "1")
    approval_timeout_s: float = field(default_factory=lambda: float(os.getenv("ADUANA_APPROVAL_TIMEOUT", "120")))
    admin_token: str | None = field(default_factory=lambda: os.getenv("ADUANA_ADMIN_TOKEN") or None)

    def __post_init__(self) -> None:
        self.data_dir = Path(self.data_dir)
        self.policy_dir = Path(self.policy_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)

    @property
    def db_path(self) -> Path:
        return self.data_dir / "aduana.db"

    @property
    def audit_log(self) -> Path:
        return self.data_dir / "audit.log"

    @property
    def signing_key(self) -> Path:
        """Llave Ed25519 que firma la cadena. ADUANA_SIGNING_KEY permite guardarla fuera de data/."""
        return Path(os.getenv("ADUANA_SIGNING_KEY") or self.data_dir / "aduana_ed25519")
