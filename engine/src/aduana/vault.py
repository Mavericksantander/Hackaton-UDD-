"""Boveda de credenciales: las llaves de terceros viven aqui y nunca llegan al agente."""
from __future__ import annotations

import os

SECRET_ENV = {"croma": "CROMA_API_KEY", "web": "FIRECRAWL_API_KEY"}


class Vault:
    def get(self, connector: str) -> str | None:
        env = SECRET_ENV.get(connector)
        return os.getenv(env) if env else None

    def scrub(self, text: str) -> str:
        """Defensa en profundidad: si una respuesta upstream contuviera una llave, se redacta."""
        for env in SECRET_ENV.values():
            secret = os.getenv(env)
            if secret and len(secret) >= 8:
                text = text.replace(secret, "[REDACTADO:llave]")
        return text
