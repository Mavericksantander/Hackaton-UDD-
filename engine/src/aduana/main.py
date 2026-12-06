"""Punto de entrada: `uv run uvicorn aduana.main:app` (o `uv run aduana`)."""
from .app import create_app, main

app = create_app()

if __name__ == "__main__":
    main()
