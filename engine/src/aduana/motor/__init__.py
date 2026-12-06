"""Motor v2 de la Aduana: decide, falla cerrado y deja evidencia encadenada (docs/MOTOR_SPEC.md)."""
from .engine import Decision, Engine
from .journal import Journal
from .policy import Policy, PolicyError

__all__ = ["Decision", "Engine", "Journal", "Policy", "PolicyError"]
