"""Small planner interface for a future model-backed, constrained query planner."""

from typing import Protocol

from ..telemetry.events import Event


class Planner(Protocol):
    def identity_route(self, anchor: Event) -> tuple[str, ...]: ...


class RulePlanner:
    def __init__(self, strategy: str):
        if strategy not in {"active", "fixed", "nearest"}:
            raise ValueError("unknown strategy")
        self.strategy = strategy

    def identity_route(self, anchor: Event) -> tuple[str, ...]:
        if self.strategy == "nearest":
            return ()
        if self.strategy == "fixed":
            return ("process_instance", "login_session")
        if anchor.ident("session"):
            return ("login_session",)
        return ("process_instance", "login_session")
