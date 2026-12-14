from dataclasses import dataclass

from parent_ui.models import ParentSession


@dataclass
class SessionState:
    current: ParentSession | None = None
