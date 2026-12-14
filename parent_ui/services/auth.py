import re
import time

from parent_ui.api.base import ParentClient
from parent_ui.api.mock_client import MockClient
from parent_ui.models import ApiError
from parent_ui.state.session import SessionState


class AuthService:
    def __init__(self, client: ParentClient):
        self.client = client
        self.state = SessionState()

    def submit(self, email, password, setup=False, name="", confirm=""):
        email = email.strip().lower()
        if not email or not password or (setup and not name.strip()):
            raise ApiError("REQUIRED")
        if not re.fullmatch(r"[^\s@]+@[^\s@.]+(?:\.[^\s@.]+)+", email):
            raise ApiError("EMAIL")
        if setup:
            if not isinstance(self.client, MockClient):
                raise ApiError("DEMO_ONLY")
            if len(password) < 10:
                raise ApiError("SHORT")
            if password != confirm:
                raise ApiError("MISMATCH")
            self.client.setup(name.strip(), email, password)
            return
        self.state.current = self.client.login(email, password)

    def expired(self):
        session = self.state.current
        return session is not None and time.time() >= session.expires_at

    def logout(self):
        self.state.current = None
        self.client.logout()
