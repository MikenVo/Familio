"""In-memory test fixture for MockAgentClient, never a Windows Agent authenticator."""
from hashlib import sha256
from hmac import compare_digest
from math import ceil
import os
import sys
from time import monotonic

from PySide6.QtCore import QObject, Signal


# Fixed synthetic test vector only. No user-entered value or digest is retained.
_TEST_VECTOR = "d26c22f7376c664037781c4dda49cf2a7a03f4ed5fe6a7e4f1b4377a6d3a1d37"


class MockParentAccess(QObject):
    updated = Signal()
    uninstall_event = Signal(str)
    quit_authorized = Signal()
    minimum = 10
    limit = 5
    lock_seconds = 15 * 60

    def __init__(self, client):
        super().__init__(client)
        self.client = client
        self.state = "idle"
        self.purpose = None
        self.attempts_left = self.limit
        self.deadline = None
        self.seconds_left = 0
        self.fail_uninstall = os.getenv("FAMILIO_DEMO_UNINSTALL") == "failure"
        client.timer.timeout.connect(self.refresh)
        client.state_changed.connect(self.connection_changed)

    def _set(self, state):
        self.state = state
        self.updated.emit()

    def refresh(self):
        if self.deadline is None:
            return
        seconds = max(0, ceil(self.deadline - monotonic()))
        if seconds == self.seconds_left:
            return
        self.seconds_left = seconds
        if not seconds:
            self.deadline = None
            self.attempts_left = self.limit
            if self.state == "locked":
                self._set("prompt" if self.client.connected else "offline")
        elif self.state == "locked":
            self.updated.emit()

    def connection_changed(self):
        if not self.client.connected and self.state in ("prompt", "wrong", "confirm"):
            self._set("offline")

    def begin(self, purpose):
        if purpose not in ("manage", "uninstall", "quit"):
            raise ValueError("Thao tác không hợp lệ")
        self.refresh()
        self.purpose = purpose
        if getattr(sys, "frozen", False) or not self.client.connected:
            self._set("offline")
        else:
            self._set("locked" if self.deadline is not None else "prompt")

    def submit(self, password):
        if self.state not in ("prompt", "wrong"):
            return
        if getattr(sys, "frozen", False) or not self.client.connected:
            self._set("offline")
            return
        valid = len(password) >= self.minimum and compare_digest(
            sha256(password.encode("utf-8")).hexdigest(), _TEST_VECTOR)
        del password
        if valid:
            self.attempts_left = self.limit
            if self.purpose == "uninstall":
                self._set("confirm")
            elif self.purpose == "quit":
                self._set("authenticated")
                self.quit_authorized.emit()
            else:
                self._set("authenticated")
        else:
            self.attempts_left -= 1
            if self.attempts_left:
                self._set("wrong")
            else:
                self.deadline = monotonic() + self.lock_seconds
                self.seconds_left = self.lock_seconds
                self._set("locked")

    def confirm_uninstall(self):
        # A single-use state transition, with no OS, filesystem or IPC action.
        if self.state != "confirm" or self.purpose != "uninstall":
            return
        if getattr(sys, "frozen", False) or not self.client.connected:
            self._set("offline")
            return
        outcome = "failure" if self.fail_uninstall else "success"
        self._set(outcome)
        self.uninstall_event.emit(outcome)

    def cancel(self):
        if self.state == "confirm":
            self._set("cancelled")
            self.uninstall_event.emit("cancelled")
        else:
            self.finish()

    def finish(self):
        self.purpose = None
        self.state = "idle"
