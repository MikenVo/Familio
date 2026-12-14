from PySide6.QtCore import QObject, Signal

from parent_ui.api.base import ParentClient


class FamilyState(QObject):
    changed = Signal()
    selected = Signal(int)

    def __init__(self, client: ParentClient):
        super().__init__()
        self.client = client
        self.profiles = []
        self.by_child = {}
        self.child_id = None
        self.refresh()

    def refresh(self, preferred=None):
        profiles = self.client.children()
        devices = {p.child_id: self.client.devices(p.child_id) for p in profiles}
        self.profiles, self.by_child = profiles, devices
        choice = self.child_id if preferred is None else preferred
        self.child_id = choice if choice in devices else next(iter(devices), None)
        self.changed.emit()

    def choose(self, index):
        child_id = self.profiles[index].child_id
        if child_id != self.child_id:
            self.child_id = child_id
            self.selected.emit(index)
