from copy import deepcopy

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QBoxLayout, QCheckBox, QFrame, QGridLayout, QHBoxLayout, QSpinBox, QVBoxLayout, QWidget

from parent_ui.components.dialog import ConfirmDialog
from parent_ui.components.schedule import DAYS, ScheduleGrid
from parent_ui.components.widgets import Dropdown, button, label
from parent_ui.dialogs.devices import ERRORS
from parent_ui.models import ApiError
from parent_ui.services.overview import duration
from parent_ui.services.categories import category_diff


def action(layout, caption, callback, style="outline"):
    item = button(caption, style)
    item.clicked.connect(callback)
    layout.addWidget(item)
    return item


def spin(value, maximum=2147483647):
    item = QSpinBox()
    item.setRange(0, maximum)
    item.setValue(value)
    item.setKeyboardTracking(False)
    return item


def panel(layout, title):
    box = QFrame(objectName="card")
    body = QVBoxLayout(box)
    body.setContentsMargins(18, 16, 18, 16)
    body.addWidget(label(title, "section"))
    layout.addWidget(box)
    return body


class PolicyPage(QWidget):
    def __init__(self, family, state, schedule, expired, on_saved):
        super().__init__(objectName="page")
        self.family, self.state = family, state
        self.schedule = schedule
        self.keys = ("weekly_schedule",) if schedule else ("daily_quota_min", "app_control")
        self.expired, self.on_saved = expired, on_saved
        self.child_id = None
        self.content = None
        self.body = QVBoxLayout(self)
        self.body.addWidget(label("Lịch sử dụng" if schedule else "Hạn mức thời gian", "title"))
        self.notice = label("", "caption")
        self.body.addWidget(self.notice)
        self.toast = QTimer(self, interval=6000, singleShot=True)
        self.toast.timeout.connect(self.notice.clear)
        self.job = QTimer(self, interval=100, singleShot=True)
        self.job.timeout.connect(self.commit)
        self.pending = None
        self.history = []
        self.last_limits = {}
        self.quota_row = None
        family.selected.connect(self.render)
        family.changed.connect(self.render)

    def feedback(self, message):
        self.notice.setText(message)
        self.toast.start()

    def render(self, *_):
        old = self.state.drafts.get(self.child_id)
        switched = self.child_id != self.family.child_id
        self.child_id = self.family.child_id
        self.quota_row = None
        if self.content:
            self.body.removeWidget(self.content)
            self.content.hide()
            self.content.deleteLater()
        self.content = QWidget()
        self.body.addWidget(self.content)
        layout = QVBoxLayout(self.content)
        layout.setContentsMargins(0, 0, 0, 0)
        if self.child_id is None:
            layout.addWidget(label("Thêm hồ sơ trẻ để quản lý chính sách."))
            return
        picker = Dropdown([p.name for p in self.family.profiles], text_width=220)
        picker.choose(next(i for i,p in enumerate(self.family.profiles) if p.child_id == self.child_id))
        picker.selected.connect(self.family.choose)
        layout.addWidget(picker)
        try:
            self.draft = self.state.get(self.child_id)
        except ApiError as error:
            self.fail(error)
            action(layout, "Thử lại", self.render)
            return
        if switched and old and old.values != old.saved.data:
            self.feedback("Đã giữ bản nháp chưa lưu của hồ sơ trước.")
        self.history = []
        if self.schedule:
            self.build_schedule(layout)
        else:
            self.build_limits(layout)
        self.status = label("")
        layout.addWidget(self.status)
        row = QHBoxLayout()
        layout.addLayout(row)
        action(row, "Hủy thay đổi", self.cancel)
        self.save_button = action(row, "Lưu thay đổi", self.confirm_save, "primary")
        self.retry = action(layout, "Tải phiên bản mới", self.reload)
        self.retry.hide()
        if not getattr(self.state.client, "is_live", False):
            mode = Dropdown(["Demo · Lưu bình thường", "Lỗi khi lưu", "Mất kết nối", "Từ chối quyền", "Hết phiên", "Cập nhật từ nơi khác"])
            errors = [None, "SAVE_FAILED", "NETWORK", "ACCESS_DENIED", "SESSION_EXPIRED"]
            mode.choose(errors.index(self.state.client.policy_error))
            mode.selected.connect(self.scenario)
            layout.addWidget(mode)
        layout.addStretch()
        self.changed()

    def build_limits(self, layout):
        self.inputs = {}
        self.quota_row = QBoxLayout(QBoxLayout.LeftToRight if self.width() >= 650 else QBoxLayout.TopToBottom)
        layout.addLayout(self.quota_row)
        quota = self.draft.values["daily_quota_min"]
        for key, title in (("weekday", "Ngày trong tuần · Thứ Hai – Thứ Sáu"), ("weekend", "Cuối tuần · Thứ Bảy – Chủ nhật")):
            body = panel(self.quota_row, title)
            row = QHBoxLayout()
            body.addLayout(row)
            hours, minutes = spin(quota[key]//60, 35791394), spin(quota[key]%60, 59)
            hours.setSuffix(" giờ")
            minutes.setSuffix(" phút")
            row.addWidget(hours)
            row.addWidget(minutes)
            self.inputs[key] = hours, minutes
            hours.valueChanged.connect(lambda _, k=key: self.edit_quota(k))
            minutes.valueChanged.connect(lambda _, k=key: self.edit_quota(k))
        body = panel(layout, "Ngân sách ứng dụng và danh mục")
        groups = self.draft.values["app_control"].get("group_budgets", [])
        if not groups:
            body.addWidget(label("Chính sách chưa có danh mục ứng dụng."))
        for group in groups:
            if "group_id" not in group or "daily_limit_min" not in group:
                continue
            body.addWidget(label({"study":"Học tập", "games":"Trò chơi"}.get(group["group_id"], group["group_id"]), "field"))
            row = QHBoxLayout()
            body.addLayout(row)
            key = self.child_id, group["group_id"]
            limit = group["daily_limit_min"]
            value = spin(self.last_limits.get(key, 0) if limit is None else limit)
            value.setSuffix(" phút")
            unlimited = QCheckBox("Không giới hạn")
            unlimited.setChecked(group["daily_limit_min"] is None)
            value.setVisible(not unlimited.isChecked())
            row.addWidget(value)
            row.addWidget(unlimited)
            def edit(_, g=group, v=value, u=unlimited, cache_key=key):
                self.last_limits[cache_key] = v.value()
                v.setVisible(not u.isChecked())
                g["daily_limit_min"] = None if u.isChecked() else v.value()
                self.changed()
            value.valueChanged.connect(edit)
            unlimited.toggled.connect(edit)

    def resizeEvent(self, event):
        if self.quota_row is not None and self.child_id is not None:
            self.quota_row.setDirection(QBoxLayout.LeftToRight if self.width() >= 650 else QBoxLayout.TopToBottom)
        super().resizeEvent(event)

    def edit_quota(self, key):
        hours, minutes = self.inputs[key]
        self.draft.values["daily_quota_min"][key] = 60*hours.value()+minutes.value()
        self.changed()

    def build_schedule(self, layout):
        body = panel(layout, "Lịch tuần · UTC+7")
        body.addWidget(label("Mỗi ô là 30 phút. Xanh: cho phép · Xám: hạn chế. Nhấn hoặc kéo để đổi lịch."))
        self.grid = ScheduleGrid(self.draft.values["weekly_schedule"])
        body.addWidget(self.grid)
        self.previous = deepcopy(self.grid.week)
        self.grid.edited.connect(self.schedule_changed)
        self.day, self.target = 0, 1
        source, target = Dropdown(list(DAYS)), Dropdown(list(DAYS))
        target.choose(1)
        source.selected.connect(lambda i: setattr(self, "day", i))
        target.selected.connect(lambda i: setattr(self, "target", i))
        self.grid.verticalHeader().sectionClicked.connect(source.choose)
        controls = QGridLayout()
        body.addLayout(controls)
        for col, (caption, item) in enumerate((("Ngày chỉnh sửa", source), ("Sao chép sang", target))):
            controls.addWidget(label(caption), 0, col)
            controls.addWidget(item, 1, col)
        for i, (title, cb) in enumerate((("Cho phép cả ngày", lambda: self.fill(1)), ("Chặn cả ngày", lambda: self.fill(0)),
                ("Sao chép ngày", self.copy_day), ("Hoàn tác", self.undo),
                ("Cho phép cả tuần", lambda: self.fill(1, True)), ("Chặn cả tuần", lambda: self.fill(0, True)))):
            item = button(title, "outline")
            item.clicked.connect(cb)
            controls.addWidget(item, 2+i//2, i%2)

    def schedule_changed(self):
        if self.previous != self.grid.week:
            self.history.append(self.previous)
            self.previous = deepcopy(self.grid.week)
        self.changed()

    def fill(self, value, whole=False):
        if whole and not self.ask("Thay đổi toàn bộ 336 ô trong bản nháp? Hãy lưu chính sách để gửi thay đổi. Máy trẻ chỉ áp dụng sau khi Agent nhận chính sách."):
            return
        for day in (range(7) if whole else (self.day,)):
            self.grid.week[day][:] = [value]*48
        self.grid.redraw()
        self.schedule_changed()

    def copy_day(self):
        self.grid.week[self.target][:] = self.grid.week[self.day]
        self.grid.redraw()
        self.schedule_changed()

    def undo(self):
        if self.history:
            self.grid.week[:] = self.history.pop()
            self.previous = deepcopy(self.grid.week)
            self.grid.redraw()
            self.changed()

    def changed(self):
        patch = self.draft.changes(self.keys)
        detail = self.diff()
        is_live = bool(getattr(self.state.client, "is_live", False))
        if patch:
            header = f"Phiên bản {self.draft.saved.version} · Có thay đổi chưa lưu"
        elif is_live:
            header = f"Đã lưu · Phiên bản {self.draft.saved.version}"
        else:
            header = f"Phiên bản {self.draft.saved.version} · Đã lưu trong Demo"
        self.status.setText(f"{header}\n{detail}")
        self.save_button.setEnabled(bool(patch) and not self.job.isActive())

    def diff(self):
        before, after = self.draft.saved.data, self.draft.values
        if self.schedule:
            week = after["weekly_schedule"]
            count = sum(x != y for a,b in zip(before["weekly_schedule"], week) for x,y in zip(a,b))
            return f"{count} ô thay đổi · Tổng thời gian cho phép {duration(sum(map(sum,week))*30)}"
        lines = []
        for k, name in (("weekday","Ngày thường"), ("weekend","Cuối tuần")):
            lines.append(f"{name}: {duration(before['daily_quota_min'][k])} → {duration(after['daily_quota_min'][k])}")
        lines.extend(category_diff(before["app_control"].get("group_budgets", []),
                                   after["app_control"].get("group_budgets", [])))
        return "\n".join(lines)

    def ask(self, message):
        dialog = ConfirmDialog(self, message)
        result = dialog.exec()
        dialog.deleteLater()
        return result == ConfirmDialog.Accepted

    def cancel(self):
        if self.draft.changes(self.keys) and not self.ask("Bỏ các thay đổi chưa lưu trên trang này?"):
            return
        for key in self.keys:
            self.draft.values[key] = deepcopy(self.draft.saved.data[key])
        self.render()

    def confirm_save(self):
        if self.job.isActive() or not self.ask(self.diff()):
            return
        self.pending = self.child_id
        self.setEnabled(False)
        self.notice.setText("Đang lưu chính sách…")
        self.job.start()

    def commit(self):
        self.setEnabled(True)
        try:
            self.state.save(self.pending, self.keys)
        except ApiError as error:
            self.fail(error)
            return
        self.on_saved()
        if getattr(self.state.client, "is_live", False):
            self.feedback(f"Đã lưu · Phiên bản {self.draft.saved.version} và đã đẩy lệnh đồng bộ xuống thiết bị.")
        else:
            self.feedback("Đã lưu chính sách trong Demo. Chưa có xác nhận từ Agent.")

    def reload(self):
        if not self.ask("Tải phiên bản mới và bỏ các thay đổi chưa lưu của hồ sơ này?"):
            return
        try:
            self.state.reload(self.child_id)
        except ApiError as error:
            self.fail(error)
            return
        self.on_saved()

    def fail(self, error):
        if error.code == "SESSION_EXPIRED":
            self.expired()
            return
        if error.code == "VERSION_CONFLICT":
            self.retry.show()
            self.feedback("Phiên bản đã thay đổi. Bản nháp vẫn được giữ. Hãy tải lại để đối chiếu.")
        else:
            self.feedback(ERRORS.get(error.code, "Lưu thất bại. Vui lòng thử lại."))

    def scenario(self, index):
        client = self.state.client
        client.policy_error = [None, "SAVE_FAILED", "NETWORK", "ACCESS_DENIED", "SESSION_EXPIRED", None][index]
        if index == 5:
            latest = client.get_policy(self.child_id)
            quota = deepcopy(latest.data["daily_quota_min"])
            quota["weekday"] += 1
            client.update_policy(self.child_id, {"daily_quota_min":quota}, latest.version)
            self.feedback("Demo đã cập nhật chính sách từ một phiên khác.")
