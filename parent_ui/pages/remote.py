from datetime import datetime
from math import ceil
from time import time

from PySide6.QtCore import QTimer, Signal
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLineEdit, QSpinBox, QVBoxLayout, QWidget

from parent_ui.api.remote_demo import CommandStatus, RequestStatus
from parent_ui.components.widgets import Dropdown, button, label
from parent_ui.dialogs.devices import ERRORS, Form
from parent_ui.models import ApiError, DeviceStatus


def stamp(value):
    return datetime.fromtimestamp(value).strftime("%d/%m · %H:%M")


def action(layout, title, callback, style="outline"):
    item = button(title, style)
    item.clicked.connect(callback)
    layout.addWidget(item)
    return item


class RemotePage(QWidget):
    changed = Signal()
    expired = Signal()

    def __init__(self, family, demo, section):
        super().__init__(objectName="page")
        self.family, self.demo, self.section = family, demo, section
        self.dialog = None
        self.status = None
        self.minutes = 120
        self.clock_label = None
        self.order_newest = True
        self.body = QVBoxLayout(self)
        self.body.addWidget(label(section, "title"))
        self.notice = label("")
        self.body.addWidget(self.notice)
        self.quick_buttons = {}
        self.content = None
        self.refresh_job = QTimer(self, singleShot=True, interval=120)
        self.refresh_job.timeout.connect(self.load)
        self.render()

    def error(self, code):
        return ERRORS.get(code, {"OFFLINE":"Thiết bị đang ngoại tuyến.", "IN_PROGRESS":"Đang có thao tác chờ xử lý.",
                                "ALREADY_DONE":"Yêu cầu đã được xử lý.", "NO_COMMAND":"Chưa có lệnh chờ xác nhận."}.get(code, code))

    def handle_error(self, error):
        self.notice.setText(self.error(error.code))
        if self.dialog:
            self.dialog.notice.setText(self.error(error.code))
        if error.code == "SESSION_EXPIRED":
            self.expired.emit()

    def run(self, callback):
        try:
            callback()
        except ApiError as error:
            self.handle_error(error)
            return
        self.notice.clear()
        self.changed.emit()

    def confirm(self, title, message, operation, danger=False):
        if self.dialog:
            return
        dialog = Form(self, title, "warning")
        self.dialog = dialog
        dialog.notice.setText(message)
        dialog.control("Quay lại", dialog.reject)
        is_live = bool(getattr(self.family.client, "is_live", False))
        def perform():
            operation()
            dialog.accept()
            self.notice.setText("Đã gửi yêu cầu thành công." if is_live else "Đã ghi nhận trong Demo.")
            self.changed.emit()
        def submit():
            dialog.run(perform)
            if title in ("Khóa ngay", "Mở khóa"):
                dialog.notice.setText("Đang gửi lệnh tới máy chủ…" if is_live else "Đang gửi lệnh tới Server Demo…")
        dialog.control(title, submit, "danger" if danger else "primary")
        dialog.finished.connect(lambda: setattr(self, "dialog", None))
        dialog.finished.connect(dialog.deleteLater)
        dialog.open()

    def decide(self, req, approve):
        title = f"Đồng ý thêm {req.minutes} phút" if approve else "Từ chối yêu cầu"
        reason_line = f"\nLý do: {req.reason}" if (req.reason or "").strip() else ""
        self.confirm(title, f"{self.identity(req.child_id, req.device_id)} · Yêu cầu #{req.id}{reason_line}", lambda: self.demo.decide(req.id, approve))

    def identity(self, child_id, device_id):
        name = next((p.name for p in self.family.profiles if p.child_id == child_id), "")
        device = next((d.device_name for d in self.family.by_child.get(child_id, []) if d.device_id == device_id), device_id)
        return f"{name} · {device}"

    def render(self, *_):
        if self.content:
            self.body.removeWidget(self.content)
            self.content.hide()
            self.content.deleteLater()
        self.content = QWidget()
        self.body.addWidget(self.content)
        layout = QVBoxLayout(self.content)
        layout.setContentsMargins(0, 0, 0, 0)
        self.clock_label = None
        self.quick_buttons = {}
        if self.section == "Thông báo":
            self.notifications(layout)
        elif self.family.child_id is None:
            layout.addWidget(label("Chưa có hồ sơ trẻ."))
        else:
            picker = Dropdown([p.name for p in self.family.profiles], text_width=230)
            picker.choose(next(i for i,p in enumerate(self.family.profiles) if p.child_id == self.family.child_id))
            picker.selected.connect(self.family.choose)
            layout.addWidget(picker)
            if self.section == "Yêu cầu thêm giờ":
                self.requests(layout)
            else:
                self.controls(layout)
        layout.addStretch()

    def refresh(self):
        self.notice.setText("Đang tải danh sách…")
        self.refresh_job.start()

    def load(self):
        self.run(self.demo.check)

    def requests(self, layout):
        statuses = [None, *RequestStatus]
        filters = Dropdown(["Tất cả trạng thái", *(s.value for s in RequestStatus)])
        filters.choose(statuses.index(self.status))
        def filter_changed(i):
            self.status = statuses[i]
            self.render()
        filters.selected.connect(filter_changed)
        layout.addWidget(filters)
        row = QHBoxLayout()
        layout.addLayout(row)
        def reorder():
            self.order_newest = not self.order_newest
            self.render()
        action(row, "Mới nhất trước" if self.order_newest else "Cũ nhất trước", reorder)
        action(row, "Làm mới", self.refresh)
        entries = self.demo.for_child(self.family.child_id)
        matches = [r for r in entries if self.status in (None, r.status)]
        if not matches:
            layout.addWidget(label("Chưa có yêu cầu phù hợp."))
        for req in matches if self.order_newest else reversed(matches):
            card = QFrame(objectName="card")
            body = QVBoxLayout(card)
            body.setContentsMargins(16, 14, 16, 14)
            body.addWidget(label(self.identity(req.child_id,req.device_id), "section"))
            body.addWidget(label(f"{stamp(req.created_at)}   ·   +{req.minutes} phút   ·   {req.status.value}"))
            reason_text = (req.reason or "").strip()
            body.addWidget(label(f"Lý do: {reason_text}" if reason_text else "Không kèm lý do", "field" if reason_text else "note"))
            if req.status == RequestStatus.PENDING:
                buttons = QHBoxLayout()
                body.addLayout(buttons)
                action(buttons, "Từ chối", lambda _,r=req:self.decide(r,False))
                action(buttons, "Đồng ý", lambda _,r=req:self.decide(r,True), "primary")
            layout.addWidget(card)
        self._render_reward_tasks(layout)
        if not getattr(self.family.client, "is_live", False):
            devices = self.family.by_child[self.family.child_id]
            if devices:
                self.device_picker(layout, devices)
                target = self.demo.selected[self.family.child_id]
                action(layout,"Demo · Trẻ gửi yêu cầu",lambda:self.run(lambda:self.demo.new_request(target)))
            pending = next((r for r in entries if r.status == RequestStatus.PENDING), None)
            if pending:
                action(layout,"Demo · Đã xử lý từ phiên khác",lambda:self.run(lambda:self.demo.decide(pending.id,False,True)))
            self.errors(layout)

    def _render_reward_tasks(self, layout):
        client = self.family.client
        cid = self.family.child_id
        if cid is None or not hasattr(client, "list_tasks"):
            return
        card = QFrame(objectName="card")
        body = QVBoxLayout(card)
        body.setContentsMargins(16, 14, 16, 14)
        body.addWidget(label("Nhiệm vụ thưởng giờ (F1)", "section"))
        body.addWidget(label("Tạo việc cho bé; khi bấm Hoàn thành & Thưởng, hệ thống tự cộng phút xuống máy trẻ.", "note"))

        form_row = QHBoxLayout()
        title_inp = QLineEdit()
        title_inp.setPlaceholderText("Ví dụ: Làm xong bài tập Toán, Dọn góc học tập…")
        title_inp.setMaxLength(120)
        min_spin = QSpinBox()
        min_spin.setRange(1, 180)
        min_spin.setValue(15)
        min_spin.setSuffix(" phút")
        form_row.addWidget(title_inp, 1)
        form_row.addWidget(min_spin)
        def _add_task():
            t_txt = title_inp.text().strip()
            if not t_txt:
                self.notice.setText("Vui lòng nhập tên nhiệm vụ thưởng giờ.")
                return
            self.run(lambda: client.create_task(cid, t_txt, int(min_spin.value())))
        action(form_row, "+ Thêm", _add_task, "primary")
        body.addLayout(form_row)

        try:
            tasks = client.list_tasks(cid)
        except ApiError:
            tasks = []

        if not tasks:
            body.addWidget(label("Chưa có nhiệm vụ thưởng giờ nào cho bé.", "note"))
        for task in tasks:
            row = QHBoxLayout()
            done = task.status == "COMPLETED"
            badge = f"Đã thưởng +{task.reward_min} phút" if done else f"+{task.reward_min} phút · Chờ hoàn thành"
            row.addWidget(label(f"{task.title}   ·   {badge}"), 1)
            if not done:
                action(
                    row,
                    f"Hoàn thành & Thưởng (+{task.reward_min}p)",
                    lambda _, tid=task.task_id: self.run(lambda: client.complete_task(tid)),
                    "primary",
                )
            action(
                row,
                "Xóa",
                lambda _, tid=task.task_id, ttl=task.title: self.confirm(
                    "Xóa nhiệm vụ",
                    f"Xóa nhiệm vụ \"{ttl}\"?",
                    lambda: client.delete_task(tid),
                    True,
                ),
                "danger",
            )
            body.addLayout(row)
        layout.addWidget(card)

    def errors(self, layout):
        modes = [None,"NETWORK","ACCESS_DENIED","SESSION_EXPIRED"]
        picker = Dropdown(["Demo · Bình thường","Demo · Lỗi mạng","Demo · Từ chối quyền","Demo · Hết phiên"])
        picker.choose(modes.index(self.demo.failure))
        picker.selected.connect(lambda i:setattr(self.demo,"failure",modes[i]))
        layout.addWidget(picker)

    def device_picker(self, layout, devices):
        cid = self.family.child_id
        ids = [d.device_id for d in devices]
        selected = self.demo.selected.get(cid)
        if selected not in ids:
            selected = self.demo.selected[cid] = ids[0]
        picker = Dropdown([d.device_name for d in devices],text_width=230)
        picker.choose(ids.index(selected))
        def choose(i):
            self.demo.selected[cid] = ids[i]
            self.render()
        picker.selected.connect(choose)
        layout.addWidget(picker)
        return devices[ids.index(selected)]

    def controls(self, layout):
        devices = self.family.by_child[self.family.child_id]
        if not devices:
            layout.addWidget(label("Hồ sơ này chưa có thiết bị."))
            return
        device = self.device_picker(layout, devices)
        key = device.device_id
        outer = layout
        lock_card = QFrame(objectName="card")
        outer.addWidget(lock_card)
        layout = QVBoxLayout(lock_card)
        layout.setContentsMargins(18,16,18,16)
        layout.addWidget(label("Khóa khẩn cấp", "section"))
        layout.addWidget(label(f"{device.connection.value} · {self.demo.description(key)}", "section"))
        cmd = self.demo.commands.get(key)
        waiting = cmd and cmd.status in (CommandStatus.ACCEPTED, CommandStatus.WAITING)
        if cmd:
            layout.addWidget(label(f"{cmd.kind} · {cmd.status.value}", "caption"))
        lock = not self.demo.locked.get(key,False)
        title = "Khóa ngay" if lock else "Mở khóa"
        identity = self.identity(device.child_id,key)
        send = action(layout,title,lambda:self.confirm(title,identity+" · Gửi lệnh điều khiển thiết bị?",
                                                       lambda:self.demo.command(key,lock),lock),"danger" if lock else "primary")
        send.setEnabled(not waiting and device.connection != DeviceStatus.REVOKED)
        if lock:
            self.quick_buttons["Khóa ngay"] = send
        if device.connection == DeviceStatus.OFFLINE:
            offline_msg = (
                "Thiết bị ngoại tuyến. Lệnh sẽ tự động thực thi khi thiết bị kết nối lại."
                if getattr(self.family.client, "is_live", False)
                else "Thiết bị ngoại tuyến. Lệnh Demo sẽ chờ thiết bị kết nối lại."
            )
            layout.addWidget(label(offline_msg))
        if waiting and not getattr(self.family.client, "is_live", False):
            for ok,text in ((True,"Demo · Agent xác nhận"),(False,"Demo · Agent báo lỗi")):
                action(layout,text,lambda _,success=ok:self.run(lambda:self.demo.ack(key,success)))
        if hasattr(self.demo, "send_extra_command") and device.connection != DeviceStatus.REVOKED:
            extra_row = QHBoxLayout()
            layout.addLayout(extra_row)
            action(
                extra_row,
                "Đồng bộ chính sách ngay",
                lambda: self.run(lambda: self.demo.send_extra_command(key, "SYNC_POLICY", {})),
            )
            action(
                extra_row,
                "Xóa dữ liệu cục bộ",
                lambda: self.confirm(
                    "Xóa dữ liệu cục bộ",
                    identity + " · Gửi lệnh WIPE_LOCAL_DATA xóa sự kiện & cache cục bộ?",
                    lambda: self.demo.send_extra_command(key, "WIPE_LOCAL_DATA", {"wipe_before_ts": int(time())}),
                    True,
                ),
                "danger",
            )
            action(
                extra_row,
                "Cập nhật trạng thái lệnh",
                lambda: self.run(lambda: self.demo.refresh_device_commands(key)),
            )
        pause_card = QFrame(objectName="card")
        outer.addWidget(pause_card)
        layout = QVBoxLayout(pause_card)
        layout.setContentsMargins(18,16,18,16)
        layout.addWidget(label("Chế độ tạm nghỉ (2 giờ)", "section"))
        pause = self.demo.pauses.get(key)
        if pause and pause.expires_at > time():
            layout.addWidget(label(f"Bắt đầu {stamp(pause.started_at)}   ·   Kết thúc {stamp(pause.expires_at)}"))
            self.clock_label = label("", "caption")
            layout.addWidget(self.clock_label)
            self.countdown()
            action(layout,"Kết thúc tạm nghỉ",lambda:self.confirm("Kết thúc tạm nghỉ",identity + " · Bật lại toàn bộ kiểm soát ngay?",lambda:self.demo.end_pause(key)))
        else:
            durations = [15,30,60,120]
            labels_dur = ["15 phút", "30 phút", "60 phút", "2 giờ (120 phút)"]
            picker = Dropdown(labels_dur)
            picker.choose(durations.index(self.minutes) if self.minutes in durations else 3)
            picker.selected.connect(lambda i:setattr(self,"minutes",durations[i]))
            layout.addWidget(picker)
            def start():
                minutes = self.minutes
                msg = (
                    f"{identity} · Tạm dừng toàn bộ khóa máy, đếm giờ, chặn ứng dụng và chặn web trong {minutes} phút (tự bật lại khi hết giờ)."
                    if getattr(self.family.client, "is_live", False)
                    else f"{identity} · {minutes} phút trong Demo. Khóa khẩn cấp vẫn có hiệu lực."
                )
                self.confirm("Bắt đầu tạm nghỉ", msg, lambda:self.demo.pause(key,minutes))
            start_button = action(layout,"Bắt đầu tạm nghỉ",start,"primary")
            self.quick_buttons["Chế độ tạm nghỉ"] = picker
            if getattr(self.family.client, "is_live", False):
                start_button.setEnabled(device.connection != DeviceStatus.REVOKED)
            else:
                start_button.setEnabled(device.connection == DeviceStatus.ONLINE)
        if not getattr(self.family.client, "is_live", False):
            if device.connection != DeviceStatus.REVOKED:
                def toggle_online():
                    self.family.client.simulate_connection(device.child_id,key,device.connection == DeviceStatus.OFFLINE)
                    self.family.refresh()
                action(outer,"Demo · Kết nối lại" if device.connection == DeviceStatus.OFFLINE else "Demo · Ngắt kết nối",
                       lambda:self.run(toggle_online))
            self.errors(outer)

    def countdown(self):
        if self.clock_label:
            pause = self.demo.pauses.get(self.demo.selected.get(self.family.child_id))
            if pause:
                seconds = max(0, ceil(pause.expires_at - time()))
                h, rem = divmod(seconds, 3600)
                m, s = divmod(rem, 60)
                text = f"Còn {h}g {m:02}p {s:02}s" if h else f"Còn {m:02}:{s:02}"
                self.clock_label.setText(text)

    def notifications(self, layout):
        if not self.demo.notifications:
            layout.addWidget(label("Chưa có thông báo."))
        for note in self.demo.notifications:
            card = QFrame(objectName="card")
            body = QVBoxLayout(card)
            body.addWidget(label(note.text,"section"))
            body.addWidget(label(stamp(note.timestamp)+" · "+("Đã đọc" if note.read else "Chưa đọc")))
            if not note.read:
                action(body,"Đánh dấu đã đọc",lambda _,n=note:self.run(lambda:setattr(n,"read",True)))
            layout.addWidget(card)

    def shutdown(self):
        self.refresh_job.stop()
        if self.dialog:
            self.dialog.reject()
