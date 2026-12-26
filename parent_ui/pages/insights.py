from datetime import timedelta
from hashlib import sha256
from html import escape
import json
from time import monotonic, time

from PySide6.QtCore import QTimer
from PySide6.QtGui import QTextDocument
from PySide6.QtPrintSupport import QPrinter
from PySide6.QtWidgets import QFileDialog, QHBoxLayout, QLineEdit, QMenu, QPlainTextEdit, QProgressBar, QPushButton, QVBoxLayout, QWidget

from parent_ui.components.dialog import ParentioDialog
from parent_ui.components.usage_chart import UsageChart
from parent_ui.components.widgets import Dropdown, Input, label
from parent_ui.dialogs.devices import ERRORS, friendly_error
from parent_ui.models import ApiError
from parent_ui.pages.policy import action, panel
from parent_ui.services.overview import duration
from parent_ui.services.reports import action_name, changes, filtered, sanitized, stamp

TITLES = {4: "Báo cáo", 6: "Báo cáo", 7: "Lịch sử thay đổi", 8: "Thông báo", 9: "Cài đặt tài khoản"}


class Insights(QWidget):
    def __init__(self, dashboard, index):
        super().__init__(objectName="page")
        self.dash, self.index = dashboard,index
        self.family = dashboard.family
        self.client = self.family.client
        self.previous = False
        self.device_filter = False
        self.account_scope = False
        self.query = ""
        self.period = 0
        self.action_filter = self.actor_filter = None
        self.page_num = 0
        self.dialog = None
        self.content = None
        self.error_mode = None
        self._refresh_cooldown_until = 0.0
        self._refresh_notice_timer = QTimer(self, singleShot=True, interval=2600)
        self._refresh_notice_timer.timeout.connect(self.render)
        self.body = QVBoxLayout(self)
        self.body.addWidget(label(TITLES[index],"title"))

    def hideEvent(self, event):
        self._refresh_notice_timer.stop()
        super().hideEvent(event)

    def shutdown(self):
        self._refresh_notice_timer.stop()
        if self.dialog:
            self.dialog.reject()

    def pick(self, layout, names, selected, change):
        picker = Dropdown(names,text_width=220)
        picker.choose(selected)
        picker.selected.connect(change)
        layout.addWidget(picker)
        return picker

    def set_filter(self, key, value):
        setattr(self,key,value)
        self.page_num = 0
        self.render()

    def render(self):
        if self.content:
            self.body.removeWidget(self.content)
            self.content.hide()
            self.content.deleteLater()
        self.content = QWidget()
        self.body.addWidget(self.content)
        layout = QVBoxLayout(self.content)
        layout.setContentsMargins(0,0,0,0)
        if self.index in (4, 6, 7):
            profiles = self.family.profiles
            names = [p.name for p in profiles]
            if self.index == 7:
                names.append("Tài khoản phụ huynh")
            if names:
                current = next((i for i, p in enumerate(profiles) if p.child_id == self.family.child_id), 0)
                def choose(i):
                    self.account_scope = i == len(profiles)
                    self.page_num = 0
                    if not self.account_scope:
                        self.family.choose(i)
                    self.render()
                self.pick(layout, names, len(profiles) if self.account_scope else current, choose)
        try:
            if self.error_mode:
                raise ApiError(self.error_mode)
            self.client.family()
            if self.index in (4, 6):
                self.statistics(layout)
            elif self.index == 7:
                self.audit(layout)
            elif self.index == 8:
                self.security(layout)
            else:
                self.account(layout)
        except ApiError as error:
            if error.code=="SESSION_EXPIRED":
                self.dash.devices.expired.emit()
                return
            layout.addWidget(label(friendly_error(error.code),"error"))
        action(layout,"Làm mới",self.render)
        if not getattr(self.client, "is_live", False):
            modes = [None,"NETWORK","ACCESS_DENIED","SESSION_EXPIRED"]
            self.pick(layout,["Demo · Bình thường","Demo · Lỗi mạng","Demo · Từ chối quyền","Demo · Hết phiên"],
                      modes.index(self.error_mode),lambda i:self.set_filter("error_mode",modes[i]))
        layout.addStretch()

    def statistics(self, layout):
        cid = self.family.child_id
        if cid is None:
            layout.addWidget(label("Chưa có hồ sơ trẻ."))
            return
        is_live = bool(getattr(self.client, "is_live", False))
        self.pick(
            layout,
            ["Tuần này", "Tuần trước" if is_live else "Tuần trước · Demo"],
            int(self.previous),
            lambda i: self.set_filter("previous", bool(i)),
        )
        devices = self.family.by_child[cid]
        ids = [None,*[d.device_id for d in devices]]
        selected = self.dash.remote.selected.get(cid) if self.device_filter else None
        if selected not in ids:
            selected = None
        def choose(i):
            if i:
                self.dash.remote.selected[cid] = ids[i]
            self.set_filter("device_filter",bool(i))
        self.pick(layout,["Tất cả thiết bị",*[d.device_name for d in devices]],ids.index(selected),choose)
        report = self.client.usage(cid, self.previous, selected)
        layout.addWidget(label(f"Kỳ báo cáo: {report.start:%d/%m/%Y} – {report.start + timedelta(days=6):%d/%m/%Y}", "note"))
        measured = report.measured
        cards = QHBoxLayout()
        layout.addLayout(cards)
        for title, text in (
            ("Tổng 7 ngày", duration(sum(measured)) if measured else "0 phút"),
            ("Trung bình mỗi ngày", duration(round(sum(measured) / len(measured))) if measured else "0 phút"),
        ):
            panel(cards, title).addWidget(label(text, "value"))
        body = panel(layout, "Thời gian dùng máy theo ngày")
        chart = UsageChart()
        chart.display(report)
        body.addWidget(chart)
        body.addWidget(label("Đơn vị: phút", "note"))
        body = panel(layout, "Ứng dụng dùng nhiều")
        names = {d.device_id: d.device_name for d in devices}
        for (app, _key, _group), minutes in sorted(report.apps.items(), key=lambda x: -x[1])[:10]:
            clean_app = str(app).removesuffix(".exe")
            body.addWidget(label(f"{clean_app} · {duration(minutes)}"))
        if not report.apps:
            body.addWidget(label("Chưa có dữ liệu ứng dụng.", "note"))

        body = panel(layout, "Trang web truy cập nhiều")
        for row in (getattr(report, "domains", None) or [])[:10]:
            subj = str(row.get("subject") or "")
            cnt = int(row.get("count") or 0)
            body.addWidget(label(f"{subj} · {cnt} lượt"))
        if not getattr(report, "domains", None):
            body.addWidget(label("Chưa có dữ liệu trang web.", "note"))

        blk = getattr(report, "blocked_summary", None) or {}
        blk_app = int(blk.get("blocked_app", 0))
        blk_dom = int(blk.get("blocked_domain", 0))
        blk_tot = int(blk.get("total_blocked", blk_app + blk_dom))
        body = panel(layout, "Lượt đã chặn")
        body.addWidget(label(f"Tổng: {blk_tot}   ·   Ứng dụng: {blk_app}   ·   Trang web: {blk_dom}", "field"))

        reqs = self.dash.remote.for_child(cid) if is_live else list(self.dash.remote.requests.values())

        # Friendly recent change history (ZERO IP addresses, ZERO raw JSON)
        try:
            recent_events = self.client.audit_events(cid)[:12]
        except ApiError:
            recent_events = ()
        hist_panel = panel(layout, "Lịch sử thay đổi gần đây")
        if not recent_events:
            hist_panel.addWidget(label("Chưa có thay đổi nào được ghi nhận.", "note"))
        for ev in recent_events:
            who = "Máy bé" if getattr(ev, "role", "") in ("child", "device") else "Phụ huynh"
            hist_panel.addWidget(label(f"{action_name(ev)}   ·   {who}   ·   {stamp(ev.timestamp)}"))

        # "Cập nhật" + "Xuất ▾" buttons
        tools = QHBoxLayout()
        layout.addLayout(tools)
        if is_live and hasattr(self.client, "refresh_child_data"):
            refresh_btn = QPushButton("Cập nhật")
            refresh_btn.setProperty("variant", "outline")
            refresh_btn.setEnabled(monotonic() >= self._refresh_cooldown_until)
            refresh_btn.clicked.connect(lambda: self.manual_refresh(cid, refresh_btn))
            tools.addWidget(refresh_btn)
        export_btn = QPushButton("Xuất ▾")
        export_btn.setProperty("variant", "primary")
        export_menu = QMenu(export_btn)
        export_menu.addAction("Xuất bảng tính (CSV)", lambda: self.export_csv(cid))
        export_menu.addAction("Lưu / In PDF", lambda: self.export_pdf(cid, report, reqs))
        export_btn.setMenu(export_menu)
        tools.addWidget(export_btn)
        tools.addStretch()

    def manual_refresh(self, cid, btn):
        if monotonic() < self._refresh_cooldown_until:
            return
        self._refresh_notice_timer.stop()
        btn.setEnabled(False)
        btn.setText("Đang cập nhật...")
        try:
            self.client.refresh_child_data(cid)
            self.dash.family.refresh(cid)
        except ApiError as error:
            if error.code == "SESSION_EXPIRED":
                self.dash.devices.expired.emit()
                return
            btn.setText("Cập nhật")
            btn.setEnabled(True)
            if self.dash.toast is not None:
                self.dash.toast.show_notification(
                    "Chưa thể cập nhật",
                    friendly_error(error.code, "Không thể làm mới số liệu lúc này. Vui lòng thử lại."),
                    category="security",
                    target_index=4,
                )
            return
        except OSError:
            btn.setText("Cập nhật")
            btn.setEnabled(True)
            if self.dash.toast is not None:
                self.dash.toast.show_notification(
                    "Chưa thể cập nhật",
                    "Không thể làm mới số liệu lúc này. Vui lòng thử lại.",
                    category="security",
                    target_index=4,
                )
            return
        except Exception:
            btn.setText("Cập nhật")
            btn.setEnabled(True)
            if self.dash.toast is not None:
                self.dash.toast.show_notification(
                    "Chưa thể cập nhật",
                    "Không thể làm mới số liệu lúc này. Vui lòng thử lại.",
                    category="security",
                    target_index=4,
                )
            return
        self._refresh_cooldown_until = monotonic() + 2.5
        self.dash.refresh_insights()
        if self.dash.toast is not None:
            self.dash.toast.show_notification("Đã cập nhật", "Đã cập nhật số liệu mới nhất.", category="activity", target_index=4)
        self._refresh_notice_timer.start(2600)

    def export_csv(self, cid):
        try:
            csv_text = self.client.export_report_csv(cid, days=14 if self.previous else 7)
        except ApiError as error:
            if error.code == "SESSION_EXPIRED":
                self.dash.devices.expired.emit()
            elif self.dash.toast is not None:
                self.dash.toast.show_notification(
                    "Không thể xuất báo cáo",
                    friendly_error(error.code, "Không thể tải báo cáo bảng tính lúc này. Vui lòng thử lại."),
                    category="security",
                    target_index=4,
                )
            return
        form = self.form("Báo cáo bảng tính")
        view = QPlainTextEdit(readOnly=True)
        view.setPlainText(csv_text)
        form.body.addWidget(view)
        def save_csv():
            path, _ = QFileDialog.getSaveFileName(
                form,
                "Lưu báo cáo bảng tính",
                f"familio_report_child_{cid}.csv",
                "CSV Files (*.csv)",
            )
            if path:
                try:
                    with open(path, "w", encoding="utf-8-sig", newline="") as fh:
                        fh.write(csv_text.lstrip("\ufeff"))
                except OSError:
                    if self.dash.toast is not None:
                        self.dash.toast.show_notification(
                            "Không thể lưu tệp",
                            "Không thể lưu tệp báo cáo vào vị trí đã chọn. Vui lòng kiểm tra quyền ghi hoặc chọn thư mục khác.",
                            category="security",
                            target_index=4,
                        )
                    return
                if self.dash.toast is not None:
                    self.dash.toast.show_notification(
                        "Đã lưu báo cáo",
                        "Tệp báo cáo bảng tính đã được lưu thành công.",
                        category="activity",
                        target_index=4,
                    )
        action(form.body, "Lưu bảng tính…", save_csv, "primary")
        action(form.body, "Đóng", form.accept)
        form.open()

    def export_pdf(self, cid, report, reqs):
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Lưu báo cáo PDF",
            f"familio_report_child_{cid}.pdf",
            "PDF Files (*.pdf)",
        )
        if not path:
            return
        child_name = next((p.name for p in self.family.profiles if p.child_id == cid), f"Trẻ #{cid}")
        measured = report.measured
        blk = getattr(report, "blocked_summary", None) or {}
        apps_rows = "".join(
            f"<tr><td>{escape(str(app))}</td><td>{duration(mins)}</td></tr>"
            for (app, _, _), mins in sorted(report.apps.items(), key=lambda x: -x[1])[:10]
        ) or "<tr><td colspan='2'>Chưa có dữ liệu</td></tr>"
        dom_rows = "".join(
            f"<tr><td>{escape(str(r.get('subject', '')))}</td><td>{int(r.get('count', 0))}</td></tr>"
            for r in (getattr(report, "domains", None) or [])[:10]
        ) or "<tr><td colspan='2'>Chưa có dữ liệu</td></tr>"
        req_rows = "".join(
            f"<tr><td>{stamp(r.created_at)}</td><td>+{r.minutes} phút</td><td>{escape(r.status.value)}</td><td>{escape(r.reason or '')}</td></tr>"
            for r in reqs[:15]
        ) or "<tr><td colspan='4'>Chưa có yêu cầu</td></tr>"
        html = f"""
        <html><body style="font-family: 'Be Vietnam Pro', Arial, sans-serif; color: #1E293B;">
        <h2>Báo cáo hoạt động Familio — {escape(child_name)}</h2>
        <p>Kỳ báo cáo: {report.start:%d/%m/%Y} – {report.start + timedelta(days=6):%d/%m/%Y}</p>
        <p><b>Tổng thời gian:</b> {duration(sum(measured)) if measured else 'Chưa có dữ liệu'} |
           <b>Số lần bị chặn:</b> {int(blk.get('total_blocked', 0))} (Ứng dụng: {int(blk.get('blocked_app', 0))}, Trang web: {int(blk.get('blocked_domain', 0))})</p>
        <h3>Top 10 ứng dụng</h3>
        <table border="1" cellspacing="0" cellpadding="6" width="100%"><tr><th>Ứng dụng</th><th>Thời lượng</th></tr>{apps_rows}</table>
        <h3>Top 10 tên miền</h3>
        <table border="1" cellspacing="0" cellpadding="6" width="100%"><tr><th>Tên miền</th><th>Số lượt</th></tr>{dom_rows}</table>
        <h3>Yêu cầu của trẻ</h3>
        <table border="1" cellspacing="0" cellpadding="6" width="100%"><tr><th>Thời điểm</th><th>Xin thêm</th><th>Trạng thái</th><th>Lý do</th></tr>{req_rows}</table>
        </body></html>
        """
        try:
            printer = QPrinter(QPrinter.HighResolution)
            printer.setOutputFormat(QPrinter.PdfFormat)
            printer.setOutputFileName(path)
            doc = QTextDocument()
            doc.setHtml(html)
            doc.print_(printer)
        except OSError:
            if self.dash.toast is not None:
                self.dash.toast.show_notification(
                    "Không thể lưu PDF",
                    "Không thể lưu tệp PDF vào vị trí đã chọn. Vui lòng thử lại.",
                    category="security",
                    target_index=4,
                )

    def wipe_data(self, cid):
        from parent_ui.components.dialog import ConfirmDialog
        if not ConfirmDialog.ask(
            self,
            "Xóa lịch sử hoạt động của bé",
            "Xóa toàn bộ lịch sử hoạt động của bé trên hệ thống và máy trẻ (không làm mất kết nối ghép đôi)?",
            "Xóa lịch sử",
        ):
            return
        try:
            self.client.wipe_child_data(cid)
        except ApiError as error:
            if error.code == "SESSION_EXPIRED":
                self.dash.devices.expired.emit()
            elif self.dash.toast is not None:
                self.dash.toast.show_notification(
                    "Không thể xóa lịch sử",
                    friendly_error(error.code, "Không thể xóa lịch sử hoạt động lúc này. Vui lòng thử lại."),
                    category="security",
                    target_index=6,
                )
            return
        if self.dash.toast is not None:
            self.dash.toast.show_notification(
                "Đã xóa lịch sử",
                "Toàn bộ lịch sử hoạt động của bé đã được xóa sạch.",
                category="activity",
                target_index=6,
            )
        self.render()

    def audit(self, layout):
        cid = None if self.account_scope or not self.family.profiles else self.family.child_id
        events = self.client.audit_events(cid)
        audit_hint = (
            "Lọc trong lịch sử thay đổi gần đây."
            if getattr(self.client, "is_live", False)
            else "Lọc trong lịch sử mẫu gần đây."
        )
        layout.addWidget(label(audit_hint))
        search = QLineEdit(placeholderText="Tìm người thực hiện, hành động, đối tượng · nhấn Enter")
        search.setText(self.query)
        search.returnPressed.connect(lambda:self.set_filter("query",search.text().strip()))
        layout.addWidget(search)
        self.pick(layout,["Mọi thời điểm","24 giờ gần nhất","7 ngày gần nhất"],self.period,lambda i:self.set_filter("period",i))
        for key,caption,values in (("action_filter","Mọi hành động",sorted({e.action for e in events})),
                                   ("actor_filter","Mọi người thực hiện",sorted({e.actor for e in events}))):
            choices = [None,*values]
            current = getattr(self,key)
            if current not in choices:
                current = None
                setattr(self,key,None)
            self.pick(layout,[caption,*values],choices.index(current),
                      lambda i,k=key,opts=choices:self.set_filter(k,opts[i]))
        cutoff = 0 if not self.period else time()-(1 if self.period==1 else 7)*86400
        matches = filtered(events,self.query,self.action_filter,self.actor_filter,cutoff)
        pages = max(1,(len(matches)+9)//10)
        self.page_num = min(self.page_num,pages-1)
        for event in matches[self.page_num*10:self.page_num*10+10]:
            body = panel(layout,action_name(event))
            body.addWidget(label(f"{stamp(event.timestamp)} · {event.actor} · {event.target}"))
            action(body,"Chi tiết",lambda _,e=event:self.detail(e))
        if not matches:
            layout.addWidget(label("Không có bản ghi phù hợp."))
        row = QHBoxLayout()
        layout.addLayout(row)
        action(row,"Trước",lambda:self.turn(-1)).setEnabled(self.page_num>0)
        row.addWidget(label(f"Trang {self.page_num+1}/{pages}"))
        action(row,"Sau",lambda:self.turn(1)).setEnabled(self.page_num+1<pages)

    def turn(self, delta):
        self.page_num += delta
        self.render()

    def form(self,title):
        form = ParentioDialog(self,title)
        self.dialog = form
        form.finished.connect(lambda:setattr(self,"dialog",None))
        form.finished.connect(form.deleteLater)
        return form

    def detail(self, event):
        form = self.form("Chi tiết thay đổi")
        who = "Máy bé" if getattr(event, "role", "") in ("child", "device") else "Phụ huynh"
        form.body.addWidget(label(f"{action_name(event)} · {stamp(event.timestamp)}\nNgười thực hiện: {who}"))
        old, new = sanitized(event.old_value), sanitized(event.new_value)
        summary_lines = "\n".join(changes(old, new)) or "Không có thay đổi chi tiết."
        view = QPlainTextEdit(readOnly=True)
        view.setPlainText(summary_lines)
        form.body.addWidget(view)
        action(form.body, "Đóng", form.accept)
        form.open()

    def security(self,layout):
        notes = [n for n in self.dash.remote.notifications if n.category=="security"]
        if not notes:
            layout.addWidget(label("Chưa có sự kiện bảo mật nào."))
        for note in notes:
            body = panel(layout,note.text)
            body.addWidget(label(stamp(note.timestamp)+" · "+("Đã đọc" if note.read else "Chưa đọc")))
            if not note.read:
                def _mark_read(_, n=note):
                    n.read = True
                    self.dash.refresh_badges()
                    self.render()
                action(body, "Đánh dấu đã đọc", _mark_read)
        action(layout,"Mở trung tâm thông báo",lambda:self.dash.menu.choose(5))
        if not getattr(self.client, "is_live", False):
            options = ["Đăng nhập từ thiết bị mới","Đăng nhập bất thường","Vượt giới hạn thiết bị phụ huynh","Familio bị gỡ cài đặt"]
            picker = Dropdown(options,text_width=240)
            layout.addWidget(picker)
            def simulate():
                self.client.security_event(self.client.active_email,options[picker.current_index]+" · Demo")
                self.dash.update_remote()
                self.render()
            action(layout,"Demo · Tạo cảnh báo",simulate)

    def account(self, layout):
        from parent_ui.resources import apply_theme, current_theme

        session = self.dash.session
        cid = self.family.child_id

        # Giao diện Sáng / Tối
        theme_panel = panel(layout, "Giao diện")
        active_mode = current_theme()
        theme_panel.addWidget(label("Chọn chế độ Sáng hoặc Tối dễ nhìn cho mắt.", "note"))
        t_row = QHBoxLayout()
        theme_panel.addLayout(t_row)
        def _switch_theme(mode: str):
            apply_theme(mode, persist=True)
            self.render()
        action(t_row, "☀ Sáng", lambda: _switch_theme("light"), "primary" if active_mode == "light" else "outline")
        action(t_row, "🌙 Tối", lambda: _switch_theme("dark"), "primary" if active_mode == "dark" else "outline")

        if cid is not None:
            priv = panel(layout, "Quyền riêng tư dữ liệu")
            priv.addWidget(label("Lịch sử hoạt động tự động xóa sau 90 ngày. Bạn có thể xóa ngay lịch sử hoạt động của bé đang chọn.", "note"))
            action(priv, "Xóa toàn bộ lịch sử của bé", lambda: self.wipe_data(cid), "danger")
        body = panel(layout, "Tài khoản phụ huynh")
        body.addWidget(label(f"{session.full_name} · {session.email}"))
        btn_row = QHBoxLayout()
        body.addLayout(btn_row)
        if getattr(self.client, "is_live", False) or session.email in self.client.accounts:
            action(btn_row, "Đổi mật khẩu", self.password, "primary")
        action(btn_row, "Đăng xuất", self.dash.logout.emit, "danger")

    def password(self):
        form = self.form("Đổi mật khẩu" if getattr(self.client, "is_live", False) else "Đổi mật khẩu Demo")
        fields = []
        for caption in ("Mật khẩu hiện tại","Mật khẩu mới · ít nhất 10 ký tự","Xác nhận mật khẩu mới"):
            form.body.addWidget(label(caption))
            field = Input(caption,True)
            fields.append(field.edit)
            form.body.addWidget(field)
            form.finished.connect(field.edit.clear)
        notice = label("")
        form.body.addWidget(notice)
        from PySide6.QtCore import QTimer
        job = QTimer(form, singleShot=True,interval=100)
        form.finished.connect(job.stop)
        def save():
            form.setEnabled(True)
            try:
                self.client.change_demo_password(*(f.text() for f in fields))
            except ApiError as exc:
                if exc.code=="SESSION_EXPIRED":
                    self.dash.devices.expired.emit()
                else:
                    notice.setText(ERRORS.get(exc.code,"Kiểm tra mật khẩu hiện tại, độ dài và xác nhận mật khẩu mới."))
                return
            form.accept()
            self.dash.update_remote()
        def begin():
            notice.setText("Đang cập nhật…")
            form.setEnabled(False)
            job.start()
        job.timeout.connect(save)
        action(form.body,"Lưu mật khẩu",begin,"primary")
        form.open()
