from datetime import timedelta
from hashlib import sha256
from html import escape
import json
from time import time

from PySide6.QtGui import QTextDocument
from PySide6.QtPrintSupport import QPrinter
from PySide6.QtWidgets import QFileDialog, QHBoxLayout, QLineEdit, QPlainTextEdit, QProgressBar, QVBoxLayout, QWidget

from parent_ui.components.dialog import ParentioDialog
from parent_ui.components.usage_chart import UsageChart
from parent_ui.components.widgets import Dropdown, Input, label
from parent_ui.dialogs.devices import ERRORS
from parent_ui.models import ApiError
from parent_ui.pages.policy import action, panel
from parent_ui.services.overview import duration
from parent_ui.services.reports import action_name, changes, filtered, sanitized, stamp

TITLES = {6:"Báo cáo tuần",7:"Nhật ký kiểm toán",8:"Sự kiện bảo mật",9:"Bảo mật tài khoản"}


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
        self.body = QVBoxLayout(self)
        self.body.addWidget(label(TITLES[index],"title"))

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
        if self.index in (6,7):
            profiles = self.family.profiles
            names = [p.name for p in profiles]
            if self.index == 7:
                names.append("Tài khoản phụ huynh")
            if names:
                current = next((i for i,p in enumerate(profiles) if p.child_id == self.family.child_id),0)
                def choose(i):
                    self.account_scope = i == len(profiles)
                    self.page_num = 0
                    if not self.account_scope:
                        self.family.choose(i)
                    self.render()
                self.pick(layout,names,len(profiles) if self.account_scope else current,choose)
        try:
            if self.error_mode:
                raise ApiError(self.error_mode)
            self.client.family()
            if self.index == 6:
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
            layout.addWidget(label(ERRORS.get(error.code,error.code),"error"))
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
        report = self.client.usage(cid,self.previous,selected)
        period_suffix = "" if is_live else "   ·   Tuần lịch Demo"
        layout.addWidget(label(f"{report.start:%d/%m/%Y} – {report.start+timedelta(days=6):%d/%m/%Y}   ·   UTC+7{period_suffix}"))
        measured = report.measured
        cards = QHBoxLayout()
        layout.addLayout(cards)
        for title,text in (("Tổng thời gian",duration(sum(measured)) if measured else "Chưa đồng bộ"),
                           ("Trung bình ngày có dữ liệu",duration(round(sum(measured)/len(measured))) if measured else "Chưa có dữ liệu")):
            panel(cards,title).addWidget(label(text,"value"))
        body = panel(layout,f"Thời gian theo ngày · {len(measured)}/7 ngày có dữ liệu")
        chart = UsageChart()
        chart.display(report)
        body.addWidget(chart)
        body.addWidget(label("Đơn vị: phút   ·   Dấu — biểu thị ngày chưa có dữ liệu.","note"))
        body = panel(layout,"Thời gian theo danh mục")
        groups = self.dash.policies.get(cid).saved.data["app_control"].get("group_budgets",[])
        known = {g["group_id"] for g in groups}
        for key,minutes in sorted(report.groups.items()):
            name = {"study":"Học tập","games":"Trò chơi"}.get(key,key)
            text = f"{name} ({key})" if name != key else name
            body.addWidget(label(text + (" · Lịch sử" if key not in known else "") + " · "+duration(minutes)))
            bar = QProgressBar()
            bar.setRange(0,max(1,*report.groups.values()))
            bar.setValue(minutes)
            bar.setTextVisible(False)
            palette = ("#6366F1","#0D9488","#B45309","#7C3AED")
            color = palette[sha256(key.encode()).digest()[0]%len(palette)]
            bar.setStyleSheet(f"QProgressBar {{height:6px; border:none; background:#EEF2FF}} QProgressBar::chunk {{background:{color}}}")
            body.addWidget(bar)
        if not report.groups:
            body.addWidget(label("Chưa có số liệu theo danh mục."))
        body = panel(layout,"Thời gian theo thiết bị")
        names = {d.device_id:d.device_name for d in devices}
        for key,minutes in report.devices.items():
            body.addWidget(label(f"{names.get(key,key)} · {duration(minutes)}"))
        if not report.devices:
            body.addWidget(label("Chưa có dữ liệu thiết bị."))
        body = panel(layout,"Top 10 ứng dụng thường dùng")
        for (app,key,group),minutes in sorted(report.apps.items(),key=lambda x:-x[1])[:10]:
            body.addWidget(label(f"{app} · {names.get(key,key)} · {group or 'Chưa xác định nhóm'} · {duration(minutes)}"))
        if not report.apps:
            body.addWidget(label("Chưa có dữ liệu ứng dụng."))

        body = panel(layout, "Top 10 tên miền truy cập")
        for row in (getattr(report, "domains", None) or [])[:10]:
            subj = str(row.get("subject") or "")
            cnt = int(row.get("count") or 0)
            body.addWidget(label(f"{subj} · {cnt} lượt truy vấn"))
        if not getattr(report, "domains", None):
            body.addWidget(label("Chưa có dữ liệu tên miền."))

        blk = getattr(report, "blocked_summary", None) or {}
        blk_app = int(blk.get("blocked_app", 0))
        blk_dom = int(blk.get("blocked_domain", 0))
        blk_tot = int(blk.get("total_blocked", blk_app + blk_dom))
        body = panel(layout, "Thống kê số lần bị chặn")
        body.addWidget(label(f"Tổng số lần bị chặn: {blk_tot}   ·   Ứng dụng: {blk_app}   ·   Trang web: {blk_dom}", "field"))

        reqs = self.dash.remote.for_child(cid) if is_live else list(self.dash.remote.requests.values())
        body = panel(layout, "Danh sách yêu cầu của trẻ")
        for req in reqs[:10]:
            r_txt = f" · Lý do: {req.reason}" if (req.reason or "").strip() else ""
            body.addWidget(label(f"{stamp(req.created_at)} · +{req.minutes} phút · {req.status.value}{r_txt}"))
        if not reqs:
            body.addWidget(label("Chưa có yêu cầu nào của trẻ."))

        tools = QHBoxLayout()
        layout.addLayout(tools)
        action(tools, "Xuất báo cáo CSV", lambda: self.export_csv(cid))
        action(tools, "Xuất báo cáo PDF", lambda: self.export_pdf(cid, report, reqs))
        action(tools, "Xóa toàn bộ dữ liệu trẻ (F3)", lambda: self.wipe_data(cid), "danger")

    def export_csv(self, cid):
        try:
            csv_text = self.client.export_report_csv(cid, days=14 if self.previous else 7)
        except ApiError as error:
            if error.code == "SESSION_EXPIRED":
                self.dash.devices.expired.emit()
            return
        form = self.form("Báo cáo CSV (UTF-8)")
        view = QPlainTextEdit(readOnly=True)
        view.setPlainText(csv_text)
        form.body.addWidget(view)
        def save_csv():
            path, _ = QFileDialog.getSaveFileName(
                form,
                "Lưu báo cáo CSV",
                f"familio_report_child_{cid}.csv",
                "CSV Files (*.csv)",
            )
            if path:
                with open(path, "w", encoding="utf-8-sig", newline="") as fh:
                    fh.write(csv_text.lstrip("\ufeff"))
        action(form.body, "Lưu tệp CSV…", save_csv, "primary")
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
        <p>Kỳ báo cáo: {report.start:%d/%m/%Y} – {report.start + timedelta(days=6):%d/%m/%Y} (UTC+7)</p>
        <p><b>Tổng thời gian:</b> {duration(sum(measured)) if measured else 'Chưa đồng bộ'} |
           <b>Số lần bị chặn:</b> {int(blk.get('total_blocked', 0))} (Ứng dụng: {int(blk.get('blocked_app', 0))}, Trang web: {int(blk.get('blocked_domain', 0))})</p>
        <h3>Top 10 ứng dụng</h3>
        <table border="1" cellspacing="0" cellpadding="6" width="100%"><tr><th>Ứng dụng</th><th>Thời lượng</th></tr>{apps_rows}</table>
        <h3>Top 10 tên miền</h3>
        <table border="1" cellspacing="0" cellpadding="6" width="100%"><tr><th>Tên miền</th><th>Số lượt</th></tr>{dom_rows}</table>
        <h3>Yêu cầu của trẻ</h3>
        <table border="1" cellspacing="0" cellpadding="6" width="100%"><tr><th>Thời điểm</th><th>Xin thêm</th><th>Trạng thái</th><th>Lý do</th></tr>{req_rows}</table>
        </body></html>
        """
        printer = QPrinter(QPrinter.HighResolution)
        printer.setOutputFormat(QPrinter.PdfFormat)
        printer.setOutputFileName(path)
        doc = QTextDocument()
        doc.setHtml(html)
        doc.print_(printer)

    def wipe_data(self, cid):
        from parent_ui.components.dialog import ConfirmDialog
        if not ConfirmDialog.ask(
            self,
            "Xóa toàn bộ dữ liệu trẻ (F3)",
            "Xóa toàn bộ sự kiện hoạt động của trẻ trên máy chủ và gửi lệnh WIPE_LOCAL_DATA xuống thiết bị?",
            "Xóa dữ liệu",
        ):
            return
        try:
            self.client.wipe_child_data(cid)
        except ApiError as error:
            if error.code == "SESSION_EXPIRED":
                self.dash.devices.expired.emit()
            return
        self.render()

    def audit(self, layout):
        cid = None if self.account_scope or not self.family.profiles else self.family.child_id
        events = self.client.audit_events(cid)
        audit_hint = (
            "Bộ lọc áp dụng trên nhật ký kiểm toán đã tải của phạm vi đang chọn."
            if getattr(self.client, "is_live", False)
            else "Bộ lọc áp dụng trên nhật ký Demo đã tải của phạm vi đang chọn."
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

    def detail(self,event):
        form = self.form("Chi tiết nhật ký")
        form.body.addWidget(label(f"{event.action} · {stamp(event.timestamp)} UTC+7\n{event.actor} · {event.role} · {event.target}\nIP: {event.ip or 'Chưa cung cấp'}"))
        old,new = sanitized(event.old_value),sanitized(event.new_value)
        sections = (("Thay đổi", "\n".join(changes(old,new)) or "Không có thay đổi hiển thị"),
                    ("Trước",json.dumps(old,ensure_ascii=False,indent=2)),("Sau",json.dumps(new,ensure_ascii=False,indent=2)))
        view = QPlainTextEdit(readOnly=True)
        self.pick(form.body,[name for name,_ in sections],0,lambda i:view.setPlainText(sections[i][1]))
        view.setStyleSheet("QPlainTextEdit { background: #EEF2FF; color: #1E293B; border: 1px solid #E2E8F0; border-radius: 10px; padding: 10px; }")
        view.setPlainText(sections[0][1])
        form.body.addWidget(view)
        action(form.body,"Đóng",form.accept)
        form.open()

    def security(self,layout):
        notes = [n for n in self.dash.remote.notifications if n.category=="security"]
        if not notes:
            layout.addWidget(label("Chưa có sự kiện bảo mật nào."))
        for note in notes:
            body = panel(layout,note.text)
            body.addWidget(label(stamp(note.timestamp)+" UTC+7 · "+("Đã đọc" if note.read else "Chưa đọc")))
            if not note.read:
                def _mark_read(_, n=note):
                    n.read = True
                    self.dash.refresh_badges()
                    self.render()
                action(body, "Đánh dấu đã đọc", _mark_read)
        action(layout,"Mở trung tâm thông báo",lambda:self.dash.menu.choose(11))
        if not getattr(self.client, "is_live", False):
            options = ["Đăng nhập từ thiết bị mới","Đăng nhập bất thường","Vượt giới hạn thiết bị phụ huynh","Agent bị gỡ cài đặt"]
            picker = Dropdown(options,text_width=240)
            layout.addWidget(picker)
            def simulate():
                self.client.security_event(self.client.active_email,options[picker.current_index]+" · Demo")
                self.dash.update_remote()
                self.render()
            action(layout,"Demo · Tạo cảnh báo",simulate)

    def account(self, layout):
        session = self.dash.session
        body = panel(layout,"Phiên hiện tại")
        body.addWidget(label(f"{session.full_name} · {session.email}\nVai trò: {session.role}\nHết hạn {stamp(session.expires_at)} UTC+7"))
        action(body,"Đăng xuất",self.dash.logout.emit)
        body = panel(layout,"Bảo vệ đăng nhập")
        body.addWidget(label("Khóa 15 phút sau 5 lần sai. Khi bị khóa, màn hình đăng nhập hiển thị thời gian chờ do client trả về."))
        if getattr(self.client, "is_live", False):
            action(body,"Đổi mật khẩu",self.password)
        elif session.email in self.client.accounts:
            action(body,"Đổi mật khẩu Demo",self.password)
        else:
            body.addWidget(label("Đổi mật khẩu Demo dành cho tài khoản đã tạo qua Thiết lập."))
        body.addWidget(label("Danh sách các phiên khác và xác thực hai bước chưa có API."))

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
