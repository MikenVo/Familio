from PySide6.QtWidgets import QCheckBox, QHBoxLayout

from parent_ui.components.dialog import ParentioDialog
from parent_ui.components.widgets import Dropdown, Input, label
from parent_ui.pages.policy import PolicyPage, action, panel, spin
from parent_ui.services.categories import HASH, add_group, budget, category_diff, conflicts, make_rule, put_rule, title


class CategoryPage(PolicyPage):
    def __init__(self, family, state, expired, on_saved):
        super().__init__(family, state, False, expired, on_saved)
        self.keys = ("app_control", "dns_control")
        self.body.itemAt(0).widget().setText("Ứng dụng và website")
        self.dialog = None

    @property
    def groups(self):
        return self.draft.values["app_control"].get("group_budgets", [])

    def diff(self):
        lines = []
        old_groups = self.draft.saved.data["app_control"].get("group_budgets", [])
        lines.extend(category_diff(old_groups, self.groups))
        if self.draft.values["app_control"].get("mode") != self.draft.saved.data["app_control"].get("mode"):
            lines.append(f"Chế độ ứng dụng: {self.draft.values['app_control'].get('mode')}")
        if self.draft.values["app_control"].get("blocked_apps") != self.draft.saved.data["app_control"].get("blocked_apps"):
            lines.append("Cập nhật danh sách chặn ứng dụng")
        if self.draft.values["app_control"].get("allowed_apps") != self.draft.saved.data["app_control"].get("allowed_apps"):
            lines.append("Cập nhật danh sách ứng dụng cho phép")
        if self.draft.values.get("dns_control") != self.draft.saved.data.get("dns_control"):
            lines.append("Cập nhật quy tắc lọc website & SafeSearch")
        return "\n".join(lines)

    def build_limits(self, layout):
        action(layout, "Thêm danh mục", lambda: self.group_form(), "primary")
        if not self.groups:
            layout.addWidget(label("Chưa có danh mục ứng dụng."))
        for group in self.groups:
            apps = group.get("apps", [])
            card = panel(layout, group["group_id"])
            card.addWidget(label(f"{len(apps)} ứng dụng   ·   {budget(group.get('daily_limit_min'))}"))
            tools = QHBoxLayout()
            card.addLayout(tools)
            action(tools, "Hạn mức", lambda _, g=group: self.group_form(g))
            action(tools, "Thêm ứng dụng", lambda _, g=group: self.app_form(g))
            action(tools, "Xóa", lambda _, g=group: self.delete_group(g))
            for i, rule in enumerate(apps):
                card.addWidget(label(title(rule), "field"))
                if isinstance(rule, dict) and rule.get("sha256"):
                    card.addWidget(label(str(rule["sha256"]), "note"))
                hits = conflicts(self.groups, rule, group, i)
                if hits:
                    card.addWidget(label("Quy tắc chồng lấn với " + ", ".join(hits) +
                                         ". Hãy sửa hoặc bỏ một quy tắc.", "pending"))
                buttons = QHBoxLayout()
                card.addLayout(buttons)
                action(buttons, "Sửa", lambda _, g=group, n=i: self.app_form(g,n))
                action(buttons, "Chuyển", lambda _, g=group, n=i: self.move_form(g,n)).setEnabled(len(self.groups)>1)
                action(buttons, "Bỏ", lambda _, g=group, n=i: self.remove_app(g,n))

        # --- Kiểm soát chế độ ứng dụng (BLOCKLIST / ALLOWLIST) & lọc website (dns_control) ---
        app_ctrl = self.draft.values["app_control"]
        mode_card = panel(layout, "Chế độ kiểm soát ứng dụng & danh sách chặn/cho phép")
        raw_mode = str(app_ctrl.get("mode", "BLOCKLIST")).strip().upper()
        cur_mode = "BLOCKLIST" if raw_mode == "BLACKLIST" else raw_mode
        blocked_count = len(app_ctrl.get("blocked_apps", []))
        allowed_count = len(app_ctrl.get("allowed_apps", []))
        mode_card.addWidget(label(f"Chế độ hiện tại: {cur_mode} · Chặn: {blocked_count} · Cho phép: {allowed_count}"))
        action(mode_card, "Cấu hình chặn/cho phép ứng dụng", self.app_policy_form)

        dns_ctrl = self.draft.values.get("dns_control", {})
        web_card = panel(layout, "Lọc website & SafeSearch (DNS)")
        ss_text = "Đang bật" if dns_ctrl.get("enforce_safesearch", True) else "Đang tắt"
        cats = ", ".join(dns_ctrl.get("blocked_categories", [])) or "Không có"
        b_doms = ", ".join(dns_ctrl.get("blocked_domains", [])) or "Trống"
        a_doms = ", ".join(dns_ctrl.get("allowed_domains", [])) or "Trống"
        web_card.addWidget(label(f"SafeSearch / YouTube Restricted: {ss_text}"))
        web_card.addWidget(label(f"Danh mục chặn: {cats}"))
        web_card.addWidget(label(f"Tên miền chặn: {b_doms}"))
        web_card.addWidget(label(f"Tên miền luôn cho phép: {a_doms}"))
        action(web_card, "Chỉnh sửa lọc website", self.web_filter_form)

    def form(self, title_text):
        dialog = ParentioDialog(self, title_text)
        self.dialog = dialog
        dialog.finished.connect(lambda: setattr(self, "dialog", None))
        dialog.finished.connect(dialog.deleteLater)
        return dialog

    def finish_form(self, dialog, operation, caption):
        child, draft = self.child_id, self.draft
        error = label("", "error")
        error.hide()
        dialog.body.addWidget(error)
        def apply():
            if self.family.child_id != child or self.state.get(child) is not draft:
                dialog.reject()
                return
            try:
                operation()
            except ValueError as exc:
                error.setText(str(exc))
                error.show()
                return
            dialog.accept()
            self.render()
        action(dialog.body, caption, apply, "primary")
        dialog.open()

    def group_form(self, group=None):
        dialog = self.form("Thêm danh mục" if group is None else "Chỉnh sửa hạn mức")
        key = Input("Ví dụ: creative")
        key.edit.setAccessibleName("ID danh mục")
        dialog.body.addWidget(label("ID danh mục", "field"))
        dialog.body.addWidget(key)
        if group is not None:
            key.edit.setText(group["group_id"])
            key.edit.setReadOnly(True)
        limit = None if group is None else group.get("daily_limit_min")
        number = spin(limit or 0)
        number.setSuffix(" phút")
        unlimited = QCheckBox("Không giới hạn")
        unlimited.setChecked(limit is None)
        number.setHidden(unlimited.isChecked())
        unlimited.toggled.connect(number.setHidden)
        dialog.body.addWidget(label("Hạn mức hằng ngày", "field"))
        dialog.body.addWidget(number)
        dialog.body.addWidget(unlimited)
        def update():
            minutes = None if unlimited.isChecked() else number.value()
            if group is None:
                add_group(self.draft.values["app_control"].setdefault("group_budgets", []), key.edit.text(), minutes)
            else:
                group["daily_limit_min"] = minutes
        self.finish_form(dialog, update, "Ghi vào bản nháp")

    def app_form(self, group, index=None):
        old = None if index is None else group["apps"][index]
        dialog = self.form("Thêm quy tắc ứng dụng" if old is None else "Sửa quy tắc ứng dụng")
        name, digest = Input("Ví dụ: paint.exe"), Input("64 ký tự hex, nếu có")
        for caption, field in (("Tên executable Windows", name), ("SHA-256", digest)):
            dialog.body.addWidget(label(caption, "field"))
            dialog.body.addWidget(field)
        if isinstance(old, dict):
            name.edit.setText(old.get("app_name") or old.get("name") or old.get("label",""))
            raw = old.get("sha256", "")
            if isinstance(raw,str):
                digest.edit.setText(raw)
            else:
                digest.edit.setReadOnly(True)
                digest.edit.setPlaceholderText("Giữ nguyên danh sách hash hiện có")
        elif isinstance(old, str):
            (digest if HASH.fullmatch(old) else name).edit.setText(old)
        def update():
            rule = make_rule(name.edit.text(), digest.edit.text(), old)
            put_rule(self.groups, group, rule, group if index is not None else None, index)
        self.finish_form(dialog, update, "Ghi vào bản nháp")

    def delete_group(self, group):
        key = group["group_id"]
        count = len(group.get("apps", []))
        if self.ask(f"Xóa danh mục {key} khỏi bản nháp? Sau khi đồng bộ, {count} ứng dụng sẽ thôi chịu ngân sách "
                    "của nhóm này. Các hạn chế khác vẫn có hiệu lực. Tạo lại cùng ID trong ngày có thể dùng lại bộ đếm cũ."):
            self.groups.remove(group)
            self.render()

    def remove_app(self, group, index):
        if self.ask(f"Bỏ {title(group['apps'][index])} khỏi danh mục {group['group_id']} trong bản nháp?"):
            group["apps"].pop(index)
            self.render()

    def move_form(self, source, index):
        targets = [g for g in self.groups if g is not source]
        rule = source["apps"][index]
        dialog = self.form("Chuyển ứng dụng")
        dialog.body.addWidget(label(f"Chuyển {title(rule)} từ {source['group_id']} sang danh mục"))
        picker = Dropdown([g["group_id"] for g in targets], text_width=220)
        dialog.body.addWidget(picker)
        self.finish_form(dialog, lambda: put_rule(self.groups, targets[picker.current_index], rule, source, index),
                         "Xác nhận chuyển")

    def app_policy_form(self):
        app_ctrl = self.draft.values["app_control"]
        dialog = self.form("Chế độ ứng dụng (BLOCKLIST / ALLOWLIST)")
        modes = ["BLOCKLIST", "ALLOWLIST"]
        raw_mode = str(app_ctrl.get("mode", "BLOCKLIST")).strip().upper()
        cur_mode = "BLOCKLIST" if raw_mode == "BLACKLIST" else raw_mode
        picker = Dropdown(modes, text_width=220)
        picker.choose(modes.index(cur_mode) if cur_mode in modes else 0)
        dialog.body.addWidget(label("Chế độ áp dụng", "field"))
        dialog.body.addWidget(picker)
        blocked_in = Input("game_x.exe, steam.exe")
        blocked_in.edit.setText(", ".join(
            a.get("name", "") if isinstance(a, dict) else str(a) for a in app_ctrl.get("blocked_apps", []) if a
        ))
        allowed_in = Input("winword.exe, chrome.exe")
        allowed_in.edit.setText(", ".join(
            a.get("name", "") if isinstance(a, dict) else str(a) for a in app_ctrl.get("allowed_apps", []) if a
        ))
        dialog.body.addWidget(label("Ứng dụng bị chặn (phân tách dấu phẩy)", "field"))
        dialog.body.addWidget(blocked_in)
        dialog.body.addWidget(label("Ứng dụng được phép trong ALLOWLIST (phân tách dấu phẩy)", "field"))
        dialog.body.addWidget(allowed_in)

        def update():
            app_ctrl["mode"] = modes[picker.current_index]
            app_ctrl["blocked_apps"] = [
                {"name": item.strip(), "reason": "Ứng dụng bị hạn chế"}
                for item in blocked_in.edit.text().split(",")
                if item.strip()
            ]
            app_ctrl["allowed_apps"] = [
                {"name": item.strip()}
                for item in allowed_in.edit.text().split(",")
                if item.strip()
            ]

        self.finish_form(dialog, update, "Ghi vào bản nháp")

    def web_filter_form(self):
        dns_ctrl = self.draft.values.setdefault("dns_control", {})
        dialog = self.form("Lọc website & SafeSearch")
        ss_cb = QCheckBox("Bật cưỡng chế SafeSearch & YouTube Restricted Mode")
        ss_cb.setChecked(bool(dns_ctrl.get("enforce_safesearch", True)))
        dialog.body.addWidget(ss_cb)
        cats_in = Input("social_media, inappropriate, games")
        cats_in.edit.setText(", ".join(dns_ctrl.get("blocked_categories", [])))
        blocked_in = Input("tiktok.com, example-blocked.test")
        blocked_in.edit.setText(", ".join(dns_ctrl.get("blocked_domains", [])))
        allowed_in = Input("khanacademy.org, olm.vn")
        allowed_in.edit.setText(", ".join(dns_ctrl.get("allowed_domains", [])))
        for cap, fld in (
            ("Danh mục web bị chặn", cats_in),
            ("Tên miền bị chặn riêng", blocked_in),
            ("Tên miền luôn cho phép (ngoại lệ)", allowed_in),
        ):
            dialog.body.addWidget(label(cap, "field"))
            dialog.body.addWidget(fld)

        def update():
            dns_ctrl["enforce_safesearch"] = ss_cb.isChecked()
            dns_ctrl["blocked_categories"] = [c.strip().lower() for c in cats_in.edit.text().split(",") if c.strip()]
            dns_ctrl["blocked_domains"] = [d.strip().lower() for d in blocked_in.edit.text().split(",") if d.strip()]
            dns_ctrl["allowed_domains"] = [d.strip().lower() for d in allowed_in.edit.text().split(",") if d.strip()]

        self.finish_form(dialog, update, "Ghi vào bản nháp")
