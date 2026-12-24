from PySide6.QtWidgets import QCheckBox, QGridLayout, QHBoxLayout

from parent_ui.components.dialog import ParentioDialog
from parent_ui.components.widgets import Dropdown, Input, button, label
from parent_ui.models import ApiError
from parent_ui.pages.policy import PolicyPage, action, panel, spin
from parent_ui.services.categories import HASH, add_group, budget, category_diff, conflicts, make_rule, put_rule, title

DNS_CATEGORIES_VI = [
    ("education", "Giáo dục"),
    ("entertainment", "Giải trí"),
    ("social_media", "Mạng xã hội"),
    ("games", "Trò chơi"),
    ("inappropriate", "Nội dung người lớn"),
    ("uncategorized", "Chưa phân loại"),
]


class CategoryPage(PolicyPage):
    def __init__(self, family, state, expired, on_saved):
        super().__init__(family, state, False, expired, on_saved)
        self.keys = ("app_control", "dns_control")
        self.sub_tab = "web"
        self.body.itemAt(0).widget().setText("Lọc")
        self.dialog = None

    @property
    def groups(self):
        return self.draft.values["app_control"].get("group_budgets", [])

    def diff(self):
        lines = []
        old_groups = self.draft.saved.data["app_control"].get("group_budgets", [])
        lines.extend(category_diff(old_groups, self.groups))
        if self.draft.values["app_control"].get("blocked_apps") != self.draft.saved.data["app_control"].get("blocked_apps"):
            lines.append("Cập nhật danh sách ứng dụng bị chặn")
        if self.draft.values.get("dns_control") != self.draft.saved.data.get("dns_control"):
            lines.append("Cập nhật lọc trang web")
        return "\n".join(lines)

    def _set_sub_tab(self, tab_name: str):
        self.sub_tab = tab_name
        self.render()

    def _blocked_exe_set(self) -> set[str]:
        app_ctrl = self.draft.values["app_control"]
        out: set[str] = set()
        for item in app_ctrl.get("blocked_apps", []):
            if isinstance(item, str) and item.strip():
                out.add(item.strip().lower())
            elif isinstance(item, dict):
                nm = str(item.get("name") or item.get("exe_name") or "").strip().lower()
                if nm:
                    out.add(nm)
        return out

    def _toggle_app_blocked(self, exe_name: str, should_block: bool):
        target = exe_name.strip().lower()
        if not target:
            return
        app_ctrl = self.draft.values["app_control"]
        current = list(app_ctrl.get("blocked_apps", []))
        updated = []
        found = False
        for item in current:
            nm = (
                item.strip().lower()
                if isinstance(item, str)
                else str(item.get("name") or item.get("exe_name") or "").strip().lower()
            )
            if nm == target:
                found = True
                if should_block:
                    updated.append(item)
            elif nm:
                updated.append(item)
        if should_block and not found:
            updated.append({"name": target, "reason": "Ứng dụng bị hạn chế"})
        app_ctrl["mode"] = "BLOCKLIST"
        app_ctrl["blocked_apps"] = updated
        try:
            self.state.save(self.child_id, ("app_control",))
            self.on_saved()
            self.feedback("Đã cập nhật danh sách chặn ứng dụng.")
        except ApiError as exc:
            self.fail(exc)

    def _refresh_apps_from_device(self):
        client = self.family.client
        if self.child_id is None or not hasattr(client, "refresh_child_apps"):
            return
        try:
            client.refresh_child_apps(self.child_id)
            self.feedback("Đã yêu cầu máy bé cập nhật danh sách ứng dụng.")
            self.render()
        except ApiError as exc:
            self.fail(exc)

    def _add_label_with_help(self, container, caption: str, help_text: str):
        row = QHBoxLayout()
        row.addWidget(label(caption, "field"))
        help_btn = button("?", "outline")
        help_btn.setFixedWidth(30)
        tip = label(help_text, "note")
        tip.setWordWrap(True)
        tip.hide()
        help_btn.clicked.connect(lambda: tip.setVisible(not tip.isVisible()))
        row.addWidget(help_btn)
        row.addStretch()
        container.addLayout(row)
        container.addWidget(tip)

    def build_limits(self, layout):
        seg = QHBoxLayout()
        action(seg, "Trang web", lambda: self._set_sub_tab("web"), "primary" if self.sub_tab == "web" else "outline")
        action(seg, "Ứng dụng", lambda: self._set_sub_tab("apps"), "primary" if self.sub_tab == "apps" else "outline")
        layout.addLayout(seg)

        if self.sub_tab == "web":
            self._build_web_tab(layout)
        else:
            self._build_apps_tab(layout)

    def _build_web_tab(self, layout):
        dns_ctrl = self.draft.values.setdefault("dns_control", {})
        dns_ctrl.setdefault("blocked_categories", [])
        dns_ctrl.setdefault("blocked_domains", [])
        dns_ctrl.setdefault("allowed_domains", [])

        web_card = panel(layout, "Lọc trang web")
        ss_cb = QCheckBox("Bật tìm kiếm an toàn (Google, Bing, YouTube)")
        ss_cb.setChecked(bool(dns_ctrl.get("enforce_safesearch", True)))
        def _on_ss(checked):
            dns_ctrl["enforce_safesearch"] = bool(checked)
            self.changed()
        ss_cb.toggled.connect(_on_ss)
        web_card.addWidget(ss_cb)

        web_card.addWidget(label("Chọn nhóm trang web cần chặn", "field"))
        cat_grid = QGridLayout()
        for idx, (cat_key, cat_label) in enumerate(DNS_CATEGORIES_VI):
            cb = QCheckBox(cat_label)
            cb.setChecked(cat_key in dns_ctrl["blocked_categories"])
            def _on_cat(checked, k=cat_key):
                cur = set(dns_ctrl.get("blocked_categories", []))
                if checked:
                    cur.add(k)
                else:
                    cur.discard(k)
                dns_ctrl["blocked_categories"] = sorted(cur)
                self.changed()
            cb.toggled.connect(_on_cat)
            cat_grid.addWidget(cb, idx // 2, idx % 2)
        web_card.addLayout(cat_grid)

        self._add_label_with_help(
            web_card,
            "Trang web chặn thêm",
            "Nhập các tên miền cách nhau bởi dấu phẩy, ví dụ: tiktok.com, facebook.com (không cần gõ https://).",
        )
        blocked_in = Input("tiktok.com, facebook.com")
        blocked_in.edit.setText(", ".join(dns_ctrl.get("blocked_domains", [])))
        def _on_blocked(text):
            dns_ctrl["blocked_domains"] = [d.strip().lower() for d in text.split(",") if d.strip()]
            self.changed()
        blocked_in.edit.textChanged.connect(_on_blocked)
        web_card.addWidget(blocked_in)

        self._add_label_with_help(
            web_card,
            "Trang web luôn cho phép",
            "Các trang web học tập như khanacademy.org sẽ luôn mở được dù thuộc nhóm đang chặn (không cần gõ https://).",
        )
        allowed_in = Input("khanacademy.org, hcmus.edu.vn")
        allowed_in.edit.setText(", ".join(dns_ctrl.get("allowed_domains", [])))
        def _on_allowed(text):
            dns_ctrl["allowed_domains"] = [d.strip().lower() for d in text.split(",") if d.strip()]
            self.changed()
        allowed_in.edit.textChanged.connect(_on_allowed)
        web_card.addWidget(allowed_in)

    def _build_apps_tab(self, layout):
        card = panel(layout, "Ứng dụng trên máy bé")
        top_row = QHBoxLayout()
        hint_lbl = label("Chưa thấy ứng dụng? Mở ứng dụng trên máy con rồi bấm Làm mới.", "note")
        hint_lbl.setWordWrap(True)
        top_row.addWidget(hint_lbl, 1)
        action(top_row, "↻ Làm mới", self._refresh_apps_from_device)
        card.addLayout(top_row)

        client = self.family.client
        observed: list[dict] = []
        if self.child_id is not None and hasattr(client, "list_child_apps"):
            try:
                observed = client.list_child_apps(self.child_id)
            except ApiError:
                observed = []

        blocked_set = self._blocked_exe_set()
        apps_map: dict[str, dict] = {}
        for item in observed:
            exe = str(item.get("exe_name") or "").strip().lower()
            if not exe:
                continue
            apps_map[exe] = {
                "exe_name": exe,
                "display_name": str(item.get("display_name") or exe.removesuffix(".exe")),
                "is_running": bool(item.get("is_running", False)),
                "blocked": exe in blocked_set,
            }
        for exe in blocked_set:
            if exe not in apps_map:
                apps_map[exe] = {
                    "exe_name": exe,
                    "display_name": exe.removesuffix(".exe").replace("_", " ").title(),
                    "is_running": False,
                    "blocked": True,
                }

        items = sorted(apps_map.values(), key=lambda x: (not x["blocked"], not x["is_running"], x["display_name"].lower()))
        if not items:
            card.addWidget(label("Chưa ghi nhận ứng dụng nào trên máy bé.", "note"))
        else:
            for item in items:
                row = QHBoxLayout()
                status_note = "Đang chặn" if item["blocked"] else ("Đang mở" if item["is_running"] else "Đã mở gần đây")
                row.addWidget(label(f"{item['display_name']}  ·  {status_note}", "field"), 1)
                cb = QCheckBox("Chặn")
                cb.setChecked(item["blocked"])
                cb.toggled.connect(lambda checked, e=item["exe_name"]: self._toggle_app_blocked(e, bool(checked)))
                row.addWidget(cb)
                card.addLayout(row)

        manual_row = QHBoxLayout()
        manual_row.addWidget(label("Cần chặn thủ công theo tên tệp?", "note"), 1)
        action(manual_row, "+ Thêm thủ công", self.manual_add_app_form)
        card.addLayout(manual_row)

    def manual_add_app_form(self):
        dialog = self.form("Thêm ứng dụng chặn thủ công")
        exe_in = Input("Ví dụ: robloxplayerbeta.exe hoặc game.exe")
        dialog.body.addWidget(label("Tên tệp ứng dụng (.exe)", "field"))
        dialog.body.addWidget(exe_in)
        dialog.body.addWidget(label("Chỉ dùng khi ứng dụng chưa hiện trong danh sách tự động.", "note"))

        def update():
            raw = exe_in.edit.text().strip().lower()
            if not raw:
                raise ValueError("Vui lòng nhập tên tệp ứng dụng.")
            if not raw.endswith(".exe"):
                raw = f"{raw}.exe"
            self._toggle_app_blocked(raw, True)

        self.finish_form(dialog, update, "Chặn ứng dụng này")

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
        self.finish_form(dialog, update, "Lưu vào bản nháp")

    def app_form(self, group, index=None):
        old = None if index is None else group["apps"][index]
        dialog = self.form("Thêm quy tắc ứng dụng" if old is None else "Sửa quy tắc ứng dụng")
        name, digest = Input("Ví dụ: paint.exe"), Input("64 ký tự hex, nếu có")
        for caption, field in (("Tên tệp ứng dụng", name), ("Mã kiểm tra", digest)):
            dialog.body.addWidget(label(caption, "field"))
            dialog.body.addWidget(field)
        if isinstance(old, dict):
            name.edit.setText(old.get("app_name") or old.get("name") or old.get("label", ""))
            raw = old.get("sha256", "")
            if isinstance(raw, str):
                digest.edit.setText(raw)
        elif isinstance(old, str):
            (digest if HASH.fullmatch(old) else name).edit.setText(old)
        def update():
            rule = make_rule(name.edit.text(), digest.edit.text(), old)
            put_rule(self.groups, group, rule, group if index is not None else None, index)
        self.finish_form(dialog, update, "Lưu vào bản nháp")

    def delete_group(self, group):
        key = group["group_id"]
        if self.ask(f"Xóa nhóm {key}?"):
            self.groups.remove(group)
            self.render()

    def remove_app(self, group, index):
        if self.ask(f"Bỏ {title(group['apps'][index])} khỏi nhóm {group['group_id']}?"):
            group["apps"].pop(index)
            self.render()

    def move_form(self, source, index):
        targets = [g for g in self.groups if g is not source]
        rule = source["apps"][index]
        dialog = self.form("Chuyển ứng dụng")
        dialog.body.addWidget(label(f"Chuyển {title(rule)} sang nhóm"))
        picker = Dropdown([g["group_id"] for g in targets], text_width=220)
        dialog.body.addWidget(picker)
        self.finish_form(dialog, lambda: put_rule(self.groups, targets[picker.current_index], rule, source, index),
                         "Xác nhận chuyển")
