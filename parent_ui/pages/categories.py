from PySide6.QtWidgets import QCheckBox, QHBoxLayout

from parent_ui.components.dialog import ParentioDialog
from parent_ui.components.widgets import Dropdown, Input, label
from parent_ui.pages.policy import PolicyPage, action, panel, spin
from parent_ui.services.categories import HASH, add_group, budget, category_diff, conflicts, make_rule, put_rule, title


class CategoryPage(PolicyPage):
    def __init__(self, family, state, expired, on_saved):
        super().__init__(family, state, False, expired, on_saved)
        self.keys = ("app_control",)
        self.body.itemAt(0).widget().setText("Ứng dụng và website")
        self.dialog = None

    @property
    def groups(self):
        return self.draft.values["app_control"].get("group_budgets", [])

    def diff(self):
        old = self.draft.saved.data["app_control"].get("group_budgets", [])
        return "\n".join(category_diff(old, self.groups))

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
