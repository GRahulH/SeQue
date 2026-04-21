"""
SeQue – Secure Password Manager
=================================
Desktop application built with **Flet 0.81** (Flutter for Python).

Screens
-------
1. **Login / Setup** – create or unlock the vault with a master password.
2. **Vault Dashboard** – browse, search, add, edit, delete & copy credentials.

Run
---
    python main.py
"""

from __future__ import annotations

from typing import Optional

import flet as ft

import database as db
import passgen
import security

# ---------------------------------------------------------------------------
#  Colour palette
# ---------------------------------------------------------------------------
_PRIMARY = "#6C63FF"
_SURFACE = "#1E1E2E"
_CARD_BG = "#2A2A3C"
_TEXT = "#EAEAFF"
_TEXT_DIM = "#9090B0"
_DANGER = "#FF6B6B"
_SUCCESS = "#4ADE80"
_WARN = "#FBBF24"

# ---------------------------------------------------------------------------
#  Module-level state
# ---------------------------------------------------------------------------
_fernet_key: Optional[bytes] = None


def main(page: ft.Page) -> None:
    # ------------------------------------------------------------------
    #  Page setup
    # ------------------------------------------------------------------
    page.title = "SeQue – Password Manager"
    page.width = 960
    page.height = 680
    page.bgcolor = _SURFACE
    page.padding = 0
    page.theme = ft.Theme(color_scheme_seed=_PRIMARY)
    page.dark_theme = page.theme
    page.theme_mode = ft.ThemeMode.DARK

    if page.window:
        page.window.min_width = 520
        page.window.min_height = 500

    db.create_tables()

    # ==================================================================
    #  Helpers
    # ==================================================================
    def _snack(msg: str, colour: str = _SUCCESS) -> None:
        page.show_dialog(
            ft.SnackBar(
                content=ft.Text(msg, color=ft.Colors.WHITE),
                bgcolor=colour,
                duration=2000,
            )
        )

    def _strength_color(label: str) -> str:
        return {
            "Weak": _DANGER,
            "Fair": _WARN,
            "Strong": _SUCCESS,
            "Very Strong": _PRIMARY,
        }.get(label, _TEXT_DIM)

    def _copy_to_clipboard(text: str) -> None:
        if page.clipboard:
            page.clipboard.set(text)

    # ==================================================================
    #  LOGIN / SETUP VIEW
    # ==================================================================
    master_field = ft.TextField(
        label="Master Password",
        password=True,
        can_reveal_password=True,
        border_color=_PRIMARY,
        focused_border_color=_PRIMARY,
        cursor_color=_PRIMARY,
        width=360,
        on_submit=lambda e: _on_unlock(e),
    )

    confirm_field = ft.TextField(
        label="Confirm Master Password",
        password=True,
        can_reveal_password=True,
        border_color=_PRIMARY,
        focused_border_color=_PRIMARY,
        cursor_color=_PRIMARY,
        width=360,
        visible=False,
    )

    login_error = ft.Text("", color=_DANGER, size=13)
    is_new_vault = not security.vault_exists()

    if is_new_vault:
        confirm_field.visible = True

    login_title = ft.Text(
        "Create Your Vault" if is_new_vault else "Unlock Vault",
        size=26,
        weight=ft.FontWeight.BOLD,
        color=_TEXT,
    )

    login_subtitle = ft.Text(
        "Choose a strong master password" if is_new_vault else "Enter your master password",
        size=14,
        color=_TEXT_DIM,
    )

    unlock_btn = ft.Button(
        content="Create Vault" if is_new_vault else "Unlock",
        bgcolor=_PRIMARY,
        color=ft.Colors.WHITE,
        width=360,
        height=46,
        on_click=lambda e: _on_unlock(e),
    )

    login_view = ft.Container(
        expand=True,
        bgcolor=_SURFACE,
        alignment=ft.Alignment.CENTER,
        content=ft.Column(
            alignment=ft.MainAxisAlignment.CENTER,
            horizontal_alignment=ft.CrossAxisAlignment.CENTER,
            spacing=14,
            controls=[
                ft.Icon(ft.Icons.LOCK_OUTLINE, size=56, color=_PRIMARY),
                login_title,
                login_subtitle,
                ft.Container(height=8),
                master_field,
                confirm_field,
                login_error,
                unlock_btn,
            ],
        ),
    )

    def _on_unlock(_e) -> None:
        global _fernet_key
        nonlocal is_new_vault
        pwd = master_field.value or ""
        if len(pwd) < 8:
            login_error.value = "Password must be at least 8 characters."
            page.update()
            return

        if is_new_vault:
            cpwd = confirm_field.value or ""
            if pwd != cpwd:
                login_error.value = "Passwords do not match."
                page.update()
                return
            try:
                security.initialise_vault(pwd)
            except FileExistsError:
                pass
            _fernet_key = security.unlock_vault(pwd)
            is_new_vault = False
        else:
            _fernet_key = security.unlock_vault(pwd)

        if _fernet_key is None:
            login_error.value = "Incorrect master password."
            page.update()
            return

        master_field.value = ""
        confirm_field.value = ""
        login_error.value = ""
        _show_dashboard()

    # ==================================================================
    #  VAULT DASHBOARD
    # ==================================================================
    search_field = ft.TextField(
        hint_text="Search vault…",
        border_color=_PRIMARY,
        focused_border_color=_PRIMARY,
        cursor_color=_PRIMARY,
        prefix_icon=ft.Icons.SEARCH,
        width=300,
        height=42,
        text_size=14,
        on_change=lambda e: _refresh_cards(e.control.value),
    )

    cards_column = ft.Column(
        spacing=10,
        scroll=ft.ScrollMode.AUTO,
        expand=True,
    )

    dashboard_view = ft.Column(
        expand=True,
        spacing=0,
        controls=[
            # -- Top bar --
            ft.Container(
                bgcolor="#16161E",
                padding=ft.Padding.symmetric(horizontal=24, vertical=14),
                content=ft.Row(
                    alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                    controls=[
                        ft.Row(
                            spacing=12,
                            controls=[
                                ft.Icon(ft.Icons.SHIELD, color=_PRIMARY, size=28),
                                ft.Text(
                                    "SeQue Vault",
                                    size=20,
                                    weight=ft.FontWeight.BOLD,
                                    color=_TEXT,
                                ),
                            ],
                        ),
                        ft.Row(
                            spacing=10,
                            controls=[
                                search_field,
                                ft.IconButton(
                                    icon=ft.Icons.LOCK_OUTLINE,
                                    tooltip="Lock vault",
                                    icon_color=_TEXT_DIM,
                                    on_click=lambda _: _lock_vault(),
                                ),
                            ],
                        ),
                    ],
                ),
            ),
            # -- Body --
            ft.Container(
                expand=True,
                padding=24,
                content=cards_column,
            ),
        ],
    )

    fab = ft.FloatingActionButton(
        icon=ft.Icons.ADD,
        bgcolor=_PRIMARY,
        tooltip="Add credential",
        on_click=lambda _: _open_add_dialog(),
    )

    # ------------------------------------------------------------------
    #  Card builder
    # ------------------------------------------------------------------
    def _build_card(entry: db.PasswordEntry) -> ft.Card:
        return ft.Card(
            bgcolor=_CARD_BG,
            elevation=2,
            content=ft.Container(
                padding=16,
                content=ft.Row(
                    alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                    controls=[
                        ft.Column(
                            spacing=4,
                            controls=[
                                ft.Text(
                                    entry.site_name,
                                    size=16,
                                    weight=ft.FontWeight.W_600,
                                    color=_TEXT,
                                ),
                                ft.Text(entry.username, size=13, color=_TEXT_DIM),
                                ft.Text(entry.category, size=11, color=_PRIMARY, italic=True),
                            ],
                        ),
                        ft.Row(
                            spacing=2,
                            controls=[
                                ft.IconButton(
                                    icon=ft.Icons.COPY,
                                    tooltip="Copy password",
                                    icon_color=_SUCCESS,
                                    on_click=lambda _, eid=entry.id: _copy_password(eid),
                                ),
                                ft.IconButton(
                                    icon=ft.Icons.VISIBILITY,
                                    tooltip="Reveal password",
                                    icon_color=_TEXT_DIM,
                                    on_click=lambda _, eid=entry.id: _reveal_password(eid),
                                ),
                                ft.IconButton(
                                    icon=ft.Icons.EDIT,
                                    tooltip="Edit",
                                    icon_color=_WARN,
                                    on_click=lambda _, eid=entry.id: _open_edit_dialog(eid),
                                ),
                                ft.IconButton(
                                    icon=ft.Icons.DELETE_OUTLINE,
                                    tooltip="Delete",
                                    icon_color=_DANGER,
                                    on_click=lambda _, eid=entry.id: _confirm_delete(eid),
                                ),
                            ],
                        ),
                    ],
                ),
            ),
        )

    def _refresh_cards(query: str = "") -> None:
        with db.get_session() as session:
            entries = (
                db.search_entries(session, query)
                if query
                else db.get_all_entries(session)
            )
            if entries:
                cards_column.controls = [_build_card(e) for e in entries]
            else:
                cards_column.controls = [
                    ft.Container(
                        alignment=ft.Alignment.CENTER,
                        expand=True,
                        content=ft.Column(
                            alignment=ft.MainAxisAlignment.CENTER,
                            horizontal_alignment=ft.CrossAxisAlignment.CENTER,
                            controls=[
                                ft.Icon(ft.Icons.FOLDER_OPEN, size=48, color=_TEXT_DIM),
                                ft.Text(
                                    "No credentials yet" if not query else "No results",
                                    size=16,
                                    color=_TEXT_DIM,
                                ),
                            ],
                        ),
                    )
                ]
        page.update()

    # ------------------------------------------------------------------
    #  Copy / Reveal
    # ------------------------------------------------------------------
    def _copy_password(entry_id: int) -> None:
        with db.get_session() as session:
            entry = db.get_entry_by_id(session, entry_id)
            if entry and _fernet_key:
                try:
                    plain = security.decrypt(entry.encrypted_password, _fernet_key)
                    _copy_to_clipboard(plain)
                    _snack("Password copied to clipboard!")
                except Exception:
                    _snack("Decryption failed.", _DANGER)

    def _reveal_password(entry_id: int) -> None:
        with db.get_session() as session:
            entry = db.get_entry_by_id(session, entry_id)
            if entry and _fernet_key:
                try:
                    plain = security.decrypt(entry.encrypted_password, _fernet_key)

                    def _copy_close(_):
                        _copy_to_clipboard(plain)
                        page.pop_dialog()
                        _snack("Copied!")

                    dlg = ft.AlertDialog(
                        title=ft.Text(f"Password for {entry.site_name}"),
                        content=ft.SelectionArea(
                            content=ft.Text(plain, selectable=True, size=16, color=_TEXT),
                        ),
                        actions=[
                            ft.TextButton(content="Copy & Close", on_click=_copy_close),
                            ft.TextButton(content="Close", on_click=lambda _: page.pop_dialog()),
                        ],
                    )
                    page.show_dialog(dlg)
                except Exception:
                    _snack("Decryption failed.", _DANGER)

    # ------------------------------------------------------------------
    #  Add dialog
    # ------------------------------------------------------------------
    def _open_add_dialog() -> None:
        site_tf = ft.TextField(label="Site / Service Name", autofocus=True, border_color=_PRIMARY)
        user_tf = ft.TextField(label="Username / Email", border_color=_PRIMARY)
        pass_tf = ft.TextField(
            label="Password",
            password=True,
            can_reveal_password=True,
            border_color=_PRIMARY,
        )
        cat_tf = ft.TextField(label="Category", value="General", border_color=_PRIMARY)
        notes_tf = ft.TextField(
            label="Notes (optional)",
            multiline=True,
            min_lines=2,
            max_lines=4,
            border_color=_PRIMARY,
        )
        strength_text = ft.Text("", size=12)

        def _on_pass_change(_e):
            pw = pass_tf.value or ""
            if pw:
                ent = passgen.estimate_entropy(pw)
                lbl = passgen.password_strength_label(ent)
                strength_text.value = f"Strength: {lbl}  ({ent:.0f} bits)"
                strength_text.color = _strength_color(lbl)
            else:
                strength_text.value = ""
            page.update()

        pass_tf.on_change = _on_pass_change

        len_slider = ft.Slider(
            min=12,
            max=40,
            value=20,
            divisions=28,
            label="{value}",
            active_color=_PRIMARY,
            width=200,
        )

        chk_upper = ft.Checkbox(label="A-Z", value=True)
        chk_lower = ft.Checkbox(label="a-z", value=True)
        chk_digits = ft.Checkbox(label="0-9", value=True)
        chk_symbols = ft.Checkbox(label="!@#$", value=True)

        def _gen(_e):
            try:
                pw = passgen.generate_password(
                    length=int(len_slider.value),
                    use_upper=chk_upper.value,
                    use_lower=chk_lower.value,
                    use_digits=chk_digits.value,
                    use_symbols=chk_symbols.value,
                )
                pass_tf.value = pw
                _on_pass_change(None)
            except ValueError as exc:
                _snack(str(exc), _DANGER)

        gen_btn = ft.OutlinedButton(content="Generate", icon=ft.Icons.CASINO, on_click=_gen)
        err_text = ft.Text("", color=_DANGER, size=12)

        def _save(_e):
            s = (site_tf.value or "").strip()
            u = (user_tf.value or "").strip()
            p = pass_tf.value or ""
            if not s or not u or not p:
                err_text.value = "Site, Username and Password are required."
                page.update()
                return
            enc = security.encrypt(p, _fernet_key)
            with db.get_session() as session:
                db.add_entry(
                    session,
                    site_name=s,
                    username=u,
                    encrypted_password=enc,
                    category=(cat_tf.value or "General").strip(),
                    notes=(notes_tf.value or "").strip(),
                )
            page.pop_dialog()
            _snack("Credential saved!")
            _refresh_cards(search_field.value or "")

        dlg = ft.AlertDialog(
            modal=True,
            title=ft.Text("Add Credential", weight=ft.FontWeight.BOLD),
            content=ft.Container(
                width=420,
                content=ft.Column(
                    tight=True,
                    spacing=10,
                    controls=[
                        site_tf,
                        user_tf,
                        pass_tf,
                        strength_text,
                        ft.Divider(height=1, color=_TEXT_DIM),
                        ft.Text("Password Generator", size=13, color=_TEXT_DIM),
                        ft.Row([ft.Text("Length:", size=13, color=_TEXT_DIM), len_slider]),
                        ft.Row([chk_upper, chk_lower, chk_digits, chk_symbols]),
                        gen_btn,
                        ft.Divider(height=1, color=_TEXT_DIM),
                        cat_tf,
                        notes_tf,
                        err_text,
                    ],
                ),
            ),
            actions=[
                ft.TextButton(content="Cancel", on_click=lambda _: page.pop_dialog()),
                ft.Button(
                    content="Save",
                    bgcolor=_PRIMARY,
                    color=ft.Colors.WHITE,
                    on_click=_save,
                ),
            ],
        )
        page.show_dialog(dlg)

    # ------------------------------------------------------------------
    #  Edit dialog
    # ------------------------------------------------------------------
    def _open_edit_dialog(entry_id: int) -> None:
        with db.get_session() as session:
            entry = db.get_entry_by_id(session, entry_id)
            if not entry:
                return

            site_tf = ft.TextField(label="Site / Service Name", value=entry.site_name, border_color=_PRIMARY)
            user_tf = ft.TextField(label="Username / Email", value=entry.username, border_color=_PRIMARY)
            pass_tf = ft.TextField(
                label="New Password (leave blank to keep)",
                password=True,
                can_reveal_password=True,
                border_color=_PRIMARY,
            )
            cat_tf = ft.TextField(label="Category", value=entry.category, border_color=_PRIMARY)
            notes_tf = ft.TextField(
                label="Notes",
                value=entry.notes,
                multiline=True,
                min_lines=2,
                max_lines=4,
                border_color=_PRIMARY,
            )
            err_text = ft.Text("", color=_DANGER, size=12)

            def _save(_e):
                s = (site_tf.value or "").strip()
                u = (user_tf.value or "").strip()
                p = pass_tf.value or ""
                if not s or not u:
                    err_text.value = "Site and Username are required."
                    page.update()
                    return
                enc_pw = security.encrypt(p, _fernet_key) if p else None
                with db.get_session() as sess:
                    db.update_entry(
                        sess,
                        entry_id,
                        site_name=s,
                        username=u,
                        encrypted_password=enc_pw,
                        category=(cat_tf.value or "General").strip(),
                        notes=(notes_tf.value or "").strip(),
                    )
                page.pop_dialog()
                _snack("Credential updated!")
                _refresh_cards(search_field.value or "")

            dlg = ft.AlertDialog(
                modal=True,
                title=ft.Text("Edit Credential", weight=ft.FontWeight.BOLD),
                content=ft.Container(
                    width=420,
                    content=ft.Column(
                        tight=True,
                        spacing=10,
                        controls=[site_tf, user_tf, pass_tf, cat_tf, notes_tf, err_text],
                    ),
                ),
                actions=[
                    ft.TextButton(content="Cancel", on_click=lambda _: page.pop_dialog()),
                    ft.Button(
                        content="Save",
                        bgcolor=_PRIMARY,
                        color=ft.Colors.WHITE,
                        on_click=_save,
                    ),
                ],
            )
        page.show_dialog(dlg)

    # ------------------------------------------------------------------
    #  Delete confirmation
    # ------------------------------------------------------------------
    def _confirm_delete(entry_id: int) -> None:
        def _do(_e):
            page.pop_dialog()
            with db.get_session() as session:
                db.delete_entry(session, entry_id)
            _snack("Credential deleted.")
            _refresh_cards(search_field.value or "")

        dlg = ft.AlertDialog(
            modal=True,
            title=ft.Text("Delete Credential?", weight=ft.FontWeight.BOLD),
            content=ft.Text("This action cannot be undone.", color=_TEXT_DIM),
            actions=[
                ft.TextButton(content="Cancel", on_click=lambda _: page.pop_dialog()),
                ft.Button(
                    content="Delete",
                    bgcolor=_DANGER,
                    color=ft.Colors.WHITE,
                    on_click=_do,
                ),
            ],
        )
        page.show_dialog(dlg)

    # ------------------------------------------------------------------
    #  Navigation
    # ------------------------------------------------------------------
    def _show_dashboard() -> None:
        page.controls.clear()
        page.floating_action_button = fab
        page.controls.append(dashboard_view)
        _refresh_cards()

    def _lock_vault() -> None:
        global _fernet_key
        _fernet_key = None
        page.floating_action_button = None
        page.controls.clear()
        master_field.value = ""
        login_error.value = ""
        login_title.value = "Unlock Vault"
        login_subtitle.value = "Enter your master password"
        unlock_btn.content = "Unlock"
        confirm_field.visible = False
        page.controls.append(login_view)
        page.update()

    # ------------------------------------------------------------------
    #  Boot
    # ------------------------------------------------------------------
    page.controls.append(login_view)
    page.update()


if __name__ == "__main__":
    ft.run(main)
