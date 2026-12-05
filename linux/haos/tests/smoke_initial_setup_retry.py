"""Nonprivileged Tk smoke test: reject bad input, then retry in the same form."""
from types import SimpleNamespace
import tkinter as tk
from unittest.mock import patch

from haos import initial_setup, owner
from haos.initial_setup_gui import Wizard


def main():
    events = []
    layouts = []
    codes = [f"fixture-code-{n}" for n in range(10)]

    def account_status():
        created = "enroll" in events
        return dict(owner=created, recovery=created, complete=False, pending=created)

    def enroll(username, password, *, initial_only):
        assert username == "localadmin" and initial_only
        assert password == "Fixture passphrase for Tk smoke tests only"
        events.append("enroll")
        return {"username": username}

    with (
        patch.multiple(
            initial_setup,
            require_root=lambda: None,
            owners=lambda: [],
            account_status=account_status,
            setup_in_progress=lambda: False,
            mark_pending=lambda: events.append("pending"),
            enroll=enroll,
            enrolled_owner=lambda username: SimpleNamespace(pw_name=username, pw_uid=1001),
            RecoveryCodes=lambda: SimpleNamespace(issue=lambda uid: codes.copy()),
        ),
        patch.object(initial_setup.subprocess, "run", lambda *a, **kw: events.append("stop")),
        patch("haos.initial_setup_gui.apply_setup_keyboard",
              lambda layout: layouts.append(layout) or True),
        patch.multiple(owner, stopped=lambda: None, audit=lambda *a: None),
    ):
        wizard = Wizard(tk)
        try:
            wizard.root.update_idletasks()
            fields = [child for child in wizard.content.winfo_children() if isinstance(child, tk.Entry)]
            [create] = [
                child for child in wizard.content.winfo_children()
                if isinstance(child, tk.Button) and child.cget("text") == "Administrator sicher erstellen"
            ]
            username, password, repeated = fields
            username.insert(0, "localadmin")
            [picker] = [child for child in wizard.content.winfo_children() if isinstance(child, tk.OptionMenu)]
            picker["menu"].invoke(2)
            [apply] = [child for child in wizard.content.winfo_children()
                       if isinstance(child, tk.Button) and child.cget("text") == "Tastatur fürs Setup übernehmen"]
            password.insert(0, "typed before changing")
            repeated.insert(0, "typed before changing")
            apply.invoke()
            assert layouts == ["us"] and not events
            assert username.get() == "localadmin"
            assert password.get() == repeated.get() == ""
            assert "Englisch (USA)" in wizard.status.cget("text")
            for field in (password, repeated):
                field.insert(0, "too short")
            create.invoke()
            assert not events, f"invalid input caused system actions: {events}"
            assert "Mindestanforderungen" in wizard.status.cget("text")
            assert username.get() == "localadmin", "retry must preserve the username"
            assert password.get() == repeated.get() == "", "failed inputs must be cleared"

            for field in (password, repeated):
                field.insert(0, "Fixture passphrase for Tk smoke tests only")
            create.invoke()
            assert events == ["stop", "pending", "enroll"], events
            [recovery] = [child for child in wizard.content.winfo_children() if isinstance(child, tk.Text)]
            assert recovery.get("1.0", "end-1c").splitlines() == codes
        finally:
            wizard.root.destroy()


if __name__ == "__main__":
    main()
