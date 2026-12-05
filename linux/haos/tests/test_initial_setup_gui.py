from haos.initial_setup_gui import session_allowed

def test_reject_remote_regular_users_and_reused_wayland_sessions():
    safe = {"HAOS_TRUSTED_SETUP": "1", "DISPLAY": ":8"}
    assert session_allowed(safe, uid=0)
    assert not session_allowed(safe, uid=1000)
    assert not session_allowed({**safe, "DISPLAY": ":0"}, uid=0)
    assert not session_allowed({**safe, "SSH_CONNECTION": "1 2 3 4"}, uid=0)
    assert not session_allowed({**safe, "WAYLAND_DISPLAY": "wayland-0"}, uid=0)
    assert not session_allowed({"DISPLAY": ":8"}, uid=0)

def test_preview_is_limited_to_the_local_setup_display(monkeypatch):
    from unittest.mock import Mock
    from haos import initial_setup_gui as gui

    runner = Mock()
    monkeypatch.setattr(gui.subprocess, "run", runner)
    monkeypatch.setattr(gui, "session_allowed", lambda: False)
    import pytest
    with pytest.raises(PermissionError):
        gui.apply_setup_keyboard("us")
    monkeypatch.setattr(gui, "session_allowed", lambda: True)
    with pytest.raises(ValueError):
        gui.apply_setup_keyboard("us -option unsafe")
    runner.assert_not_called()
    assert gui.apply_setup_keyboard("us")
    runner.assert_called_once_with(
        ["/usr/bin/setxkbmap", "-layout", "us"], check=True,
        timeout=8, capture_output=True,
        env={"DISPLAY": ":8", "XAUTHORITY": "/run/haos-setup-display/Xauthority",
             "PATH": "/usr/bin:/bin", "LANG": "C"},
    )
    assert set(gui.SETUP_LAYOUTS.values()) == set(gui.CONSOLE_MAP)
