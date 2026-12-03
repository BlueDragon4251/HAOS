import os
from types import SimpleNamespace
from pathlib import Path
import pytest

from haos import normal_profile


def test_non_root_cannot_control_locked_observer(monkeypatch):
    monkeypatch.setattr(normal_profile.os, "geteuid", lambda: 1000)
    with pytest.raises(PermissionError):
        normal_profile.configure_name("Me")
    with pytest.raises(PermissionError):
        normal_profile.name_exists()
    with pytest.raises(PermissionError):
        normal_profile.mark_ready()


def test_fixed_observer_identity_is_not_attacker_selectable(monkeypatch):
    monkeypatch.setattr(normal_profile.os, "geteuid", lambda: 0)
    monkeypatch.setattr(normal_profile.pwd, "getpwnam",
                        lambda who: SimpleNamespace(pw_uid=0, pw_gid=0, pw_dir="/root"))
    with pytest.raises(PermissionError):
        normal_profile.configure_name("A")


def test_region_validation_before_untrusted_path_write(monkeypatch):
    monkeypatch.setattr(normal_profile, "_observer",
                        lambda: SimpleNamespace(pw_uid=1001, pw_gid=1001))
    with pytest.raises(ValueError):
        normal_profile.configure_region("incorrect", "at")
    with pytest.raises(ValueError):
        normal_profile.configure_region("de_AT.UTF-8", "XWAYLAND")


def test_display_name_bounded(monkeypatch):
    monkeypatch.setattr(normal_profile, "_observer",
                        lambda: SimpleNamespace(pw_uid=1001, pw_gid=1001))
    for name in ("", "bad\nline", "X" * 80, "\u007f"):
        with pytest.raises(ValueError):
            normal_profile.configure_name(name)


def test_no_symlink_or_world_writable_config_can_be_replaced(tmp_path, monkeypatch):
    fake = SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid())
    monkeypatch.setattr(normal_profile, "HOME", tmp_path)
    target = tmp_path / ".config"
    target.symlink_to(tmp_path)
    with pytest.raises(PermissionError):
        normal_profile._directory(target, fake)
    target.unlink()
    target.mkdir(mode=0o777)
    target.chmod(0o777)
    with pytest.raises(PermissionError):
        normal_profile._directory(target, fake)


def test_existing_user_data_preserved_when_marking_ready(tmp_path, monkeypatch):
    fake = SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid())
    monkeypatch.setattr(normal_profile, "HOME", tmp_path)
    monkeypatch.setattr(normal_profile, "_observer", lambda: fake)
    (tmp_path / ".config").mkdir(mode=0o700)
    (tmp_path / ".config/herald-os").mkdir(mode=0o700)
    (tmp_path / ".config/herald-os/name").write_text("Existing person\n")
    assert normal_profile.name_exists()
    old = tmp_path / ".config/herald-os/setup-done"
    old.write_text("keep existing contents")
    normal_profile.mark_ready()
    assert old.read_text() == "keep existing contents"


@pytest.mark.parametrize("layout,accepted", [
    ("traditional", True),
    ("bootc", True),
    ("separate", False),
    ("leaf-symlink", False),
    ("missing", False),
    ("unrelated", False),
])
def test_passwd_home_accepts_only_the_existing_bootc_alias(tmp_path, monkeypatch, layout, accepted):
    home = tmp_path / "home"
    var_home = tmp_path / "var/home"
    var_home.mkdir(parents=True)
    (var_home / "hermes").mkdir()
    if layout == "separate":
        (home / "hermes").mkdir(parents=True)
    elif layout == "leaf-symlink":
        home.mkdir()
        (home / "hermes").symlink_to(var_home / "hermes", target_is_directory=True)
    elif layout != "missing":
        home.symlink_to(var_home, target_is_directory=True)
    fixed, bootc = home / "hermes", var_home / "hermes"
    monkeypatch.setattr(normal_profile, "HOME", fixed)
    monkeypatch.setattr(normal_profile, "BOOTC_HOME", bootc)
    monkeypatch.setattr(normal_profile.os, "geteuid", lambda: 0)
    entry = SimpleNamespace(pw_uid=1001, pw_gid=1001, pw_dir=str(
        fixed if layout == "traditional" else tmp_path / "elsewhere" if layout == "unrelated" else bootc))
    monkeypatch.setattr(normal_profile.pwd, "getpwnam", lambda user: entry)
    if accepted:
        assert normal_profile._observer() is entry
        for uid, gid in [(999, 1001), (1001, 0)]:
            entry.pw_uid, entry.pw_gid = uid, gid
            with pytest.raises(PermissionError):
                normal_profile._observer()
    else:
        with pytest.raises(PermissionError):
            normal_profile._observer()


def test_bootc_alias_uses_existing_observer_profile_without_moving_it(tmp_path, monkeypatch):
    var_home = tmp_path / "var/home"
    bootc = var_home / "hermes"
    profile = bootc / ".config/herald-os"
    profile.mkdir(parents=True)
    (tmp_path / "home").symlink_to(var_home, target_is_directory=True)
    fixed = tmp_path / "home/hermes"
    monkeypatch.setattr(normal_profile, "HOME", fixed)
    monkeypatch.setattr(normal_profile, "BOOTC_HOME", bootc)
    entry = SimpleNamespace(pw_uid=max(os.getuid(), 1000), pw_gid=max(os.getgid(), 1), pw_dir=str(bootc))
    # The fixture directory belongs to the test process. Stub host owner
    # mutation; real owner/mode enforcement has a separate regression above.
    monkeypatch.setattr(normal_profile.os, "geteuid", lambda: 0)
    monkeypatch.setattr(normal_profile.pwd, "getpwnam", lambda user: entry)
    monkeypatch.setattr(normal_profile, "_directory", lambda path, owner: (
        pytest.fail("profile write escaped the fixed home") if path != fixed / ".config/herald-os" else None))
    monkeypatch.setattr(normal_profile.os, "fchown", lambda *args: None)
    (profile / "user-file").write_text("keep")
    assert normal_profile.configure_name("Nico") == {"display_name_configured": True}
    assert (profile / "name").read_text() == "Nico\n"
    assert (profile / "user-file").read_text() == "keep"
