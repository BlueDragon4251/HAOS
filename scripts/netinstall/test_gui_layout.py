#!/usr/bin/env python3
"""Headless test of responsive geometry and always-available console path."""
import ast
import importlib.util
import os
from pathlib import Path
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent


class KioskLayoutTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gui = (HERE / "haos-gui.py").read_text()
        cls.ks = (HERE / "build-live-ks.py").read_text()
        cls.session = (HERE / "haos-xsession.sh").read_text()
        tree = ast.parse(cls.gui)
        method = next(item for item in tree.body if isinstance(item, ast.FunctionDef)
                      and item.name == "layout_for_screen")
        program = ast.Module(body=[method], type_ignores=[])
        ns = {}
        exec(compile(program, str(HERE / "haos-gui.py"), "exec"), ns)
        cls.layout = staticmethod(ns["layout_for_screen"])

    def test_small_uefi_resolution(self):
        c = self.layout(640, 480)
        self.assertTrue(c["compact"])
        self.assertLessEqual(c["heading"], 22)
        self.assertLessEqual(c["padx"], 24)
        self.assertLessEqual(c["pady"], 16)

    def test_normal_resolution(self):
        self.assertFalse(self.layout(1920, 1080)["compact"])

    def test_no_fixed_geometry(self):
        self.assertNotIn('geometry("1200x740")', self.gui)
        self.assertIn('self.winfo_screenwidth()', self.gui)
        self.assertIn('self.winfo_screenheight()', self.gui)
        self.assertIn('self.focus_force()', self.gui)

    def test_keyboard_shortcuts(self):
        for key in ('<KeyPress-1>', '<KeyPress-2>', '<F2>', '<F3>', '<F12>', '<Control-Shift-D>'):
            self.assertIn(key, self.gui)
        self.assertIn('self.stable_button.focus_force()', self.gui)

    def test_console_emergency_mode(self):
        self.assertIn('haos-installer-console.service', self.ks)
        self.assertIn('TTYPath=/dev/tty2', self.ks)
        self.assertIn('systemctl enable haos-installer-console.service', self.ks)

    def test_keyboard_layout_selector(self):
        self.assertIn('self.bind("<F4>", self.cycle_keyboard)', self.gui)
        self.assertIn('("Deutsch (AT)", "at")', self.gui)
        self.assertIn('setxkbmap', self.gui)
        self.assertIn("keyboard --vckeymap=de --xlayouts=at", self.ks)
        self.assertIn("setxkbmap -layout at", self.session)

    def test_large_live_root_image_and_download_progress(self):
        self.assertIn("part / --fstype=ext4 --size=16384", self.ks)
        wizard = (HERE / "haos-dev-wizard.py").read_text()
        self.assertIn("ttk.Progressbar", wizard)
        self.assertIn("progress=self.report_progress", wizard)
        self.assertIn("class Wizard", wizard)
        self.assertIn("self.versions[sel[0]]", wizard)
        self.assertIn('height=entries', wizard)

    def test_read_only_storage_diagnostics(self):
        self.assertIn('self.bind("<F5>", self.open_storage_diagnostics)', self.gui)
        self.assertIn("haos-storage-diagnostics.sh", self.gui)
        self.assertIn("haos-storage-diagnostics.sh", self.ks)

    def test_wizard_has_route_diagnostics_and_safe_wifi_repair(self):
        wizard = (HERE / "haos-dev-wizard.py").read_text()
        self.assertIn("def show_network_details(self):", wizard)
        self.assertIn("def prefer_wifi_route(self):", wizard)
        self.assertIn("core.prefer_wifi_internet", wizard)
        self.assertIn("Netzwerkdiagnose anzeigen", wizard)

    def test_dns_health_probe_visible(self):
        self.assertIn('"/usr/bin/getent", "ahostsv4", "ghcr.io"', self.gui)
        self.assertIn('DNS not ready - F3', self.gui)

    def test_graphical_installer_both_channels(self):
        self.assertIn('self.open_wizard("--dev")', self.gui)
        self.assertIn('self.open_wizard("--stable")', self.gui)
        for filename in ("haos-dev-wizard.py", "haos_install_core.py"):
            self.assertIn(filename, self.ks)

    def test_nmtui_is_not_executed_through_bash(self):
        self.assertIn('else [path, *args]', self.gui)

    def test_input_stack(self):
        for package in ('openbox', 'xorg-x11-drv-evdev', 'xorg-x11-drv-libinput', 'xrandr'):
            self.assertIn(package, self.ks)
        self.assertIn('openbox --sm-disable', self.session)
        self.assertIn('/proc/bus/input/devices', self.session)


@unittest.skipUnless(os.environ.get("DISPLAY"), "requires a test display")
class WizardActionLayoutTests(unittest.TestCase):
    def test_network_and_error_actions_fit_on_screen(self):
        spec = importlib.util.spec_from_file_location("haos_dev_wizard", HERE / "haos-dev-wizard.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        with mock.patch.object(mod.Wizard, "verify_network"), mock.patch.object(mod.core, "RegistrySession"):
            wizard = mod.Wizard("dev")
        self.addCleanup(wizard.destroy)
        self.assertIn("HAOS", wizard.title())
        check_wifi = "WLAN für Internet bevorzugen"
        scenarios = [
            (None, check_wifi),
            (mod.core.InstallerError("GHCR Timeout"), check_wifi),
            (mod.core.CertificateTimeError("GHCR: Zertifikat noch nicht gültig"),
             "Datum und Uhrzeit einstellen"),
        ]
        for error, expected in scenarios:
            with self.subTest(error=error):
                if error is not None:
                    wizard.error(error, wizard.page_network)
                wizard.update()
                actions = wizard.actions.winfo_children()
                self.assertIn(expected, [btn.cget("text") for btn in actions])
                self.assertTrue(wizard.content.winfo_ismapped())
                for btn in actions:
                    self.assertTrue(btn.winfo_ismapped())
                    self.assertGreaterEqual(btn.winfo_width(), btn.winfo_reqwidth())
                    self.assertGreaterEqual(btn.winfo_height(), btn.winfo_reqheight())
                    self.assertLessEqual(btn.winfo_rootx() + btn.winfo_width(),
                                         wizard.winfo_screenwidth())
                    self.assertLessEqual(btn.winfo_rooty() + btn.winfo_height(),
                                         wizard.winfo_screenheight())


if __name__ == "__main__":
    unittest.main()
