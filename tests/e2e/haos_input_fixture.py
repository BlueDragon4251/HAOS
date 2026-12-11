"""Marked installed VM only: WayVNC and an independent Unix-socket RFB client."""

import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time

MARKER = Path("/var/lib/haos-acceptance/disposable-ci-guest")
SAMPLE = "haos"


def check_guest():
    mark = MARKER.lstat()
    if (os.geteuid() == 0 or not stat.S_ISREG(mark.st_mode) or mark.st_uid != 0
            or mark.st_mode & 0o022 or Path("/sys/class/dmi/id/product_name").read_text().strip() != "haos-acceptance"):
        raise PermissionError("not a marked observer guest")


class Rfb:
    """The small raw-frame RFB 3.8 subset used by this local test client."""

    def __init__(self, stream):
        self.stream = stream

    def read(self, length):
        data = bytearray()
        while len(data) < length:
            chunk = self.stream.recv(min(length - len(data), 65536))
            if not chunk:
                raise EOFError
            data.extend(chunk)
        return bytes(data)

    def handshake(self):
        if self.read(12) != b"RFB 003.008\n":
            raise ValueError("unexpected RFB version")
        self.stream.sendall(b"RFB 003.008\n")
        count = self.read(1)[0]
        if not count or 1 not in self.read(count):
            raise ValueError("unexpected local security type")
        self.stream.sendall(b"\x01")
        if self.read(4) != b"\x00" * 4:
            raise ValueError("security negotiation failed")
        self.stream.sendall(b"\x01")
        self.width, self.height, name_len = struct.unpack(">HH16xI", self.read(24))
        if not (1 <= self.width <= 4096 and 1 <= self.height <= 4096 and name_len <= 4096):
            raise ValueError("unexpected RFB dimensions")
        self.read(name_len)
        self.stream.sendall(struct.pack(">B3xBBBBHHHBBB3x", 0, 32, 24, 0, 1, 255, 255, 255, 16, 8, 0))
        self.stream.sendall(struct.pack(">BBHi", 2, 0, 1, 0))

    def frame(self):
        self.stream.sendall(struct.pack(">BBHHHH", 3, 0, 0, 0, self.width, self.height))
        kind = self.read(1)[0]
        while kind == 2:  # Bell, no payload.
            kind = self.read(1)[0]
        if kind != 0:
            raise ValueError("unexpected update message")
        count, = struct.unpack(">xH", self.read(3))
        if not 1 <= count <= 64:
            raise ValueError("unexpected rectangle count")
        # Canonical pixels, not the server's rectangle order or partition.
        image = bytearray(self.width * self.height * 4)
        rows = [[] for _ in range(self.height)]
        pixels = 0
        for _ in range(count):
            x, y, w, h, encoding = struct.unpack(">HHHHi", self.read(12))
            pixels += w * h
            if (encoding != 0 or not w or not h or x + w > self.width or y + h > self.height
                    or pixels > self.width * self.height):
                raise ValueError("unexpected rectangle")
            data = self.read(w * h * 4)
            for i in range(h):
                rows[y + i].append((x, x + w))
                begin = (self.width * (y + i) + x) * 4
                image[begin:begin + w * 4] = data[i * w * 4:(i + 1) * w * 4]
        for row in rows:
            edge = 0
            for left, right in sorted(row):
                if left != edge:
                    raise ValueError("non-contiguous framebuffer")
                edge = right
            if edge != self.width:
                raise ValueError("partial framebuffer")
        return hashlib.sha256(image).digest()

    def click_center(self):
        for buttons in (0, 1, 0):
            self.stream.sendall(struct.pack(">BBHH", 5, buttons, self.width // 2, self.height // 2))

    def type_sample(self):
        for key in [*(ord(c) for c in SAMPLE), 0xff0d]:
            for pressed in (1, 0):
                self.stream.sendall(struct.pack(">BB2xI", 4, pressed, key))


def wait_for(predicate, seconds=10):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.1)
    return False


@contextlib.contextmanager
def process(args, env):
    with subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as child:
        try:
            yield child
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill()


def target(directory):
    import gi
    gi.require_version("Gtk", "4.0")
    from gi.repository import Gio, GLib, Gtk

    app = Gtk.Application(application_id="org.haos.InputFixture", flags=Gio.ApplicationFlags.NON_UNIQUE)

    def activate(app):
        win = Gtk.ApplicationWindow(application=app)
        button = Gtk.Button(label="HAOS input test")
        entry = Gtk.Entry()
        stack = Gtk.Stack()
        stack.add_named(button, "button")
        stack.add_named(entry, "entry")
        stack.set_visible_child(button)
        win.set_child(stack)

        def clicked(_):
            (directory / "clicked").touch()
            stack.set_visible_child(entry)
            entry.grab_focus()

        def submitted(widget):
            if (directory / "clicked").exists() and widget.get_text() == SAMPLE:
                (directory / "typed").touch()

        def ready():
            if win.get_mapped() and win.is_fullscreen():
                (directory / "ready").touch()
                return False
            return True

        button.connect("clicked", clicked)
        entry.connect("activate", submitted)
        win.fullscreen()
        win.present()
        GLib.timeout_add(100, ready)

    app.connect("activate", activate)
    return app.run([sys.argv[0]])


def fixture(report):
    runtime = Path(f"/run/user/{os.getuid()}")
    info = runtime.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        return
    candidates = []
    for path in runtime.glob("niri.*.sock"):
        match = re.fullmatch(r"niri\.(wayland-[0-9]+)\.[0-9]+\.sock", path.name)
        mark = path.lstat()
        if match and stat.S_ISSOCK(mark.st_mode) and mark.st_uid == os.getuid():
            candidates.append(match[1])
    if len(candidates) != 1:
        return
    display = (runtime / candidates[0]).lstat()
    if not stat.S_ISSOCK(display.st_mode) or display.st_uid != os.getuid():
        return
    env = {"PATH": "/usr/sbin:/usr/bin", "LANG": "C.UTF-8", "HOME": os.environ["HOME"],
           "XDG_RUNTIME_DIR": str(runtime), "WAYLAND_DISPLAY": candidates[0],
           "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime}/bus",
           "GDK_BACKEND": "wayland", "GSK_RENDERER": "cairo"}
    report["stage"] = "registry"
    registry = subprocess.run(["/usr/bin/wayland-info"], env=env, capture_output=True,
                              text=True, timeout=5, check=True).stdout
    interfaces = set(re.findall(r"^[ \t]*interface: '([a-z0-9_]+)'", registry, re.M))
    report.update(capture_protocol=("zwlr_screencopy_manager_v1" in interfaces
                                    or {"ext_image_copy_capture_manager_v1",
                                        "ext_output_image_capture_source_manager_v1"} <= interfaces),
                  pointer_protocol="zwlr_virtual_pointer_manager_v1" in interfaces,
                  keyboard_protocol="zwp_virtual_keyboard_manager_v1" in interfaces)
    if not all(report[key] for key in ("capture_protocol", "pointer_protocol", "keyboard_protocol")):
        return
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir=runtime, prefix="hi-") as tmp:
        directory = Path(tmp)
        endpoint = directory / "rfb"
        config = directory / "config"
        config.write_text("")  # Do not import an existing user/server config.
        report["stage"] = "target"
        with process(["/usr/bin/python3", "-I", __file__, "--target", str(directory)], env):
            if not wait_for((directory / "ready").is_file, 20):
                return
            report["stage"] = "server"
            args = ["/usr/bin/wayvnc", "--unix-socket", "--config", str(config),
                    "--socket", str(directory / "control"), str(endpoint)]
            with process(args, env):
                if not wait_for(endpoint.is_socket, 10):
                    return
                with socket.socket(socket.AF_UNIX) as stream:
                    stream.settimeout(8)
                    stream.connect(str(endpoint))
                    report["stage"] = "rfb"
                    client = Rfb(stream)
                    client.handshake()
                    report["stage"] = "capture"
                    before = client.frame()
                    report["frame"] = True
                    report["stage"] = "click"
                    client.click_center()
                    report["click"] = wait_for((directory / "clicked").is_file, 8)
                    if not report["click"]:
                        return
                    report["stage"] = "type"
                    client.type_sample()
                    report["typed"] = wait_for((directory / "typed").is_file, 8)
                    report["stage"] = "changed-frame"
                    report["changed_frame"] = client.frame() != before
                    report["stage"] = "complete"


def main():
    check_guest()
    if len(sys.argv) == 3 and sys.argv[1] == "--target":
        path = Path(sys.argv[2])
        if path.parent != Path(f"/run/user/{os.getuid()}") or not re.fullmatch(r"hi-[a-z0-9_]+", path.name):
            raise PermissionError("not a fixture directory")
        return target(path)
    if len(sys.argv) != 1:
        raise ValueError("unknown fixture mode")
    report = dict(stage="session", capture_protocol=False, pointer_protocol=False, keyboard_protocol=False,
                  frame=False, click=False, typed=False, changed_frame=False)
    try:
        fixture(report)
    except (OSError, EOFError, ValueError, subprocess.SubprocessError):
        pass
    print("HAOS_INPUT_FIXTURE=" + json.dumps(report, separators=(",", ":")), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
