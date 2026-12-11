import importlib.util
from pathlib import Path
import struct

import pytest

spec = importlib.util.spec_from_file_location("haos_input_fixture", Path(__file__).with_name("haos_input_fixture.py"))
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)


class Stream:
    def __init__(self, inbound):
        self.inbound = bytearray(inbound)
        self.sent = []

    def recv(self, size):
        size = min(size, 3)
        data, self.inbound = self.inbound[:size], self.inbound[size:]
        return bytes(data)

    def sendall(self, data):
        self.sent.append(data)


def test_only_local_fixture_rfb_profile_and_keyboard_sequence():
    wire = Stream(b"RFB 003.008\n\x01\x01" + b"\x00" * 4 + struct.pack(">HH16xI", 2, 1, 0))
    client = fixture.Rfb(wire)
    client.handshake()
    assert [len(x) for x in wire.sent] == [12, 1, 1, 20, 8]
    client.click_center()
    assert wire.sent[-3:] == [struct.pack(">BBHH", 5, flags, 1, 0) for flags in (0, 1, 0)]
    client.type_sample()
    assert wire.sent[-10:] == [struct.pack(">BB2xI", 4, pressed, key)
                               for key in (104, 97, 111, 115, 0xff0d) for pressed in (1, 0)]
    with pytest.raises(ValueError, match="security type"):
        fixture.Rfb(Stream(b"RFB 003.008\n\x01\x02")).handshake()


def frame(*rectangles):
    wire = Stream(struct.pack(">BxH", 0, len(rectangles)) + b"".join(rectangles))
    client = fixture.Rfb(wire)
    client.width, client.height = 2, 1
    return client.frame()


def rect(x, w, data, encoding=0):
    return struct.pack(">HHHHi", x, 0, w, 1, encoding) + data


def test_frame_identity_is_not_changed_by_rectangle_partition_or_order():
    left, right = b"abcd", b"efgh"
    assert frame(rect(0, 2, left + right)) == frame(rect(1, 1, right), rect(0, 1, left))
    assert frame(rect(0, 2, left + right)) != frame(rect(0, 2, right + left))
    with pytest.raises(ValueError, match="partial"):
        frame(rect(0, 1, left))
    with pytest.raises(ValueError, match="non-contiguous"):
        frame(rect(0, 1, left), rect(0, 1, right))


def test_fixture_does_not_run_as_root(monkeypatch, tmp_path):
    file = tmp_path / "marker"
    file.touch()
    monkeypatch.setattr(fixture, "MARKER", file)
    monkeypatch.setattr(fixture.os, "geteuid", lambda: 0)
    with pytest.raises(PermissionError):
        fixture.check_guest()
