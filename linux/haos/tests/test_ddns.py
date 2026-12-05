from pathlib import Path
import subprocess
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from haos import ddns

TOKEN = "12345678-1234-1234-1234-123456789abc"
ROOT = Path(__file__).resolve().parents[1]


def test_ipv4_request_keeps_token_off_argument_list():
    run = Mock(return_value=SimpleNamespace(returncode=0, stdout=b"OK\n200"))
    ddns.update("Example.duckdns.org", TOKEN, run=run)
    (argv,), options = run.call_args
    assert argv[:2] == ("/usr/bin/curl", "--disable")
    assert "--ipv4" in argv and "--location" not in argv
    assert TOKEN not in " ".join(argv)
    assert options["env"] == {"LANG": "C"}
    assert options["stderr"] == subprocess.DEVNULL and options["timeout"] == 15
    assert options["input"] == f'url = "https://www.duckdns.org/update?domains=example&token={TOKEN}"\n'.encode()


@pytest.mark.parametrize("name,token", [("", TOKEN), ("wrong.example", TOKEN), ("a,b", TOKEN),
                                         ('x"\nheader', TOKEN), ("x", TOKEN + "\n")])
def test_bad_configuration_does_not_send_request(name, token):
    run = Mock()
    with pytest.raises(ValueError):
        ddns.update(name, token, run=run)
    run.assert_not_called()


@pytest.mark.parametrize("returncode,reply", [(0, b"OK\n302"), (0, b"KO\n200"), (1, b"OK\n200")])
def test_no_success_for_redirect_bad_reply_or_nonzero_exit(returncode, reply):
    with pytest.raises(ddns.UpdateError, match="did not confirm"):
        ddns.update("example", TOKEN, run=Mock(return_value=SimpleNamespace(returncode=returncode, stdout=reply)))


def test_service_is_opt_in_and_does_not_enable_a_listener():
    install = (ROOT / "install.sh").read_text()
    service = (ROOT / "haos-ddns.service").read_text()
    assert "enable haos-ddns" not in install
    assert "DynamicUser=yes" in service
    assert "LoadCredential=token:/etc/haos/ddns/token" in service
    assert "ConditionPathExists=/etc/haos/ddns/hostname" in service
    assert not (ROOT / "haos-ddns.socket").exists()
