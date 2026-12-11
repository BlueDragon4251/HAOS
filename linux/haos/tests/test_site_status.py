import pytest

from haos.site_status import detect_site, read_profiles, status


def link(name, address, length=24, connected=True):
    return {"ifname": name, "flags": ["UP", "LOWER_UP"] if connected else ["UP"],
            "addr_info": [{"family": "inet", "scope": "global", "local": address, "prefixlen": length}]}


PROFILES = read_profiles({"version": 1, "sites": {"home": "10.11.20.0/24", "second": "10.11.21.0/24"}})


def test_same_host_moves_without_using_vpn_or_disconnected_link():
    physical = {"eno1", "wlp2s0"}.__contains__
    assert detect_site(PROFILES, [link("eno1", "10.11.20.5")], physical)["site"] == "home"
    assert detect_site(PROFILES, [link("eno1", "10.11.20.5", connected=False),
                                  link("wlp2s0", "10.11.21.6"), link("tailscale0", "10.11.20.6")],
                       physical) == {"status": "matched", "site": "second"}


def test_unknown_or_ambiguous_network_never_selects_site():
    left, right = link("eno1", "10.11.20.6"), link("wlp2s0", "10.11.21.6")
    assert detect_site(PROFILES, [left, right], lambda _: True) == {"status": "ambiguous", "site": None}
    assert detect_site(PROFILES, [link("eno1", "10.11.20.6", 23)], lambda _: True)["status"] == "unknown"
    assert detect_site(PROFILES, [left], lambda _: False)["status"] == "unknown"
    assert detect_site(PROFILES, [left, link("wlp2s0", "10.250.4.3")], lambda _: True)["status"] == "ambiguous"


@pytest.mark.parametrize("subnet", ["10.11.20.64/26", "8.8.8.0/24", "100.64.5.0/24", "10.11.22.1/24", "fd00::/64"])
def test_disallowed_profile(subnet):
    with pytest.raises(ValueError):
        read_profiles({"version": 1, "sites": {"home": "10.11.20.0/24", "other": subnet}})


def test_unconfigured_never_invokes_network_tools(monkeypatch):
    def missing(_path):
        raise FileNotFoundError
    monkeypatch.setattr("haos.site_status.trusted_json", missing)
    assert status() == {"status": "unconfigured", "site": None}


def test_owner_cli_prints_result(monkeypatch, capsys):
    import json
    from haos.owner import main

    monkeypatch.setattr("sys.argv", ["haos-owner", "site-status"])
    monkeypatch.setattr("haos.owner.os.geteuid", lambda: 0)
    monkeypatch.setattr("haos.site_status.status", lambda: {"status": "matched", "site": "second"})
    main()
    assert json.loads(capsys.readouterr().out) == {"status": "matched", "site": "second"}
