"""Owner-enabled IPv4 DNS updater. It does not configure inbound networking."""

from ipaddress import IPv4Address
import os
from pathlib import Path
import re
import subprocess
from urllib.parse import urlencode

DUCKDNS_ENDPOINT = "https://www.duckdns.org/update"
DYNU_ENDPOINT = "https://api-ipv4.dynu.com/nic/update"
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
COMMAND = (
    "/usr/bin/curl", "--disable", "--silent", "--fail", "--ipv4", "--proto", "=https",
    "--noproxy", "*", "--connect-timeout", "6", "--max-time", "12", "--max-filesize", "128",
    "--write-out", "\n%{http_code}", "--config", "-",
)


class UpdateError(Exception):
    pass


def read_credential(root: Path, name: str) -> str:
    with (root / name).open("rb") as handle:
        raw = handle.read(129)
    if len(raw) > 128:
        raise ValueError("credential too long")
    return raw.decode("ascii").strip()


def update(hostname: str, token: str, run=subprocess.run, *, provider: str) -> None:
    name = hostname.lower()
    if provider == "dynu":
        if not re.fullmatch(rf"{LABEL}(?:\.{LABEL})+", name):
            raise ValueError("expected one fully qualified Dynu hostname")
        if not re.fullmatch(r"[!-~]{1,128}", token):
            raise ValueError("expected a dedicated Dynu IP update password")
        endpoint = DYNU_ENDPOINT
        params = {"hostname": name, "myipv6": "no", "password": token}
    elif provider == "duckdns":
        name = name.removesuffix(".duckdns.org")
        if not re.fullmatch(LABEL, name):
            raise ValueError("expected one DuckDNS hostname")
        if not re.fullmatch(r"[A-Za-z0-9_-]{20,96}", token):
            raise ValueError("expected a DuckDNS account token")
        endpoint = DUCKDNS_ENDPOINT
        params = {"domains": name, "token": token}
    else:
        raise ValueError("unsupported DDNS provider")
    # Leave IPv4 unset: the provider uses this HTTPS connection's source IPv4.
    # No redirect following, proxy inheritance, secret in argv, or raw logs.
    query = urlencode(params)
    try:
        result = run(COMMAND, input=f'url = "{endpoint}?{query}"\n'.encode("ascii"),
                     env={"LANG": "C"}, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                     timeout=15, check=False)
    except (OSError, subprocess.SubprocessError):
        raise UpdateError("DDNS update did not complete") from None
    body, _, code = result.stdout.rpartition(b"\n")
    if result.returncode or code != b"200":
        raise UpdateError("DDNS provider did not confirm the update")
    if provider == "duckdns" and body.strip() == b"OK":
        return
    if provider == "dynu":
        fields = body.strip().split()
        if fields and fields[0] in (b"good", b"nochg"):
            if len(fields) == 1:
                return
            try:
                if len(fields) == 2 and IPv4Address(fields[1].decode("ascii")):
                    return
            except ValueError:
                pass
    raise UpdateError("DDNS provider did not confirm the update")


def main() -> int:
    try:
        root = Path(os.environ["CREDENTIALS_DIRECTORY"])
        update(read_credential(root, "hostname"), read_credential(root, "token"),
               provider=read_credential(root, "provider"))
    except (OSError, KeyError, ValueError):
        print("HAOS DDNS: missing or invalid owner configuration.")
        return 2
    except UpdateError:
        print("HAOS DDNS: update not confirmed; the timer will retry.")
        return 1
    print("HAOS DDNS: IPv4 update confirmed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
