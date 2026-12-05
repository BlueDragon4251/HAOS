"""Owner-enabled IPv4 DNS updater. It does not configure inbound networking."""

import os
from pathlib import Path
import re
import subprocess
from urllib.parse import urlencode

UPDATE_ENDPOINT = "https://www.duckdns.org/update"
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


def update(hostname: str, token: str, run=subprocess.run) -> None:
    name = hostname.lower().removesuffix(".duckdns.org")
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", name):
        raise ValueError("expected one DuckDNS hostname")
    if not re.fullmatch(r"[A-Za-z0-9_-]{20,96}", token):
        raise ValueError("expected a DuckDNS account token")
    # Leave ip unset: DuckDNS uses this HTTPS connection's source IPv4.
    # No redirect following, proxy inheritance, secret in argv, or raw logs.
    query = urlencode({"domains": name, "token": token})
    try:
        result = run(COMMAND, input=f'url = "{UPDATE_ENDPOINT}?{query}"\n'.encode("ascii"),
                     env={"LANG": "C"}, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                     timeout=15, check=False)
    except (OSError, subprocess.SubprocessError):
        raise UpdateError("DuckDNS update did not complete") from None
    body, _, code = result.stdout.rpartition(b"\n")
    if result.returncode or code != b"200" or body.strip() != b"OK":
        raise UpdateError("DuckDNS did not confirm the update")


def main() -> int:
    try:
        root = Path(os.environ["CREDENTIALS_DIRECTORY"])
        update(read_credential(root, "hostname"), read_credential(root, "token"))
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
