"""Install diagnostics only: split the original import into fixed, ordered spans."""
import hashlib
from pathlib import Path
import sys

PINNED_SHA256 = "dd095ecfe0a8a1dcc9148c170e96efd8eb9a5ce9a3de68d905f0d61024b144a0"
MARKERS = (
    ("web-config", "from hermes_cli.install_identity import "),
    ("web-fastapi", "try:\n    from fastapi import "),
    ("web-lifecycle", "WEB_DIST = Path("),
    ("web-helpers", "from hermes_cli import web_server_gateway as "),
    ("web-routers", "from hermes_cli.web_routers import ("),
    ("web-register", "app.include_router(_files_routes.router)"),
    ("web-plugins", "\n_mount_plugin_api_routes()\n"),
)


def instrument(source: bytes) -> bytes:
    if hashlib.sha256(source).hexdigest() != PINNED_SHA256:
        raise ValueError("unexpected upstream web_server.py; review diagnostic spans")
    code = source.decode("utf-8")
    records = []
    for label, anchor in MARKERS:
        if code.count(anchor) != 1:
            raise ValueError("unexpected diagnostic anchor: " + label)
        line_start = code.index(anchor) + int(anchor.startswith("\n"))
        statement = (f'if os.environ.get("HERMES_SERVE_HEADLESS") == "1":\n'
                     f'    print(\'{{"event":"backend.startup","stage":"{label}"}}\', flush=True)\n')
        records.append((line_start, statement))
    if [start for start, _ in records] != sorted(start for start, _ in records):
        raise ValueError("unexpected diagnostic anchor ordering")
    for start, statement in reversed(records):
        code = code[:start] + statement + code[start:]
    compile(code, "<pinned-web-import-diagnostic>", "exec")
    return code.encode("utf-8")


if __name__ == "__main__":
    target = Path(sys.argv[1])
    target.write_bytes(instrument(target.read_bytes()))
