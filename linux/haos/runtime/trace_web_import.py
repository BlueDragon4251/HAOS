"""Install diagnostics only: split original startup into fixed, ordered spans."""
import hashlib
from pathlib import Path
import sys

WEB_SHA256 = "dd095ecfe0a8a1dcc9148c170e96efd8eb9a5ce9a3de68d905f0d61024b144a0"
WEB_MARKERS = (
    ("web-config", "from hermes_cli.install_identity import "),
    ("web-fastapi", "try:\n    from fastapi import "),
    ("web-lifecycle", "WEB_DIST = Path("),
    ("web-helpers", "from hermes_cli import web_server_gateway as "),
    ("web-routers", "from hermes_cli.web_routers import ("),
    ("web-register", "app.include_router(_files_routes.router)"),
    ("web-plugins", "\n_mount_plugin_api_routes()\n"),
    ("server-enter", '    _apply_ssh_session_token(ssh_session_token or "")'),
    ("server-uvicorn", "    config, server = _build_uvicorn_server("),
    ('server-uvicorn-done', '    # Flush-on-kill guard'),
    ('server-flush-import', '        from tui_gateway.server import install_exit_flush_signal_handlers'),
    ('server-flush-install', '        install_exit_flush_signal_handlers()'),
    ('server-port-check', '    if _port_bind_conflict(host, port):'),
    ('server-multi-import', '        from tui_gateway.launch_profile_policy import activate_multi_profile_hosting_eagerly'),
    ('server-multi-activate', '        activate_multi_profile_hosting_eagerly()'),
    ("server-run", "    _run_serve(_serve, config, host, port)"),
)
CLI_SHA256 = "3b89b46e67f35398ba0af6b3441172490469702cd0e4e0381ff7e45ea78b2eef"
CLI_MARKERS = (
    ("cli-prep-runtime", "    # Attach gui.log early so dashboard"),
    ("cli-skills", "    _sync_bundled_skills_quietly()\n\n    # Bridge terminal."),
    ("cli-skills-done", "    # Bridge terminal.* config into TERMINAL_*"),
    ("cli-plugins", "    # Load plugins so any DashboardAuthProvider"),
    ("cli-plugins-done", "    # Desktop chat uses the in-process /api/ws gateway"),
    ("cli-dashboard", '    _token_file = getattr(args, "ssh_session_token_file", None)\n    _dashboard_lifecycle_flags'),
    ("cli-dispatch", "    if _try_fast_serve_launch():"),
)


# Fixed probe only; use both process and importing-thread clocks because
# background threads can otherwise make CPU time look like import work.
GATEWAY_TIMING = {
    "server-flush-import": (
        "haos_gateway_wall = time.monotonic_ns()",
        "haos_gateway_process = time.process_time_ns()",
        "haos_gateway_thread = time.thread_time_ns()",
    ),
    "server-flush-install": (
        "haos_gateway_thread_ms = (time.thread_time_ns() - haos_gateway_thread) // 1_000_000",
        "haos_gateway_process_ms = (time.process_time_ns() - haos_gateway_process) // 1_000_000",
        "haos_gateway_wall_ms = (time.monotonic_ns() - haos_gateway_wall) // 1_000_000",
        """print('{"event":"backend.startup-gateway-import","wall_ms":%d,"process_ms":%d,"thread_ms":%d}' """
        """% (haos_gateway_wall_ms, haos_gateway_process_ms, haos_gateway_thread_ms), flush=True)""",
    ),
}



def instrument(source: bytes, expected_sha: str, markers: tuple) -> bytes:
    if hashlib.sha256(source).hexdigest() != expected_sha:
        raise ValueError("unexpected upstream source; review diagnostic spans")
    code = source.decode("utf-8")
    records = []
    for label, anchor in markers:
        if code.count(anchor) != 1:
            raise ValueError("unexpected diagnostic anchor: " + label)
        line_start = code.index(anchor) + int(anchor.startswith("\n"))
        indent = " " * (len(anchor) - len(anchor.lstrip(" ")))
        statement = (f'{indent}if os.environ.get("HERMES_SERVE_HEADLESS") == "1":\n'
                     f'{indent}    print(\'{{"event":"backend.startup","stage":"{label}"}}\', flush=True)\n')
        extra = "".join(f"{indent}    {line}\n" for line in GATEWAY_TIMING.get(label, ()))
        if label == "server-flush-install":
            guard, marker = statement.splitlines(keepends=True)
            statement = f"{indent}if haos_gateway_measure:\n" + extra + guard + marker
        elif label == "server-flush-import":
            statement = (f'{indent}haos_gateway_measure = os.environ.get("HERMES_SERVE_HEADLESS") == "1"\n'
                         f"{indent}if haos_gateway_measure:\n" + statement.splitlines(keepends=True)[1] + extra)
        else:
            statement += extra
        records.append((line_start, statement))
    if [start for start, _ in records] != sorted(start for start, _ in records):
        raise ValueError("unexpected diagnostic anchor ordering")
    for start, statement in reversed(records):
        code = code[:start] + statement + code[start:]
    compile(code, "<pinned-web-import-diagnostic>", "exec")
    return code.encode("utf-8")


if __name__ == "__main__":
    root = Path(sys.argv[1])
    for name, sha, markers in (("web_server.py", WEB_SHA256, WEB_MARKERS),
                               ("main.py", CLI_SHA256, CLI_MARKERS)):
        target = root / name
        target.write_bytes(instrument(target.read_bytes(), sha, markers))
