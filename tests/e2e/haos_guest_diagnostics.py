#!/usr/bin/env python3
"""Report failed services and shut down only an explicitly disposable CI guest."""

import json
import os
import re
import subprocess
from pathlib import Path

ROOT = Path("/var/lib/haos-acceptance")
UNITS = ("herald-os-firstboot.service", "haos-network.service", "haos-policy.service", "haos-hermes.service",
         "haos-controller.service", "haos-observer-security.service", "greetd.service", "haos-acceptance.service")


def require_disposable_guest():
    if os.geteuid() != 0:
        raise PermissionError("guest diagnostics require root")
    if Path("/sys/class/dmi/id/product_name").read_text().strip() != "haos-acceptance":
        raise PermissionError("diagnostics may run only in the acceptance VM")
    if not (ROOT / "disposable-ci-guest").is_file():
        raise PermissionError("missing disposable guest marker")


def collect():
    # Fixed commands only. Never dump process environments, credentials or config.
    commands = [("resolver path metadata", ["namei", "--long", "/etc/resolv.conf"]),
        ("unit states", ["systemctl", "show", *UNITS,
        "--property=Id,LoadState,ActiveState,SubState,Result,ExecMainCode,ExecMainStatus,NRestarts,ConditionResult,MainPID,CPUUsageNSec,MemoryCurrent,TasksCurrent"]),
        # A combined journal can hide the backend's earlier startup behind the
        # owner's expected negative authentication tests. Keep its own bounded
        # journal and filesystem measurements distinct, without argv or env.
        ("backend startup journal", ["journalctl", "--boot", "--no-pager", "--output=short-monotonic", "--lines=120",
                                     "--unit", "haos-hermes.service"]),
        ("fixed filesystem capacity", ["df", "--block-size=1", "--output=target,fstype,size,avail", "/", "/var", "/sysroot"]),
        ("backend listener", ["ss", "--listening", "--tcp", "--numeric", "sport", "=", ":9119"]),
        ("backend lifecycle", ["journalctl", "--boot", "--no-pager", "--output=cat", "--lines=24", "--reverse",
            "--unit=haos-hermes.service", "--invocation=0",
            "--grep=backend[.]startup-stack|app-lifespan-(enter|ready)|Waiting for application startup[.]|Application startup (complete|failed)[.]"]),
        ("service journal", ["journalctl", "--boot", "--no-pager", "--output=short-monotonic", "--lines=120",
                             *[argument for unit in UNITS for argument in ("--unit", unit)]])]
    # Also redact the per-machine backend credential if a dependency logs it.
    token = Path("/etc/haos/backend-token")
    secret = token.read_text().strip() if token.is_file() else ""
    reports = []
    for label, args in commands:
        try:
            result = subprocess.run(args, capture_output=True, text=True, timeout=20, check=False)
            output = result.stdout + result.stderr
            if secret:
                output = output.replace(secret, "[REDACTED]")
            reports.append({"name": label, "returncode": result.returncode, "output": output[-48000:]})
        except (OSError, subprocess.TimeoutExpired) as error:
            reports.append({"name": label, "error": type(error).__name__})
    return reports


def backend_summary(reports):
    outputs = {row["name"]: row["output"] for row in reports if row.get("returncode") == 0}
    properties = {}
    for unit in re.split(r"\n\s*\n", outputs.get("unit states", "").strip()):
        fields = dict(line.split("=", 1) for line in unit.splitlines() if "=" in line)
        if fields.get("Id") == "haos-hermes.service":
            properties = fields
            break
    choices = {
        "ActiveState": {"active", "inactive", "failed", "activating", "deactivating", "reloading"},
        "SubState": {"running", "dead", "failed", "auto-restart", "start", "start-pre", "stop", "exited"},
        "Result": {"success", "exit-code", "signal", "timeout", "core-dump", "resources",
                   "start-limit-hit", "oom-kill", "dependency", "protocol", "watchdog"},
    }
    out = {key: value if value in allowed else "unknown"
           for key, allowed in choices.items() for value in (properties.get(key),)}
    for key in ("ExecMainCode", "ExecMainStatus", "NRestarts"):
        value = properties.get(key, "")
        out[key] = value if re.fullmatch(r"[0-9]{1,6}", value) else "unknown"
    listener = outputs.get("backend listener")
    out["Listener"] = ("unknown" if listener is None else
                       "yes" if any(re.match(r"^LISTEN\s", line) for line in listener.splitlines()) else "no")
    stages = re.findall(r'\{"event":\s*"backend\.startup",\s*"stage":\s*'
                        r'"(web-import|gui-registration|cli-import|canonical-cli|returned)"\}\s*$',
                        outputs.get("backend startup journal", ""), re.M)
    out["Stage"] = stages[-1] if stages else "unknown"
    return " ".join(f"{key}={value}" for key, value in out.items())


LIFECYCLE = {
    "Waiting for application startup.": "waiting",
    "Application startup complete.": "complete",
    "Application startup failed. Exiting.": "failed",
}


def startup_detail(reports):
    journal = next((row["output"] for row in reports if row.get("name") == "backend lifecycle"
                    and row.get("returncode") == 0), None)
    if journal is None:
        return None
    samples = dict.fromkeys((30, 90, 150), "unobserved")
    phase = "unobserved"
    # journalctl returns the newest matching rows first.
    for raw in reversed(journal.splitlines()):
        line = raw.strip()
        message = re.sub(r"^(?:INFO|ERROR):\s+", "", line)
        if message in LIFECYCLE:
            phase = LIFECYCLE[message]
        if not line.startswith("{") or len(line) > 4096:
            continue
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if event == {"event": "backend.startup", "stage": "app-lifespan-enter"}:
            phase = "waiting"
        if event == {"event": "backend.startup", "stage": "app-lifespan-ready"}:
            phase = "complete"
        if not isinstance(event, dict) or event.get("event") != "backend.startup-stack":
            continue
        elapsed, frames = event.get("elapsed_seconds"), event.get("frames")
        if type(elapsed) is not int or elapsed not in samples or not isinstance(frames, list) or len(frames) > 12:
            continue
        bucket = "other"
        for frame in frames:
            if not isinstance(frame, dict):
                continue
            module, function = frame.get("module"), frame.get("function")
            if module == "hermes/hermes_cli/web_server.py":
                if function == "_lifespan":
                    bucket = "app"
                    break
                if function in ("start_server", "_run_serve", "_serve"):
                    bucket = "server"
                    break
            if module == "hermes/hermes_cli/main.py" and function in (
                    "_dashboard_prepare_runtime", "_sync_bundled_skills_quietly", "cmd_dashboard"):
                bucket = "cli"
                break
        samples[elapsed] = bucket
    return f"lifespan={phase} " + " ".join(f"s{key}={value}" for key, value in samples.items())


def main():
    require_disposable_guest()
    result = os.environ.get("SERVICE_RESULT", "unknown")
    if result == "success":
        return
    print("HAOS_ACCEPTANCE_FAILED", flush=True)
    try:
        reports = collect()
        print("HAOS_BACKEND_SUMMARY=" + backend_summary(reports), flush=True)
        detail = startup_detail(reports)
        if detail is not None:
            print("HAOS_BACKEND_STARTUP_DETAIL=" + detail, flush=True)
        print("HAOS_DIAGNOSTICS_JSON=" + json.dumps({"service_result": result, "reports": reports}), flush=True)
    finally:
        # The host rejects the failure marker after QEMU exits. This preserves the
        # actual guest error instead of hiding it behind a 30-minute host timeout.
        subprocess.run(["systemctl", "--no-block", "poweroff"], check=True, timeout=20)


if __name__ == "__main__":
    main()
