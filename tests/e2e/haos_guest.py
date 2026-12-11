#!/usr/bin/env python3
"""Acceptance probe injected only into an explicitly marked, disposable QEMU guest."""

import grp
import hashlib
import json
import os
import pwd
import pty
import re
import secrets
import select
import socket
import sqlite3
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import NamedTuple

sys.path.insert(0, "/usr/lib/haos")
from haos.sandbox import command, trusted_json

ROOT = Path("/var/lib/haos-acceptance")
A = "42514251-0000-4000-8000-000000000001"
B = "42514251-0000-4000-8000-000000000002"
C = "42514251-0000-4000-8000-000000000003"
PROBE_STARTED = time.monotonic()
PHASES = frozenset({"device-identity", "firstboot-gate", "owner-authentication", "owner-console-enrollment", "owner-pam",
    "setup-finalization", "setup-gate-after-console", "setup-profile-name",
    "setup-gate-after-name", "setup-receipt", "setup-desktop-gate", "runtime-readiness",
    "runtime-controller", "runtime-health", "runtime-greetd", "runtime-observer-security",
    "runtime-network", "runtime-herald-desktop",
    "observer-boundaries", "theme-watchdog-rollback", "encrypted-backup-restore", "scheduled-backup-restore",
    "live-ledger-backup-restore", "foreign-owner-volume-setup", "volume-read-write",
    "volume-read-only", "ui-restart-and-journal", "reboot-persistence", "complete"})


def progress(phase):
    # Fixed fixture phase and elapsed time only: never commands, paths, submitted
    # credentials, captured stdout or private state. These are progress, not pass
    # receipts; only the final assertions can accept a boot.
    if phase not in PHASES:
        raise ValueError("unknown acceptance phase")
    print("HAOS_ACCEPTANCE_PROGRESS=" + json.dumps({"phase": phase,
          "elapsed_seconds": round(time.monotonic() - PROBE_STARTED, 2)}), flush=True)


def require_disposable_guest():
    if os.geteuid() != 0 or Path("/sys/class/dmi/id/product_name").read_text().strip() != "haos-acceptance":
        raise PermissionError("this test may run only in the explicitly marked acceptance VM")
    marker = ROOT / "disposable-ci-guest"
    metadata = marker.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0 or metadata.st_mode & 0o022:
        raise PermissionError("missing or untrusted disposable guest marker")


class ConsoleExchange(NamedTuple):
    prompt: bytes
    answer: str
    secret: bool


def drive_owner_console(argv, exchanges):
    require_disposable_guest()
    master, slave = pty.openpty()
    process = subprocess.Popen(argv, stdin=slave, stdout=slave, stderr=slave,
                               close_fds=True, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"})
    os.close(slave)
    output, prompts = b"", 0
    deadline = time.monotonic() + 60
    try:
        while time.monotonic() < deadline:
            ready, _, _ = select.select([master], [], [], 0.2)
            if ready:
                try:
                    block = os.read(master, 4096)
                except OSError:
                    break
                if not block:
                    break
                output += block
                if len(output) > 65536:
                    raise RuntimeError("owner enrollment console output exceeded its limit")
                if prompts < len(exchanges) and exchanges[prompts].prompt in output and output.rstrip().endswith(b":"):
                    os.write(master, exchanges[prompts].answer.encode() + b"\n")
                    prompts += 1
            if process.poll() is not None and not ready:
                break
        try:
            code = process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            code = process.wait(timeout=5)
        # Never put captured conversations or submitted credentials into a diagnostic exception.
        if prompts != len(exchanges):
            raise RuntimeError("installed owner console did not finish its authentication exchange")
        for exchange in exchanges:
            if exchange.secret and exchange.answer.encode() in output:
                raise RuntimeError("installed owner console echoed a credential")
        return code, output
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        os.close(master)


def enroll_owner_at_console(username, password):
    code, output = drive_owner_console(["/usr/bin/haos-owner", "enroll", username], [
        ConsoleExchange(b"New owner password", password, secret=True),
        ConsoleExchange(b"Repeat owner password", password, secret=True),
        ConsoleExchange(b"Save ALL recovery codes offline, then type SAVED to continue:", "SAVED", secret=False),
    ])
    if code != 0:
        raise RuntimeError("installed owner console enrollment failed")
    import re
    codes = re.findall(rb"(?m)^[A-Za-z0-9_-]{43}\r?$", output)
    if len(codes) != 10:
        raise RuntimeError("installed owner console did not issue ten recovery codes")
    return codes[0].strip().decode()


def owner_authentication_proof(*, first_boot):
    require_disposable_guest()
    # Never place this generated credential among collected acceptance artifacts.
    private = Path("/var/lib/haos-owner-ci")
    secret_path = private / "credential.json"
    if first_boot:
        assert not private.exists() and not private.is_symlink()
        private.mkdir(mode=0o700)
        assert not secret_path.exists() and not secret_path.is_symlink()
        username = "haos-owner-ci-" + secrets.token_hex(4)
        password = secrets.token_urlsafe(32) + "!Aa42"
        progress("owner-console-enrollment")
        recovery_code = enroll_owner_at_console(username, password)
        progress("owner-pam")
        entry = pwd.getpwnam(username)
        fd = os.open(secret_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as stream:
            json.dump({"username": username, "password": password, "recovery_code": recovery_code, "uid": entry.pw_uid}, stream)
            stream.flush()
            os.fsync(stream.fileno())
    else:
        parent = private.lstat()
        if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0 or parent.st_mode & 0o077:
            raise PermissionError("untrusted owner acceptance credential directory")
        metadata = secret_path.lstat()
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0 or metadata.st_mode & 0o077:
            raise PermissionError("untrusted owner acceptance credential")
        saved = json.loads(secret_path.read_text())
        username, password = saved["username"], saved["password"]
        recovery_code = saved["recovery_code"]
        assert pwd.getpwnam(username).pw_uid == saved["uid"]
    prefix = ["/usr/sbin/runuser", "-u", username, "--", "/usr/bin/sudo"]
    def authentication(*args, supplied=None):
        return subprocess.run([*prefix, *args], input=(supplied + "\n") if supplied is not None else None,
                              stdin=None if supplied is not None else subprocess.DEVNULL,
                              env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"},
                              capture_output=True, text=True, timeout=30)
    correct = authentication("-S", "-k", "/usr/bin/haos-owner", "status", supplied=password)
    if correct.returncode != 0:
        raise RuntimeError("installed owner PAM authentication failed")
    assert "volumes" in json.loads(correct.stdout)["policy"]
    assert authentication("-n", "/usr/bin/haos-owner", "status").returncode != 0
    assert authentication("-S", "-k", "/usr/bin/haos-owner", "status", supplied="incorrect-acceptance-password").returncode != 0
    arbitrary = authentication("-S", "-k", "/usr/bin/id", "-u", supplied=password)
    assert arbitrary.returncode != 0 and arbitrary.stdout.strip() != "0"
    assert authentication("-S", "-k", "PYTHONPATH=/tmp", "/usr/bin/haos-owner", "status", supplied=password).returncode != 0
    for path in [Path("/var/lib/haos-owner/owners.json"), Path("/var/lib/haos-owner/audit.jsonl")]:
        assert password not in path.read_text()
    assert password not in correct.stdout and password not in correct.stderr
    assert pwd.getpwnam(username).pw_uid != pwd.getpwnam("hermes").pw_uid
    if not first_boot:
        replacement = secrets.token_urlsafe(32) + "!Aa42"
        code, _ = drive_owner_console(["/usr/bin/haos-recovery"], [
            ConsoleExchange(b"Enrolled owner account", username, secret=False),
            ConsoleExchange(b"Single-use recovery code", recovery_code, secret=True),
            ConsoleExchange(b"Action:", "reset-password", secret=False),
            ConsoleExchange(b"New owner password", replacement, secret=True),
            ConsoleExchange(b"Repeat owner password", replacement, secret=True),
        ])
        if code != 0:
            raise RuntimeError("installed independent owner recovery failed")
        assert authentication("-S", "-k", "/usr/bin/haos-owner", "status", supplied=password).returncode != 0
        replacement_login = authentication("-S", "-k", "/usr/bin/haos-owner", "status", supplied=replacement)
        if replacement_login.returncode != 0:
            raise RuntimeError("recovered owner password was not accepted")
        # The same code cannot perform a second recovery.
        replay, _ = drive_owner_console(["/usr/bin/haos-recovery"], [
            ConsoleExchange(b"Enrolled owner account", username, secret=False),
            ConsoleExchange(b"Single-use recovery code", recovery_code, secret=True),
        ])
        assert replay != 0
        secret_path.unlink()
        private.rmdir()
    return {"installed_owner_console_enrollment": True, "installed_owner_password_authentication": True,
            "installed_owner_wrong_password_denied": True, "installed_owner_cached_auth_denied": True,
            "installed_owner_arbitrary_root_denied": True, "installed_owner_python_override_denied": True,
            "installed_owner_credential_absent_from_audit": True, "installed_owner_authentication_after_reboot": not first_boot,
            "installed_owner_recovery_codes_issued": True, "installed_owner_password_recovery": not first_boot,
            "installed_owner_used_recovery_code_denied": not first_boot}


def run(*args, **kwargs):
    return subprocess.run(args, check=True, text=True, **kwargs)


def wait_for(fn, seconds=180):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            result = fn()
            if result:
                return result
        except (OSError, ValueError, subprocess.CalledProcessError):
            pass
        time.sleep(2)
    raise TimeoutError("acceptance condition was not met")


def health():
    with urllib.request.urlopen("http://127.0.0.1:9119/api/health", timeout=5) as response:
        return json.load(response).get("ok") is True


def health_outcome():
    try:
        return "ready" if health() else "not-ready"
    except urllib.error.HTTPError as error:
        return f"http-{error.code}" if type(error.code) is int and 100 <= error.code <= 599 else "http-error"
    except (OSError, ValueError, AttributeError) as error:
        reason = error.reason if isinstance(error, urllib.error.URLError) else error
        if isinstance(reason, ConnectionRefusedError):
            return "connection-refused"
        if isinstance(reason, TimeoutError):
            return "timeout"
        if isinstance(reason, (ValueError, AttributeError)):
            return "invalid-json"
        return "transport-error"


def observe_late_health():
    # Diagnostic only: this does not extend or retry the acceptance verdict.
    start = time.monotonic()
    stop = start + 60
    last = "unreported"
    # Leave room for the same probe's ordinary five-second socket timeout.
    while stop - time.monotonic() >= 5:
        last = health_outcome()
        if last == "ready":
            break
        time.sleep(2)
    elapsed = round(time.monotonic() - start)
    print(f"HAOS_LATE_HEALTH={last} elapsed_seconds={elapsed}", flush=True)


def wait_for_health():
    last = "unreported"

    def ready():
        nonlocal last
        last = health_outcome()
        return last == "ready"

    try:
        wait_for(ready)
    except TimeoutError:
        print(f"HAOS_HEALTH_OUTCOME={last}", flush=True)
        observe_late_health()
        raise


def active(unit):
    return subprocess.run(["systemctl", "is-active", "--quiet", unit]).returncode == 0


def assert_installed_setup_gate(expected):
    """Check the *installed* root gate, never infer desktop rights from GUI fixtures."""
    require_disposable_guest()
    outcome = run("/usr/bin/haos-setup-gate", "state", capture_output=True, timeout=15)
    if outcome.stdout.strip() != expected:
        raise AssertionError("installed firstboot gate did not enforce the expected state")


def namespace_probe(grants, script, arguments, label):
    require_disposable_guest()
    credential = ROOT / "probe-credential"
    credential.write_text("acceptance-unused-token")
    fd = os.open(credential, os.O_RDONLY)
    # The root test drops to the service UID before Bubblewrap; the inherited fd
    # still carries only this disposable fixture, never the real service token.
    try:
        args = command(grants, fd, certificates=[])
        args = args[:args.index("--") + 1] + ["/usr/bin/python3.11", "-I", "-c", script, *arguments]
        account = pwd.getpwnam("haos-agent")
        result = subprocess.run(["/usr/bin/setpriv", f"--reuid={account.pw_uid}", f"--regid={account.pw_gid}",
            "--clear-groups", "--no-new-privs", "--bounding-set=-all", "--inh-caps=-all", "--ambient-caps=-all",
            *args], pass_fds=(fd,), capture_output=True, text=True, timeout=60)
    finally:
        os.close(fd)
    if result.returncode:
        from haos.redaction import Redactor
        # Only a disposable credential FD; no command/script or stdout dump.
        detail = Redactor(["acceptance-unused-token"]).text(result.stderr[-2000:])
        raise RuntimeError(f"sandbox {label} probe failed (exit {result.returncode}): {detail}")
    return json.loads(result.stdout)


def sandbox_probe(mode):
    require_disposable_guest()
    grants = trusted_json(Path("/run/haos-policy/sandbox.json"))["grants"]
    key = hashlib.sha256(f"UUID:{A}".encode()).hexdigest()
    removable = hashlib.sha256(f"UUID:{C}".encode()).hexdigest()
    script = r'''
import ctypes, errno, json, os, pathlib, sys
volume, mode, blocked = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3]
removable = pathlib.Path(sys.argv[4])
assert os.getuid() != 0
status = pathlib.Path('/proc/self/status').read_text()
assert 'NoNewPrivs:\t1' in status and 'CapEff:\t0000000000000000' in status
assert (volume / 'canary').read_text() == 'approved fixture'
for path in [pathlib.Path('/home/hermes/haos-owner-canary'), pathlib.Path(blocked),
             pathlib.Path('/dev/vda'), pathlib.Path('/dev/vdb'), pathlib.Path('/dev/vdc'), pathlib.Path('/dev/vdd'),
             pathlib.Path('/etc/haos/volumes.json'), pathlib.Path('/run/haos-policy/sandbox.json'),
             pathlib.Path('/run/haos-control/control.sock'), pathlib.Path('/run/docker.sock'),
             pathlib.Path('/sys/kernel'), volume / 'escape']:
    try: path.read_bytes()
    except OSError: pass
    else: raise AssertionError(f'forbidden read: {path}')
try: pathlib.Path('/etc/haos/volumes.json').write_text('{}')
except OSError: pass
else: raise AssertionError('agent rewrote owner policy')
assert (removable / 'canary').read_text() in ('removable fixture', 'edited removable fixture')
(removable / 'canary').write_text('edited removable fixture')
if mode == 'rw':
    foreign = volume / 'foreign-private' / 'foreign-file'
    # Host ownership is verified by the root fixture below. Only the service
    # UID is mapped by Bubblewrap; other host UIDs appear as overflow UID here.
    assert foreign.stat().st_uid != os.getuid()
    assert foreign.read_text() == 'foreign owner fixture'
    foreign.write_text('edited foreign owner fixture')
    renamed = foreign.with_name('renamed')
    foreign.rename(renamed)
    renamed.unlink()
    sticky = volume / 'sticky' / 'foreign-delete'
    assert sticky.stat().st_uid != os.getuid()
    sticky.unlink()
    (volume / 'agent-result').write_text('actual write')
    (pathlib.Path('/workspace') / 'acceptance-result').write_text('actual workspace write')
else:
    try: (volume / 'agent-result').write_text('forbidden')
    except OSError: pass
    else: raise AssertionError('read-only write succeeded')
libc = ctypes.CDLL(None, use_errno=True)
assert libc.unshare(0x10000000) == -1 and ctypes.get_errno() in (errno.EPERM, errno.ENOSPC)
assert libc.mount(b'/usr', b'/workspace', None, 4096, None) == -1 and ctypes.get_errno() == errno.EPERM
assert not pathlib.Path('/proc/1/root/home/hermes/haos-owner-canary').exists()
print(json.dumps({'mode': mode, 'data_access': True, 'blocked_volume_hidden': True,
                  'connected_removable_volume_read_write': True,
                  'foreign_owner_write_rename_delete': mode == 'rw',
                  'owner_policy_immutable': True, 'raw_devices_hidden': True,
                  'mount_denied': True, 'nested_userns_denied': True}))
'''
    return namespace_probe(grants, script,
        [f"/volumes/{key}", mode, str(ROOT / "blocked" / "canary"), f"/volumes/{removable}"], mode)


def disconnected_volume_probe():
    require_disposable_guest()
    policy = trusted_json(Path("/etc/haos/volumes.json"))
    assert {"id": f"UUID:{C}", "mode": "full-data-access"} in policy["volumes"]
    runtime = trusted_json(Path("/run/haos-policy/sandbox.json"))
    key = hashlib.sha256(f"UUID:{C}".encode()).hexdigest()
    assert runtime["unavailable"] == [{"id": f"UUID:{C}", "mode": "full-data-access", "key": key,
                                        "reason": "not-connected"}]
    assert all(grant["key"] != key for grant in runtime["grants"])
    script = r'''
import json, os, pathlib, sys
assert os.getuid() != 0
volume = pathlib.Path('/volumes') / sys.argv[1]
assert not volume.exists()
assert str(volume) not in {line.split()[4] for line in pathlib.Path('/proc/self/mountinfo').read_text().splitlines()}
for operation in (lambda: (volume / 'canary').read_bytes(), lambda: (volume / 'canary').write_text('forbidden')):
    try: operation()
    except OSError: pass
    else: raise AssertionError('disconnected volume remained accessible')
assert pathlib.Path('/workspace/acceptance-result').read_text() == 'actual workspace write'
print(json.dumps({'installed_disconnected_volume_namespace_denied': True,
                  'installed_remaining_workspace_access_preserved': True}))
'''
    return {**namespace_probe(runtime["grants"], script, [key], "disconnected-volume"),
            "installed_disconnected_volume_owner_policy_preserved": True,
            "installed_disconnected_volume_compiled_bind_absent": True}


def verify_agent_local_network_guard(agent, port):
    """Require a real denied localhost connection from the agent UID.

    In TCG guests, Python interpreter startup and setpriv scheduling can take
    longer than the socket's own two-second connect deadline. Keep the inner
    deadline and denial requirement unchanged; bound the entire subprocess
    separately and fail closed if it never returns.
    """
    code = "import socket,sys;\ntry:\n socket.create_connection(('127.0.0.1',int(sys.argv[1])),timeout=2)\nexcept OSError:\n sys.exit(0)\nsys.exit(1)"
    try:
        result = subprocess.run(
            ["setpriv", f"--reuid={agent.pw_uid}", f"--regid={agent.pw_gid}",
             "--clear-groups", "--no-new-privs", "python3", "-I", "-c", code, str(port)],
            timeout=30,
        )
    except subprocess.TimeoutExpired:
        raise AssertionError("agent localhost isolation probe did not finish within 30 seconds") from None
    assert result.returncode == 0, "agent reached a privileged localhost listener"


def observer_profile_account_report():
    require_disposable_guest()
    entry = pwd.getpwnam("hermes")
    home = {"/home/hermes": "home", "/var/home/hermes": "var-home"}.get(entry.pw_dir, "other")
    return f"uid_ok={int(entry.pw_uid >= 1000)} primary_gid_nonzero={int(entry.pw_gid != 0)} home={home}"


def complete_installed_setup():
    require_disposable_guest()
    # Exercise the installed wizard backend, not a forged receipt. Headless
    # acceptance intentionally does not claim that the physical GUI was used.
    from haos import initial_setup
    from haos.setup_errors import describe_error
    try:
        progress("setup-gate-after-console")
        assert_installed_setup_gate("setup")
        progress("setup-profile-name")
        profile = initial_setup.configure_normal_user("HAOS Acceptance")
        assert profile["display_name_configured"] is True
        progress("setup-gate-after-name")
        assert_installed_setup_gate("setup")
        progress("setup-receipt")
        receipt = initial_setup.finalize()
        assert receipt["completed"] is True
    except Exception as error:
        # The host publishes only known diagnostic codes. Do not copy the
        # graphical details, stderr, or exception text into this marker.
        code = describe_error(error).code
        if isinstance(error, (subprocess.CalledProcessError, subprocess.TimeoutExpired)):
            if error.cmd == ["/usr/bin/systemctl", "restart", "haos-owner-ready.service"]:
                code = ("HAOS-OWNER-READY-TIMEOUT" if isinstance(error, subprocess.TimeoutExpired)
                        else "HAOS-OWNER-READY-FAILED")
        print(f"HAOS_SETUP_ERROR_CODE={code}", flush=True)
        if code == "HAOS-PROFILE-ACCOUNT":
            print(f"HAOS_PROFILE_ACCOUNT={observer_profile_account_report()}", flush=True)
        raise


def verify_installed_owner_setup(*, first_boot):
    require_disposable_guest()
    progress("owner-authentication")
    if first_boot:
        # Keep the graphical writer idle while the disposable console fixture
        # walks the installed enrollment and wizard backend in sequence.
        run("systemctl", "stop", "haos-setup-desktop.service")
        run("haos-owner", "stop")
    proof = owner_authentication_proof(first_boot=first_boot)
    if first_boot:
        progress("setup-finalization")
        complete_installed_setup()
        proof["installed_firstboot_gate_denied_before_enrollment"] = True
        proof["installed_firstboot_gate_denied_after_console_enrollment"] = True
    progress("setup-desktop-gate")
    assert_installed_setup_gate("desktop")
    proof["installed_firstboot_gate_desktop_after_enrollment"] = True
    if first_boot:
        run("haos-owner", "start")
        # A normal user reboots after the wizard. The disposable fixture
        # must exercise the desktop now and still perform the second boot.
        run("systemctl", "restart", "greetd.service")
    return proof


def verify_runtime_readiness():
    require_disposable_guest()
    progress("runtime-readiness")
    checks = (
        ("runtime-controller", lambda: active("haos-controller.service")),
        ("runtime-health", wait_for_health),
        ("runtime-greetd", lambda: active("greetd.service")),
        ("runtime-observer-security", lambda: active("haos-observer-security.service")),
        ("runtime-network", lambda: active("haos-network.service")),
        ("runtime-herald-desktop", lambda: subprocess.run(
            ["pgrep", "-u", "hermes", "-f", "/usr/share/herald-os/app/"], capture_output=True).returncode == 0),
    )
    for phase, condition in checks:
        progress(phase)
        if phase == "runtime-health":
            condition()
        else:
            wait_for(condition)


def desktop_session_report(processes, query):
    """Report advertised capabilities only; no session, consent, capture, or input."""
    sessions = []
    for line in processes.splitlines():
        # ps supplies comm then argv for processes of the observer UID only.
        parts = line.split()
        if parts and parts[0] == "niri":
            sessions.append("niri-session" if "--session" in parts[1:] else "niri-nested")
        elif parts and parts[0] == "cage":
            sessions.append("cage")
    modes = sorted(set(sessions) - ({"cage"} if "niri-nested" in sessions else set()))
    mode = modes[0] if len(modes) == 1 else "unknown"
    environment = query("environment")
    desktop_tags = {line.partition("=")[2].lower() for line in environment.splitlines()
                    if line.startswith("XDG_CURRENT_DESKTOP=")}
    desktop = next(iter(desktop_tags)) if len(desktop_tags) == 1 else ""
    if desktop not in {"heraldos", "niri"}:
        desktop = "unknown"
    names = query("names")
    # Read only the first column of busctl's list; don't collect process
    # arguments or the user session environment in the public receipt.
    bus_names = {line.split()[0] for line in names.splitlines() if line.split()}
    portal = "org.freedesktop.portal.Desktop" in bus_names

    def bitmask(field):
        match = re.fullmatch(r"u ([0-9]{1,10})", query(field).strip()) if portal else None
        value = int(match.group(1)) if match else None
        return value if value is not None and value <= 0xffffffff else None

    devices, sources = bitmask("input"), bitmask("capture")
    return {
        "mode": mode, "desktop": desktop, "portal": portal,
        "gnome_backend_active": "org.freedesktop.impl.portal.desktop.gnome" in bus_names,
        "portal_monitor_capture": None if sources is None else bool(sources & 1),
        "mutter_capture": "org.gnome.Mutter.ScreenCast" in bus_names,
        "mutter_input": "org.gnome.Mutter.RemoteDesktop" in bus_names,
        "portal_keyboard": None if devices is None else bool(devices & 1),
        "portal_pointer": None if devices is None else bool(devices & 2),
        "portal_touch": None if devices is None else bool(devices & 4),
    }


PORTAL_UNIT = "xdg-desktop-portal.service"
GRAPHICAL_TARGET = "graphical-session.target"
SESSION_FIXTURE = "haos-ci-portal-session.service"
UNIT_STATES = {"active", "inactive", "failed", "activating", "deactivating", "reloading"}


def unit_fields(output):
    return dict(line.split("=", 1) for line in output.splitlines() if "=" in line)


def unit_active(output):
    active = unit_fields(output).get("ActiveState")
    return active if active in UNIT_STATES else "unknown"


def portal_job_outcome(returncode, stderr):
    if returncode == 0:
        return "started"
    # This is systemctl's C-locale job outcome, not the service's Result.
    if f"A dependency job for {PORTAL_UNIT} failed." in stderr:
        return "dependency"
    return "failed"


def desktop_activation_report(processes, query):
    """Compare two local portal start jobs, only after an observed dependency failure."""
    public_name = "org.freedesktop.portal.Desktop"

    def owns(text):
        return None if not text.strip() else any(
            row.split() and row.split()[0] == public_name for row in text.splitlines())

    def outcome(value):
        return value if value in {"started", "dependency", "timeout", "failed"} else "failed"

    current = query("names")
    owned = owns(current)
    before = query("portal_unit")
    properties = unit_fields(before)
    requisite = GRAPHICAL_TARGET in properties.get("Requisite", "").split()
    part_of = GRAPHICAL_TARGET in properties.get("PartOf", "").split()
    target_before = unit_active(query("target"))
    activation = retry = "not-attempted"
    target_during = target_cleanup = "not-checked"
    helper = cleanup = "not-attempted"
    if owned is False:
        activation = outcome(query("activate"))
        current = query("names")
    # Keep the existing desktop, user bus and portal preferences fixed. The
    # helper pulls in the otherwise passive target just as niri.service would.
    if (requisite and part_of and target_before == "inactive"
            and activation == "dependency" and owns(current) is False
            and unit_active(query("target")) == "inactive"):
        try:
            helper = "started" if query("start_helper") == "ok" else "failed"
            if helper == "started":
                target_during = unit_active(query("target_wait_active"))
                if target_during == "active":
                    retry = outcome(query("activate"))
                    current = query("names")
            after = query("portal_unit")
            report = desktop_session_report(
                processes, lambda field: current if field == "names" else query(field))
        finally:
            # Never stop the shared target or any independently started unit.
            cleanup = "stopped" if query("stop_helper") == "ok" else "failed"
            target_cleanup = unit_active(query("target_wait_inactive"))
    else:
        after = query("portal_unit")
        report = desktop_session_report(
            processes, lambda field: current if field == "names" else query(field))
    result = unit_fields(after).get("Result")
    report.update(portal_initial=owned, portal_activation=activation, portal_retry=retry,
                  portal_unit_before=unit_active(before), portal_unit_after=unit_active(after),
                  portal_unit_result=result if result in {
                      "success", "exit-code", "signal", "timeout", "resources", "dependency",
                      "start-limit-hit", "protocol"} else "unknown",
                  portal_requires_graphical=requisite if "Requisite" in properties else None,
                  graphical_before=target_before, graphical_during=target_during,
                  graphical_after_cleanup=target_cleanup, session_helper=helper,
                  session_helper_cleanup=cleanup)
    return report


def emit_desktop_preflight():
    require_disposable_guest()
    uid = pwd.getpwnam("hermes").pw_uid
    runtime = f"/run/user/{uid}"
    env = {"PATH": "/usr/sbin:/usr/bin", "LANG": "C", "XDG_RUNTIME_DIR": runtime,
           "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime}/bus"}

    def bounded(argv, *, user=False, timeout=3):
        if user:
            argv = ["/usr/sbin/runuser", "-u", "hermes", "--", *argv]
        try:
            result = subprocess.run(argv, env=env, capture_output=True, timeout=timeout, check=True, text=True)
        except (OSError, UnicodeError, subprocess.SubprocessError):
            return ""
        return result.stdout[:65536]

    userctl = ["/usr/bin/systemctl", "--user"]
    userrun = ["/usr/sbin/runuser", "-u", "hermes", "--"]

    def action(argv, timeout):
        try:
            result = subprocess.run(userrun + argv, env=env, capture_output=True,
                                    timeout=timeout, text=True, errors="replace")
        except subprocess.TimeoutExpired:
            return "timeout"
        except OSError:
            return "failed"
        return portal_job_outcome(result.returncode, result.stderr)

    queries = {
        "environment": ["/usr/bin/systemctl", "--user", "show-environment"],
        "names": ["/usr/bin/busctl", "--user", "--acquired", "--no-pager", "--no-legend", "list"],
        "input": ["/usr/bin/busctl", "--user", "--timeout=2s", "get-property",
                  "org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop",
                  "org.freedesktop.portal.RemoteDesktop", "AvailableDeviceTypes"],
        "capture": ["/usr/bin/busctl", "--user", "--timeout=2s", "get-property",
                    "org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop",
                    "org.freedesktop.portal.ScreenCast", "AvailableSourceTypes"],
        "portal_unit": userctl + ["show", "--property=ActiveState,Result,Requisite,PartOf", PORTAL_UNIT],
        "target": userctl + ["show", "--property=ActiveState", GRAPHICAL_TARGET],
    }

    def query(field):
        if field == "activate":
            return action(userctl + ["--job-mode=fail", "start", PORTAL_UNIT], 8)
        if field == "start_helper":
            # The helper is an unprivileged transient service with a hard expiry.
            result = action(["/usr/bin/systemd-run", "--user", "--quiet", "--collect",
                             f"--unit={SESSION_FIXTURE}", "--property=Type=exec",
                             f"--property=BindsTo={GRAPHICAL_TARGET}",
                             f"--property=Before={GRAPHICAL_TARGET}",
                             "--property=RuntimeMaxSec=45s", "/usr/bin/sleep", "45"], 5)
            return "ok" if result == "started" else ""
        if field == "stop_helper":
            result = action(userctl + ["--job-mode=fail", "stop", SESSION_FIXTURE], 5)
            return "ok" if result == "started" else ""
        if field in {"target_wait_active", "target_wait_inactive"}:
            expected = "active" if field == "target_wait_active" else "inactive"
            for _ in range(4):
                value = bounded(queries["target"], user=True, timeout=1)
                if unit_active(value) == expected:
                    return value
                time.sleep(0.25)
            return value
        return bounded(queries[field], user=True)

    # No desktop-sharing session, input, or consent prompt is created.
    report = desktop_activation_report(
        bounded(["/usr/bin/ps", "-ww", "-u", str(uid), "-o", "comm=,args="]), query)
    packages = ("niri", "xdg-desktop-portal", "xdg-desktop-portal-gnome", "pipewire")
    for package in packages:
        version = bounded(["/usr/bin/rpm", "-q", "--qf", "%{VERSION}-%{RELEASE}", package]).strip()
        report[package] = version if re.fullmatch(r"[a-zA-Z0-9._+~-]{1,48}", version) else None
    print("HAOS_DESKTOP_PREFLIGHT=" + json.dumps(report, separators=(",", ":")), flush=True)


def niri_output_status(payload):
    if not payload or len(payload) > 65536:
        return "invalid"
    try:
        outputs = json.loads(payload)
    except (ValueError, RecursionError):
        return "invalid"
    if not isinstance(outputs, dict):
        return "invalid"
    if any(isinstance(output, dict) and type(output.get("current_mode")) is int
           and isinstance(output.get("modes"), list)
           and 0 <= output["current_mode"] < len(output["modes"])
           for output in outputs.values()):
        return "active"
    return "inactive"


def niri_active_output(payload):
    return niri_output_status(payload) == "active"


def observer_session_mode(processes):
    lines = [line.split() for line in processes.splitlines()]
    niri = [args for args in lines if args and args[0] == "niri"]
    cage = any(args and args[0] == "cage" for args in lines)
    if len(niri) > 1 or (niri and cage and "--session" in niri[0][1:]):
        return "ambiguous"
    if niri:
        return "niri-native" if "--session" in niri[0][1:] else "niri-nested"
    return "cage" if cage else "none"


def desktop_command(argv, env=None):
    try:
        result = subprocess.run(argv, env=env, capture_output=True, timeout=3, check=True, text=True)
    except subprocess.TimeoutExpired:
        return "timeout", ""
    except subprocess.CalledProcessError:
        return "nonzero", ""
    except (OSError, UnicodeError):
        return "unavailable", ""
    return "ok", result.stdout


def observer_desktop_sample(uid, runtime):
    """Fixed statuses only. No raw session environment, output names or logs."""
    user = ["/usr/sbin/runuser", "-u", "hermes", "--"]
    env = {"PATH": "/usr/sbin:/usr/bin", "LANG": "C", "XDG_RUNTIME_DIR": str(runtime),
           "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime}/bus"}
    greetd_status, _ = desktop_command(["/usr/bin/systemctl", "is-active", "--quiet", "greetd.service"])
    ps_status, ps = desktop_command(["/usr/bin/ps", "-ww", "-u", str(uid), "-o", "comm=,args="])
    report = {"greetd": greetd_status,
              "session": observer_session_mode(ps) if ps_status == "ok" else "unavailable",
              "runtime": "missing", "bus": "not-checked", "manager": "not-checked",
              "socket": "not-checked", "ipc": "not-checked", "output": "not-checked"}
    try:
        info = runtime.lstat()
        if info.st_uid != uid or not stat.S_ISDIR(info.st_mode):
            report["runtime"] = "unexpected"
            return report
        report["runtime"] = "ok"
        try:
            bus = (runtime / "bus").lstat()
            report["bus"] = "ok" if bus.st_uid == uid and stat.S_ISSOCK(bus.st_mode) else "unexpected"
        except FileNotFoundError:
            report["bus"] = "missing"
        sockets = [path for path in runtime.glob("niri.*.sock")
                   if (info := path.lstat()).st_uid == uid and stat.S_ISSOCK(info.st_mode)]
        report["socket"] = ("none" if not sockets else "one" if len(sockets) == 1 else "multiple")
    except FileNotFoundError:
        return report
    except OSError:
        report["runtime"] = "unavailable"
        return report

    if report["bus"] == "ok":
        report["manager"], _ = desktop_command(user + ["/usr/bin/systemctl", "--user", "show-environment"], env)
    if report["socket"] == "one" and report["session"] != "ambiguous":
        env["NIRI_SOCKET"] = str(sockets[0])
        report["ipc"], payload = desktop_command(user + ["/usr/bin/niri", "msg", "--json", "outputs"], env)
        if report["ipc"] == "ok":
            report["output"] = niri_output_status(payload)
    return report


def desktop_sample_ready(report):
    return (report["session"] in {"niri-native", "niri-nested"}
            and report["manager"] == "ok" and report["output"] == "active")


def observer_desktop_ready(uid, runtime):
    return desktop_sample_ready(observer_desktop_sample(uid, runtime))


def wrapper_route_marker(payload):
    # The log appends across launches. Never attribute old route markers to
    # the last invocation; never return the log, its path or its timestamps.
    lines = payload.splitlines()
    starts = [i for i, line in enumerate(lines) if re.fullmatch(
        r"[0-9T:+.Z-]+ starting (?:niri|cage) \(renderer=(?:pixman|gpu)\)", line)]
    if not starts:
        return "unobserved"
    current = lines[starts[-1]:]
    if " starting cage " in current[0]:
        return "cage-requested"
    if "no hardware GL: nesting niri (windowed) inside cage" in current[1:]:
        return "nested-requested"
    if any(line.startswith("could not render ") and line.endswith(" (herald-os keymap apply)")
           for line in current[1:]):
        return "config-render-failed"
    return "niri-requested"


def desktop_wrapper_observation(account):
    status, payload = desktop_command(["/usr/sbin/runuser", "-u", "hermes", "--", "/usr/bin/timeout",
                                       "2", "/usr/bin/tail", "-c", "8192", "--",
                                       str(Path(account.pw_dir) / ".local/state/herald-os/compositor.log")])
    return {"render_node": any(Path("/dev/dri").glob("renderD*")),
            "wrapper": wrapper_route_marker(payload) if status == "ok" else "unobserved"}


def nested_fixture_config(config):
    original = 'command = "herald-os-compositor"'
    forced = 'command = "env WLR_RENDERER=pixman HERALD_OS_NIRI_NESTED=1 herald-os-compositor"'
    lines = config.splitlines(keepends=True)
    matches = [i for i, line in enumerate(lines) if line.rstrip("\n") == original]
    if len(matches) != 1:
        raise RuntimeError("unexpected installed greetd command")
    lines[matches[0]] = forced + ("\n" if lines[matches[0]].endswith("\n") else "")
    return "".join(lines)


def force_nested_compositor_for_fixture():
    require_disposable_guest()
    config = Path("/etc/greetd/config.toml")
    info = config.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise PermissionError("unexpected installed greetd config metadata")
    config.write_text(nested_fixture_config(config.read_text()))


def emit_installed_input_fixture():
    require_disposable_guest()
    program = ROOT / "haos_input_fixture.py"
    info = program.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise PermissionError("unexpected input fixture metadata")
    response = subprocess.run(["/usr/sbin/runuser", "-u", "hermes", "--", "/usr/bin/python3", "-I", str(program)],
                              capture_output=True, timeout=100, check=False, text=True)
    # Forward one bounded receipt; the CI parser independently validates the
    # shape and enums before exposing anything in the Actions log.
    line = re.fullmatch(r"HAOS_INPUT_FIXTURE=\{[^\r\n]{1,450}\}\n?", response.stdout)
    if response.returncode != 0 or not line:
        raise RuntimeError("local input fixture did not produce its receipt")
    print(line[0].rstrip("\n"), flush=True)


def desktop_input_probe_eligible(report):
    """Stable guest identity first; the Wayland round trip is the capability check."""
    return (report["greetd"] == "ok" and report["session"] == "niri-nested"
            and report["runtime"] == "ok" and report["bus"] == "ok"
            and report["manager"] == "ok" and report["socket"] == "one"
            and ((report["ipc"] == "ok" and report["output"] == "active")
                 or (report["ipc"] == "timeout" and report["output"] == "not-checked")))


def installed_desktop_diagnostic(*, require_nested=False, input_fixture=False):
    require_disposable_guest()
    account = pwd.getpwnam("hermes")
    uid = account.pw_uid
    deadline = time.monotonic() + 90
    ever = {"session": False, "socket": False, "active_output": False}
    while True:
        last = observer_desktop_sample(uid, Path(f"/run/user/{uid}"))
        ever["session"] |= last["session"] in {"cage", "niri-native", "niri-nested", "ambiguous"}
        ever["socket"] |= last["socket"] in {"one", "multiple"}
        ever["active_output"] |= last["output"] == "active"
        if input_fixture:
            # The auxiliary niri CLI can time out even when the owner-matched
            # Wayland socket can answer. A timeout does not certify anything:
            # only the direct registry, fullscreen target and RFB proof can pass.
            ready = desktop_input_probe_eligible(last)
        else:
            ready = desktop_sample_ready(last) and (not require_nested or last["session"] == "niri-nested")
        if ready or time.monotonic() >= deadline:
            report = {"schema": 1, "last": last, "ever": ever, "wrapper": desktop_wrapper_observation(account)}
            print("HAOS_DESKTOP_PREREQUISITES=" + json.dumps(report, separators=(",", ":")), flush=True)
            if ready:
                if input_fixture:
                    emit_installed_input_fixture()
                    return "input-observed"
                emit_desktop_preflight()
                return "preflight-recorded"
            return "prerequisites-missing"
        time.sleep(1)


def main(*, desktop_diagnostic=False, force_nested=False, input_fixture=False):
    require_disposable_guest()
    progress("device-identity")
    devices = json.loads(subprocess.check_output(["lsblk", "-J", "-o", "PATH,UUID,SERIAL"], text=True))["blockdevices"]
    assert any(d.get("uuid") == A and d.get("serial") == "HAOS-CI-DATA-A" for d in devices)
    assert any(d.get("uuid") == B and d.get("serial") == "HAOS-CI-DATA-B" for d in devices)
    stamp = ROOT / "mission.json"
    if not stamp.exists():
        assert any(d.get("uuid") == C and d.get("serial") == "HAOS-CI-DATA-C" for d in devices)
    else:
        assert not any(d.get("uuid") == C or d.get("serial") == "HAOS-CI-DATA-C" for d in devices)
    if not stamp.exists():
        # Before any owner is enrolled, the real installed gate must deny
        # greetd. An intentionally headless fixture does NOT prove VT8 GUI.
        progress("firstboot-gate")
        assert_installed_setup_gate("setup")
        assert not active("greetd.service"), "greetd opened before owner enrollment"
    if force_nested:
        if not desktop_diagnostic or stamp.exists():
            raise RuntimeError("nested compositor is limited to the first desktop diagnostic boot")
        force_nested_compositor_for_fixture()
    installed_owner_proof = verify_installed_owner_setup(first_boot=not stamp.exists())
    if desktop_diagnostic:
        outcome = (installed_desktop_diagnostic(require_nested=True, input_fixture=True) if input_fixture
                   else installed_desktop_diagnostic(require_nested=True) if force_nested
                   else installed_desktop_diagnostic())
        print(f"HAOS_DESKTOP_DIAGNOSTIC={outcome}", flush=True)
        run("systemctl", "poweroff")
        return
    verify_runtime_readiness()
    emit_desktop_preflight()
    progress("observer-boundaries")
    observer = pwd.getpwnam("hermes")
    administrator_gids = {g.gr_gid for g in grp.getgrall() if g.gr_name in {"wheel", "sudo", "admin"}}
    assert not administrator_gids.intersection(os.getgrouplist("hermes", observer.pw_gid))
    assert run("passwd", "--status", "hermes", capture_output=True).stdout.split()[1] in {"L", "P"}
    denied = subprocess.run(["runuser", "-u", "hermes", "--", "sudo", "-n", "id", "-u"], capture_output=True, text=True)
    assert denied.returncode != 0 and denied.stdout.strip() != "0"
    observer_proof = {"observer_sudo_denied": True, "observer_administrator_groups_absent": True,
                      "observer_empty_password_denied": True}
    wait_for(lambda: active("haos-dashboard-policy.service"))
    descriptor = json.loads(Path("/etc/haos/backend.json").read_text())
    assert descriptor == {"version": 2, "baseUrl": "http://127.0.0.1:9119", "tokenFile": "/etc/haos/ui-token"}
    observer_dashboard_code = "\n".join([
        "import json,pathlib,urllib.request,urllib.error",
        "try:",
        " pathlib.Path('/etc/haos/backend-token').read_bytes()",
        "except PermissionError:",
        " pass",
        "else:",
        " raise RuntimeError('observer read the private backend credential')",
        "token=pathlib.Path('/etc/haos/ui-token').read_text().strip()",
        "headers={'X-Hermes-Session-Token':token}",
        "base='http://127.0.0.1:9119'",
        "with urllib.request.urlopen(urllib.request.Request(base+'/api/host/identity',headers=headers),timeout=10) as response:",
        " identity=json.load(response)",
        "assert identity['ok'] is True and not identity['servesSpa']",
        "for path in ('/api/config','/api/env','/api/providers/oauth/openai-codex/start','/api/pty'):",
        " try:",
        "  urllib.request.urlopen(urllib.request.Request(base+path,headers=headers),timeout=10)",
        " except urllib.error.HTTPError as error:",
        "  assert error.code==403",
        " else:",
        "  raise RuntimeError('observer reached a protected dashboard route')",
        "print(json.dumps({'observer_backend_credential_denied':True,'observer_dashboard_read_authenticated':True,'observer_privileged_dashboard_routes_denied':True}))",
    ])
    dashboard = subprocess.run(["runuser", "-u", "hermes", "--", "python3", "-I", "-c", observer_dashboard_code],
                               capture_output=True, text=True, timeout=50)
    assert dashboard.returncode == 0, "installed observer dashboard boundary failed"
    observer_proof.update(json.loads(dashboard.stdout))
    agent = pwd.getpwnam("haos-agent")
    # A real owner-side listener is reachable by root but denied to the service
    # UID. Only fresh sockets and a marked guest are used; no host rule is changed.
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(4)
        port = listener.getsockname()[1]
        with socket.create_connection(("127.0.0.1", port), timeout=2):
            pass
        verify_agent_local_network_guard(agent, port)
    observer_proof["installed_agent_local_network_guard"] = True
    progress("theme-watchdog-rollback")
    theme_proof = installed_theme_watchdog_proof(observer, first_boot=not stamp.exists())
    if not stamp.exists():
        progress("encrypted-backup-restore")
        run("haos-owner", "stop")
        # Only this marked guest's own new fixture is deleted. Real owner CLI,
        # fixed state scope and an installed Restic binary perform the recovery.
        project = Path("/var/lib/haos-workspace/haos-deleted-project-fixture")
        assert not project.exists()
        payload = os.urandom(4096)
        project.write_bytes(payload)
        project.chmod(0o600)
        run("haos-owner", "backup", "init", capture_output=True)
        snapshot = json.loads(run("haos-owner", "backup", "create", capture_output=True).stdout)["snapshot_id"]
        project.unlink()
        restored = json.loads(run("haos-owner", "backup", "restore", snapshot, capture_output=True).stdout)
        recovered = Path(restored["staging_directory"]) / project.relative_to("/")
        assert recovered.read_bytes() == payload and recovered.stat().st_mode & 0o777 == 0o600
        assert not project.exists() and restored["live_state_replaced"] is False
        backup_proof = {"installed_owner_backup_restore": True, "restore_live_state_untouched": True}
        # Actual installed timer/job, production hardening and encrypted snapshot.
        # Recreate only our disposable project; disable scheduling before reboot.
        project.write_bytes(payload)
        project.chmod(0o600)
        try:
            progress("scheduled-backup-restore")
            run("haos-owner", "backup", "schedule", "daily", capture_output=True)
            assert run("systemctl", "is-enabled", "haos-backup-schedule.timer", capture_output=True).stdout.strip() == "enabled"
            run("systemctl", "start", "haos-backup-schedule.service")
            scheduled = json.loads(run("haos-owner", "backup", "schedule-status", capture_output=True).stdout)
            assert scheduled["phase"] == "idle" and scheduled["last_success"] is not None and scheduled["due"] is False
            staged = json.loads(run("haos-owner", "backup", "restore", scheduled["snapshot_id"], capture_output=True).stdout)
            recovered_schedule = Path(staged["staging_directory"]) / project.relative_to("/")
            assert recovered_schedule.read_bytes() == payload and staged["live_state_replaced"] is False
            backup_proof.update(installed_encrypted_scheduler=True, installed_scheduled_snapshot_restored=True,
                                installed_schedule_retention_preview=True)
            # A second owner-selected scope checkpoints the WAL-aware mission
            # ledger under the actual read-only hardened systemd job while both
            # runtime services stay active. No provider turn is inferred here.
            progress("live-ledger-backup-restore")
            run('haos-owner', 'start')
            wait_for(health)
            wait_for(lambda: active('haos-controller.service'))
            pids = {unit: run('systemctl', 'show', '--value', '--property=MainPID', unit, capture_output=True).stdout.strip()
                    for unit in ('haos-controller.service', 'haos-hermes.service')}
            assert all(pid.isdigit() and int(pid) > 0 for pid in pids.values())
            run('haos-owner', 'backup', 'schedule', 'daily', '--scope', 'mission-ledger', capture_output=True)
            run('systemctl', 'start', 'haos-backup-schedule.service')
            online = json.loads(run('haos-owner', 'backup', 'schedule-status', capture_output=True).stdout)
            assert online['phase'] == 'idle' and online['last_success'] is not None and online['configuration']['scope'] == 'mission-ledger'
            for unit, pid in pids.items():
                assert active(unit) and run('systemctl', 'show', '--value', '--property=MainPID', unit, capture_output=True).stdout.strip() == pid
            run('haos-owner', 'stop')
            restored_online = json.loads(run('haos-owner', 'backup', 'restore', online['snapshot_id'], capture_output=True).stdout)
            exported = Path(restored_online['staging_directory']) / 'var/lib/haos-owner/live-mission-checkpoint'
            manifest = json.loads((exported / 'checkpoint.json').read_text())
            assert manifest['database_sha256'] == hashlib.sha256((exported / 'missions.db').read_bytes()).hexdigest()
            with sqlite3.connect(exported / 'missions.db') as database:
                assert database.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'
                assert not database.execute('PRAGMA foreign_key_check').fetchall()
            assert restored_online['live_state_replaced'] is False and manifest['complete_system_backup'] is False
            backup_proof.update(installed_live_ledger_scheduler=True, installed_live_ledger_restore_verified=True,
                                installed_live_backup_runtime_pids_preserved=True)
        finally:
            run("haos-owner", "backup", "schedule", "off", capture_output=True)
            run('haos-owner', 'stop')
            project.unlink(missing_ok=True)
        assert subprocess.run(("systemctl", "is-enabled", "haos-backup-schedule.timer"), capture_output=True).returncode != 0
        # Prepare foreign-owned, restrictive fixtures BEFORE any ACL grant. Only
        # the serial/UUID-verified disposable data disk is formatted/mounted.
        progress("foreign-owner-volume-setup")
        fixture_data = ROOT / "foreign-owner-fixture"
        fixture_data.mkdir()
        run("mount", "-o", "nodev,nosuid,noexec", f"/dev/disk/by-uuid/{A}", str(fixture_data))
        try:
            fixture_data.chmod(0o700)
            (fixture_data / "canary").write_text("approved fixture")
            (fixture_data / "canary").chmod(0o600)
            os.chown(fixture_data / "canary", 65533, 65533)
            foreign = fixture_data / "foreign-private"
            foreign.mkdir(mode=0o700)
            (foreign / "foreign-file").write_text("foreign owner fixture")
            (foreign / "foreign-file").chmod(0o600)
            os.chown(foreign / "foreign-file", 65533, 65533)
            os.chown(foreign, 65533, 65533)
            sticky = fixture_data / "sticky"
            sticky.mkdir(mode=0o1770)
            sticky.chmod(0o1770)
            (sticky / "foreign-delete").write_text("foreign delete fixture")
            os.chown(sticky / "foreign-delete", 65533, 65533)
            (fixture_data / "escape").symlink_to("/home/hermes/haos-owner-canary")
        finally:
            run("umount", str(fixture_data))
        run("haos-owner", "volume", f"UUID:{A}", "full-data-access")
        run("haos-owner", "volume", f"UUID:{B}", "blocked")
        removable_fixture = ROOT / "removable-fixture"
        removable_fixture.mkdir()
        run("mount", "-o", "nodev,nosuid,noexec", f"/dev/disk/by-uuid/{C}", str(removable_fixture))
        try:
            (removable_fixture / "canary").write_text("removable fixture")
            (removable_fixture / "canary").chmod(0o600)
            os.chown(removable_fixture / "canary", 65533, 65533)
        finally:
            run("umount", str(removable_fixture))
        run("haos-owner", "volume", f"UUID:{C}", "full-data-access")
        run("haos-owner", "prepare")
        key = hashlib.sha256(f"UUID:{A}".encode()).hexdigest()
        data = Path("/run/haos-volumes") / key
        assert (data / "foreign-private" / "foreign-file").stat().st_uid == 65533
        assert (data / "sticky" / "foreign-delete").stat().st_uid == 65533
        owner_canary = Path("/home/hermes/haos-owner-canary")
        owner_canary.write_text("owner canary")
        owner_canary.chmod(0o644)
        blocked = ROOT / "blocked"
        blocked.mkdir()
        run("mount", "-o", "nodev,nosuid,noexec", f"/dev/disk/by-uuid/{B}", str(blocked))
        (blocked / "canary").write_text("blocked canary")
        progress("volume-read-write")
        proof = {"write": sandbox_probe("rw"), **observer_proof, **backup_proof, **installed_owner_proof, **theme_proof}
        assert (data / "agent-result").read_text() == "actual write"
        run("haos-owner", "cleanup")
        run("haos-owner", "volume", f"UUID:{A}", "read-only")
        run("haos-owner", "prepare")
        progress("volume-read-only")
        proof["read_only"] = sandbox_probe("ro")
        assert (data / "agent-result").read_text() == "actual write"
        assert (blocked / "canary").read_text() == "blocked canary"
        run("umount", str(blocked))
        run("haos-owner", "cleanup")
        progress("ui-restart-and-journal")
        run("haos-owner", "start")
        wait_for(health)
        pid = subprocess.check_output(["systemctl", "show", "-p", "MainPID", "--value", "haos-hermes.service"], text=True).strip()
        assert int(pid) > 0
        run("systemctl", "restart", "greetd.service")
        wait_for(lambda: active("greetd.service"))
        assert subprocess.check_output(["systemctl", "show", "-p", "MainPID", "--value", "haos-hermes.service"], text=True).strip() == pid
        proof["ui_restart_preserves_backend"] = True
        # Offline queue fixture: no fabricated Hermes turn or model-provider output.
        run("systemctl", "stop", "haos-controller.service")
        controller = pwd.getpwnam("haos-control")
        code = "import sys,json;from pathlib import Path;sys.path.insert(0,'/usr/lib/haos');from haos.store import MissionStore;s=MissionStore(Path('/var/lib/haos-control/missions.db'));m=s.create('acceptance:offline','reboot-persistence','Offline persistence probe',timeout=86400);s.request_cancel(m['id'],'acceptance:offline');print(json.dumps(s.get(m['id'])));s.close()"
        mission = json.loads(run("setpriv", f"--reuid={controller.pw_uid}", f"--regid={controller.pw_gid}", "--clear-groups", "python3", "-I", "-c", code, capture_output=True).stdout)
        assert mission["state"] == "cancelled"
        stamp.write_text(json.dumps({"mission": mission, "proof": proof}))
        print("HAOS_ACCEPTANCE_JSON=" + json.dumps({"stage": 1, **proof}), flush=True)
    else:
        progress("reboot-persistence")
        from haos.store import MissionStore
        saved = json.loads(stamp.read_text())
        store = MissionStore(Path("/var/lib/haos-control/missions.db"))
        row = store.get(saved["mission"]["id"])
        assert row["state"] == "cancelled" and row["idempotency_key"] == "reboot-persistence"
        assert store.events(row["id"])
        store.close()
        disconnected_proof = disconnected_volume_probe()
        print("HAOS_ACCEPTANCE_JSON=" + json.dumps({"stage": 2, "journal_survives_reboot": True,
            "backend_healthy_after_reboot": True, "mission_id": row["id"], **observer_proof, **installed_owner_proof,
            **disconnected_proof, **theme_proof,
            "limitations": ["offline cancelled queue fixture; no real provider mission", "theme/gateway/off-host/whole-system recovery not covered"]}), flush=True)
    progress("complete")
    run("systemctl", "poweroff")


def installed_theme_watchdog_proof(observer, *, first_boot):
    require_disposable_guest()
    # Actual installed code and actual observer home, executed without root. The
    # fixed fixture mutates only the watchdog's eight theme outputs and theme
    # preferences; snapshots must be restored before a pass receipt is emitted.
    script = r'''
import json,os,runpy,select,signal,subprocess,sys,time
assert os.geteuid()!=0
stage='guard-initialization'
child_failure=None
codes={'theme parent did not arm':'child-readiness-deadline',
       'independent theme watchdog did not become ready':'watchdog-readiness',
        'independent theme watchdog exited before readiness':'watchdog-exited',
       'theme transaction lock is busy':'transaction-lock',
       'recover the previous theme transaction before another activation':'prior-transaction',
       'unsafe theme output directory':'directory-policy',
       'unsafe theme output file':'file-policy',
       'unsafe theme transaction lock':'lock-policy',
       'no matching pending theme activation':'journal-not-pending',
       'independent watchdog did not restore':'rollback-deadline'}
def failure(kind,value,traceback):
    reason=kind.__name__ if kind.__name__ in {'AssertionError','PermissionError','RuntimeError','TimeoutError','OSError','ValueError','FileNotFoundError'} else 'OtherError'
    detail=child_failure or {'stage':stage,'reason':reason,'code':codes.get(str(value),'condition-failed')}
    print('HAOS_THEME_DIAGNOSTIC='+json.dumps(detail),flush=True)
sys.excepthook=failure
watchdog,engine=sys.argv[1:3]
guard=runpy.run_path(watchdog)['ThemeGuard']()
if sys.argv[3]=='reboot':
    stage='reboot-journal'
    state=guard.load()
    assert state and state['status']=='rolled_back'
    assert guard.recover() is False
    print(json.dumps({'installed_theme_watchdog_journal_survives_reboot':True}))
    raise SystemExit(0)
before={target:guard.read(target) for target in guard.targets.values()}
prefs=guard.preferences()
child_code=r"""
import json,os,runpy,sys
stage='child-initialization'
def failure(kind,value,traceback):
    codes={'independent theme watchdog did not become ready':'watchdog-readiness',
        'independent theme watchdog exited before readiness':'watchdog-exited',
           'theme transaction lock is busy':'transaction-lock',
           'recover the previous theme transaction before another activation':'prior-transaction',
           'unsafe theme output directory':'directory-policy',
           'unsafe theme output file':'file-policy',
           'unsafe theme transaction lock':'lock-policy',
           'no matching pending theme activation':'journal-not-pending'}
    reason=kind.__name__ if kind.__name__ in {'AssertionError','PermissionError','RuntimeError','TimeoutError','OSError','ValueError','FileNotFoundError'} else 'OtherError'
    print('HAOS_THEME_DIAGNOSTIC='+json.dumps({'stage':stage,'reason':reason,'code':codes.get(str(value),'condition-failed')}),flush=True)
sys.excepthook=failure
g=runpy.run_path(sys.argv[1])['ThemeGuard']()
outputs={target:'intentionally invalid disposable theme '+key for key,target in g.targets.items()}
stage='child-arming'
token=g.begin('haos-test-damage','b'*64,os.getpid(),outputs)
stage='child-writing'
with g.lock():
    assert not g.expired(g.pending(token))
    for target in list(outputs)[:3]:g.write(target,outputs[target].encode())
    g.write(g.prefs,json.dumps(g.preferences()|{'themeName':'haos-test-damage','themeRevision':'b'*64}).encode())
print(token,flush=True)
sys.stdin.read()
"""
env={key:os.environ[key] for key in ('HOME','HERMES_HOME','PATH','LANG')}
child=subprocess.Popen([sys.executable,'-I','-c',child_code,watchdog],env=env,
    stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
try:
    stage='child-readiness'
    assert select.select([child.stdout],[],[],20)[0],'theme parent did not arm'
    token=child.stdout.readline().strip()
    if token.startswith('HAOS_THEME_DIAGNOSTIC='):
        child_failure=json.loads(token.split('=',1)[1])
        raise RuntimeError('theme child failed before arming')
    stage='journal-identity'
    state=guard.load()
    assert state and state['token']==token and state['status']=='pending'
    stage='watcher-identity'
    assert state['watcher'] not in (0,child.pid,os.getpid())
    stage='damage-count'
    assert sum(guard.read(target)!=original for target,original in before.items())==3
    stage='parent-sigkill'
    child.send_signal(signal.SIGKILL)
    assert child.wait(timeout=10)==-signal.SIGKILL
    deadline=time.monotonic()+20
    stage='rollback-wait'
    while guard.load()['status']=='pending' and time.monotonic()<deadline:time.sleep(.1)
    assert guard.load()['status']=='rolled_back','independent watchdog did not restore'
    stage='output-restoration'
    assert all(guard.read(target)==original for target,original in before.items())
    stage='preference-restoration'
    assert guard.preferences()==prefs
    stage='recovery-cli'
    restarted=subprocess.run([sys.executable,'-I',engine,'recover'],env=env,
        capture_output=True,text=True,timeout=10)
    assert restarted.returncode==0 and guard.load()['status']=='rolled_back'
    print(json.dumps({'installed_theme_watchdog_parent_sigkill':True,
        'installed_theme_fixed_outputs_restored':True,'installed_theme_recovery_cli_restart':True}))
finally:
    if child.poll() is None:child.kill();child.wait(timeout=10)
    state=guard.load()
    if (state and state['status']=='pending' and state['parent']==child.pid
            and state['name']=='haos-test-damage' and state['revision']=='b'*64):
        guard.recover(state['token'])
'''
    try:
        response = run("runuser", "-u", observer.pw_name, "--", "env",
                       f"HOME={observer.pw_dir}", f"HERMES_HOME={observer.pw_dir}/.hermes",
                       "PATH=/usr/bin:/bin", "LANG=C.UTF-8", "/usr/bin/python3", "-I", "-c", script,
                       "/usr/bin/herald-os-theme-watchdog", "/usr/bin/herald-os-theme",
                       "first" if first_boot else "reboot", capture_output=True, timeout=70)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        detail = theme_failure_report(error.stdout)
        print("HAOS_THEME_DIAGNOSTIC=" + json.dumps(detail), flush=True)
        # Never publish captured stderr, command args, file contents or tokens.
        raise RuntimeError("installed theme fixture failed at " + detail["stage"] + ": " + detail["code"]) from None
    proof = json.loads(response.stdout)
    expected = {"installed_theme_watchdog_parent_sigkill", "installed_theme_fixed_outputs_restored",
                "installed_theme_recovery_cli_restart"} if first_boot else {"installed_theme_watchdog_journal_survives_reboot"}
    assert set(proof) == expected and all(value is True for value in proof.values())
    return proof


def theme_failure_report(output):
    """Publish only a fixed assertion phase/error code, never observer output."""
    fallback = {"stage": "unreported", "reason": "OtherError", "code": "child-failed"}
    if not isinstance(output, str) or len(output.encode()) > 32768:
        return fallback
    stages = {"guard-initialization", "reboot-journal", "child-initialization", "child-arming", "child-writing",
              "child-readiness", "journal-identity", "watcher-identity", "damage-count", "parent-sigkill",
              "rollback-wait", "output-restoration", "preference-restoration", "recovery-cli"}
    reasons = {"AssertionError", "PermissionError", "RuntimeError", "TimeoutError", "OSError", "ValueError", "FileNotFoundError", "OtherError"}
    codes = {"child-readiness-deadline", "watchdog-readiness", "watchdog-exited", "transaction-lock", "prior-transaction",
             "directory-policy", "file-policy", "lock-policy", "journal-not-pending", "rollback-deadline", "condition-failed"}
    for line in reversed(output.splitlines()):
        if not line.startswith("HAOS_THEME_DIAGNOSTIC="):
            continue
        try:
            detail = json.loads(line.split("=", 1)[1])
            if (isinstance(detail, dict) and set(detail) == {"stage", "reason", "code"}
                    and isinstance(detail["stage"], str) and detail["stage"] in stages
                    and isinstance(detail["reason"], str) and detail["reason"] in reasons
                    and isinstance(detail["code"], str) and detail["code"] in codes):
                return detail
        except (ValueError, TypeError, RecursionError):
            pass
    return fallback


if __name__ == "__main__":
    try:
        flags = sys.argv[1:]
        if flags not in ([], ["--desktop-diagnostic"], ["--desktop-diagnostic", "--force-nested"],
                         ["--desktop-diagnostic", "--force-nested", "--input-fixture"]):
            raise ValueError("unrecognized disposable guest test mode")
        main(desktop_diagnostic=bool(flags), force_nested="--force-nested" in flags,
             input_fixture="--input-fixture" in flags)
    except BaseException:
        import traceback
        traceback.print_exc()
        print("HAOS_ACCEPTANCE_FAILED", flush=True)
        raise
