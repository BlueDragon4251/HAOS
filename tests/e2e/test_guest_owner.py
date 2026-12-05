"""Owner fixture provisioning must fail before any mutation outside a marked guest."""

import ast
import importlib.util
import os
from pathlib import Path
import stat
import sys
import subprocess
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "linux/haos"))
spec = importlib.util.spec_from_file_location("guest_owner_probe", Path(__file__).with_name("haos_guest.py"))
guest = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guest)


@pytest.mark.parametrize("first", [True, False])
def test_installed_theme_program_uses_fixed_unprivileged_observer_launch(monkeypatch, first):
    import json
    flags = {"installed_theme_watchdog_parent_sigkill", "installed_theme_fixed_outputs_restored",
             "installed_theme_recovery_cli_restart"} if first else {"installed_theme_watchdog_journal_survives_reboot"}
    monkeypatch.setattr(guest, "require_disposable_guest", lambda: None)
    def execute(args, **kwargs):
        assert args[:4] == ("runuser", "-u", "hermes", "--")
        assert "HOME=/var/home/hermes" in args and "HERMES_HOME=/var/home/hermes/.hermes" in args
        assert args[-3:] == ("/usr/bin/herald-os-theme-watchdog", "/usr/bin/herald-os-theme", "first" if first else "reboot")
        assert kwargs == {"check": True, "text": True, "capture_output": True, "timeout": 70}
        return subprocess.CompletedProcess(args, 0, json.dumps(dict.fromkeys(flags, True)))
    monkeypatch.setattr(guest.subprocess, "run", execute)
    proof = guest.installed_theme_watchdog_proof(SimpleNamespace(pw_name="hermes", pw_dir="/var/home/hermes"), first_boot=first)
    assert set(proof) == flags


@pytest.mark.parametrize('output', ['private-chat-and-token', 'HAOS_THEME_DIAGNOSTIC={"stage":"private-token"}',
                                  'HAOS_THEME_DIAGNOSTIC=' + '[' * 2000, 'x' * 32769, None])
def test_unknown_theme_failure_never_publishes_captured_output(output):
    assert guest.theme_failure_report(output) == {'stage':'unreported','reason':'OtherError','code':'child-failed'}


def test_theme_subprocess_failure_keeps_known_phase_and_hides_args_stdout_stderr(monkeypatch, capsys):
    import json
    detail={'stage':'child-arming','reason':'RuntimeError','code':'watchdog-readiness'}
    monkeypatch.setattr(guest,'require_disposable_guest',lambda: None)
    def failed(args,**kwargs):
        raise subprocess.CalledProcessError(1,['private-command-token'],
              output='private-stdout\nHAOS_THEME_DIAGNOSTIC='+json.dumps(detail)+'\n',stderr='private-stderr')
    monkeypatch.setattr(guest.subprocess,'run',failed)
    with pytest.raises(RuntimeError,match='child-arming: watchdog-readiness'):
        guest.installed_theme_watchdog_proof(SimpleNamespace(pw_name='hermes',pw_dir='/var/home/hermes'),first_boot=True)
    text=capsys.readouterr().out
    assert json.loads(text.split('=',1)[1])==detail
    assert 'private-' not in text


def test_progress_contains_only_fixed_phase_and_elapsed_time(monkeypatch, capsys):
    monkeypatch.setenv("HAOS_PRIVATE_FIXTURE", "never-log-this-credential")
    monkeypatch.setattr(guest.time, "monotonic", lambda: guest.PROBE_STARTED + 123.456)
    guest.progress("live-ledger-backup-restore")
    output = capsys.readouterr().out
    import json
    assert json.loads(output.split("=", 1)[1]) == {"phase": "live-ledger-backup-restore", "elapsed_seconds": 123.46}
    assert "never-log-this-credential" not in output and "HAOS_ACCEPTANCE_JSON" not in output
    with pytest.raises(ValueError, match="unknown acceptance phase"):
        guest.progress("never-log-this-credential")
    assert not capsys.readouterr().out


def test_agent_loopback_probe_accepts_slow_tcg_child_exit(monkeypatch):
    """The old 5s outer timeout rejected slow TCG children even if they finished."""
    original_run = subprocess.run

    def slow_child(args, **kwargs):
        assert args[:1] == ["setpriv"]
        assert args[1:3] == ["--reuid=12345", "--regid=12346"]
        assert args[3:5] == ["--clear-groups", "--no-new-privs"]
        assert args[5:8] == ["python3", "-I", "-c"]
        assert "timeout=2" in args[8]
        compile(args[8], "agent-loopback-guest", "exec")
        assert args[9] == "19001"
        assert kwargs == {"timeout": 30}
        # Real bounded child process, deliberately slower than the former 5s
        # startup/exit budget; never touches the host network or identities.
        return original_run([sys.executable, "-I", "-c", "import time; time.sleep(5.2)"],
                            **kwargs)

    monkeypatch.setattr(guest.subprocess, "run", slow_child)
    guest.verify_agent_local_network_guard(SimpleNamespace(pw_uid=12345, pw_gid=12346), 19001)


def test_agent_loopback_probe_rejects_a_successful_unauthorized_connect(monkeypatch):
    """A reachable listener must fail the guard, not become an accepted result."""
    import socket

    original_run = subprocess.run
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]

        def without_uid_isolation(args, **kwargs):
            assert args[:1] == ["setpriv"]
            assert kwargs == {"timeout": 30}
            assert "timeout=2" in args[-2]
            # Test the *actual embedded socket program* against our disposable
            # allowed listener, without changing any system identity/firewall.
            return original_run([sys.executable, "-I", "-c", args[-2], args[-1]],
                                **kwargs)

        monkeypatch.setattr(guest.subprocess, "run", without_uid_isolation)
        with pytest.raises(AssertionError, match="agent reached a privileged localhost listener"):
            guest.verify_agent_local_network_guard(SimpleNamespace(pw_uid=12345, pw_gid=12346), port)


def test_agent_loopback_probe_fails_closed_on_outer_timeout(monkeypatch):
    def too_slow(args, **kwargs):
        assert kwargs == {"timeout": 30}
        raise subprocess.TimeoutExpired(args, kwargs["timeout"])

    monkeypatch.setattr(guest.subprocess, "run", too_slow)
    with pytest.raises(AssertionError, match="did not finish within 30 seconds"):
        guest.verify_agent_local_network_guard(SimpleNamespace(pw_uid=12345, pw_gid=12346), 19001)


@pytest.mark.parametrize("installed,expected,valid", [
    ("setup", "setup", True),
    ("desktop", "desktop", True),
    ("setup", "desktop", False),
    ("desktop", "setup", False),
])
def test_installed_setup_gate_checks_real_cli_and_denies_mismatch(monkeypatch, installed, expected, valid):
    monkeypatch.setattr(guest, "require_disposable_guest", lambda: None)
    def execute(*args, **kwargs):
        assert args == ("/usr/bin/haos-setup-gate", "state")
        assert kwargs == {"capture_output": True, "timeout": 15}
        return subprocess.CompletedProcess(args, 0, installed)
    monkeypatch.setattr(guest, "run", execute)
    if valid:
        guest.assert_installed_setup_gate(expected)
    else:
        with pytest.raises(AssertionError, match="firstboot gate"):
            guest.assert_installed_setup_gate(expected)


def test_guest_budget_leaves_time_for_boot_diagnostics_and_shutdown():
    # An expanded guest matrix must fit inside the outer QEMU phase; otherwise
    # SIGTERM kills diagnostics and hides the original failure.
    import re
    text = (Path(__file__).resolve().parents[2] / "scripts/test-haos-iso.sh").read_text()
    unit = text.split("cat >/etc/systemd/system/haos-acceptance.service <<'UNIT'", 1)[1].split("\nUNIT", 1)[0]
    start = re.search(r"^TimeoutStartSec=(\d+)min$", unit, re.M)
    stop = re.search(r"^TimeoutStopSec=(\d+)s$", unit, re.M)
    host = re.search(r'run_vm "boot-\$stage" (\d+) ', text)
    assert start and stop and host
    assert 0 < int(start[1]) * 60 + int(stop[1]) + 300 < int(host[1]) <= 1800


@pytest.mark.parametrize("file,function,variable", [
    ("tests/e2e/haos_guest.py", "sandbox_probe", "script"),
    ("tests/e2e/haos_guest.py", "disconnected_volume_probe", "script"),
    ("tests/e2e/haos_guest.py", "installed_theme_watchdog_proof", "script"),
    ("linux/haos/probes/test_kernel.py", "run_agent_filesystem_probe", "probe"),
])
def test_actual_embedded_filesystem_programs_compile_before_privileged_launch(file, function, variable):
    # Compiling the outer module does not compile strings later passed to -c.
    path = Path(__file__).resolve().parents[2] / file
    fn = next(node for node in ast.parse(path.read_text()).body if isinstance(node, ast.FunctionDef) and node.name == function)
    programs = [ast.literal_eval(node.value) for node in fn.body if isinstance(node, ast.Assign)
                and any(isinstance(target, ast.Name) and target.id == variable for target in node.targets)]
    assert len(programs) == 1
    compile(programs[0], file + ":" + function, "exec")


def test_actual_installed_observer_http_program_compiles_before_launch():
    module = ast.parse(Path(guest.__file__).read_text())
    assignment = next(node for node in ast.walk(module) if isinstance(node, ast.Assign)
                      and any(isinstance(t, ast.Name) and t.id == "observer_dashboard_code" for t in node.targets))
    assert isinstance(assignment.value, ast.Call) and assignment.value.func.attr == "join"
    compile("\n".join(ast.literal_eval(assignment.value.args[0])), "installed-observer-dashboard", "exec")


@pytest.mark.parametrize("uid,product,owner,mode", [
    (1000, "haos-acceptance", 0, stat.S_IFREG | 0o644),
    (0, "actual-workstation", 0, stat.S_IFREG | 0o644),
    (0, "haos-acceptance", 1000, stat.S_IFREG | 0o644),
    (0, "haos-acceptance", 0, stat.S_IFLNK | 0o777),
    (0, "haos-acceptance", 0, stat.S_IFREG | 0o666),
])
def test_owner_provisioning_cannot_mutate_an_unmarked_or_forged_guest(monkeypatch, uid, product, owner, mode):
    monkeypatch.setattr(guest.os, "geteuid", lambda: uid)
    monkeypatch.setattr(Path, "read_text", lambda self: product)
    monkeypatch.setattr(Path, "lstat", lambda self: SimpleNamespace(st_uid=owner, st_mode=mode))
    monkeypatch.setattr(guest.subprocess, "Popen", lambda *args, **kwargs: pytest.fail("untrusted guest spawned root enrollment"))
    monkeypatch.setattr(Path, "mkdir", lambda *args, **kwargs: pytest.fail("untrusted guest created owner credentials"))
    with pytest.raises(PermissionError):
        guest.owner_authentication_proof(first_boot=True)
    with pytest.raises(PermissionError):
        guest.sandbox_probe("rw")
    with pytest.raises(PermissionError):
        guest.disconnected_volume_probe()
    with pytest.raises(PermissionError):
        guest.namespace_probe([], "never executed", [], "forged-guest")


def test_sandbox_failure_reports_bounded_redacted_stderr_without_command_or_stdout(tmp_path, monkeypatch):
    monkeypatch.setattr(guest, "require_disposable_guest", lambda: None)
    monkeypatch.setattr(guest, "ROOT", tmp_path)
    monkeypatch.setattr(guest, "trusted_json", lambda path: {"grants": []})
    monkeypatch.setattr(guest.pwd, "getpwnam", lambda name: SimpleNamespace(pw_uid=12345, pw_gid=12345))
    descriptors = []
    def failed(args, **kwargs):
        descriptors.extend(kwargs["pass_fds"])
        assert kwargs["timeout"] == 60
        return subprocess.CompletedProcess(args, 1, "stdout-private-fixture",
            "x" * 10000 + "\nPermissionError: acceptance-unused-token")
    monkeypatch.setattr(guest.subprocess, "run", failed)
    with pytest.raises(RuntimeError) as error:
        guest.sandbox_probe("rw")
    message = str(error.value)
    assert "PermissionError" in message and "[REDACTED]" in message
    assert len(message) < 2100 and "acceptance-unused-token" not in message
    assert "stdout-private-fixture" not in message and "--reuid" not in message
    with pytest.raises(OSError):
        os.fstat(descriptors[0])


def test_namespace_configuration_failure_closes_its_actual_fixture_descriptor(tmp_path, monkeypatch):
    monkeypatch.setattr(guest, "require_disposable_guest", lambda: None)
    monkeypatch.setattr(guest, "ROOT", tmp_path)
    descriptors = []
    def reject(grants, fd, **kwargs):
        descriptors.append(fd)
        raise ValueError("invalid namespace plan")
    monkeypatch.setattr(guest, "command", reject)
    monkeypatch.setattr(guest.subprocess, "run", lambda *a, **k: pytest.fail("rejected plan launched a process"))
    with pytest.raises(ValueError, match="namespace plan"):
        guest.namespace_probe([], "never executed", [], "configuration-failure")
    assert len(descriptors) == 1
    with pytest.raises(OSError):
        os.fstat(descriptors[0])


def test_enrollment_acknowledges_actual_recovery_code_prompt(monkeypatch):
    # Real PTY, production password and confirmation prompts, fake account and
    # recovery store. No host identities or credentials are changed.
    program = """
import signal
import sys
from types import SimpleNamespace
sys.path.insert(0, sys.argv[1])
from haos import enrollment, owner, owner_recovery
signal.alarm(5)
def enroll(username, password, **kwargs):
    assert username == "test-owner"
    assert password == "disposable-owner-fixture!Aa42"
enrollment.enroll = enroll
owner.audit = lambda *args: None
owner_recovery.require_console = lambda: None
owner_recovery.enrolled_owner = lambda username: SimpleNamespace(pw_uid=42)
owner_recovery.RecoveryCodes = lambda: SimpleNamespace(
    issue=lambda uid: [str(i) * 43 for i in range(10)])
enrollment.enroll_interactive(sys.argv[2])
owner_recovery.print_codes(sys.argv[2])
"""
    original_drive = guest.drive_owner_console

    def drive(argv, exchanges):
        assert argv == ["/usr/bin/haos-owner", "enroll", "test-owner"]
        source = Path(__file__).resolve().parents[2] / "linux/haos"
        return original_drive([sys.executable, "-c", program, str(source), argv[2]], exchanges)

    monkeypatch.setattr(guest, "require_disposable_guest", lambda: None)
    monkeypatch.setattr(guest, "drive_owner_console", drive)
    assert guest.enroll_owner_at_console("test-owner", "disposable-owner-fixture!Aa42") == "0" * 43


@pytest.mark.parametrize("prompt,answer", [
    ("New owner password", "disposable-owner-fixture!Aa42"),
    ("Single-use recovery code", "R" * 43),
])
def test_owner_console_rejects_echoed_secrets(monkeypatch, prompt, answer):
    monkeypatch.setattr(guest, "require_disposable_guest", lambda: None)
    program = "import sys; input(sys.argv[1] + ': ')"
    with pytest.raises(RuntimeError, match="echoed a credential") as error:
        guest.drive_owner_console([sys.executable, "-c", program, prompt], [
            guest.ConsoleExchange(prompt.encode(), answer, secret=True),
        ])
    assert answer not in str(error.value)


def run_host_acceptance_receipt(tmp_path, serial):
    script = (Path(__file__).resolve().parents[2] / "scripts/test-haos-iso.sh").read_text()
    receipt_check = script.rsplit("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
    boot_log = tmp_path / "boot-1.log"
    boot_log.write_text(serial)
    return subprocess.run([sys.executable, "-c", receipt_check, str(boot_log), "1", str(tmp_path)],
                          capture_output=True, text=True)


@pytest.mark.parametrize("valid", [False, True])
def test_host_reports_allowlisted_phase_without_printing_guest_log(tmp_path, valid):
    serial = (
        '[   2.42] python3[2224]: HAOS_ACCEPTANCE_PROGRESS={"phase":"firstboot-gate","elapsed_seconds":2}\r\n'
        '[   2.45] python3[2224]: HAOS_ACCEPTANCE_PROGRESS={"phase":"owner-authentication","elapsed_seconds":3}\r\n'
    ) if valid else ""
    serial += (
        'raw-secret-output\n'
        'HAOS_ACCEPTANCE_PROGRESS={"phase":"private-credential","elapsed_seconds":4}\n'
        'HAOS_ACCEPTANCE_PROGRESS={invalid}\n'
        'HAOS_ACCEPTANCE_FAILED\n'
        'HAOS_ACCEPTANCE_PROGRESS={"phase":"complete","elapsed_seconds":5}\n'
    )
    result = run_host_acceptance_receipt(tmp_path, serial)
    assert result.returncode == 1
    phase = "owner-authentication" if valid else "unreported"
    assert result.stdout == ""
    assert result.stderr == f"guest assertions failed on boot 1; last phase: {phase}\n"
    assert not (tmp_path / "acceptance-1.json").exists()


def test_host_writes_only_a_completed_guest_receipt(tmp_path):
    import json
    result = run_host_acceptance_receipt(tmp_path, 'HAOS_ACCEPTANCE_JSON={"stage":1}\r\n')
    assert result.returncode == 0
    assert result.stdout == result.stderr == ""
    assert json.loads((tmp_path / "acceptance-1.json").read_text()) == {"stage": 1}


def test_console_enrollment_does_not_open_desktop_until_real_setup_backend_completes(monkeypatch):
    from haos import initial_setup

    calls = []
    state = {"profile": False, "finished": False}

    def gate(expected):
        calls.append(("gate", expected))
        assert expected == ("desktop" if state["finished"] else "setup")

    def profile(name):
        calls.append(("name", name))
        assert not state["finished"]
        state["profile"] = True
        return {"display_name_configured": True}

    def finalize():
        calls.append(("finalize",))
        assert state["profile"] and not state["finished"]
        state["finished"] = True
        return {"completed": True, "reboot_required": True}

    def enroll(*, first_boot):
        calls.append(("console", first_boot))
        return {"installed_owner_console_enrollment": True}

    monkeypatch.setattr(guest, "require_disposable_guest", lambda: None)
    monkeypatch.setattr(guest, "assert_installed_setup_gate", gate)
    monkeypatch.setattr(guest, "run", lambda *args: calls.append(args))
    monkeypatch.setattr(guest, "owner_authentication_proof", enroll)
    monkeypatch.setattr(initial_setup, "configure_normal_user", profile)
    monkeypatch.setattr(initial_setup, "finalize", finalize)

    result = guest.verify_installed_owner_setup(first_boot=True)
    assert result["installed_firstboot_gate_denied_after_console_enrollment"] is True
    assert calls == [
        ("systemctl", "stop", "haos-setup-desktop.service"),
        ("haos-owner", "stop"), ("console", True), ("gate", "setup"),
        ("name", "HAOS Acceptance"), ("gate", "setup"), ("finalize",), ("gate", "desktop"),
        ("haos-owner", "start"), ("systemctl", "restart", "greetd.service"),
    ]
    calls.clear()
    result = guest.verify_installed_owner_setup(first_boot=False)
    assert result["installed_firstboot_gate_desktop_after_enrollment"] is True
    assert calls == [("console", False), ("gate", "desktop")]


def test_guest_progress_and_public_phase_allowlist_match():
    script = (Path(__file__).resolve().parents[2] / "scripts/test-haos-iso.sh").read_text()
    receipt_check = script.rsplit("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
    tree = ast.parse(receipt_check)
    assignment = next(node for node in tree.body if isinstance(node, ast.Assign)
                      and any(isinstance(target, ast.Name) and target.id == "phases" for target in node.targets))
    assert ast.literal_eval(assignment.value.args[0]) == guest.PHASES


def test_setup_diagnostic_preserves_safe_error_code_not_private_cause(monkeypatch, capsys):
    from haos import initial_setup
    from haos.setup_errors import SetupStageError

    def fail(_):
        raise SetupStageError("PROFILE", PermissionError("unsafe observer configuration directory"))

    monkeypatch.setattr(guest, "require_disposable_guest", lambda: None)
    monkeypatch.setattr(guest, "assert_installed_setup_gate", lambda expected: None)
    monkeypatch.setattr(initial_setup, "configure_normal_user", fail)
    with pytest.raises(SetupStageError):
        guest.complete_installed_setup()
    lines = capsys.readouterr().out.splitlines()
    assert '"phase": "setup-profile-name"' in lines[-2]
    assert lines[-1] == "HAOS_SETUP_ERROR_CODE=HAOS-PROFILE-PERMISSIONS"
    assert "unsafe observer configuration directory" not in "\n".join(lines)


def test_host_logs_a_fixed_setup_error_and_never_unknown_codes(tmp_path):
    result = run_host_acceptance_receipt(tmp_path,
        'HAOS_ACCEPTANCE_PROGRESS={"phase":"setup-receipt","elapsed_seconds":12}\n'
        '[  12.01] python3[2224]: HAOS_SETUP_ERROR_CODE=HAOS-OWNER-READY-FAILED\n'
        'HAOS_SETUP_ERROR_CODE=HAOS-PRIVATE-SECRET\n'
        'HAOS_ACCEPTANCE_FAILED\n')
    assert result.returncode == 1
    assert result.stdout == ""
    assert result.stderr == (
        "guest assertions failed on boot 1; last phase: setup-receipt; setup code: HAOS-OWNER-READY-FAILED\n"
    )


@pytest.mark.parametrize("uid,gid,home,expected", [
    (1001, 1001, "/home/hermes", "uid_ok=1 primary_gid_nonzero=1 home=home"),
    (1001, 1001, "/var/home/hermes", "uid_ok=1 primary_gid_nonzero=1 home=var-home"),
    (999, 0, "/private/fixture", "uid_ok=0 primary_gid_nonzero=0 home=other"),
])
def test_guest_profile_account_report_never_prints_identity(monkeypatch, uid, gid, home, expected):
    monkeypatch.setattr(guest, "require_disposable_guest", lambda: None)
    monkeypatch.setattr(guest.pwd, "getpwnam", lambda user: SimpleNamespace(pw_uid=uid, pw_gid=gid, pw_dir=home))
    assert guest.observer_profile_account_report() == expected


def test_host_profile_account_diagnostic_filters_unrecognized_fields(tmp_path):
    result = run_host_acceptance_receipt(tmp_path,
        'HAOS_ACCEPTANCE_PROGRESS={"phase":"setup-profile-name","elapsed_seconds":12}\r\n'
        '[  12.01] python3[2224]: HAOS_SETUP_ERROR_CODE=HAOS-PROFILE-ACCOUNT\n'
        '[  12.02] python3[2224]: HAOS_PROFILE_ACCOUNT=uid_ok=1 primary_gid_nonzero=1 home=var-home\r\n'
        'HAOS_PROFILE_ACCOUNT=uid_ok=1 primary_gid_nonzero=1 home=/private/fixture\n'
        'HAOS_ACCEPTANCE_FAILED\n')
    assert result.returncode == 1
    assert result.stdout == ""
    assert result.stderr == ("guest assertions failed on boot 1; last phase: setup-profile-name; "
                             "setup code: HAOS-PROFILE-ACCOUNT; observer uid_ok=1 primary_gid_nonzero=1 home=var-home\n")


def test_runtime_readiness_reports_exact_failed_check_without_skipping_any(monkeypatch, tmp_path):
    steps = []
    calls = []

    def active(unit):
        calls.append(unit)
        return True

    def health():
        calls.append("health")
        return True

    def wait(condition, seconds=180):
        assert condition()
        if steps[-1] == "runtime-herald-desktop":
            raise TimeoutError("fixture halted")

    def pgrep(args, **kwargs):
        assert args == ["pgrep", "-u", "hermes", "-f", "/usr/share/herald-os/app/"]
        assert kwargs == {"capture_output": True}
        calls.append("herald")
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(guest, "require_disposable_guest", lambda: None)
    monkeypatch.setattr(guest, "progress", steps.append)
    monkeypatch.setattr(guest, "active", active)
    monkeypatch.setattr(guest, "health", health)
    monkeypatch.setattr(guest, "service_invocation", lambda: None)
    monkeypatch.setattr(guest, "report_health_timeline", lambda *args: None)
    monkeypatch.setattr(guest, "wait_for", wait)
    with monkeypatch.context() as child:
        child.setattr(guest.subprocess, "run", pgrep)
        with pytest.raises(TimeoutError):
            guest.verify_runtime_readiness()
    assert steps == ["runtime-readiness", "runtime-controller", "runtime-health", "runtime-greetd",
                     "runtime-observer-security", "runtime-network", "runtime-herald-desktop"]
    assert calls == ["haos-controller.service", "health", "greetd.service",
                     "haos-observer-security.service", "haos-network.service", "herald"]
    result = run_host_acceptance_receipt(tmp_path,
        'HAOS_ACCEPTANCE_PROGRESS={"phase":"runtime-herald-desktop","elapsed_seconds":12}\n'
        'test-private-traceback\nHAOS_ACCEPTANCE_FAILED\n')
    assert result.stderr == "guest assertions failed on boot 1; last phase: runtime-herald-desktop\n"


@pytest.mark.parametrize("response,error,category", [
    (True, None, "ready"), (False, None, "not-ready"),
    (None, guest.urllib.error.URLError(ConnectionRefusedError("private")), "connection-refused"),
    (None, guest.urllib.error.URLError(TimeoutError("private")), "timeout"),
    (None, guest.urllib.error.HTTPError("http://private", 403, "private", None, None), "http-403"),
    (None, ValueError("private"), "invalid-json"),
    (None, OSError("private"), "transport-error"),
])
def test_health_outcome_is_fixed(monkeypatch, response, error, category):
    def health():
        if error is not None:
            raise error
        return response

    monkeypatch.setattr(guest, "health", health)
    assert guest.health_outcome() == category


def test_health_failure_reports_last_poll_only(monkeypatch, capsys):
    outcomes = iter(("connection-refused", "http-503", "ready"))
    monkeypatch.setattr(guest.time, "monotonic", lambda: 10)
    monkeypatch.setattr(guest, "service_invocation", lambda: None)
    monkeypatch.setattr(guest, "report_health_timeline", lambda *args: None)
    monkeypatch.setattr(guest, "health_outcome", lambda: next(outcomes))

    def wait(predicate, seconds=180):
        assert seconds == 180
        assert not predicate()
        assert not predicate()
        raise TimeoutError("unchanged wait")

    monkeypatch.setattr(guest, "wait_for", wait)
    with pytest.raises(TimeoutError):
        guest.wait_for_health()
    assert capsys.readouterr().out.splitlines() == [
        "HAOS_HEALTH_OUTCOME=http-503", "HAOS_LATE_HEALTH=ready elapsed_seconds=0"]


def test_public_backend_diagnostic_drops_unrecognized_data(tmp_path):
    result = run_host_acceptance_receipt(tmp_path,
        'HAOS_ACCEPTANCE_PROGRESS={"phase":"runtime-health","elapsed_seconds":12}\r\n'
        'python[2]: HAOS_HEALTH_OUTCOME=connection-refused\r\n'
        'HAOS_HEALTH_OUTCOME=private-url\n'
        'HAOS_ACCEPTANCE_FAILED\n'
        'python[3]: HAOS_BACKEND_SUMMARY=ActiveState=failed SubState=failed Result=exit-code '
        'ExecMainCode=1 ExecMainStatus=203 NRestarts=5 Listener=no Stage=canonical-cli\r\n'
        'HAOS_BACKEND_SUMMARY=ActiveState=private\n'
        'HAOS_DIAGNOSTICS_JSON={"secret":"private-token"}\n')
    assert result.returncode == 1
    assert result.stdout == ""
    assert result.stderr == ("guest assertions failed on boot 1; last phase: runtime-health; "
                             "health: connection-refused; Hermes: failed/failed result=exit-code "
                             "code=1 status=203 restarts=5 listener=no startup=canonical-cli\n")


def test_public_startup_detail_uses_only_fixed_categories(tmp_path):
    result = run_host_acceptance_receipt(tmp_path,
        'HAOS_ACCEPTANCE_PROGRESS={"phase":"runtime-health","elapsed_seconds":12}\n'
        'HAOS_ACCEPTANCE_FAILED\n'
        'python[3]: HAOS_BACKEND_STARTUP_DETAIL=lifespan=waiting s30=cli s90=server s150=app\r\n'
        'HAOS_BACKEND_STARTUP_DETAIL=lifespan=waiting s30=private s90=server s150=app\n')
    assert result.returncode == 1
    assert result.stderr == ("guest assertions failed on boot 1; last phase: runtime-health; "
                             "lifespan=waiting samples-30/90/150=cli/server/app\n")


def test_late_health_measurement_is_bounded(monkeypatch, capsys):
    elapsed = 0

    def sleep(seconds):
        nonlocal elapsed
        elapsed += seconds

    monkeypatch.setattr(guest.time, "monotonic", lambda: elapsed)
    monkeypatch.setattr(guest.time, "sleep", sleep)
    monkeypatch.setattr(guest, "health_outcome", lambda: "connection-refused")
    guest.observe_late_health()
    assert capsys.readouterr().out == "HAOS_LATE_HEALTH=connection-refused elapsed_seconds=56\n"


def test_public_late_health_never_turns_a_failed_boot_green(tmp_path):
    result = run_host_acceptance_receipt(tmp_path,
        'HAOS_ACCEPTANCE_PROGRESS={"phase":"runtime-health","elapsed_seconds":12}\n'
        'HAOS_HEALTH_OUTCOME=connection-refused\n'
        'python[3]: HAOS_LATE_HEALTH=ready elapsed_seconds=4\r\n'
        'HAOS_LATE_HEALTH=ready elapsed_seconds=9 private-tail\n'
        'HAOS_ACCEPTANCE_FAILED\n')
    assert result.returncode == 1
    assert result.stderr == ("guest assertions failed on boot 1; last phase: runtime-health; "
                             "health: connection-refused; late health: ready, 4s after timeout\n")


def test_startup_comparison_runs_all_fresh_scenarios_after_a_failed_baseline(tmp_path):
    import os
    import shutil
    import subprocess
    import sys

    scripts = tmp_path / "bin"
    scripts.mkdir()
    harness = Path(__file__).resolve().parents[2] / "scripts/test-haos-iso.sh"
    evidence = tmp_path / "evidence"
    iso = tmp_path / "fake.iso"
    iso.touch()

    def stub(name, body):
        file = scripts / name
        file.write_text("#!/usr/bin/env bash\nset -euo pipefail\n" + body)
        file.chmod(0o755)

    stub("7z", r'''
mkdir -p iso
touch iso/vmlinuz iso/initrd.img iso/haos.ks
echo 'inst.ks=cdrom:/haos.ks' > iso/grub.cfg
''')
    stub("blkid", "echo HAOS_INSTALLER\n")
    stub("cp", '''
if [[ "$1" == /usr/share/OVMF/OVMF_VARS_4M.fd ]]; then
  printf pristine > "$2"
else
  exec "$REAL_CP" "$@"
fi
''')
    stub("qemu-img", '''
if [[ "$#" == 5 ]]; then
  touch "$4"
else
  [[ ! -e "$8" ]]
  [[ "$(cat "$7")" == installed ]]
  printf overlay > "$8"
fi
''')
    stub("mkfs.ext4", '[[ -f "${@: -1}" ]]\n')
    stub("python3", r'''
case "$1" in
  -m) exec true ;;
  */haos-qemu-runtime.py)
    log="$6"
    case "$log" in
      */install.log)
        echo installed > system.qcow2
        echo 'Power down' > "$log"
        ;;
      */baseline-2cpu/*)
        test "$(cat vars.fd)" = pristine
        test "$(cat system.qcow2)" = overlay
        echo mutated > vars.fd
        echo HAOS_ACCEPTANCE_FAILED > "$log"
        ;;
      */contrast-4cpu/*|*/repeat-2cpu/*)
        test "$(cat vars.fd)" = pristine
        test "$(cat system.qcow2)" = overlay
        echo mutated > vars.fd
        echo 'HAOS_ACCEPTANCE_JSON={"stage":1}' > "$log"
        ;;
    esac
    ;;
  *) exec "$REAL_PYTHON" "$@" ;;
esac
''')
    env = dict(os.environ, PATH=f"{scripts}:{os.environ['PATH']}",
               REAL_PYTHON=sys.executable, REAL_CP=shutil.which("cp"),
               TMPDIR=str(tmp_path))
    result = subprocess.run(["bash", str(harness), str(iso), str(evidence),
                             str(harness.parents[1] / "tests/e2e/haos_guest.py"),
                             "--compare-startup"], env=env, text=True, capture_output=True, timeout=30)
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert "baseline-2cpu exit=1" in result.stdout
    assert "contrast-4cpu exit=0" in result.stdout
    assert "repeat-2cpu exit=0" in result.stdout
    assert (evidence / "contrast-4cpu/acceptance-1.json").is_file()
    assert not (evidence / "baseline-2cpu/acceptance-1.json").exists()


def test_health_timeline_matches_invocation_and_filters_untrusted_values(monkeypatch, capsys):
    invoke = ("a" * 32, 40.0)
    monkeypatch.setattr(guest, "service_invocation", lambda: invoke)
    monkeypatch.setattr(guest.time, "monotonic", lambda: 234.0)

    def journal_row(at, message, identity=invoke[0]):
        return guest.json.dumps({"MESSAGE": message, "_SYSTEMD_INVOCATION_ID": identity,
                                 "__MONOTONIC_TIMESTAMP": str(int(at * 1_000_000))})

    entry = guest.json.dumps(guest.TIMELINE_MARKERS["app-enter"])
    ready = guest.json.dumps(guest.TIMELINE_MARKERS["app-ready"])
    early = [journal_row(at, guest.json.dumps(guest.TIMELINE_MARKERS[label]))
             for at, label in ((41, "web-import"), (42, "web-config"), (89, "web-register"),
                               (92, "web-import-done"), (95, "gui-registration"),
                               (99, "cli-import"), (119, "canonical-cli"))]
    sample = guest.json.dumps({"event": "backend.startup-stack", "elapsed_seconds": 30,
        "frames": [{"module": "hermes/.venv/lib/python3.11/site-packages/pydantic/main.py"},
                   {"module": "hermes/hermes_cli/web_server.py"}]})
    gateway = '{"event":"backend.startup-gateway-import","wall_ms":24000,"process_ms":22000,"thread_ms":21000}'
    rows = [*early, journal_row(70, sample), journal_row(152, gateway),
            journal_row(153, gateway.replace("24000", "9999999")),
            journal_row(154, gateway.replace("21000", "1"), "b" * 32), journal_row(191, ready, "b" * 32), journal_row(39, entry),
            journal_row(235, ready), journal_row(215, ready),
            journal_row(184, entry), journal_row(181, entry),
            journal_row(220, "HERMES_BACKEND_READY port=9119"),
            journal_row(219, "HERMES_BACKEND_READY port=9119 private-or-invalid")]

    def read(args, **kwargs):
        assert args[0] == "journalctl"
        assert args[-1] == "_SYSTEMD_INVOCATION_ID=" + invoke[0]
        assert kwargs["timeout"] == 5
        grep = next(arg for arg in args if arg.startswith("--grep="))
        assert "backend[.]startup" in grep and "routers" in grep
        return SimpleNamespace(stdout="\n".join(rows))

    monkeypatch.setattr(guest.subprocess, "run", read)
    guest.report_health_timeline(49.0, 229.0, 230.0, 233.0)
    assert capsys.readouterr().out.splitlines() == [
        "HAOS_HEALTH_SERVICE_AGE_SECONDS=190",
        "HAOS_STARTUP_TIMELINE=web-import=1 web-config=2 web-fastapi=na web-lifecycle=na web-helpers=na web-routers=na web-register=49 web-plugins=na web-import-done=52 gui-registration=55 cli-import=59 canonical-cli=79 cli-dispatch=na cli-dashboard=na cli-prep-runtime=na cli-skills=na cli-skills-done=na cli-plugins=na cli-plugins-done=na server-enter=na server-uvicorn=na server-uvicorn-done=na server-flush-import=na server-flush-install=na server-port-check=na server-multi-import=na server-multi-activate=na server-run=na "
        "app-enter=141 app-ready=175 post-bind=180 poll=9 deadline=189 verdict=190 http-ready=193",
        "HAOS_GATEWAY_IMPORT=wall_ms=24000 process_ms=22000 thread_ms=21000",
        "HAOS_STARTUP_GROUPS=s30=pydantic s90=na s150=na",
    ]


def test_health_timeline_does_not_read_invocation_started_after_poll(monkeypatch, capsys):
    monkeypatch.setattr(guest, "service_invocation", lambda: ("b" * 32, 49.1))
    monkeypatch.setattr(guest.subprocess, "run", lambda *a, **k: pytest.fail("unexpected journal read"))
    guest.report_health_timeline(49.0, 229.0, 230.0, None)
    assert capsys.readouterr().out == "HAOS_STARTUP_TIMELINE=invocation-unconfirmed\n"


def test_public_timeline_renders_only_fixed_bounded_fields(tmp_path):
    timeline = "web-import=1 web-config=na web-fastapi=na web-lifecycle=na web-helpers=na web-routers=na web-register=na web-plugins=na web-import-done=52 gui-registration=na cli-import=59 canonical-cli=79 cli-dispatch=na cli-dashboard=na cli-prep-runtime=na cli-skills=na cli-skills-done=na cli-plugins=na cli-plugins-done=na server-enter=na server-uvicorn=na server-uvicorn-done=na server-flush-import=na server-flush-install=na server-port-check=na server-multi-import=na server-multi-activate=na server-run=na app-enter=141 app-ready=175 post-bind=180 poll=9 deadline=189 verdict=190 http-ready=193"
    result = run_host_acceptance_receipt(tmp_path,
        "HAOS_STARTUP_TIMELINE=" + timeline + "\r\n" +
        "HAOS_STARTUP_TIMELINE=" + timeline + " malicious-private-data\r\nHAOS_STARTUP_GROUPS=s30=pydantic s90=na s150=other\r\n"
        "HAOS_STARTUP_GROUPS=s30=private s90=na s150=other\r\nHAOS_ACCEPTANCE_FAILED\n")
    assert result.returncode == 1
    assert "web-import=1s web-config=na web-fastapi=na web-lifecycle=na web-helpers=na web-routers=na web-register=na web-plugins=na web-import-done=52s gui-registration=na cli-import=59s canonical-cli=79s cli-dispatch=na cli-dashboard=na cli-prep-runtime=na cli-skills=na cli-skills-done=na cli-plugins=na cli-plugins-done=na server-enter=na server-uvicorn=na server-uvicorn-done=na server-flush-import=na server-flush-install=na server-port-check=na server-multi-import=na server-multi-activate=na server-run=na" in result.stdout
    assert "app-enter=141s app-ready=175s post-bind=180s poll=9s deadline=189s verdict=190s http-ready=193s" in result.stdout
    assert "Hermes startup sample groups (30/90/150s): pydantic/na/other" in result.stdout
    assert "private" not in result.stdout + result.stderr
    metrics = run_host_acceptance_receipt(tmp_path,
        "HAOS_GATEWAY_IMPORT=wall_ms=24000 process_ms=22000 thread_ms=21000\r\n"
        "HAOS_GATEWAY_IMPORT=wall_ms=3 process_ms=4 thread_ms=5 private\r\nHAOS_ACCEPTANCE_FAILED\n")
    assert metrics.returncode == 1
    assert "gateway import: wall=24000ms process_cpu=22000ms thread_cpu=21000ms" in metrics.stdout
