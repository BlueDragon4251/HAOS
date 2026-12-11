#!/usr/bin/env bash
# Installs only into fresh QEMU disk files; never opens a host block device for writes.
set -euo pipefail
HAOS_TEST_REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HAOS_TEST_ISO="$(realpath "${1:?usage: test-haos-iso.sh <development.iso> <evidence-directory>}")"
HAOS_TEST_EVIDENCE="$(realpath -m "${2:?an evidence directory is required}")"
HAOS_TEST_GUEST_PROBE="$(realpath "${3:-$HAOS_TEST_REPO/tests/e2e/haos_guest.py}")"
HAOS_TEST_LANE="${HAOS_TEST_LANE:-full}"
case "$HAOS_TEST_LANE" in full|desktop|desktop-nested|desktop-input) ;; *) echo "Invalid VM test lane" >&2; exit 1 ;; esac
[[ -f "$HAOS_TEST_ISO" && ! -b "$HAOS_TEST_ISO" ]] || { echo "ISO must be a regular file" >&2; exit 1; }
[[ -f "$HAOS_TEST_GUEST_PROBE" && ! -b "$HAOS_TEST_GUEST_PROBE" ]] || { echo "Guest probe must be a regular file" >&2; exit 1; }
mkdir -p "$HAOS_TEST_EVIDENCE"
HAOS_TEST_TEMP="$(mktemp -d)"
HAOS_TEST_HTTP_PID=""
finish() {
  if [[ -n "$HAOS_TEST_HTTP_PID" ]]; then kill "$HAOS_TEST_HTTP_PID" 2>/dev/null || true; fi
  # Keep failed VM disks locally for diagnosis; GitHub removes the disposable runner later.
  echo "Disposable VM directory: $HAOS_TEST_TEMP"
}
trap finish EXIT
cd "$HAOS_TEST_TEMP"
mkdir iso
7z e -oiso "$HAOS_TEST_ISO" images/pxeboot/vmlinuz images/pxeboot/initrd.img EFI/BOOT/grub.cfg >/dev/null
HAOS_TEST_KS="$(sed -n 's/.*inst.ks=[^ ]*:\([^ ]*\.ks\).*/\1/p' iso/grub.cfg | head -n 1)"
if [[ -z "$HAOS_TEST_KS" ]]; then
  HAOS_TEST_KS="$(7z l -ba "$HAOS_TEST_ISO" | awk '{print $NF}' | awk '/\.ks$/ {print; exit}')"
fi
[[ -n "$HAOS_TEST_KS" ]] || { echo "Missing kickstart in the built ISO" >&2; exit 1; }
7z e -oiso "$HAOS_TEST_ISO" "${HAOS_TEST_KS#/}" >/dev/null
cp "iso/$(basename "$HAOS_TEST_KS")" ks.cfg
cp "$HAOS_TEST_GUEST_PROBE" haos_guest.py
cp "$HAOS_TEST_REPO/tests/e2e/haos_guest_diagnostics.py" haos_guest_diagnostics.py
cat >>ks.cfg <<'KS'
text
lang en_US.UTF-8
keyboard us
timezone UTC --utc
ignoredisk --only-use=vda
zerombr
clearpart --all --initlabel --disklabel=gpt --drives=vda
autopart --type=btrfs --noswap
bootloader --append="console=tty0 console=ttyS0,115200"
rootpw --lock
poweroff
%post --erroronfail
mkdir -p /var/lib/haos-acceptance
touch /var/lib/haos-acceptance/disposable-ci-guest
curl --fail --retry 3 http://10.0.2.2:8000/haos_guest.py -o /var/lib/haos-acceptance/haos_guest.py
curl --fail --retry 3 http://10.0.2.2:8000/haos_guest_diagnostics.py -o /var/lib/haos-acceptance/haos_guest_diagnostics.py
cat >/etc/systemd/system/haos-acceptance.service <<'UNIT'
[Unit]
Description=Disposable QEMU acceptance probe
Wants=haos-hermes.service haos-controller.service greetd.service
After=haos-hermes.service haos-controller.service greetd.service herald-os-firstboot.service
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /var/lib/haos-acceptance/haos_guest.py
ExecStopPost=/usr/bin/python3 /var/lib/haos-acceptance/haos_guest_diagnostics.py
StandardOutput=journal+console
StandardError=journal+console
# Multiple actual Hermes starts, encrypted snapshots and both volume modes are
# CPU-heavy under TCG. Keep this below the host's 30-minute boot deadline, with
# room for firstboot, bounded failure diagnostics and shutdown. Production unit
# deadlines and every guest assertion remain unchanged.
TimeoutStartSec=20min
TimeoutStopSec=60s
[Install]
WantedBy=multi-user.target
UNIT
mkdir -p /etc/systemd/system/multi-user.target.wants
ln -s /etc/systemd/system/haos-acceptance.service /etc/systemd/system/multi-user.target.wants/haos-acceptance.service
%end
KS
if [[ "$HAOS_TEST_LANE" != full ]]; then
  guest_args=" --desktop-diagnostic"
  if [[ "$HAOS_TEST_LANE" == desktop-nested || "$HAOS_TEST_LANE" == desktop-input ]]; then guest_args+=" --force-nested"; fi
  if [[ "$HAOS_TEST_LANE" == desktop-input ]]; then
    guest_args+=" --input-fixture"
    cp "$HAOS_TEST_REPO/tests/e2e/haos_input_fixture.py" .
    sed -i '/^touch \/var\/lib\/haos-acceptance\/disposable-ci-guest$/a\curl --fail --retry 3 http://10.0.2.2:8000/haos_input_fixture.py -o /var/lib/haos-acceptance/haos_input_fixture.py' ks.cfg
  fi
  sed -i '/^ExecStart=\/usr\/bin\/python3 \/var\/lib\/haos-acceptance\/haos_guest\.py$/s/$/'"$guest_args"'/' ks.cfg
  grep -Fxq "ExecStart=/usr/bin/python3 /var/lib/haos-acceptance/haos_guest.py$guest_args" ks.cfg
fi
cp ks.cfg "$HAOS_TEST_EVIDENCE/kickstart.cfg"
cp /usr/share/OVMF/OVMF_VARS_4M.fd vars.fd
qemu-img create -f qcow2 system.qcow2 40G
HAOS_TEST_QEMU=( -smp 2 -m 6144 -machine q35
  -smbios type=1,manufacturer=HAOS-CI,product=haos-acceptance
  -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd
  -drive if=pflash,format=raw,file=vars.fd
  -drive file=system.qcow2,format=qcow2,if=none,id=system
  -device virtio-blk-pci,drive=system,serial=HAOS-CI-SYSTEM,bootindex=1
  -netdev user,id=net0 -device virtio-net-pci,netdev=net0
  -display none -device virtio-vga -no-reboot)
python3 -m http.server 8000 >"$HAOS_TEST_EVIDENCE/http.log" 2>&1 &
HAOS_TEST_HTTP_PID=$!
HAOS_TEST_LABEL="$(blkid -o value -s LABEL "$HAOS_TEST_ISO")"
run_vm() {
  local stage="$1" seconds="$2" log="$3"
  shift 3
  python3 "$HAOS_TEST_REPO/scripts/haos-qemu-runtime.py" --run --timeout "$seconds" --serial-log "$log" \
    "$HAOS_TEST_EVIDENCE/runtime-$stage.json" -- "${HAOS_TEST_QEMU[@]}" "$@" -serial "file:$log"
}
run_vm install 7200 "$HAOS_TEST_EVIDENCE/install.log" -drive "file=$HAOS_TEST_ISO,media=cdrom,readonly=on" \
  -kernel iso/vmlinuz -initrd iso/initrd.img \
  -append "inst.stage2=hd:LABEL=$HAOS_TEST_LABEL inst.ks=http://10.0.2.2:8000/ks.cfg inst.text console=ttyS0,115200"
rg -qi 'reboot: Power down|Power down' "$HAOS_TEST_EVIDENCE/install.log"
# The installer never sees the data disks. Each filesystem is created in a fresh regular file.
for disk in a b c; do
  truncate -s 256M "data-$disk.raw"
  [[ -f "data-$disk.raw" && ! -b "data-$disk.raw" ]]
done
mkfs.ext4 -F -U 42514251-0000-4000-8000-000000000001 data-a.raw >/dev/null
mkfs.ext4 -F -U 42514251-0000-4000-8000-000000000002 data-b.raw >/dev/null
mkfs.ext4 -F -U 42514251-0000-4000-8000-000000000003 data-c.raw >/dev/null
HAOS_TEST_STAGES=(1 2)
if [[ "$HAOS_TEST_LANE" != full ]]; then HAOS_TEST_STAGES=(1); fi
for stage in "${HAOS_TEST_STAGES[@]}"; do
  # The removable fixture exists on boot 1 and is physically absent from boot
  # 2's VM topology. Never detach a live host device or discard its backing file.
  HAOS_TEST_REMOVABLE=()
  if [[ "$stage" == 1 ]]; then
    HAOS_TEST_REMOVABLE=( -drive file=data-c.raw,format=raw,if=none,id=data-c
      -device virtio-blk-pci,drive=data-c,serial=HAOS-CI-DATA-C )
  fi
  run_vm "boot-$stage" 1800 "$HAOS_TEST_EVIDENCE/boot-$stage.log" \
    -drive file=data-a.raw,format=raw,if=none,id=data-a -device virtio-blk-pci,drive=data-a,serial=HAOS-CI-DATA-A \
    -drive file=data-b.raw,format=raw,if=none,id=data-b -device virtio-blk-pci,drive=data-b,serial=HAOS-CI-DATA-B \
    "${HAOS_TEST_REMOVABLE[@]}"
  python3 - "$HAOS_TEST_EVIDENCE/boot-$stage.log" "$stage" "$HAOS_TEST_EVIDENCE" "$HAOS_TEST_LANE" <<'PY'
import json, re, sys
from pathlib import Path
log, stage, output = Path(sys.argv[1]), int(sys.argv[2]), Path(sys.argv[3])
lane = sys.argv[4] if len(sys.argv) > 4 else "full"
serial = log.read_text(errors='replace')
# Only print fixed identifiers; never send raw guest serial, exception
# messages, or captured console output to public GitHub logs.
phases = frozenset({
    'device-identity', 'firstboot-gate', 'owner-authentication', 'owner-console-enrollment', 'owner-pam',
    'setup-finalization', 'setup-gate-after-console', 'setup-profile-name',
    'setup-gate-after-name', 'setup-receipt', 'setup-desktop-gate', 'runtime-readiness',
    'runtime-controller', 'runtime-health', 'runtime-greetd', 'runtime-observer-security',
    'runtime-network', 'runtime-herald-desktop',
    'observer-boundaries', 'theme-watchdog-rollback', 'encrypted-backup-restore',
    'scheduled-backup-restore', 'live-ledger-backup-restore', 'foreign-owner-volume-setup',
    'volume-read-write', 'volume-read-only', 'ui-restart-and-journal',
    'reboot-persistence', 'complete',
})
before_failure, failed, after_failure = serial.partition('HAOS_ACCEPTANCE_FAILED')
phase = 'unreported'
for line in before_failure.splitlines():
    marker = re.search(r'(?:^|: )HAOS_ACCEPTANCE_PROGRESS=(\{.{1,256}\})$', line)
    if not marker:
        continue
    try:
        event = json.loads(marker[1])
    except ValueError:
        continue
    if isinstance(event, dict) and set(event) == {'phase', 'elapsed_seconds'}:
        label = event['phase']
        if isinstance(label, str) and label in phases:
            phase = label
# Capability-only observation. Strictly reconstruct bounded public fields
# before printing; missing capabilities cannot pass a live-control test.
desktop_report = None
for payload in re.findall(r'(?:^|: )HAOS_DESKTOP_PREFLIGHT=(\{[^\r\n]{1,1400}\})\r?$', before_failure, re.M):
    try:
        observation = json.loads(payload)
    except ValueError:
        continue
    masks = {'portal', 'gnome_backend_active', 'mutter_capture', 'mutter_input',
             'portal_monitor_capture', 'portal_keyboard', 'portal_pointer', 'portal_touch', 'portal_initial',
             'portal_requires_graphical'}
    packages = {'niri', 'xdg-desktop-portal', 'xdg-desktop-portal-gnome', 'pipewire'}
    states = ('active', 'inactive', 'failed', 'activating', 'deactivating', 'reloading', 'unknown')
    outcomes = ('not-attempted', 'started', 'dependency', 'timeout', 'failed')
    activation_fields = {
        'portal_retry': outcomes,
        'graphical_before': states,
        'graphical_during': states + ('not-checked',),
        'graphical_after_cleanup': states + ('not-checked',),
        'session_helper': ('not-attempted', 'started', 'failed'),
        'session_helper_cleanup': ('not-attempted', 'stopped', 'failed'),
        'portal_activation': outcomes,
        'portal_unit_before': ('active', 'inactive', 'failed', 'activating', 'deactivating', 'reloading', 'unknown'),
        'portal_unit_after': ('active', 'inactive', 'failed', 'activating', 'deactivating', 'reloading', 'unknown'),
        'portal_unit_result': ('success', 'exit-code', 'signal', 'timeout', 'resources', 'dependency',
                               'start-limit-hit', 'protocol', 'unknown'),
    }
    if not isinstance(observation, dict) or set(observation) != masks | packages | set(activation_fields) | {'mode', 'desktop'}:
        continue
    if any(observation[key] not in allowed for key, allowed in activation_fields.items()):
        continue
    if observation['mode'] not in ('niri-session', 'niri-nested', 'cage', 'unknown') or observation['desktop'] not in ('heraldos', 'niri', 'unknown'):
        continue
    if any(v is not None and type(v) is not bool for v in (observation[k] for k in masks)):
        continue
    if any(v is not None and (not isinstance(v, str) or not re.fullmatch(r'[a-zA-Z0-9._+~-]{1,48}', v))
           for v in (observation[k] for k in packages)):
        continue
    desktop_report = observation
    print(f'HAOS desktop capability preflight boot {stage}: {json.dumps(observation, sort_keys=True)}', flush=True)
if failed:
    setup_codes = {
        'HAOS-SETUP-FAILED', 'HAOS-PROFILE-WRITE', 'HAOS-PROFILE-NAME', 'HAOS-PROFILE-ROOT',
        'HAOS-PROFILE-ACCOUNT', 'HAOS-PROFILE-HOME', 'HAOS-PROFILE-PERMISSIONS',
        'HAOS-PROFILE-BOUNDARY', 'HAOS-PROFILE-SYMLINK', 'HAOS-PROFILE-FILE-OWNER',
        'HAOS-PROFILE-INVALID-NAME', 'HAOS-OWNER-READY-FAILED', 'HAOS-OWNER-READY-TIMEOUT',
    }
    known = re.findall(r'(?:^|: )HAOS_SETUP_ERROR_CODE=([A-Z-]{1,48})$', before_failure, re.M)
    code = next((value for value in reversed(known) if value in setup_codes), None)
    suffix = f'; setup code: {code}' if code else ''
    if code == 'HAOS-PROFILE-ACCOUNT' and phase == 'setup-profile-name':
        # Reconstruct the diagnostic from exact bounded fields, not guest text.
        accounts = re.findall(r'(?:^|: )HAOS_PROFILE_ACCOUNT=uid_ok=([01]) primary_gid_nonzero=([01]) home=(home|var-home|other)\r?$', before_failure, re.M)
        if accounts:
            uid_ok, gid_ok, home = accounts[-1]
            suffix += f'; observer uid_ok={uid_ok} primary_gid_nonzero={gid_ok} home={home}'
    if phase == 'runtime-health':
        outcomes = re.findall(r'(?:^|: )HAOS_HEALTH_OUTCOME=(connection-refused|timeout|http-[1-5][0-9]{2}|http-error|invalid-json|not-ready|transport-error|unreported)\r?$', before_failure, re.M)
        if outcomes:
            suffix += f'; health: {outcomes[-1]}'
        late = re.findall(
            r'(?:^|: )HAOS_LATE_HEALTH=(ready|connection-refused|timeout|http-[1-5][0-9]{2}'
            r'|http-error|invalid-json|not-ready|transport-error|unreported) elapsed_seconds=([0-9]{1,3})\r?$',
            before_failure, re.M)
        if late:
            late_health, elapsed = late[-1]
            suffix += f'; late health: {late_health}, {int(elapsed)}s after timeout'
        # Accept the compact diagnostic only after the failure marker. Never
        # print the adjacent, unbounded raw diagnostic JSON.
        backend = re.findall(
            r'(?:^|: )HAOS_BACKEND_SUMMARY=ActiveState=(active|inactive|failed|activating|deactivating|reloading|unknown)'
            r' SubState=(running|dead|failed|auto-restart|start|start-pre|stop|exited|unknown)'
            r' Result=(success|exit-code|signal|timeout|core-dump|resources|start-limit-hit|oom-kill|dependency|protocol|watchdog|unknown)'
            r' ExecMainCode=([0-9]{1,6}|unknown) ExecMainStatus=([0-9]{1,6}|unknown) NRestarts=([0-9]{1,6}|unknown)'
            r' Listener=(yes|no|unknown) Stage=(web-import|gui-registration|cli-import|canonical-cli|returned|unknown)\r?$',
            after_failure, re.M)
        if backend:
            state, substate, result, exec_code, exec_status, restarts, listener, stage_name = backend[-1]
            suffix += (f'; Hermes: {state}/{substate} result={result} code={exec_code} status={exec_status}'
                       f' restarts={restarts} listener={listener} startup={stage_name}')
        startup = re.findall(
            r'(?:^|: )HAOS_BACKEND_STARTUP_DETAIL=lifespan=(unobserved|waiting|complete|failed)'
            r' s30=(unobserved|cli|server|app|other) s90=(unobserved|cli|server|app|other)'
            r' s150=(unobserved|cli|server|app|other)\r?$',
            after_failure, re.M)
        if startup:
            lifespan, t30, t90, t150 = startup[-1]
            suffix += f'; lifespan={lifespan} samples-30/90/150={t30}/{t90}/{t150}'
    raise SystemExit(f'guest assertions failed on boot {stage}; last phase: {phase}{suffix}')
if lane in ('desktop', 'desktop-nested', 'desktop-input'):
    if 'HAOS_ACCEPTANCE_JSON=' in serial:
        raise SystemExit('Full acceptance receipt is not valid in the desktop diagnostic lane.')
    candidates = re.findall(r'(?:^|: )HAOS_DESKTOP_PREREQUISITES=(\{[^\r\n]{1,700}\})\r?$', serial, re.M)
    if len(candidates) != 1:
        raise SystemExit('Missing or ambiguous desktop prerequisites receipt.')
    try:
        prerequisites = json.loads(candidates[0])
    except ValueError:
        raise SystemExit('Invalid desktop prerequisites JSON.') from None
    commands = ('ok', 'nonzero', 'timeout', 'unavailable')
    rules = {
        'greetd': commands,
        'session': ('none', 'cage', 'niri-native', 'niri-nested', 'ambiguous', 'unavailable'),
        'runtime': ('ok', 'missing', 'unexpected', 'unavailable'),
        'bus': ('ok', 'missing', 'unexpected', 'not-checked'),
        'manager': commands + ('not-checked',),
        'socket': ('none', 'one', 'multiple', 'not-checked'),
        'ipc': commands + ('not-checked',),
        'output': ('active', 'inactive', 'invalid', 'not-checked'),
    }
    if (not isinstance(prerequisites, dict) or set(prerequisites) != {'schema', 'last', 'ever', 'wrapper'}
            or type(prerequisites['schema']) is not int or prerequisites['schema'] != 1
            or not isinstance(prerequisites['last'], dict) or set(prerequisites['last']) != set(rules)
            or any(prerequisites['last'][k] not in allowed for k, allowed in rules.items())
            or not isinstance(prerequisites['ever'], dict)
            or set(prerequisites['ever']) != {'session', 'socket', 'active_output'}
            or any(type(value) is not bool for value in prerequisites['ever'].values())
            or not isinstance(prerequisites['wrapper'], dict)
            or set(prerequisites['wrapper']) != {'render_node', 'wrapper'}
            or type(prerequisites['wrapper']['render_node']) is not bool
            or prerequisites['wrapper']['wrapper'] not in (
                'unobserved', 'cage-requested', 'nested-requested', 'config-render-failed', 'niri-requested')):
        raise SystemExit('Unrecognized desktop prerequisites receipt.')
    print('HAOS desktop prerequisites: ' + json.dumps(prerequisites, sort_keys=True), flush=True)
    diagnostics = re.findall(r'(?:^|: )HAOS_DESKTOP_DIAGNOSTIC=(preflight-recorded|prerequisites-missing|input-observed)\r?$', serial, re.M)
    if stage != 1 or len(diagnostics) != 1:
        raise SystemExit('Missing or ambiguous installed desktop diagnostic receipt.')
    print('HAOS installed desktop diagnostic: ' + diagnostics[0], flush=True)
    ready = prerequisites['last']
    if lane == 'desktop-input':
        identity_ready = (ready['greetd'] == 'ok' and ready['session'] == 'niri-nested'
                          and ready['runtime'] == 'ok' and ready['bus'] == 'ok'
                          and ready['manager'] == 'ok' and ready['socket'] == 'one')
        direct_probe_allowed = ((ready['ipc'], ready['output']) in (
            ('ok', 'active'), ('timeout', 'not-checked')))
        if diagnostics[0] != 'input-observed' or not identity_ready or not direct_probe_allowed:
            raise SystemExit('The installed client fixture did not reach an unambiguous nested desktop.')
        samples = re.findall(r'(?:^|: )HAOS_INPUT_FIXTURE=(\{[^\r\n]{1,450}\})\r?$', serial, re.M)
        if len(samples) != 1:
            raise SystemExit('Missing or ambiguous installed client receipt.')
        try:
            input_report = json.loads(samples[0])
        except ValueError:
            raise SystemExit('Invalid client fixture receipt.') from None
        flags = {'capture_protocol', 'pointer_protocol', 'keyboard_protocol', 'frame', 'click', 'typed', 'changed_frame'}
        stages = ('session', 'registry', 'target', 'server', 'rfb', 'capture', 'click', 'type', 'changed-frame', 'complete')
        if (not isinstance(input_report, dict) or set(input_report) != flags | {'stage'}
                or input_report['stage'] not in stages or any(type(input_report[key]) is not bool for key in flags)):
            raise SystemExit('Unrecognized client fixture receipt.')
        print('HAOS installed client input: ' + json.dumps(input_report, sort_keys=True), flush=True)
        if input_report['stage'] != 'complete' or not all(input_report[key] for key in flags):
            raise SystemExit('The installed client fixture did not prove frame, click and typed text.')
        receipt = {'lane': lane, 'stage': 1, 'input': input_report, 'prerequisites': prerequisites}
        (output / 'desktop-input.json').write_text(json.dumps(receipt, indent=2) + '\n')
        raise SystemExit(0)
    if (diagnostics[0] != 'preflight-recorded' or desktop_report is None
            or ready['session'] not in ('niri-native', 'niri-nested') or ready['manager'] != 'ok'
            or ready['socket'] != 'one' or ready['ipc'] != 'ok' or ready['output'] != 'active'
            or (lane == 'desktop-nested' and ready['session'] != 'niri-nested')):
        raise SystemExit('The installed desktop diagnostic did not measure the portal.')
    receipt = {'lane': lane, 'stage': 1, 'preflight': desktop_report, 'prerequisites': prerequisites}
    (output / 'desktop-diagnostic.json').write_text(json.dumps(receipt, indent=2) + '\n')
    raise SystemExit(0)
reports = re.findall(r'HAOS_ACCEPTANCE_JSON=(\{[^\r\n]+\})', serial)
if not reports:
    raise SystemExit(f'no guest acceptance receipt on boot {stage}; last phase: {phase}')
report = json.loads(reports[-1])
assert report['stage'] == stage
(output / f'acceptance-{stage}.json').write_text(json.dumps(report, indent=2) + '\n')
PY
done
