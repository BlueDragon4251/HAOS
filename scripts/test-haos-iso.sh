#!/usr/bin/env bash
# Installs only into fresh QEMU disk files; never opens a host block device for writes.
set -euo pipefail
HAOS_TEST_REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HAOS_TEST_ISO="$(realpath "${1:?usage: test-haos-iso.sh <development.iso> <evidence-directory>}")"
HAOS_TEST_EVIDENCE="$(realpath -m "${2:?an evidence directory is required}")"
HAOS_TEST_GUEST_PROBE="$(realpath "${3:-$HAOS_TEST_REPO/tests/e2e/haos_guest.py}")"
HAOS_TEST_MODE="${4:-}"
[[ -z "$HAOS_TEST_MODE" || "$HAOS_TEST_MODE" == "--compare-startup" ]] || { echo "Unknown test mode" >&2; exit 1; }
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
cp ks.cfg "$HAOS_TEST_EVIDENCE/kickstart.cfg"
cp /usr/share/OVMF/OVMF_VARS_4M.fd vars.fd
qemu-img create -f qcow2 system.qcow2 40G
configure_vm() {
HAOS_TEST_QEMU=( -smp "$1" -m 6144 -machine q35
  -smbios type=1,manufacturer=HAOS-CI,product=haos-acceptance
  -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd
  -drive if=pflash,format=raw,file="$2"
  -drive file="$3",format=qcow2,if=none,id=system
  -device virtio-blk-pci,drive=system,serial=HAOS-CI-SYSTEM,bootindex=1
  -netdev user,id=net0 -device virtio-net-pci,netdev=net0
  -display none -device virtio-vga -no-reboot)
}
configure_vm 2 vars.fd system.qcow2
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
run_installed() {
# The installer never sees the data disks. Each filesystem is created in a fresh regular file.
for disk in a b c; do
  truncate -s 256M "data-$disk.raw"
  [[ -f "data-$disk.raw" && ! -b "data-$disk.raw" ]]
done
mkfs.ext4 -F -U 42514251-0000-4000-8000-000000000001 data-a.raw >/dev/null
mkfs.ext4 -F -U 42514251-0000-4000-8000-000000000002 data-b.raw >/dev/null
mkfs.ext4 -F -U 42514251-0000-4000-8000-000000000003 data-c.raw >/dev/null
for stage in "$@"; do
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
  python3 - "$HAOS_TEST_EVIDENCE/boot-$stage.log" "$stage" "$HAOS_TEST_EVIDENCE" <<'PY'
import json, re, sys
from pathlib import Path
log, stage, output = Path(sys.argv[1]), int(sys.argv[2]), Path(sys.argv[3])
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
ready_times = re.findall(r'(?:^|: )HAOS_HEALTH_READY_SECONDS=([0-9]{1,3})\r?$', before_failure, re.M)
if ready_times:
    print(f'Boot {stage}: valid backend health after {int(ready_times[-1])}s of polling', flush=True)
service_age = re.findall(r'(?:^|: )HAOS_HEALTH_SERVICE_AGE_SECONDS=([0-9]{1,4})\r?$', before_failure, re.M)
if service_age and int(service_age[-1]) <= 1800:
    print(f'Boot {stage}: health verdict at Hermes service age {int(service_age[-1])}s', flush=True)
timeline_fields = ('web-import', 'web-config', 'web-fastapi', 'web-lifecycle', 'web-helpers',
                   'web-routers', 'web-register', 'web-plugins', 'web-import-done',
                   'gui-registration', 'cli-import', 'canonical-cli',
                   'cli-dispatch', 'cli-dashboard', 'cli-prep-runtime', 'cli-skills', 'cli-skills-done',
                   'cli-plugins', 'cli-plugins-done', 'server-enter', 'server-uvicorn',
                   'server-uvicorn-done',
                   'server-flush-import',
                   'server-flush-install',
                   'server-port-check',
                   'server-multi-import',
                   'server-multi-activate',
                   'server-run',
                   'app-enter', 'app-ready', 'post-bind', 'poll', 'deadline', 'verdict', 'http-ready')
timeline = re.findall(r'(?:^|: )HAOS_STARTUP_TIMELINE=(' +
    r'invocation-unconfirmed|' + ' '.join(label + r'=(?:na|[0-9]{1,4})' for label in timeline_fields) +
    r')\r?$', before_failure, re.M)
if timeline:
    values = timeline[-1]
    if values == 'invocation-unconfirmed':
        print(f'Boot {stage}: Hermes startup timeline unavailable (invocation unconfirmed)', flush=True)
    else:
        ages = [field.split('=', 1)[1] for field in values.split()]
        if all(age == 'na' or int(age) <= 1800 for age in ages):
            metric = ' '.join(label + '=' + ('na' if age == 'na' else str(int(age)) + 's')
                              for label, age in zip(timeline_fields, ages))
            print(f'Boot {stage}: Hermes startup timeline (service age): {metric}', flush=True)
gateway = re.findall(r'(?:^|: )HAOS_GATEWAY_IMPORT=wall_ms=([0-9]{1,7}) process_ms=([0-9]{1,7}) thread_ms=([0-9]{1,7})\r?$', before_failure, re.M)
if gateway:
    wall, process, thread = map(int, gateway[-1])
    if max(wall, process, thread) <= 1800000:
        print(f'Boot {stage}: Hermes gateway import: wall={wall}ms process_cpu={process}ms thread_cpu={thread}ms', flush=True)
group = r'(na|other|fastapi|starlette|pydantic|httpx|openai|anthropic|cryptography|mcp|uvicorn|hermes-web|haos-gui)'
groups = re.findall(r'(?:^|: )HAOS_STARTUP_GROUPS=s30=' + group + ' s90=' + group + ' s150=' + group + r'\r?$', before_failure, re.M)
if groups:
    print(f'Boot {stage}: Hermes startup sample groups (30/90/150s): ' + '/'.join(groups[-1]), flush=True)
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
reports = re.findall(r'HAOS_ACCEPTANCE_JSON=(\{[^\r\n]+\})', serial)
if not reports:
    raise SystemExit(f'no guest acceptance receipt on boot {stage}; last phase: {phase}')
report = json.loads(reports[-1])
assert report['stage'] == stage
(output / f'acceptance-{stage}.json').write_text(json.dumps(report, indent=2) + '\n')
PY
done
}

if [[ "$HAOS_TEST_MODE" != "--compare-startup" ]]; then
  run_installed 1 2
  exit
fi

# All experiments start with the pristine installed state, not a VM which
# already finished setup. QEMU opens the backing file read-only. Each
# scenario owns its firmware variables and all three fixture disks as well.
chmod a-w system.qcow2 vars.fd
compare_boot() {
  local scenario="$1" cores="$2" status
  shift 2
  echo "STARTUP COMPARISON: $scenario ($cores vCPU)"
  # Do not place this subshell in a conditional: that disables its errexit.
  set +e
  (
    set -e
    trap - EXIT
    mkdir "$scenario" "$HAOS_TEST_EVIDENCE/$scenario"
    HAOS_TEST_EVIDENCE="$HAOS_TEST_EVIDENCE/$scenario"
    cd "$scenario"
    cp --no-preserve=mode ../vars.fd vars.fd
    chmod u+w vars.fd
    qemu-img create -f qcow2 -F qcow2 -b "$HAOS_TEST_TEMP/system.qcow2" system.qcow2
    configure_vm "$cores" vars.fd system.qcow2
    run_installed "$@"
  )
  status=$?
  set -e
  echo "STARTUP COMPARISON: $scenario exit=$status"
  if [[ "$status" != 0 ]]; then
    comparison_failed=1
  fi
}
comparison_failed=0
# A/B/A reduces, but does not eliminate, the effect of host caches and load.
# Only the first scenario is the full two-boot acceptance.
compare_boot baseline-2cpu 2 1 2
compare_boot contrast-4cpu 4 1
compare_boot repeat-2cpu 2 1
exit "$comparison_failed"
