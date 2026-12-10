#!/usr/bin/env python3
"""Inject first-boot scripts into a standalone Fedora Live kickstart."""
from pathlib import Path
import argparse
import base64
import hashlib

root=Path(__file__).resolve().parents[2]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("output", type=Path)
parser.add_argument("--b43-firmware-dir", type=Path)
args = parser.parse_args()
out = args.output
# Unmodified b43 firmware, from RPM Fusion b43-firmware 6.30.163.46-17.fc44.
# These are the three files for BCM43228 / N-PHY rev 16 / core rev 30.
b43_digests = {
    "n16bsinitvals30.fw": "118d9ef1e014619f52d7c522981d1102e98c3a53f8332a318cbbc38e9fdaeb98",
    "n16initvals30.fw": "f2c39b3374698682ee51f3ab76f68cf77f0c4b91633cb3bad8e7c33d8e78ac75",
    "ucode30_mimo.fw": "9f291f06858d42b5e3ac64cbcfe587853417694536a321831f63b589d14ff78f",
}
firmware_post = ""
if args.b43_firmware_dir is not None:
    firmware_post = "%post --erroronfail --log=/root/haos-b43-post.log\nset -eu\n"
    target = "/usr/lib/firmware/b43"
    firmware_post += f"install -d -m 0755 {target}\n"
    for filename, digest in b43_digests.items():
        data = (args.b43_firmware_dir / filename).read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            parser.error(f"unexpected SHA256 for {filename}")
        encoded = base64.b64encode(data).decode("ascii")
        firmware_post += f"printf '%s' '{encoded}' | base64 -d > {target}/{filename}\n"
        firmware_post += f"chmod 0644 {target}/{filename}\n"
        firmware_post += f"echo '{digest}  {target}/{filename}' | sha256sum -c -\n"
    firmware_post += "find /usr/lib/modules -name 'b43.ko*' -print -quit | grep -q .\n%end\n"
base="""# Standalone Fedora 44 live image installer composition (not target disk instructions)
lang en_US.UTF-8
keyboard --vckeymap=de --xlayouts=at
timezone UTC --utc
selinux --enforcing
firewall --enabled
services --enabled=NetworkManager,sshd
network --bootproto=dhcp --device=link --activate
rootpw --lock
bootloader --location=mbr
zerombr
clearpart --all --initlabel
# The prior 4 GiB live root filesystem was too small for large image layers.
# The sparse filesystem compresses into squashfs; ISO size does not grow 4x.
part / --fstype=ext4 --size=16384
shutdown
repo --name=fedora --mirrorlist=https://mirrors.fedoraproject.org/metalink?repo=fedora-44&arch=x86_64
repo --name=updates --mirrorlist=https://mirrors.fedoraproject.org/metalink?repo=updates-released-f44&arch=x86_64
"""
# Package customization supplements, rather than replaces, Fedora's live core.
packages="""\n%packages
@core
kernel
kernel-modules
kernel-modules-extra
dracut-live
shim-x64
grub2-efi-x64
grub2-efi-x64-cdboot
livecd-tools
bash
NetworkManager
xorg-x11-server-Xorg
xorg-x11-xinit
xterm
python3-tkinter
xorg-x11-drv-libinput
xorg-x11-drv-evdev
openbox
xrandr
setxkbmap
kbd
libinput-utils
mesa-dri-drivers
dejavu-sans-mono-fonts
podman
skopeo
bootc
NetworkManager-wifi
NetworkManager-tui
iwlwifi-mvm-firmware
iwlwifi-mld-firmware
iwlbluetooth-firmware
alsa-sof-firmware
curl
util-linux
systemd-udev
parted
pciutils
nvme-cli
-gnome-shell
%end
"""
payload=""
for filename in ("haos-install.sh","private-install.sh","haos-gui.py","haos-start-gui.sh","haos-xsession.sh","haos-console.sh","haos-disk-safety.py","haos-storage-diagnostics.sh","haos-dev-wizard.py","haos_install_core.py"):
    data=(root/"scripts/netinstall"/filename).read_bytes()
    encoded=base64.b64encode(data).decode()
    payload+=f"echo '{encoded}' | base64 -d > /usr/local/sbin/{filename}\nchmod 755 /usr/local/sbin/{filename}\n"
post="""\n%post --log=/root/haos-live-post.log
set -eu
mkdir -p /etc/systemd/system /usr/local/sbin
""" + payload + """
cat > /etc/systemd/system/haos-installer.service <<'UNIT'
[Unit]
Description=HAOS Dual Channel Installer
After=systemd-logind.service NetworkManager.service
Conflicts=getty@tty1.service
[Service]
Type=simple
ExecStart=/usr/local/sbin/haos-start-gui.sh
StandardInput=tty-force
StandardOutput=tty
StandardError=tty
TTYPath=/dev/tty1
TTYReset=yes
TTYVHangup=yes
Restart=no
[Install]
WantedBy=multi-user.target
UNIT
systemctl enable NetworkManager.service
systemctl enable haos-installer.service
cat > /etc/systemd/system/haos-installer-console.service <<'UNIT'
[Unit]
Description=HAOS physical keyboard text fallback on TTY2
After=systemd-logind.service
Conflicts=getty@tty2.service
[Service]
Type=simple
ExecStart=/usr/bin/bash /usr/local/sbin/haos-console.sh
StandardInput=tty-force
StandardOutput=tty
StandardError=tty
TTYPath=/dev/tty2
TTYReset=yes
TTYVHangup=yes
Restart=always
RestartSec=2
[Install]
WantedBy=multi-user.target
UNIT
systemctl mask getty@tty2.service
systemctl enable haos-installer-console.service
%end
"""
# Fedora kickstart base usually already includes %post blocks;
# appended sections are independent supported Kickstart sections.
out.write_text(base+"\n"+packages+post+firmware_post)
