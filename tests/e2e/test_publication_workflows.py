"""Public-source development pushes must not ship install media or update GHCR."""
from pathlib import Path

import pytest
import yaml


WORKFLOWS = Path(__file__).resolve().parents[2] / ".github/workflows"
DISPATCH = "github.event_name == 'workflow_dispatch' && inputs."
MEDIA = ("haos-image", "haos-dual-iso", "haos-mobile")


def workflow(name):
    # BaseLoader keeps the GitHub Actions key 'on' and boolean text intact.
    return yaml.load((WORKFLOWS / f"{name}.yml").read_text(), Loader=yaml.BaseLoader)



@pytest.mark.parametrize("name", MEDIA)
def test_media_checks_push_but_upload_requires_explicit_dispatch(name):
    flow = workflow(name)
    assert "push" in flow["on"]
    assert flow["on"]["workflow_dispatch"]["inputs"]["publish_artifacts"]["default"] == "false"
    uploads = [step for job in flow["jobs"].values() for step in job["steps"]
               if step.get("uses", "").startswith("actions/upload-artifact@")]
    assert uploads
    assert all(DISPATCH + "publish_artifacts" in step["if"] for step in uploads)
    assert all("||" not in step["if"] for step in uploads)


def test_current_source_installs_without_github_artifact_transfer():
    flow = workflow("haos-image")
    assert len(flow["jobs"]) == 1
    steps = flow["jobs"]["build"]["steps"]
    assert not any(step.get("uses", "").startswith("actions/download-artifact@") for step in steps)
    run = "\n".join(step.get("run", "") for step in steps)
    for expected in ("bootc container lint", "sha256sum -c SHA256SUMS",
                     "bash scripts/test-haos-iso.sh evidence/haos-x86_64-development.iso",
                     "test -s vm-evidence/acceptance-1.json", "test -s vm-evidence/acceptance-2.json"):
        assert expected in run
    assert "push" not in workflow("haos-acceptance")["on"]


def test_netinstall_registry_permissions_only_on_explicit_publication_job():
    flow = workflow("haos-netinstall")
    assert flow["permissions"] == {"contents": "read"}
    assert "push" in flow["on"]
    assert flow["on"]["workflow_dispatch"]["inputs"]["publish_development"]["default"] == "false"
    for job in flow["jobs"].values():
        pushes = any("podman push" in step.get("run", "") for step in job["steps"])
        uploads = any(step.get("uses", "").startswith("actions/upload-artifact@") for step in job["steps"])
        package_write = job.get("permissions", {}).get("packages") == "write"
        if pushes or uploads or package_write:
            assert job["if"] == DISPATCH + "publish_development"
    assert flow["jobs"]["netinstall"]["needs"] == "verify"
    verify = "\n".join(step.get("run", "") for step in flow["jobs"]["verify"]["steps"])
    assert "test_private_netinstall.py" in verify and "test_dual_channel_install.py" in verify


def test_public_netinstall_does_not_bundle_locally_supplied_broadcom_firmware():
    steps = workflow("haos-dual-iso")["jobs"]["live-iso"]["steps"]
    commands = "\n".join(step.get("run", "") for step in steps)
    assert "--b43-firmware-dir" not in commands
    assert "b43-firmware-" not in commands
    for step in steps:
        if step.get("uses", "").startswith("actions/upload-artifact@"):
            assert "haos-live.ks" not in step["with"]["path"]
