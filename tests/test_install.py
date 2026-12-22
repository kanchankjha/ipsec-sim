from pathlib import Path

import pytest

from ipsec_sim import system
from ipsec_sim.cli import main


@pytest.fixture
def apt_host(monkeypatch):
    monkeypatch.setattr(system.sys, "platform", "linux")
    monkeypatch.setattr(system.shutil, "which", lambda command: f"/usr/bin/{command}")
    monkeypatch.setattr(system.os, "geteuid", lambda: 0)
    monkeypatch.setattr(Path, "is_dir", lambda path: str(path) == "/run/systemd/system")
    monkeypatch.setattr(system, "_package_installed", lambda package: False)
    monkeypatch.setattr(system, "_vici_ready", lambda: False)


def test_fresh_host_installs_managed_backend_and_starts_systemd(apt_host, capsys):
    assert main(["install", "--dry-run"]) == 0
    output = capsys.readouterr().out
    assert "apt-get update" in output
    assert "--no-remove" in output
    assert all(package in output for package in ("charon-systemd", "strongswan-swanctl", "iproute2", "iptables"))
    assert "strongswan-starter" not in output
    assert "systemctl enable --now strongswan.service" in output


def test_install_preserves_an_existing_legacy_daemon(apt_host, monkeypatch, capsys):
    monkeypatch.setattr(system, "_package_installed", lambda package: package == "strongswan-starter")
    assert main(["install", "--dry-run"]) == 0
    output = capsys.readouterr().out
    assert "strongswan-swanctl" in output
    assert "charon-systemd" not in output
    assert "systemctl" not in output


def test_install_keeps_a_running_vici_daemon(apt_host, monkeypatch, capsys):
    monkeypatch.setattr(system, "_vici_ready", lambda: True)
    assert main(["install", "--dry-run"]) == 0
    output = capsys.readouterr().out
    assert "strongswan-swanctl" in output
    assert "charon-systemd" not in output
    assert "systemctl" not in output


def test_legacy_backend_is_explicit(apt_host, capsys):
    assert main(["install", "--backend", "ipsecconf", "--dry-run"]) == 0
    output = capsys.readouterr().out
    assert "strongswan-starter" in output
    assert "charon-systemd" not in output
