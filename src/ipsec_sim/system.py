from __future__ import annotations

import json
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, List, Optional

from .config import AppConfig
from .render import build_sessions


@dataclass(frozen=True)
class Command:
    argv: List[str]

    def text(self) -> str:
        return " ".join(_quote(arg) for arg in self.argv)


class CommandError(RuntimeError):
    pass


def detect_backend(requested: str) -> str:
    if requested != "auto":
        return requested
    if shutil.which("swanctl"):
        return "swanctl"
    return "ipsecconf"


def install_commands() -> List[Command]:
    return [
        Command(["apt-get", "update"]),
        Command(
            [
                "apt-get",
                "install",
                "-y",
                "strongswan",
                "strongswan-swanctl",
                "strongswan-pki",
                "strongswan-starter",
                "iproute2",
                "iptables",
            ]
        ),
    ]


def setup_commands(cfg: AppConfig) -> List[Command]:
    commands: List[Command] = []
    if cfg.linux.bind_addresses:
        for session in build_sessions(cfg):
            commands.append(Command(["ip", "addr", "add", f"{session.local_ip}/32", "dev", cfg.linux.interface]))
    if cfg.linux.route_based:
        for session in build_sessions(cfg):
            iface = f"{cfg.linux.xfrm_interface_prefix}{session.index}"
            commands.append(
                Command(
                    [
                        "ip",
                        "link",
                        "add",
                        iface,
                        "type",
                        "xfrm",
                        "dev",
                        cfg.linux.interface,
                        "if_id",
                        str(session.if_id),
                    ]
                )
            )
            commands.append(Command(["ip", "link", "set", iface, "up"]))
            commands.append(Command(["ip", "route", "add", cfg.phase2.remote_ts, "dev", iface]))
    return commands


def firewall_commands(cfg: AppConfig) -> List[Command]:
    source = []
    if cfg.remote.peer_ip:
        source = ["-s", cfg.remote.peer_ip]
    return [
        Command(["iptables", "-A", "INPUT", "-i", cfg.linux.interface, "-p", "udp", "--dport", str(cfg.remote.ike_port), *source, "-j", "ACCEPT"]),
        Command(["iptables", "-A", "INPUT", "-i", cfg.linux.interface, "-p", "udp", "--dport", str(cfg.remote.natt_port), *source, "-j", "ACCEPT"]),
        Command(["iptables", "-A", "INPUT", "-i", cfg.linux.interface, "-p", "esp", *source, "-j", "ACCEPT"]),
    ]


def cleanup_commands(cfg: AppConfig) -> List[Command]:
    commands: List[Command] = []
    if cfg.linux.route_based:
        for session in build_sessions(cfg):
            iface = f"{cfg.linux.xfrm_interface_prefix}{session.index}"
            commands.append(Command(["ip", "route", "del", cfg.phase2.remote_ts, "dev", iface]))
            commands.append(Command(["ip", "link", "del", iface]))
    if cfg.linux.bind_addresses:
        for session in build_sessions(cfg):
            commands.append(Command(["ip", "addr", "del", f"{session.local_ip}/32", "dev", cfg.linux.interface]))
    return commands


def load_commands(backend: str, config_dir: str) -> List[Command]:
    if backend == "swanctl":
        return [
            Command(["mkdir", "-p", "/etc/swanctl"]),
            Command(["cp", str(Path(config_dir) / "swanctl.conf"), "/etc/swanctl/swanctl.conf"]),
            Command(["swanctl", "--load-all"]),
        ]
    return [
        Command(["cp", str(Path(config_dir) / "ipsec.conf"), "/etc/ipsec.conf"]),
        Command(["cp", str(Path(config_dir) / "ipsec.secrets"), "/etc/ipsec.secrets"]),
        Command(["ipsec", "reload"]),
    ]


def initiate_commands(cfg: AppConfig, backend: str) -> List[Command]:
    if cfg.simulator.mode == "listener" or not cfg.initiator.initiate_on_start:
        return []
    commands: List[Command] = []
    for session in build_sessions(cfg):
        if backend == "swanctl":
            commands.append(Command(["swanctl", "--initiate", "--child", session.child_name]))
        else:
            commands.append(Command(["ipsec", "up", session.name]))
    return commands


def status_commands(backend: Optional[str] = None) -> List[Command]:
    if backend == "ipsecconf":
        return [Command(["ipsec", "statusall"]), Command(["ip", "xfrm", "state"]), Command(["ip", "xfrm", "policy"])]
    if backend == "swanctl":
        return [Command(["swanctl", "--list-sas"]), Command(["ip", "xfrm", "state"]), Command(["ip", "xfrm", "policy"])]
    return [
        Command(["sh", "-c", "command -v swanctl >/dev/null 2>&1 && swanctl --list-sas || ipsec statusall"]),
        Command(["ip", "xfrm", "state"]),
        Command(["ip", "xfrm", "policy"]),
    ]


def run_commands(commands: Iterable[Command], dry_run: bool = False, continue_on_error: bool = False, batch_delay_ms: int = 0) -> None:
    for command in commands:
        if dry_run:
            print(command.text())
        else:
            result = subprocess.run(command.argv, text=True)
            if result.returncode != 0 and not continue_on_error:
                raise CommandError(f"Command failed with exit {result.returncode}: {command.text()}")
        if batch_delay_ms:
            time.sleep(batch_delay_ms / 1000)


def collect_status_json(backend: Optional[str] = None) -> str:
    data = {}
    for command in status_commands(backend):
        key = "_".join(arg.replace("-", "").replace("/", "_") for arg in command.argv[:2])
        if command.argv[0] == "sh":
            key = "strongswan_status"
        try:
            result = subprocess.run(command.argv, check=False, capture_output=True, text=True)
            data[key] = {
                "returncode": result.returncode,
                "stdout": result.stdout,
                "stderr": result.stderr,
            }
        except FileNotFoundError as exc:
            data[key] = {"returncode": 127, "stdout": "", "stderr": str(exc)}
    return json.dumps(data, indent=2)


def doctor() -> List[str]:
    lines = []
    checks = {
        "swanctl": shutil.which("swanctl"),
        "ipsec": shutil.which("ipsec"),
        "strongswan": shutil.which("strongswan"),
        "ip": shutil.which("ip"),
        "iptables": shutil.which("iptables"),
    }
    for name, path in checks.items():
        lines.append(f"{name}: {'found at ' + path if path else 'missing'}")

    if checks["ip"]:
        xfrm_state = subprocess.run(["ip", "xfrm", "state"], capture_output=True, text=True)
        lines.append(f"kernel xfrm: {'available' if xfrm_state.returncode == 0 else 'unavailable'}")

        xfrm_link = subprocess.run(["ip", "link", "help"], capture_output=True, text=True)
        help_text = xfrm_link.stdout + xfrm_link.stderr
        lines.append(f"xfrm interfaces: {'possibly available' if 'xfrm' in help_text else 'not detected'}")
    else:
        lines.append("kernel xfrm: unknown, ip command missing")
        lines.append("xfrm interfaces: unknown, ip command missing")

    if checks["swanctl"]:
        lines.append("recommended backend: swanctl")
    elif checks["ipsec"]:
        lines.append("recommended backend: ipsecconf")
    else:
        lines.append("recommended backend: unavailable, install strongSwan")
    return lines


def _quote(value: str) -> str:
    if not value:
        return "''"
    safe = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_+-./:=@%")
    if all(char in safe for char in value):
        return value
    return "'" + value.replace("'", "'\"'\"'") + "'"
