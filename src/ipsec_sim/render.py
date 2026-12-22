from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Dict, List

from .config import AppConfig, selected_local_ips


@dataclass(frozen=True)
class Session:
    index: int
    name: str
    child_name: str
    local_ip: str
    if_id: int


def build_sessions(cfg: AppConfig) -> List[Session]:
    sessions: List[Session] = []
    for zero_based, local_ip in enumerate(selected_local_ips(cfg), start=0):
        index = zero_based + 1
        sessions.append(
            Session(
                index=index,
                name=f"sim-{index:06d}",
                child_name=f"child-{index:06d}",
                local_ip=local_ip,
                if_id=index,
            )
        )
    return sessions


def ike_version_number(cfg: AppConfig) -> int:
    return 2 if cfg.ike.version == "ikev2" else 1


def phase1_proposal(cfg: AppConfig) -> str:
    parts = [
        cfg.phase1.encryption,
        cfg.phase1.authentication,
        cfg.phase1.prf,
        cfg.phase1.dhgroup,
    ]
    return "-".join(part for part in parts if part and part != "none")


def phase2_proposal(cfg: AppConfig) -> str:
    parts = [cfg.phase2.encryption, cfg.phase2.authentication]
    if cfg.phase2.pfs and cfg.phase2.pfs != "none":
        parts.append(cfg.phase2.pfs)
    return "-".join(parts)


def render_swanctl(cfg: AppConfig) -> Dict[str, str]:
    lines: List[str] = []
    lines.append("connections {")
    for session in build_sessions(cfg):
        lines.extend(_render_swanctl_connection(cfg, session))
    lines.append("}")
    lines.append("")
    lines.extend(_render_swanctl_secrets(cfg))
    return {"swanctl.conf": "\n".join(lines) + "\n"}


def _render_swanctl_connection(cfg: AppConfig, session: Session) -> List[str]:
    local_id = cfg.ike.local_id.replace("%local_ip%", session.local_ip)
    remote_addr = cfg.remote.peer_ip or "%any"
    start_action = "start" if cfg.simulator.mode in {"initiator", "mixed"} and cfg.initiator.initiate_on_start else "none"
    lines = [
        f"  {session.name} {{",
        f"    version = {ike_version_number(cfg)}",
        f"    local_addrs = {session.local_ip}",
        f"    remote_addrs = {remote_addr}",
        f"    proposals = {phase1_proposal(cfg)}",
        f"    rekey_time = {cfg.phase1.lifetime}",
        f"    dpd_delay = {cfg.responder.dpd_delay}",
        f"    unique = {'replace' if cfg.responder.uniqueids else 'never'}",
        "",
        "    local {",
        f"      auth = {_swanctl_auth(cfg)}",
        f"      id = {local_id}",
    ]
    if cfg.ike.auth_method == "cert":
        lines.append(f"      certs = {Path(cfg.ike.certificates.local_cert or '').name}")
    lines.extend(
        [
            "    }",
            "",
            "    remote {",
            f"      auth = {_swanctl_auth(cfg)}",
            f"      id = {cfg.ike.remote_id}",
            "    }",
            "",
            "    children {",
            f"      {session.child_name} {{",
            f"        local_ts = {cfg.phase2.local_ts}",
            f"        remote_ts = {cfg.phase2.remote_ts}",
            f"        esp_proposals = {phase2_proposal(cfg)}",
            f"        rekey_time = {cfg.phase2.lifetime}",
            f"        mode = {cfg.phase2.mode}",
            f"        start_action = {start_action}",
            f"        close_action = {cfg.responder.close_action}",
        ]
    )
    if cfg.linux.route_based:
        lines.extend(
            [
                f"        if_id_in = {session.if_id}",
                f"        if_id_out = {session.if_id}",
            ]
        )
    lines.extend(["      }", "    }", "  }"])
    return lines


def _render_swanctl_secrets(cfg: AppConfig) -> List[str]:
    if cfg.ike.auth_method == "psk":
        return ["secrets {", "  ike-psk {", f"    secret = {_quote_swanctl(str(cfg.ike.psk))}", "  }", "}"]
    return [
        "secrets {",
        "  private-key {",
        f"    file = {cfg.ike.certificates.private_key}",
        "  }",
        "}",
    ]


def _swanctl_auth(cfg: AppConfig) -> str:
    return "psk" if cfg.ike.auth_method == "psk" else "pubkey"


def _quote_swanctl(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def render_ipsecconf(cfg: AppConfig) -> Dict[str, str]:
    ipsec_lines = [
        "config setup",
        f"  uniqueids={'yes' if cfg.responder.uniqueids else 'no'}",
        "",
    ]
    secrets_lines: List[str] = []
    if cfg.ike.auth_method == "psk":
        secrets_lines.append(f": PSK \"{cfg.ike.psk}\"")
    else:
        secrets_lines.append(f": RSA {cfg.ike.certificates.private_key}")

    for session in build_sessions(cfg):
        ipsec_lines.extend(_render_ipsecconf_connection(cfg, session))
        ipsec_lines.append("")
    return {
        "ipsec.conf": "\n".join(ipsec_lines).rstrip() + "\n",
        "ipsec.secrets": "\n".join(secrets_lines) + "\n",
    }


def _render_ipsecconf_connection(cfg: AppConfig, session: Session) -> List[str]:
    leftid = cfg.ike.local_id.replace("%local_ip%", session.local_ip)
    right = cfg.remote.peer_ip or "%any"
    auto = "start" if cfg.simulator.mode in {"initiator", "mixed"} and cfg.initiator.initiate_on_start else "add"
    authby = "secret" if cfg.ike.auth_method == "psk" else "pubkey"
    ike_value = phase1_proposal(cfg)
    esp_value = phase2_proposal(cfg)
    return [
        f"conn {session.name}",
        f"  keyexchange={'ikev2' if cfg.ike.version == 'ikev2' else 'ikev1'}",
        f"  left={session.local_ip}",
        f"  leftid={leftid}",
        f"  leftsubnet={cfg.phase2.local_ts}",
        f"  right={right}",
        f"  rightid={cfg.ike.remote_id}",
        f"  rightsubnet={cfg.phase2.remote_ts}",
        f"  authby={authby}",
        f"  ike={ike_value}!",
        f"  esp={esp_value}!",
        f"  ikelifetime={cfg.phase1.lifetime}",
        f"  lifetime={cfg.phase2.lifetime}",
        f"  dpddelay={cfg.responder.dpd_delay}",
        f"  dpdtimeout={cfg.responder.dpd_timeout}",
        f"  type={cfg.phase2.mode}",
        f"  auto={auto}",
    ]


def write_rendered_files(files: Dict[str, str], output_dir: str) -> List[Path]:
    path = Path(output_dir)
    path.mkdir(parents=True, exist_ok=True)
    written: List[Path] = []
    for name, content in files.items():
        target = path / name
        with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path, delete=False) as staged:
            pending = Path(staged.name)
            try:
                staged.write(content)
                staged.flush()
                os.replace(pending, target)
            finally:
                pending.unlink(missing_ok=True)
        written.append(target)
    return written
