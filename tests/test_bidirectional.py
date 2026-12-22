from pathlib import Path

import yaml

from ipsec_sim.config import load_config
from ipsec_sim.render import render_ipsecconf, render_swanctl
from ipsec_sim.system import initiate_commands, status_commands


def test_mixed_mode_renders_bidirectional_swanctl_establishment(tmp_path: Path):
    cfg = _write_and_load_bidirectional_config(tmp_path)

    rendered = render_swanctl(cfg)["swanctl.conf"]
    initiate = [command.argv for command in initiate_commands(cfg, "swanctl")]
    check = [command.argv for command in status_commands("swanctl")]

    assert cfg.simulator.mode == "mixed"
    assert rendered.count("remote_addrs = 203.0.113.10") == 2
    assert rendered.count("start_action = start") == 2
    assert "local_addrs = 10.30.10.1" in rendered
    assert "local_addrs = 10.30.10.2" in rendered
    assert initiate == [
        ["swanctl", "--initiate", "--child", "child-000001"],
        ["swanctl", "--initiate", "--child", "child-000002"],
    ]
    assert check == [
        ["swanctl", "--list-sas"],
        ["ip", "xfrm", "state", "list", "nokeys"],
        ["ip", "xfrm", "policy"],
    ]


def test_mixed_mode_renders_bidirectional_legacy_establishment(tmp_path: Path):
    cfg = _write_and_load_bidirectional_config(tmp_path)

    rendered = render_ipsecconf(cfg)["ipsec.conf"]
    initiate = [command.argv for command in initiate_commands(cfg, "ipsecconf")]
    check = [command.argv for command in status_commands("ipsecconf")]

    assert rendered.count("right=203.0.113.10") == 2
    assert rendered.count("auto=start") == 2
    assert "left=10.30.10.1" in rendered
    assert "left=10.30.10.2" in rendered
    assert initiate == [
        ["ipsec", "up", "sim-000001"],
        ["ipsec", "up", "sim-000002"],
    ]
    assert check == [
        ["ipsec", "statusall"],
        ["ip", "xfrm", "state", "list", "nokeys"],
        ["ip", "xfrm", "policy"],
    ]


def test_listener_mode_does_not_initiate_but_keeps_inbound_listener_ready(tmp_path: Path):
    cfg = _write_and_load_bidirectional_config(tmp_path, mode="listener")

    rendered = render_swanctl(cfg)["swanctl.conf"]

    assert "remote_addrs = 203.0.113.10" in rendered
    assert rendered.count("start_action = none") == 2
    assert initiate_commands(cfg, "swanctl") == []


def _write_and_load_bidirectional_config(tmp_path: Path, mode: str = "mixed"):
    config_path = tmp_path / "bidirectional.yaml"
    config_path.write_text(
        yaml.safe_dump(
            {
                "simulator": {
                    "mode": mode,
                    "count": 2,
                    "backend": "swanctl",
                    "startup_delay_ms": 0,
                },
                "linux": {
                    "interface": "eth1",
                    "local_ip_range": "10.30.10.1-10.30.10.2",
                    "bind_addresses": True,
                    "route_based": False,
                },
                "remote": {
                    "peer_ip": "203.0.113.10",
                    "ike_port": 500,
                    "natt_port": 4500,
                    "nat_t": True,
                },
                "ike": {
                    "version": "ikev2",
                    "local_id": "%local_ip%",
                    "remote_id": "%any",
                    "auth_method": "psk",
                    "psk": "change-me",
                },
                "phase1": {
                    "encryption": "aes256",
                    "authentication": "sha256",
                    "prf": "prfsha256",
                    "dhgroup": "modp2048",
                    "lifetime": "86400s",
                },
                "phase2": {
                    "encryption": "aes256",
                    "authentication": "sha256",
                    "pfs": "modp2048",
                    "lifetime": "3600s",
                    "local_ts": "0.0.0.0/0",
                    "remote_ts": "0.0.0.0/0",
                    "mode": "tunnel",
                },
            }
        ),
        encoding="utf-8",
    )
    cfg, warnings = load_config(str(config_path))
    assert warnings == []
    return cfg
