from pathlib import Path

from ipsec_sim.config import load_config
from ipsec_sim.render import phase1_proposal, phase2_proposal, render_ipsecconf, render_swanctl


ROOT = Path(__file__).resolve().parents[1]


def test_listener_config_defaults_to_ikev2_and_renders_remote_ip():
    cfg, warnings = load_config(str(ROOT / "examples" / "listener.yaml"))

    assert warnings == []
    assert cfg.simulator.mode == "listener"
    assert cfg.ike.version == "ikev2"
    assert phase1_proposal(cfg) == "aes256-sha256-prfsha256-modp2048"
    assert phase2_proposal(cfg) == "aes256-sha256-modp2048"

    rendered = render_swanctl(cfg)["swanctl.conf"]
    assert "version = 2" in rendered
    assert "remote_addrs = 203.0.113.10" in rendered
    assert "start_action = none" in rendered


def test_legacy_ipsecconf_backend_renders_listener_auto_add():
    cfg, _warnings = load_config(str(ROOT / "examples" / "listener.yaml"))
    rendered = render_ipsecconf(cfg)

    assert "ipsec.conf" in rendered
    assert "keyexchange=ikev2" in rendered["ipsec.conf"]
    assert "right=203.0.113.10" in rendered["ipsec.conf"]
    assert "auto=add" in rendered["ipsec.conf"]
    assert ': PSK "change-me"' in rendered["ipsec.secrets"]


def test_initiator_with_pfs_disabled_renders_start_actions():
    cfg, warnings = load_config(str(ROOT / "examples" / "initiator.yaml"))
    assert warnings == []

    swanctl = render_swanctl(cfg)["swanctl.conf"]
    legacy = render_ipsecconf(cfg)["ipsec.conf"]

    assert "esp_proposals = aes256-sha256" in swanctl
    assert "start_action = start" in swanctl
    assert "esp=aes256-sha256!" in legacy
    assert "auto=start" in legacy
