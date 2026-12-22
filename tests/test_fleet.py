from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from ipsec_sim import fleet
from ipsec_sim.cli import main
from ipsec_sim.config import ConfigError
from ipsec_sim.fleet_config import load_fleet, native_config, render_fleet
from ipsec_sim.system import CommandError


ROOT = Path(__file__).resolve().parents[1]


def make_config(tmp_path, overrides=""):
    (tmp_path / "lab.psk").write_bytes(b"test fixture secret\n")
    config = tmp_path / "fleet.yaml"
    config.write_text(
        "interface: eth0\npeer_ips: 192.168.1.10-192.168.1.109\n"
        "ping_ips: 10.1.1.10-10.1.1.109\nrouter_ip: 192.168.1.2\n"
        "router_lan: 172.16.50.0/24\npsk_file: lab.psk\n" + overrides
    )
    return config


def test_short_config_pairs_inclusive_ranges_and_accepts_ikev1(tmp_path, capsys):
    path = make_config(tmp_path, "ike_version: ikev1\nrouter_id: router.example.test\n")
    cfg = load_fleet(path)
    assert len(cfg.peers) == 100
    assert (cfg.peers[-1].ike_ip, cfg.peers[-1].ping_cidr) == ("192.168.1.109", "10.1.1.109/32")
    rendered = render_fleet(cfg)
    assert 'version = "1"' in rendered
    assert 'id = "router.example.test"' in rendered
    assert 'local_ts = "10.1.1.109/32"' in rendered
    assert 'remote_ts = "172.16.50.0/24"' in rendered
    assert main(["validate", str(path), "--csv"]) == 0
    output = capsys.readouterr().out.splitlines()
    assert len(output) == 101
    assert output[-1].endswith(",192.168.1.109,10.1.1.109/32,192.168.1.2,ikev1")
    assert "test fixture secret" not in "\n".join(output)
    output_dir = tmp_path / "export"
    assert main(["generate", str(path), "--output-dir", str(output_dir)]) == 0
    assert (output_dir / "swanctl.conf").stat().st_mode & 0o777 == 0o600


def test_mismatched_ranges_and_overlaps_fail_before_any_changes(tmp_path):
    path = make_config(tmp_path)
    source = path.read_text()
    path.write_text(source.replace("10.1.1.109", "10.1.1.110"))
    with pytest.raises(ConfigError, match="different lengths"):
        load_fleet(path)
    path.write_text(source.replace("172.16.50.0/24", "10.1.1.0/24"))
    with pytest.raises(ConfigError, match="overlaps"):
        load_fleet(path)
    path.write_text(source + "interface: eth1\n")
    with pytest.raises(ConfigError, match="unique"):
        load_fleet(path)


@pytest.mark.parametrize("wildcard", ["any", "0.0.0.0/0", "any, 172.16.50.0/24"])
def test_any_router_lan_keeps_per_peer_local_selector_and_host_routes(tmp_path, wildcard):
    path = make_config(tmp_path, "count: 2\n")
    path.write_text(path.read_text().replace("172.16.50.0/24", wildcard))
    cfg = load_fleet(path)
    assert cfg.router_lan == ("0.0.0.0/0",)
    for peer in cfg.peers:
        connection = cfg.connection(peer)
        assert connection["remote_addrs"] == [cfg.router_ip]
        child = connection["children"][peer.child]
        assert child["local_ts"] == [peer.ping_cidr]
        assert child["remote_ts"] == ["0.0.0.0/0"]
        assert ["addr", "add", peer.ping_cidr, "scope", "host", "dev", cfg.dummy] in fleet._setup_ops(cfg)


def test_ipsec_file_sample_is_relative_to_fleet_and_inline_values_override_it(tmp_path):
    path = make_config(tmp_path, "ipsec_file: ./ipsec-parameters.yaml\n")
    options = tmp_path / "ipsec-parameters.yaml"
    options.write_text((ROOT / "examples" / options.name).read_text())
    (tmp_path / "lab.psk").write_bytes((ROOT / "examples" / "lab.psk.example").read_bytes())
    cfg = load_fleet(path)
    assert cfg.secret() == b"replace-with-your-lab-psk"
    assert cfg.version == "ikev2"
    assert cfg.ike_proposals == ("aes256-sha256-prfsha256-modp2048",)
    assert cfg.esp_proposals == ("aes256-sha256",)
    peer = cfg.peers[0]
    connection = cfg.connection(peer)
    assert int(connection["rekey_time"][:-1]) + int(connection["over_time"][:-1]) == 28800
    assert connection["children"][peer.child]["life_time"] == "3600s"
    path.write_text(path.read_text() + "ike_version: ikev1\nphase2:\n  pfs_group: modp2048\n  lifetime: 90m\n")
    cfg = load_fleet(path)
    connection = cfg.connection(peer)
    child = connection["children"][peer.child]
    assert cfg.version == "ikev1"
    assert int(connection["reauth_time"][:-1]) + int(connection["over_time"][:-1]) == 28800
    assert "rekey_time" not in connection
    assert child["life_time"] == "5400s"
    assert child["esp_proposals"] == ["aes256-sha256-modp2048"]
    path.write_text(path.read_text() + "ike_proposals: aes128-sha256-prfsha256-modp2048\n")
    cfg = load_fleet(path)
    assert cfg.ike_proposals == ("aes128-sha256-prfsha256-modp2048",)
    assert cfg.ike_lifetime is None
    assert cfg.esp_lifetime == 5400
    options.write_text(options.read_text() + "router_lan: any\n")
    with pytest.raises(ConfigError, match="Unknown IPsec options.*router_lan"):
        load_fleet(path)


def test_phase_settings_allow_aead_and_a_second_ikev2_exchange(tmp_path):
    path = make_config(
        tmp_path,
        "phase1:\n  encryption: aes256gcm16\n  authentication: none\n  prf: prfsha256\n"
        "  key_exchange: modp2048\n  additional_key_exchange: modp3072\n  lifetime: 8h\n"
        "phase2:\n  encryption: aes256gcm16\n  authentication: none\n  lifetime: 1h\n",
    )
    cfg = load_fleet(path)
    rendered = render_fleet(cfg)
    assert 'proposals = "aes256gcm16-prfsha256-modp2048-ke1_modp3072"' in rendered
    assert 'esp_proposals = "aes256gcm16"' in rendered
    assert 'life_time = "3600s"' in rendered
    old = path.read_text()
    path.write_text(old + "ike_version: ikev1\n")
    with pytest.raises(ConfigError, match="additional_key_exchange requires ike_version: ikev2"):
        load_fleet(path)


def test_managed_fleet_keeps_raw_proposals_and_rejects_conflicting_phase_settings(tmp_path):
    path = make_config(tmp_path, "ike_proposals: aes256-sha256-prfsha256-modp2048\nesp_proposals: aes256-sha256\n")
    cfg = load_fleet(path)
    conn = cfg.connection(cfg.peers[0])
    assert conn["proposals"] == ["aes256-sha256-prfsha256-modp2048"]
    assert "over_time" not in conn
    path.write_text(path.read_text() + "phase2:\n  encryption: aes256\n  authentication: sha256\n")
    with pytest.raises(ConfigError, match="either phase2 or esp_proposals"):
        load_fleet(path)
    assert load_fleet(ROOT / "examples/listener.yaml") is None


def test_invalid_phase_lifetime_reports_the_phase(tmp_path):
    path = make_config(tmp_path, "phase2:\n  encryption: aes256\n  authentication: sha256\n  lifetime: 0s\n")
    with pytest.raises(ConfigError, match=r"phase2\.lifetime must be positive"):
        load_fleet(path)


def test_native_profile_repeats_connections_and_preserves_shared_options(tmp_path):
    path = make_config(tmp_path, "count: 2\nmode: initiator\n")
    (tmp_path / "template.conf").write_text(
        (ROOT / "examples" / "native-profile.conf").read_text()
        + '\npools {\n  clients {\n    addrs = 198.51.100.0/24\n  }\n}\n'
    )
    source = path.read_text().replace("psk_file: lab.psk\n", "profile_file: template.conf\n")
    path.write_text(source)
    with pytest.raises(ConfigError, match="dedicated"):
        load_fleet(path)
    path.write_text(source + "dedicated: true\nvici_socket: /run/test-charon.vici\n")
    cfg = load_fleet(path)
    rendered = native_config(cfg, cfg.peers)
    assert rendered.count("auth = pubkey") == 4
    assert rendered.count("pools {") == 1
    assert rendered.count("start_action = start") == 2
    assert rendered.count("local_ts = 10.1.1.11/32") == 1
    assert "{{" not in rendered


class Daemon:
    def __init__(self):
        self.connections = {"unrelated": {}}
        self.sas = {}
        self.secrets = set()
        self.fail_after = None

    def list_conns(self, filters=None):
        for name, config in self.connections.items():
            if not filters or filters["ike"] == name:
                yield {name: config}

    def list_sas(self, filters=None):
        for name, sa in self.sas.items():
            if not filters or filters["ike"] == name:
                yield {name: sa}

    def get_conns(self):
        return {"conns": list(self.connections)}

    def terminate(self, args):
        for name, sa in self.sas.copy().items():
            if sa["uniqueid"] == args["ike-id"]:
                del self.sas[name]
        return iter(())

    def request(self, cmd, data=None):
        if cmd == "load-conn":
            name, config = next(iter(data.items()))
            child_name, child = next(iter(config["children"].items()))
            self.connections[name] = {
                "local_addrs": config["local_addrs"],
                "children": {child_name: {"local-ts": child["local_ts"]}},
            }
            if len(self.connections) == self.fail_after:
                raise CommandError("simulated VICI failure")
        elif cmd == "unload-conn":
            del self.connections[data["name"]]
        elif cmd == "load-shared":
            self.secrets.add(data["id"])
        elif cmd == "unload-shared":
            self.secrets.remove(data["id"])
        elif cmd == "get-shared":
            return {"keys": list(self.secrets)}
        else:
            raise AssertionError(cmd)


@pytest.fixture
def managed_host(tmp_path, monkeypatch):
    daemon = Daemon()
    address_rows = {"eth0": {"flags": ["UP"], "addr_info": [{"local": "192.168.1.3", "prefixlen": 24}]}}

    @contextmanager
    def session(path):
        yield daemon

    @contextmanager
    def lock():
        yield

    def batch(commands):
        for cmd in commands:
            if cmd[:2] == ["link", "add"]:
                address_rows[cmd[2]] = {"addr_info": []}
            if cmd[0] == "addr":
                addr = {"local": cmd[2].split("/")[0], "prefixlen": 32}
                if cmd[1] == "add":
                    address_rows[cmd[-1]]["addr_info"].append(addr)
                else:
                    address_rows[cmd[-1]]["addr_info"].remove(addr)

    def run(cmd, **kwargs):
        if cmd[1:3] == ["link", "del"]:
            address_rows.pop(cmd[-1])
        return SimpleNamespace(returncode=1)

    monkeypatch.setattr(fleet, "RUN_DIR", tmp_path)
    monkeypatch.setattr(fleet, "_session", session)
    monkeypatch.setattr(fleet, "_lock", lock)
    monkeypatch.setattr(fleet, "_batch", batch)
    monkeypatch.setattr(fleet, "_addresses", lambda: address_rows)
    monkeypatch.setattr(fleet, "_run", run)
    return daemon, address_rows


def test_restart_stop_all_status_and_down_only_own_resources(tmp_path, managed_host):
    config = make_config(tmp_path, "count: 2\n")
    daemon, addresses = managed_host
    cfg = load_fleet(config)
    first, second = cfg.peers
    fleet.up(cfg, skip_firewall=True)
    fleet.up(cfg, skip_firewall=True)
    daemon.sas[first.name] = {
        "state": "ESTABLISHED", "version": "2", "uniqueid": "12",
        "child-sas": {"instance-1": {"name": first.child, "state": "INSTALLED", "packets-in": "4", "packets-out": "3"}},
    }
    row, = fleet.status(config, first.ping_ip)
    assert (row["state"], row["packets_in"], row["packets_out"]) == ("installed", 4, 3)
    fleet.control(config, "restart", first.ping_ip)
    assert first.name not in daemon.sas
    assert {first.name, second.name, "unrelated"} == set(daemon.connections)
    fleet.control(config, "stop", "all")
    assert [row["state"] for row in fleet.status(config)] == ["stopped", "stopped"]
    assert cfg.dummy in addresses
    fleet.control(config, "start", "all")
    assert [row["state"] for row in fleet.status(config)] == ["waiting", "waiting"]
    (tmp_path / "fleet.yaml").unlink()
    assert main(["down", str(config)]) == 0
    assert daemon.connections == {"unrelated": {}}
    assert daemon.secrets == set()
    assert list(addresses) == ["eth0"]
    log = fleet.Journal(config).log.read_text()
    assert all(item in log for item in ('"state": "installed"', '"state": "stopped"', '"event": "restart"'))
    assert "test fixture secret" not in log


def test_partial_up_rolls_back_profiles_addresses_and_credentials(tmp_path, managed_host):
    config = make_config(tmp_path, "count: 2\n")
    daemon, addresses = managed_host
    daemon.fail_after = 3
    with pytest.raises(CommandError, match="simulated VICI failure"):
        fleet.up(load_fleet(config), skip_firewall=True)
    assert daemon.connections == {"unrelated": {}}
    assert daemon.secrets == set()
    assert list(addresses) == ["eth0"]
    assert not fleet.Journal(config).path.exists()


def test_status_records_unknown_when_vici_is_unavailable(tmp_path, managed_host, monkeypatch):
    config = make_config(tmp_path, "count: 1\n")
    fleet.up(load_fleet(config), skip_firewall=True)

    @contextmanager
    def unreachable(path):
        raise CommandError("VICI socket unavailable")
        yield

    monkeypatch.setattr(fleet, "_session", unreachable)
    with pytest.raises(CommandError, match="VICI socket unavailable"):
        fleet.status(config)
    log = fleet.Journal(config).log.read_text()
    assert '"previous": "waiting", "state": "unknown"' in log
