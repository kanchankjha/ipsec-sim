"""Linux lifecycle and diagnostics for managed simulator peers."""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import shlex
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from dataclasses import asdict
from datetime import datetime, timezone
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

from .config import ConfigError
from .fleet_config import ANY_IPV4, Fleet, Peer, load_fleet, native_config
from .system import CommandError

RUN_DIR = Path("/run/ipsec-sim")


def _run(argv, *, data=None, allowed=(0,)):
    try:
        result = subprocess.run(argv, input=data, text=True, capture_output=True, timeout=180)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise CommandError(f"{argv[0]}: {exc}") from exc
    if result.returncode not in allowed:
        if argv[0] == "swanctl":
            raise CommandError("swanctl rejected the native profile. Check the dedicated daemon log.")
        raise CommandError(f"{shlex.join(argv)}: {result.stderr.strip() or result.returncode}")
    return result


def _decode(value):
    if isinstance(value, bytes):
        return value.decode(errors="replace")
    if isinstance(value, dict):
        return {_decode(key): _decode(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_decode(item) for item in value]
    return value


@contextmanager
def _session(path):
    try:
        from vici import Session
        from vici.exception import CommandException, SessionException
    except ImportError as exc:
        raise CommandError("Install the Linux Python vici package to manage strongSwan peers.") from exc
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(20)
            sock.connect(path)
            yield Session(sock)
    except (OSError, CommandException, SessionException) as exc:
        raise CommandError(f"strongSwan VICI at {path}: {exc}") from exc


def _entries(events):
    for event in events:
        yield from _decode(event).items()


def _load_conns(session):
    return dict(_entries(session.list_conns()))


def _list_sas(session, name=None):
    return list(_entries(session.list_sas({"ike": name} if name else None)))


def _addresses():
    rows = json.loads(_run(["ip", "-j", "-4", "addr", "show"]).stdout)
    return {row["ifname"]: row for row in rows}


def _cidrs(row):
    return {f'{addr["local"]}/{addr["prefixlen"]}' for addr in row.get("addr_info", [])}


def _batch(commands):
    if commands:
        _run(["ip", "-batch", "-"], data="\n".join(shlex.join(cmd) for cmd in commands) + "\n")


def _ranges(peers):
    return f"{peers[0].ike_ip}-{peers[-1].ike_ip}", f"{peers[0].ping_ip}-{peers[-1].ping_ip}"


def _firewall(fleet):
    ike_range, ping_range = _ranges(fleet.peers)
    comment = ["-m", "comment", "--comment", fleet.secret_id]
    underlay = ["-i", fleet.interface, "-s", fleet.router_ip, "-m", "iprange", "--dst-range", ike_range]
    ping_in = ["-m", "iprange", "--dst-range", ping_range]
    ping_out = ["-m", "iprange", "--src-range", ping_range]
    return [
        ["INPUT", *underlay, "-p", "udp", "-m", "multiport", "--dports", "500,4500", *comment, "-j", "ACCEPT"],
        ["INPUT", *underlay, "-p", "esp", *comment, "-j", "ACCEPT"],
        ["INPUT", *ping_in, *comment, "-j", "DROP"],
        ["INPUT", *ping_in, "-p", "icmp", "-m", "policy", "--dir", "in", "--pol", "ipsec", *comment, "-j", "ACCEPT"],
        ["OUTPUT", *ping_out, *comment, "-j", "DROP"],
        ["OUTPUT", *ping_out, "-p", "icmp", "-m", "policy", "--dir", "out", "--pol", "ipsec", *comment, "-j", "ACCEPT"],
    ]


def _rule(operation, rule):
    result = _run(["iptables", "-w", "5", operation, *rule], allowed=(0, 1) if operation == "-C" else (0,))
    if operation == "-C" and result.returncode == 1 and result.stderr and "matching rule" not in result.stderr:
        raise CommandError(f"Cannot check simulator firewall rule: {result.stderr.strip()}")
    return result.returncode == 0


def _select(peers, selector):
    if selector in (None, "all"):
        return list(peers)
    for index, peer in enumerate(peers, 1):
        if selector in (str(index), peer.name, peer.ike_ip, peer.ping_ip):
            return [peer]
    raise ConfigError(f"No peer matches {selector!r}. Use an index, peer name, IKE IP or ping IP.")


class Journal:
    def __init__(self, config):
        key = hashlib.sha256(str(Path(config).resolve()).encode()).hexdigest()[:12]
        self.path = RUN_DIR / f"{key}.json"
        self.log = RUN_DIR / f"{key}.jsonl"

    def read(self):
        return json.loads(self.path.read_text()) if self.path.is_file() else None

    def write(self, state):
        with tempfile.NamedTemporaryFile(mode="w", dir=RUN_DIR, delete=False) as staged:
            json.dump(state, staged)
            staged.flush()
            os.fsync(staged.fileno())
        try:
            os.replace(staged.name, self.path)
        finally:
            Path(staged.name).unlink(missing_ok=True)

    def event(self, action, peer=None, **detail):
        when = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with self.log.open("a", encoding="utf-8") as log:
            print(json.dumps({"time": when, "event": action, "peer": peer, **detail}), file=log)


@contextmanager
def _lock():
    if sys.platform != "linux":
        raise CommandError("Fleet lifecycle commands run on Linux. Use validate or --dry-run here.")
    RUN_DIR.mkdir(mode=0o700, exist_ok=True)
    with (RUN_DIR / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def _setup_ops(fleet):
    # Keep a wildcard selector from installing a preferred-source default route via charon.
    ping_scope = ["scope", "host"] if fleet.router_lan == (ANY_IPV4,) else []
    return [
        ["link", "add", fleet.dummy, "type", "dummy"],
        ["link", "set", fleet.dummy, "up"],
        *[["addr", "add", f"{p.ike_ip}/32", "dev", fleet.interface] for p in fleet.peers],
        *[["addr", "add", p.ping_cidr, *ping_scope, "dev", fleet.dummy] for p in fleet.peers],
    ]


def _check_addresses(fleet):
    info = _addresses()
    ike = _cidrs(info.get(fleet.interface, {}))
    ping = _cidrs(info.get(fleet.dummy, {}))
    for peer in fleet.peers:
        if f"{peer.ike_ip}/32" not in ike or peer.ping_cidr not in ping:
            raise CommandError(f"Missing managed addresses for {peer.name}. Run down and up to recover.")


def _preflight(fleet, session, rules):
    info = _addresses()
    nic = info.get(fleet.interface)
    if nic is None or "UP" not in nic.get("flags", []):
        raise CommandError(f"Bring up {fleet.interface} with its primary IPv4 address first.")
    if fleet.dummy in info or _run(["ip", "-j", "link", "show", "dev", fleet.dummy], allowed=(0, 1)).returncode == 0:
        raise CommandError(f"Link {fleet.dummy} already exists.")
    on_link = {IPv4Network(cidr, strict=False) for cidr in _cidrs(nic)}
    existing = {cidr.split("/")[0] for row in info.values() for cidr in _cidrs(row)}
    for peer in fleet.peers:
        if peer.ike_ip in existing or peer.ping_ip in existing:
            raise CommandError(f"A peer or ping IP is already assigned: {peer.ike_ip}, {peer.ping_ip}.")
        ip = IPv4Address(peer.ike_ip)
        if not any(ip in net and (net.prefixlen >= 31 or ip not in (net.network_address, net.broadcast_address))
                   for net in on_link):
            raise CommandError(f"{peer.ike_ip} must be usable on-link on {fleet.interface}.")
        if any(IPv4Address(peer.ping_ip) in net for net in on_link):
            raise CommandError(f"Ping IP {peer.ping_ip} overlaps the IKE interface's connected subnet.")
    conns = _load_conns(session)
    if conns.keys() & {peer.name for peer in fleet.peers}:
        raise CommandError("A simulator connection already exists on this daemon.")
    if fleet.profile_file:
        if (conns or _list_sas(session) or session.request("get-pools")
                or _decode(session.request("get-shared")).get("keys")
                or _decode(session.request("get-keys")).get("keys")
                or next(iter(session.list_certs()), None)):
            raise CommandError("Native profile loading requires an empty dedicated strongSwan daemon.")
        if _authorities(session):
            raise CommandError("Remove existing authorities from the dedicated daemon first.")
    if any(_rule("-C", rule) for rule in rules):
        raise CommandError("Simulator firewall rules already exist.")


def _authorities(session):
    return dict(_entries(session.streamed_request("list-authorities", "list-authority")))


def _native_load(fleet, peers, all_objects=False):
    action = "--load-all" if all_objects else "--load-conns"
    # The native parser resolves includes and credential directories relative to this file.
    with tempfile.NamedTemporaryFile(mode="w", dir=fleet.profile_file.parent, prefix=".ipsec-sim-") as cfg:
        cfg.write(native_config(fleet, peers))
        cfg.flush()
        command = ["swanctl", action, "--uri", f"unix://{fleet.vici_socket}", "--file", cfg.name]
        if all_objects:
            command.append("--noprompt")
        _run(command)


def _check_profiles(session, peers, fleet):
    loaded = _load_conns(session)
    expected = {peer.name for peer in peers}
    if expected - loaded.keys() or (fleet.profile_file and loaded.keys() - expected):
        raise CommandError("strongSwan read-back did not match the generated peer names.")
    for peer in peers:
        item = loaded[peer.name]
        child = item.get("children", {}).get(peer.child, {})
        if item.get("local_addrs") != [peer.ike_ip] or peer.ping_cidr not in child.get("local-ts", []):
            raise CommandError(f"{peer.name} must bind {peer.ike_ip} and include {peer.ping_cidr} in child {peer.child}.")


def _initiate(session, fleet, peers):
    if fleet.mode == "listener":
        return
    for index, peer in enumerate(peers, 1):
        # Time out the VICI wait immediately while charon runs its normal IKE job.
        list(session.initiate({"ike": peer.name, "child": peer.child, "timeout": "-1", "loglevel": "0"}))
        if index % fleet.batch_size == 0 and index < len(peers):
            time.sleep(fleet.startup_delay_ms / 1000)


def _unload(session, names):
    loaded = _load_conns(session)
    for name in names:
        if name in loaded:
            session.request("unload-conn", {"name": name})
    for name, sa in _list_sas(session):
        if name in names:
            list(session.terminate({"ike-id": sa["uniqueid"], "timeout": "1000", "force": "yes", "loglevel": "0"}))
    if any(name in names for name, _ in _list_sas(session)):
        raise CommandError("strongSwan still reports simulator IKE SAs after termination.")


def _cleanup(journal, state):
    errors = []
    peers = [Peer(**row) for row in state["peers"]]
    if state.get("daemon_dirty"):
        try:
            with _session(state["socket"]) as session:
                names = {peer.name for peer in peers}
                if state["native"]:
                    names.update(_load_conns(session))
                _unload(session, names)
                if state["native"]:
                    for pool in session.request("get-pools"):
                        session.request("unload-pool", {"name": pool})
                    for authority in _authorities(session):
                        session.request("unload-authority", {"name": authority})
                    session.request("clear-creds")
                elif state["secret_id"] in _decode(session.request("get-shared")).get("keys", []):
                    session.request("unload-shared", {"id": state["secret_id"]})
            state["daemon_dirty"] = False
            journal.write(state)
        except CommandError as exc:
            errors.append(str(exc))
    for rule in reversed(state["rules"]):
        try:
            if _rule("-C", rule):
                _rule("-D", rule)
        except CommandError as exc:
            errors.append(str(exc))
    try:
        info = _addresses()
        current = _cidrs(info.get(state["interface"], {}))
        _batch([["addr", "del", f"{peer.ike_ip}/32", "dev", state["interface"]]
                for peer in peers if f"{peer.ike_ip}/32" in current])
        if state["dummy"] in info:
            _run(["ip", "link", "del", state["dummy"]])
    except CommandError as exc:
        errors.append(str(exc))
    if errors:
        raise CommandError("Cleanup incomplete; retry down. " + " | ".join(errors))
    journal.path.unlink(missing_ok=True)
    journal.event("down")


def _fingerprint(fleet, rules):
    data = asdict(fleet)
    # Keep existing fleet journals valid when no explicit lifetime was supplied.
    for key in ("ike_lifetime", "esp_lifetime"):
        if data[key] is None:
            del data[key]
    credentials = fleet.profile_file or fleet.psk_file
    stat = credentials.stat()
    return hashlib.sha256(json.dumps([data, rules, stat.st_mtime_ns, stat.st_size], default=str).encode()).hexdigest()


def _summary(session, peers, enabled, single=False):
    name = peers[0].name if single and peers else None
    if name:
        loaded = {key for key, _ in _entries(session.list_conns({"ike": name}))}
    else:
        loaded = set(_decode(session.get_conns()).get("conns", []))
    sas = {}
    for name, sa in _list_sas(session, name):
        sas.setdefault(name, []).append(sa)
    rows = []
    for peer in peers:
        active = sas.get(peer.name, [])
        installed = [
            child for ike in active for child in ike.get("child-sas", {}).values()
            if child.get("state") in {"INSTALLED", "REKEYING", "REKEYED"}
        ]
        ready = any(ike.get("state") in {"ESTABLISHED", "REKEYING"} for ike in active)
        state = "stopped" if peer.name not in enabled else "unloaded"
        if peer.name in loaded:
            state = "installed" if installed else "ike_up" if ready else "negotiating" if active else "waiting"
        rows.append({
            **asdict(peer), "state": state, "enabled": peer.name in enabled, "loaded": peer.name in loaded,
            "ike_established": ready, "ike_versions": sorted({ike["version"] for ike in active if "version" in ike}),
            "child_sas": [
                {key: child[key] for key in ("name", "state", "local-ts", "remote-ts", "packets-in", "packets-out")
                 if key in child} for child in installed
            ],
            "packets_in": sum(int(child.get("packets-in", 0)) for child in installed),
            "packets_out": sum(int(child.get("packets-out", 0)) for child in installed),
        })
    return rows


def _record(journal, state, rows, *, save=False):
    for row in rows:
        name = row["name"]
        before = state["observed"].get(name)
        after = row["state"]
        if before != after:
            journal.event("state_change", name, previous=before, state=after, ike_ip=row["ike_ip"], ping_ip=row["ping_ip"])
            state["observed"][name] = after
            save = True
    if save:
        journal.write(state)


def show_plan(fleet, csv=False):
    if csv:
        print("peer,ike_ip,ping_cidr,router_ip,ike_version")
        for peer in fleet.peers:
            print(f"{peer.name},{peer.ike_ip},{peer.ping_cidr},{fleet.router_ip},{fleet.version}")
        return
    print(f"{len(fleet.peers)} peers | {fleet.interface} | {fleet.mode} | {fleet.version}")
    print(f"Router {fleet.router_ip} | protected networks {', '.join(fleet.router_lan)}")
    if fleet.ike_proposals or fleet.esp_proposals:
        print(f"IKE proposals {'; '.join(fleet.ike_proposals) or 'strongSwan default'}")
        print(f"ESP proposals {'; '.join(fleet.esp_proposals) or 'strongSwan default'}")
    if fleet.ike_lifetime is not None:
        print(f"Phase 1 lifetime {fleet.ike_lifetime}s")
    if fleet.esp_lifetime is not None:
        print(f"Phase 2 lifetime {fleet.esp_lifetime}s")
    for peer in fleet.peers:
        print(f"{peer.name}  {peer.ike_ip}  {peer.ping_cidr}")


def up(fleet: Fleet, *, dry_run=False, skip_firewall=False):
    rules = [] if skip_firewall or fleet.profile_file else _firewall(fleet)
    if dry_run:
        show_plan(fleet)
        for command in _setup_ops(fleet):
            print(shlex.join(["ip", *command]))
        for rule in rules:
            print(shlex.join(["iptables", "-I", *rule]))
        print("Load named strongSwan profiles" if not fleet.profile_file else "Load native profile on dedicated charon")
        return
    journal = Journal(fleet.file)
    signature = _fingerprint(fleet, rules)
    with _lock():
        old = journal.read()
        if old:
            if old["phase"] != "ready" or old["signature"] != signature:
                raise CommandError("A changed or incomplete fleet exists. Run down with the same config path first.")
            with _session(old["socket"]) as session:
                peers = [peer for peer in fleet.peers if peer.name in old["enabled"]]
                _check_profiles(session, peers, fleet)
            _check_addresses(fleet)
            if any(not _rule("-C", rule) for rule in rules):
                raise CommandError("A managed firewall rule is missing. Run down and up to recover.")
            print(f"Fleet already provisioned ({len(peers)}/{len(fleet.peers)} enabled).")
            return
        with _session(fleet.vici_socket) as session:
            _preflight(fleet, session, rules)
            secret = fleet.secret() if fleet.psk_file else None
            state = {
                "peers": [asdict(peer) for peer in fleet.peers], "interface": fleet.interface,
                "dummy": fleet.dummy, "socket": fleet.vici_socket, "native": bool(fleet.profile_file),
                "secret_id": fleet.secret_id, "rules": rules, "phase": "applying",
                "daemon_dirty": False, "signature": signature, "enabled": [], "observed": {},
            }
            journal.write(state)
            try:
                _batch(_setup_ops(fleet))
                _check_addresses(fleet)
                for rule in rules:
                    _rule("-I", rule)
                state["daemon_dirty"] = True
                journal.write(state)
                if fleet.profile_file:
                    _native_load(fleet, fleet.peers, all_objects=True)
                else:
                    session.request("load-shared", {
                        "id": fleet.secret_id, "type": "IKE", "data": secret,
                        "owners": [peer.ike_ip for peer in fleet.peers],
                    })
                    for peer in fleet.peers:
                        session.request("load-conn", {peer.name: fleet.connection(peer)})
                    _initiate(session, fleet, fleet.peers)
                _check_profiles(session, fleet.peers, fleet)
                state["phase"] = "ready"
                state["enabled"] = [peer.name for peer in fleet.peers]
                _record(journal, state, _summary(session, fleet.peers, set(state["enabled"])), save=True)
            except (Exception, KeyboardInterrupt) as exc:
                try:
                    _cleanup(journal, state)
                except CommandError as cleanup_error:
                    raise CommandError(f"Startup failed: {exc}. {cleanup_error}") from exc
                raise
    print(f"Provisioned {len(fleet.peers)} peers on {fleet.interface}.")


def down(config, *, dry_run=False):
    journal = Journal(config)
    if dry_run:
        print(f"Terminate simulator SAs and remove profiles, addresses and rules owned by {journal.path.name}.")
        return
    with _lock():
        state = journal.read()
        if state:
            _cleanup(journal, state)
        else:
            print("Fleet is already down.")


def _require_state(journal):
    state = journal.read()
    if not state:
        raise CommandError("Fleet has no recorded state. Run up or start all first.")
    if state["phase"] != "ready":
        raise CommandError("Fleet startup is incomplete. Run down to recover.")
    return state


def control(config, operation, selector, *, dry_run=False):
    journal = Journal(config)
    fleet = load_fleet(config) if operation != "stop" else None
    if operation != "stop" and not fleet:
        raise ConfigError(f"{operation} requires a managed fleet config with peer_ips and ping_ips.")
    if dry_run:
        state = journal.read()
        peers = fleet.peers if fleet else [Peer(**row) for row in state["peers"]] if state else []
        chosen = _select(peers, selector) if peers else []
        print(f"{operation} {', '.join(peer.ike_ip for peer in chosen) or selector or 'all'}")
        return
    if operation == "start" and selector in (None, "all") and not journal.read():
        up(fleet)
        return
    with _lock():
        state = _require_state(journal)
        peers = [Peer(**row) for row in state["peers"]]
        selected = _select(peers, selector)
        names = {peer.name for peer in selected}
        enabled = set(state["enabled"])
        if fleet and _fingerprint(fleet, state["rules"]) != state["signature"]:
            raise CommandError("Config changed since up. Run down with the same config path first.")
        with _session(state["socket"]) as session:
            if operation in {"stop", "restart"}:
                _unload(session, names)
                enabled -= names
                state["enabled"] = sorted(enabled)
                _record(journal, state, _summary(session, selected, enabled), save=True)
                for peer in selected:
                    journal.event("stop", peer.name, ike_ip=peer.ike_ip, ping_ip=peer.ping_ip)
            if operation in {"start", "restart"}:
                loaded = _load_conns(session)
                selected = [peer for peer in selected if peer.name not in enabled or peer.name not in loaded]
                names = {peer.name for peer in selected}
                if selected:
                    desired = [peer for peer in peers if peer.name in enabled | names]
                    try:
                        if fleet.profile_file:
                            _native_load(fleet, desired, all_objects=not loaded)
                        else:
                            if fleet.secret_id not in _decode(session.request("get-shared")).get("keys", []):
                                session.request("load-shared", {
                                    "id": fleet.secret_id, "type": "IKE", "data": fleet.secret(),
                                    "owners": [peer.ike_ip for peer in peers],
                                })
                            for peer in selected:
                                session.request("load-conn", {peer.name: fleet.connection(peer)})
                            _initiate(session, fleet, selected)
                        _check_profiles(session, desired if fleet.profile_file else selected, fleet)
                    except (Exception, KeyboardInterrupt):
                        _unload(session, names)
                        raise
                    enabled |= names
                    state["enabled"] = sorted(enabled)
                    _record(journal, state, _summary(session, selected, enabled), save=True)
                    for peer in selected:
                        journal.event(operation, peer.name, ike_ip=peer.ike_ip, ping_ip=peer.ping_ip)
    print(f"{operation.capitalize()} complete.")


def status(config, selector=None):
    journal = Journal(config)
    with _lock():
        state = _require_state(journal)
        peers = _select([Peer(**row) for row in state["peers"]], selector)
        try:
            with _session(state["socket"]) as session:
                rows = _summary(session, peers, set(state["enabled"]), single=len(peers) == 1)
        except CommandError:
            _record(journal, state, [{**asdict(peer), "state": "unknown"} for peer in peers])
            raise
        _record(journal, state, rows)
    return rows


def print_status(rows, as_json=False):
    summary = {
        "selected": len(rows),
        "loaded": sum(row["loaded"] for row in rows),
        "ike_established": sum(row["ike_established"] for row in rows),
        "installed": sum(bool(row["child_sas"]) for row in rows),
    }
    if as_json:
        print(json.dumps({"summary": summary, "peers": rows}), flush=True)
        return
    print(f'{summary["selected"]} peers | {summary["loaded"]} loaded | '
          f'{summary["ike_established"]} IKE up | {summary["installed"]} have installed CHILD SAs')
    print(f'{"IKE IP":<16} {"PING IP":<16} {"STATE":<13} {"IKE":<5} {"RX PACKETS":>12} {"TX PACKETS":>12}')
    for row in rows:
        versions = ",".join(row["ike_versions"]) or "-"
        print(f'{row["ike_ip"]:<16} {row["ping_ip"]:<16} {row["state"]:<13} '
              f'{versions:<5} {row["packets_in"]:>12} {row["packets_out"]:>12}')
    sys.stdout.flush()


def monitor(config, selector, interval, as_json=False):
    if sys.platform != "linux":
        raise CommandError("Fleet monitoring requires Linux and a running strongSwan daemon.")
    try:
        while True:
            try:
                print_status(status(config, selector), as_json)
            except CommandError as exc:
                if as_json:
                    print(json.dumps({"state": "unknown", "error": str(exc)}), flush=True)
                else:
                    print(f"State unknown: {exc}", file=sys.stderr, flush=True)
            time.sleep(interval)
    except KeyboardInterrupt:
        return


def events(config, selector=None):
    journal = Journal(config)
    state = journal.read()
    if selector and selector != "all" and state:
        names = {peer.name for peer in _select([Peer(**row) for row in state["peers"]], selector)}
    else:
        names = None
    if journal.log.exists():
        with journal.log.open(encoding="utf-8") as log:
            for line in log:
                event = json.loads(line)
                if names is not None and event["peer"] not in names:
                    continue
                if names is None and selector not in (None, "all"):
                    peer = event.get("peer") or ""
                    index = peer.rsplit("-", 1)[-1].lstrip("0")
                    if selector not in (peer, index, event.get("ike_ip"), event.get("ping_ip")):
                        continue
                print(line, end="")


def doctor_fleet(fleet):
    with _session(fleet.vici_socket) as session:
        version = _decode(session.request("version"))
        print(f'strongSwan {version.get("version", "unknown")} on {fleet.vici_socket}')
        if fleet.version in {"ikev1", "both"}:
            profiles = dict(_entries(session.list_conns()))
            sas = _list_sas(session)
            if any(sa.get("version") == "1" for _, sa in sas):
                print("IKEv1: confirmed by an active IKEv1 SA")
            elif any(profile.get("version", "").lower() == "ikev1" for profile in profiles.values()):
                print("IKEv1: configured; negotiation unverified")
            else:
                print("IKEv1: unverified; strongSwan 6.1+ requires an IKEv1-enabled build")
        algorithms = _decode(session.request("get-algorithms"))
        for kind, entries in algorithms.items():
            print(f"{kind}: {', '.join(entries)}")
