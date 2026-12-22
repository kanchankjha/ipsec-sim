"""Configuration and rendering for managed simulator fleets."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

import yaml

from .config import ConfigError

BEGIN = "# ipsec-sim:begin-peer"
END = "# ipsec-sim:end-peer"
MODES = {"listener", "initiator", "mixed"}
VERSIONS = {"ikev1": 1, "ikev2": 2, "both": 0}
ANY_IPV4 = "0.0.0.0/0"
PHASE_PROPOSALS = {"phase1": "ike_proposals", "phase2": "esp_proposals"}
IPSEC_OPTIONS = {"ike_version", *PHASE_PROPOSALS, *PHASE_PROPOSALS.values()}
OPTIONS = {
    "interface", "peer_ips", "ping_ips", "router_ip", "router_id", "router_lan", "psk_file",
    "mode", "count", "profile_file", "ipsec_file", "dedicated", "vici_socket",
    "batch_size", "startup_delay_ms",
} | IPSEC_OPTIONS


def _yaml_mapping(loader, node):
    result = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node)
        if not isinstance(key, str) or key in result:
            raise ConfigError("YAML keys must be unique strings.")
        result[key] = loader.construct_object(value_node)
    return result


class ConfigLoader(yaml.SafeLoader):
    pass


ConfigLoader.add_constructor("tag:yaml.org,2002:map", _yaml_mapping)


@dataclass(frozen=True)
class Peer:
    name: str
    child: str
    ike_ip: str
    ping_ip: str

    @property
    def ping_cidr(self):
        return f"{self.ping_ip}/32"


@dataclass(frozen=True)
class Fleet:
    file: Path
    key: str
    interface: str
    peers: tuple[Peer, ...]
    router_ip: str
    router_id: str
    router_lan: tuple[str, ...]
    version: str
    mode: str
    psk_file: Path | None
    profile_file: Path | None
    vici_socket: str
    ike_proposals: tuple[str, ...]
    esp_proposals: tuple[str, ...]
    batch_size: int
    startup_delay_ms: int
    ike_lifetime: int | None = None
    esp_lifetime: int | None = None

    @property
    def dummy(self):
        return f"ips{self.key}"

    @property
    def secret_id(self):
        return f"ipsec-sim-{self.key}"

    def connection(self, peer):
        child = {
            "local_ts": [peer.ping_cidr],
            "remote_ts": list(self.router_lan),
            "mode": "tunnel",
            "start_action": "none",
        }
        if self.esp_proposals:
            child["esp_proposals"] = list(self.esp_proposals)
        if self.esp_lifetime is not None:
            child["life_time"] = f"{self.esp_lifetime}s"
        conn = {
            "version": str(VERSIONS[self.version]),
            "local_addrs": [peer.ike_ip],
            "remote_addrs": [self.router_ip],
            "local": {"auth": "psk", "id": peer.ike_ip},
            "remote": {"auth": "psk", "id": self.router_id},
            "unique": "never",
            "children": {peer.child: child},
        }
        if self.ike_proposals:
            conn["proposals"] = list(self.ike_proposals)
        if self.ike_lifetime is not None:
            # strongSwan applies over_time after the scheduled IKE renewal.
            grace = self.ike_lifetime // 11
            renewal = "reauth_time" if self.version == "ikev1" else "rekey_time"
            conn[renewal] = f"{self.ike_lifetime - grace}s"
            conn["over_time"] = f"{grace}s"
        return conn

    def secret(self):
        try:
            secret = self.psk_file.read_bytes().rstrip(b"\r\n")
        except OSError as exc:
            raise ConfigError(f"Cannot read psk_file {self.psk_file}: {exc.strerror}") from exc
        if not secret:
            raise ConfigError("psk_file is empty.")
        return secret


def _integer(data, key, default, minimum):
    value = data.get(key, default)
    if type(value) is not int or value < minimum:
        raise ConfigError(f"{key} must be an integer >= {minimum}.")
    return value


def _text(data, key, default=None):
    value = data.get(key, default)
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{key} must be a nonempty string.")
    return value.strip()


def _list(data, key):
    if key not in data:
        return ()
    value = data[key]
    if isinstance(value, str):
        value = value.split(",")
    if not isinstance(value, list) or not value or any(
        not isinstance(item, str) or not item.strip() or "," in item for item in value
    ):
        raise ConfigError(f"{key} must contain one or more strings.")
    return tuple(item.strip() for item in value)


def _address(value):
    ip = IPv4Address(value)
    if ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_reserved:
        raise ValueError(f"{ip} is outside the supported IPv4 unicast ranges")
    return ip


def _range(data, key):
    value = _text(data, key)
    ends = value.split("-", 1)
    try:
        first, last = (int(_address(part.strip())) for part in (ends[0], ends[-1]))
    except ValueError as exc:
        raise ConfigError(f"{key}: {exc}") from exc
    if last < first:
        raise ConfigError(f"{key} ends before it starts.")
    if any(first <= int(net.broadcast_address) and last >= int(net.network_address)
           for net in map(IPv4Network, ("0.0.0.0/8", "127.0.0.0/8", "224.0.0.0/3"))):
        raise ConfigError(f"{key} crosses a reserved IPv4 range.")
    return first, last


def _path(file, data, key):
    return (file.parent / _text(data, key)).resolve() if key in data else None


def _ipsec_options(path):
    try:
        options = yaml.load(path.read_text(encoding="utf-8"), Loader=ConfigLoader)
    except (OSError, UnicodeError, yaml.YAMLError) as exc:
        mark = getattr(exc, "problem_mark", None)
        location = f" at line {mark.line + 1}" if mark else ""
        raise ConfigError(f"Cannot read IPsec settings from {path}{location}.") from exc
    except ConfigError as exc:
        raise ConfigError(f"{path}: {exc}") from exc
    if not isinstance(options, dict):
        raise ConfigError(f"IPsec settings in {path} must be a mapping.")
    unknown = sorted(options.keys() - IPSEC_OPTIONS)
    if unknown:
        raise ConfigError(f"Unknown IPsec options in {path}: {', '.join(unknown)}.")
    return options


def _merge_ipsec_options(file_options, fleet_options):
    options = {**file_options, **fleet_options}
    for phase, proposal_key in PHASE_PROPOSALS.items():
        if phase in fleet_options and proposal_key not in fleet_options:
            options.pop(proposal_key, None)
        elif proposal_key in fleet_options and phase not in fleet_options:
            options.pop(phase, None)
        file_phase, fleet_phase = file_options.get(phase), fleet_options.get(phase)
        if isinstance(file_phase, dict) and isinstance(fleet_phase, dict):
            options[phase] = {**file_phase, **fleet_phase}
    return options


def _lifetime(settings, phase):
    if "lifetime" not in settings:
        return None
    value = re.fullmatch(r"([0-9]+)([smhd]?)", str(settings["lifetime"]).strip().lower())
    if value:
        seconds = int(value[1])
        if seconds:
            multiplier = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}
            return seconds * multiplier[value[2]]
    raise ConfigError(f"{phase}.lifetime must be positive seconds or a duration such as 1h.")


def _phase_keyword(settings, phase, key, *, default=None, allow_none=False):
    value = settings.get(key, default)
    if isinstance(value, str):
        value = value.strip().lower()
        if value == "none" and allow_none:
            return ""
        if value != "none" and re.fullmatch(r"[a-z0-9_]+", value):
            return value
    raise ConfigError(f"{phase}.{key} must be a strongSwan algorithm name.")


def _phase_parameters(data, phase, required, optional, version):
    proposal_key = PHASE_PROPOSALS[phase]
    if phase not in data:
        return _list(data, proposal_key), None
    if proposal_key in data:
        raise ConfigError(f"Set either {phase} or {proposal_key}.")
    settings = data[phase]
    if not isinstance(settings, dict):
        raise ConfigError(f"{phase} must be a mapping.")
    unknown = sorted(settings.keys() - set(required) - {optional, "lifetime"})
    if unknown:
        raise ConfigError(f"Unknown {phase} options: {', '.join(unknown)}.")
    parts = [
        _phase_keyword(settings, phase, name, allow_none=name == "authentication")
        for name in required
    ]
    extra = _phase_keyword(settings, phase, optional, default="none", allow_none=True)
    if extra and phase == "phase1":
        if version != "ikev2":
            raise ConfigError("phase1.additional_key_exchange requires ike_version: ikev2.")
        extra = f"ke1_{extra}"
    proposal = "-".join(part for part in (*parts, extra) if part)
    return (proposal,), _lifetime(settings, phase)


def load_fleet(path):
    """Return None for the original section-based YAML."""
    file = Path(path).resolve()
    try:
        content = file.read_text(encoding="utf-8")
        data = yaml.safe_load(content)
    except (OSError, UnicodeError, yaml.YAMLError) as exc:
        mark = getattr(exc, "problem_mark", None)
        location = f" at line {mark.line + 1}" if mark else ""
        raise ConfigError(f"Cannot read YAML{location}: {file}") from exc
    if not isinstance(data, dict):
        raise ConfigError("The YAML document must be a mapping.")
    if not data.keys() & (OPTIONS - PHASE_PROPOSALS.keys()):
        return None
    data = yaml.load(content, Loader=ConfigLoader)
    unknown = sorted(data.keys() - OPTIONS)
    if unknown:
        raise ConfigError(f"Unknown fleet options: {', '.join(unknown)}.")
    ipsec_file = _path(file, data, "ipsec_file")
    if ipsec_file:
        data = _merge_ipsec_options(_ipsec_options(ipsec_file), data)
    interface = _text(data, "interface")
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", interface) or interface.startswith("-"):
        raise ConfigError("interface must name a Linux interface.")
    version = _text(data, "ike_version", "ikev2")
    mode = _text(data, "mode", "listener")
    if version not in VERSIONS or mode not in MODES:
        raise ConfigError("Use ike_version: ikev1, ikev2 or both and mode: listener, initiator or mixed.")
    first, last = _range(data, "peer_ips")
    ping_first, ping_last = _range(data, "ping_ips")
    ike_count, ping_count = last - first + 1, ping_last - ping_first + 1
    if "count" not in data and ike_count != ping_count:
        raise ConfigError("peer_ips and ping_ips have different lengths. Set count to select both prefixes.")
    count = _integer(data, "count", ike_count, 1)
    if count > min(ike_count, ping_count):
        raise ConfigError(f"count exceeds the available pairs ({min(ike_count, ping_count)}).")
    if count > 65536:
        raise ConfigError("Select at most 65,536 peers in one fleet.")
    last, ping_last = first + count - 1, ping_first + count - 1
    if max(first, ping_first) <= min(last, ping_last):
        raise ConfigError("Selected peer_ips and ping_ips overlap.")
    try:
        router = _address(_text(data, "router_ip"))
        lans = tuple(
            IPv4Network(ANY_IPV4 if item.casefold() == "any" else item, strict=True)
            for item in _list(data, "router_lan")
        )
    except ValueError as exc:
        raise ConfigError(f"router_ip or router_lan: {exc}") from exc
    if first <= int(router) <= last or ping_first <= int(router) <= ping_last:
        raise ConfigError("router_ip overlaps a selected address.")
    if not lans:
        raise ConfigError("router_lan must specify the protected IPv4 subnet(s).")
    if any(lan.prefixlen == 0 for lan in lans):
        lans = (IPv4Network(ANY_IPV4),)
    else:
        for lan in lans:
            low, high = int(lan.network_address), int(lan.broadcast_address)
            if max(low, first) <= min(high, last) or max(low, ping_first) <= min(high, ping_last) or router in lan:
                raise ConfigError(f"router_lan {lan} overlaps a peer, ping target or router IKE address.")
    psk_file = _path(file, data, "psk_file")
    profile_file = _path(file, data, "profile_file")
    socket = _text(data, "vici_socket", "/run/charon.vici")
    if not Path(socket).is_absolute():
        raise ConfigError("vici_socket must be an absolute path.")
    if (psk_file is None) == (profile_file is None):
        raise ConfigError("Set either psk_file or profile_file.")
    if profile_file and (data.get("dedicated") is not True or "vici_socket" not in data):
        raise ConfigError("profile_file requires dedicated: true and an explicit vici_socket.")
    if profile_file and data.keys() & (IPSEC_OPTIONS - {"ike_version"}):
        raise ConfigError("Set proposals and lifetimes in the native profile when using profile_file.")
    for key, target in (("psk_file", psk_file), ("profile_file", profile_file)):
        if target and not target.is_file():
            raise ConfigError(f"{key} does not exist: {target}")
    key = hashlib.sha256(str(file).encode()).hexdigest()[:12]
    peers = tuple(
        Peer(f"sim-{key}-{index + 1:06d}", f"child-{key}-{index + 1:06d}",
             str(IPv4Address(first + index)), str(IPv4Address(ping_first + index)))
        for index in range(count)
    )
    ike_proposals, ike_lifetime = _phase_parameters(
        data, "phase1",
        ("encryption", "authentication", "prf", "key_exchange"), "additional_key_exchange", version,
    )
    esp_proposals, esp_lifetime = _phase_parameters(
        data, "phase2",
        ("encryption", "authentication"), "pfs_group", version,
    )
    fleet = Fleet(
        file, key, interface, peers, str(router), _text(data, "router_id", str(router)),
        tuple(map(str, lans)), version, mode,
        psk_file, profile_file, socket, ike_proposals, esp_proposals,
        _integer(data, "batch_size", 50, 1), _integer(data, "startup_delay_ms", 100, 0),
        ike_lifetime, esp_lifetime,
    )
    if fleet.profile_file:
        _native_parts(fleet)
    return fleet


def _native_parts(fleet):
    try:
        content = fleet.profile_file.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise ConfigError(f"Cannot read profile_file: {fleet.profile_file}") from exc
    if content.count(BEGIN) != 1 or content.count(END) != 1 or content.index(END) < content.index(BEGIN):
        raise ConfigError(f"Wrap one native connection in {BEGIN} and {END} markers.")
    head, rest = content.split(BEGIN)
    template, tail = rest.split(END)
    fields = set(re.findall(r"\{\{\s*(\w+)\s*\}\}", template))
    required = {"name", "peer_ip", "ping_cidr", "ike_version", "child_name"}
    allowed = required | {"router_ip", "router_id", "router_lan", "ping_ip", "start_action"}
    if not required <= fields or fields - allowed:
        raise ConfigError("Native template requires name, child_name, peer_ip, ping_cidr and ike_version placeholders.")
    return head, template, tail


def native_config(fleet, peers):
    head, template, tail = _native_parts(fleet)
    rendered = []
    for peer in peers:
        fields = {
            "name": peer.name, "child_name": peer.child, "peer_ip": peer.ike_ip,
            "ping_ip": peer.ping_ip, "ping_cidr": peer.ping_cidr,
            "router_ip": fleet.router_ip, "router_id": fleet.router_id, "router_lan": ", ".join(fleet.router_lan),
            "ike_version": str(VERSIONS[fleet.version]),
            "start_action": "none" if fleet.mode == "listener" else "start",
        }
        rendered.append(re.sub(r"\{\{\s*(\w+)\s*\}\}", lambda match: fields[match[1]], template))
    return head + "".join(rendered) + tail


def render_fleet(fleet):
    if fleet.profile_file:
        return native_config(fleet, fleet.peers)

    def section(mapping, indent):
        lines = []
        for key, value in mapping.items():
            prefix = " " * indent + key
            if isinstance(value, dict):
                lines.extend([prefix + " {", *section(value, indent + 2), " " * indent + "}"])
            else:
                if isinstance(value, list):
                    value = ", ".join(value)
                value = value.replace("\\", "\\\\").replace('"', '\\"')
                lines.append(f'{prefix} = "{value}"')
        return lines

    connections = {peer.name: fleet.connection(peer) for peer in fleet.peers}
    # Exported config is runnable with swanctl and must be written mode 0600.
    secret = "0x" + fleet.secret().hex()
    shared = {"secret": secret, **{f"id-{i}": p.ike_ip for i, p in enumerate(fleet.peers, 1)}}
    doc = {"connections": connections, "secrets": {f"ike-{fleet.key}": shared}}
    return "\n".join(section(doc, 0)) + "\n"
