from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import IPv4Address, ip_address
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml


VALID_MODES = {"listener", "initiator", "mixed"}
VALID_BACKENDS = {"auto", "swanctl", "ipsecconf"}
VALID_IKE_VERSIONS = {"ikev1", "ikev2"}
VALID_AUTH_METHODS = {"psk", "cert"}


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class SimulatorConfig:
    mode: str = "listener"
    count: int = 1
    backend: str = "auto"
    config_output_dir: str = "/etc/swanctl"
    cleanup_on_exit: bool = True
    batch_size: int = 50
    startup_delay_ms: int = 100


@dataclass(frozen=True)
class LinuxConfig:
    interface: str = ""
    local_ip_range: str = ""
    bind_addresses: bool = True
    route_based: bool = False
    xfrm_interface_prefix: str = "ipsec"
    namespace_mode: bool = False


@dataclass(frozen=True)
class RemoteConfig:
    peer_ip: Optional[str] = None
    ike_port: int = 500
    natt_port: int = 4500
    nat_t: bool = True


@dataclass(frozen=True)
class CertificateConfig:
    ca_cert: Optional[str] = None
    local_cert: Optional[str] = None
    private_key: Optional[str] = None


@dataclass(frozen=True)
class IkeConfig:
    version: str = "ikev2"
    local_id: str = "%local_ip%"
    remote_id: str = "%any"
    auth_method: str = "psk"
    psk: Optional[str] = None
    certificates: CertificateConfig = field(default_factory=CertificateConfig)


@dataclass(frozen=True)
class Phase1Config:
    encryption: str = "aes256"
    authentication: str = "sha256"
    prf: str = "prfsha256"
    dhgroup: str = "modp2048"
    lifetime: str = "86400s"


@dataclass(frozen=True)
class Phase2Config:
    encryption: str = "aes256"
    authentication: str = "sha256"
    pfs: str = "modp2048"
    lifetime: str = "3600s"
    local_ts: str = "0.0.0.0/0"
    remote_ts: str = "0.0.0.0/0"
    mode: str = "tunnel"


@dataclass(frozen=True)
class ResponderConfig:
    accept_dynamic_peers: bool = False
    uniqueids: bool = False
    dpd_delay: str = "30s"
    dpd_timeout: str = "120s"
    close_action: str = "none"


@dataclass(frozen=True)
class InitiatorConfig:
    enabled: bool = False
    initiate_on_start: bool = False
    retry_count: int = 3
    retry_interval: str = "5s"


@dataclass(frozen=True)
class LoggingConfig:
    level: str = "info"
    strongswan_log_level: int = 1
    json_status: bool = True


@dataclass(frozen=True)
class SystemConfig:
    install_packages: bool = True
    manage_strongswan_service: bool = True
    sysctl_tuning: bool = True


@dataclass(frozen=True)
class AppConfig:
    simulator: SimulatorConfig = field(default_factory=SimulatorConfig)
    linux: LinuxConfig = field(default_factory=LinuxConfig)
    remote: RemoteConfig = field(default_factory=RemoteConfig)
    ike: IkeConfig = field(default_factory=IkeConfig)
    phase1: Phase1Config = field(default_factory=Phase1Config)
    phase2: Phase2Config = field(default_factory=Phase2Config)
    responder: ResponderConfig = field(default_factory=ResponderConfig)
    initiator: InitiatorConfig = field(default_factory=InitiatorConfig)
    logging: LoggingConfig = field(default_factory=LoggingConfig)
    system: SystemConfig = field(default_factory=SystemConfig)


def load_config(path: str) -> Tuple[AppConfig, List[str]]:
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    if not isinstance(raw, dict):
        raise ConfigError("Top-level YAML value must be a mapping.")

    cfg = AppConfig(
        simulator=_section(SimulatorConfig, raw.get("simulator", {})),
        linux=_section(LinuxConfig, raw.get("linux", {})),
        remote=_section(RemoteConfig, raw.get("remote", {})),
        ike=_load_ike(raw.get("ike", {})),
        phase1=_section(Phase1Config, raw.get("phase1", {})),
        phase2=_section(Phase2Config, raw.get("phase2", {})),
        responder=_section(ResponderConfig, raw.get("responder", {})),
        initiator=_load_initiator(raw.get("initiator", {}), raw.get("simulator", {})),
        logging=_section(LoggingConfig, raw.get("logging", {})),
        system=_section(SystemConfig, raw.get("system", {})),
    )
    warnings = validate_config(cfg)
    return cfg, warnings


def _section(cls: Any, data: Any) -> Any:
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ConfigError(f"{cls.__name__} must be a mapping.")
    allowed = set(cls.__dataclass_fields__.keys())
    unknown = sorted(set(data.keys()) - allowed)
    if unknown:
        raise ConfigError(f"Unknown options in {cls.__name__}: {', '.join(unknown)}")
    return cls(**data)


def _load_ike(data: Any) -> IkeConfig:
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ConfigError("ike must be a mapping.")
    data = dict(data)
    certs = _section(CertificateConfig, data.pop("certificates", {}))
    allowed = set(IkeConfig.__dataclass_fields__.keys()) - {"certificates"}
    unknown = sorted(set(data.keys()) - allowed)
    if unknown:
        raise ConfigError(f"Unknown options in ike: {', '.join(unknown)}")
    return IkeConfig(certificates=certs, **data)


def _load_initiator(data: Any, simulator_data: Any) -> InitiatorConfig:
    initiator = _section(InitiatorConfig, data or {})
    mode = (simulator_data or {}).get("mode", "listener")
    if mode in {"initiator", "mixed"}:
        return InitiatorConfig(
            enabled=True,
            initiate_on_start=True if data is None or "initiate_on_start" not in data else initiator.initiate_on_start,
            retry_count=initiator.retry_count,
            retry_interval=initiator.retry_interval,
        )
    return initiator


def validate_config(cfg: AppConfig) -> List[str]:
    warnings: List[str] = []

    if cfg.simulator.mode not in VALID_MODES:
        raise ConfigError(f"simulator.mode must be one of: {', '.join(sorted(VALID_MODES))}")
    if cfg.simulator.backend not in VALID_BACKENDS:
        raise ConfigError(f"simulator.backend must be one of: {', '.join(sorted(VALID_BACKENDS))}")
    if cfg.simulator.count < 1:
        raise ConfigError("simulator.count must be >= 1.")
    if cfg.simulator.batch_size < 1:
        raise ConfigError("simulator.batch_size must be >= 1.")

    if not cfg.linux.interface:
        raise ConfigError("linux.interface is required.")
    if not cfg.linux.local_ip_range:
        raise ConfigError("linux.local_ip_range is required.")
    local_ips = expand_ip_range(cfg.linux.local_ip_range)
    if len(local_ips) < cfg.simulator.count:
        raise ConfigError(
            f"linux.local_ip_range has {len(local_ips)} addresses but simulator.count is {cfg.simulator.count}."
        )

    if cfg.remote.peer_ip:
        _validate_ip("remote.peer_ip", cfg.remote.peer_ip)
    elif cfg.simulator.mode == "listener":
        warnings.append("remote.peer_ip is unset; listener config will allow %any remote peer.")
    else:
        raise ConfigError("remote.peer_ip is required in initiator or mixed mode.")

    if cfg.remote.ike_port != 500:
        warnings.append("remote.ike_port is usually 500; custom ports may not interoperate with all peers.")
    if cfg.remote.natt_port != 4500:
        warnings.append("remote.natt_port is usually 4500; custom ports may not interoperate with all peers.")

    if cfg.ike.version not in VALID_IKE_VERSIONS:
        raise ConfigError("ike.version must be ikev1 or ikev2.")
    if cfg.ike.auth_method not in VALID_AUTH_METHODS:
        raise ConfigError("ike.auth_method must be psk or cert.")
    if cfg.ike.auth_method == "psk" and not cfg.ike.psk:
        raise ConfigError("ike.psk is required when ike.auth_method is psk.")
    if cfg.ike.auth_method == "cert":
        certs = cfg.ike.certificates
        missing = [
            name
            for name, value in {
                "ike.certificates.ca_cert": certs.ca_cert,
                "ike.certificates.local_cert": certs.local_cert,
                "ike.certificates.private_key": certs.private_key,
            }.items()
            if not value
        ]
        if missing:
            raise ConfigError(f"Certificate auth requires: {', '.join(missing)}")

    if cfg.phase2.mode not in {"tunnel", "transport"}:
        raise ConfigError("phase2.mode must be tunnel or transport.")
    if cfg.linux.namespace_mode:
        warnings.append("linux.namespace_mode is reserved and not implemented in this release.")
    return warnings


def expand_ip_range(value: str) -> List[str]:
    value = value.strip()
    if "-" not in value:
        _validate_ip("linux.local_ip_range", value)
        return [value]
    start_text, end_text = [part.strip() for part in value.split("-", 1)]
    start = IPv4Address(start_text)
    end = IPv4Address(end_text)
    if int(end) < int(start):
        raise ConfigError("linux.local_ip_range end must be greater than or equal to start.")
    return [str(IPv4Address(num)) for num in range(int(start), int(end) + 1)]


def selected_local_ips(cfg: AppConfig) -> List[str]:
    return expand_ip_range(cfg.linux.local_ip_range)[: cfg.simulator.count]


def _validate_ip(name: str, value: str) -> None:
    try:
        parsed = ip_address(value)
    except ValueError as exc:
        raise ConfigError(f"{name} must be a valid IP address: {value}") from exc
    if parsed.version != 4:
        raise ConfigError(f"{name} must be IPv4 in this release: {value}")

