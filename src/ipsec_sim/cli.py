from __future__ import annotations

import argparse
import math
import sys
import tempfile
from pathlib import Path

from . import fleet
from .config import ConfigError, load_config
from .fleet_config import load_fleet, render_fleet
from .render import render_ipsecconf, render_swanctl, write_rendered_files
from .system import (
    CommandError,
    cleanup_commands,
    collect_status_json,
    detect_backend,
    doctor,
    firewall_commands,
    initiate_commands,
    install_dependencies,
    load_commands,
    run_commands,
    setup_commands,
    status_commands,
)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2
    except CommandError as exc:
        print(f"command error: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"system error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ipsec-sim", description="strongSwan-based IPsec scale simulator")
    sub = parser.add_subparsers(required=True)

    install = sub.add_parser("install", help="install Linux/strongSwan dependencies")
    install.add_argument(
        "--backend", choices=["swanctl", "ipsecconf"], default="swanctl",
        help="install the swanctl stack or the legacy ipsecconf stack",
    )
    install.add_argument("--dry-run", action="store_true", help="print commands without executing")
    install.set_defaults(func=cmd_install)

    doctor_cmd = sub.add_parser("doctor", help="check local strongSwan/Linux capabilities")
    doctor_cmd.add_argument("config", nargs="?")
    doctor_cmd.set_defaults(func=cmd_doctor)

    validate = sub.add_parser("validate", help="validate simulator YAML config")
    validate.add_argument("config")
    validate.add_argument("--csv", action="store_true", help="export the peer-to-ping mapping")
    validate.set_defaults(func=cmd_validate)

    generate = sub.add_parser("generate", help="generate strongSwan config files")
    generate.add_argument("config")
    generate.add_argument("--backend", choices=["auto", "swanctl", "ipsecconf"], default=None)
    generate.add_argument("--output-dir", default=None)
    generate.set_defaults(func=cmd_generate)

    up = sub.add_parser("up", help="configure Linux state, load strongSwan, optionally initiate tunnels")
    up.add_argument("config")
    up.add_argument("--backend", choices=["auto", "swanctl", "ipsecconf"], default=None)
    up.add_argument("--dry-run", action="store_true")
    up.add_argument("--skip-firewall", action="store_true")
    up.add_argument("--continue-on-error", action="store_true")
    up.set_defaults(func=cmd_up)

    down = sub.add_parser("down", help="remove generated Linux state")
    down.add_argument("config")
    down.add_argument("--dry-run", action="store_true")
    down.add_argument("--continue-on-error", action="store_true", default=True)
    down.set_defaults(func=cmd_down)

    status = sub.add_parser("status", help="show strongSwan and kernel XFRM status")
    status.add_argument("config", nargs="?")
    status.add_argument("peer", nargs="?", help="all, index, peer name, IKE IP or ping IP")
    status.add_argument("--backend", choices=["auto", "swanctl", "ipsecconf"], default="auto")
    status.add_argument("--json", action="store_true")
    status.add_argument("--dry-run", action="store_true")
    status.set_defaults(func=cmd_status)

    for name, help_text in (
        ("start", "enable all peers or one peer"),
        ("stop", "stop all peers or one peer and keep the addresses"),
        ("restart", "restart all peers or one peer"),
    ):
        control = sub.add_parser(name, help=help_text)
        control.add_argument("config")
        control.add_argument("peer", nargs="?", help="all, index, peer name, IKE IP or ping IP")
        control.add_argument("--dry-run", action="store_true")
        control.set_defaults(func=cmd_control, operation=name)

    monitor = sub.add_parser("monitor", help="poll peer status and log observed state changes")
    monitor.add_argument("config")
    monitor.add_argument("peer", nargs="?", help="all, index, peer name, IKE IP or ping IP")
    monitor.add_argument("--interval", type=float, default=2)
    monitor.add_argument("--json", action="store_true")
    monitor.set_defaults(func=cmd_monitor)

    events = sub.add_parser("events", help="show logged peer state changes as JSON lines")
    events.add_argument("config")
    events.add_argument("peer", nargs="?")
    events.set_defaults(func=cmd_events)

    return parser


def cmd_install(args: argparse.Namespace) -> int:
    install_dependencies(args.backend, dry_run=args.dry_run)
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    for line in doctor():
        print(line)
    if args.config:
        managed = load_fleet(args.config)
        if managed:
            fleet.doctor_fleet(managed)
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    managed = load_fleet(args.config)
    if managed:
        if managed.psk_file:
            managed.secret()
        fleet.show_plan(managed, csv=args.csv)
        return 0
    if args.csv:
        raise ConfigError("--csv requires a managed fleet config with peer_ips and ping_ips.")
    cfg, warnings = load_config(args.config)
    backend = detect_backend(cfg.simulator.backend)
    print("valid")
    print(f"mode: {cfg.simulator.mode}")
    print(f"ike_version: {cfg.ike.version}")
    print(f"backend: {backend}")
    print(f"count: {cfg.simulator.count}")
    for warning in warnings:
        print(f"warning: {warning}")
    return 0


def cmd_generate(args: argparse.Namespace) -> int:
    managed = load_fleet(args.config)
    if managed:
        _check_managed_backend(args.backend)
        paths = write_rendered_files({"swanctl.conf": render_fleet(managed)}, args.output_dir or "./rendered")
        for path in paths:
            print(path)
        return 0
    cfg, warnings = load_config(args.config)
    backend = detect_backend(args.backend or cfg.simulator.backend)
    output_dir = args.output_dir or _default_output_dir(cfg, backend)
    files = _render_for_backend(cfg, backend)
    written = write_rendered_files(files, output_dir)
    for path in written:
        print(path)
    for warning in warnings:
        print(f"warning: {warning}")
    return 0


def cmd_up(args: argparse.Namespace) -> int:
    managed = load_fleet(args.config)
    if managed:
        _check_managed_backend(args.backend)
        if args.continue_on_error:
            raise ConfigError("Managed fleets roll back as a unit. Omit --continue-on-error.")
        fleet.up(managed, dry_run=args.dry_run, skip_firewall=args.skip_firewall)
        return 0
    cfg, warnings = load_config(args.config)
    backend = detect_backend(args.backend or cfg.simulator.backend)
    for warning in warnings:
        print(f"warning: {warning}", file=sys.stderr)

    with tempfile.TemporaryDirectory(prefix="ipsec-sim-") as temp_dir:
        files = _render_for_backend(cfg, backend)
        write_rendered_files(files, temp_dir)
        commands = []
        commands.extend(setup_commands(cfg))
        if not args.skip_firewall:
            commands.extend(firewall_commands(cfg))
        commands.extend(load_commands(backend, temp_dir))
        commands.extend(initiate_commands(cfg, backend))
        run_commands(
            commands,
            dry_run=args.dry_run,
            continue_on_error=args.continue_on_error,
            batch_delay_ms=cfg.simulator.startup_delay_ms if not args.dry_run else 0,
        )
    return 0


def cmd_down(args: argparse.Namespace) -> int:
    if (fleet.Journal(args.config).path.exists() or not Path(args.config).exists()
            or load_fleet(args.config)):
        fleet.down(args.config, dry_run=args.dry_run)
        return 0
    cfg, _warnings = load_config(args.config)
    run_commands(cleanup_commands(cfg), dry_run=args.dry_run, continue_on_error=args.continue_on_error)
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    if args.config:
        _check_managed_backend(args.backend)
        if args.dry_run:
            print(f"Read configured peers and active IKE/CHILD SAs for {args.peer or 'all'}.")
        else:
            fleet.print_status(fleet.status(args.config, args.peer), args.json)
        return 0
    backend = None if args.backend == "auto" else args.backend
    if args.json and not args.dry_run:
        print(collect_status_json(backend))
        return 0
    run_commands(status_commands(backend), dry_run=args.dry_run)
    return 0


def cmd_control(args: argparse.Namespace) -> int:
    fleet.control(args.config, args.operation, args.peer, dry_run=args.dry_run)
    return 0


def cmd_monitor(args: argparse.Namespace) -> int:
    if not math.isfinite(args.interval) or args.interval <= 0:
        raise ConfigError("--interval must be a finite positive number.")
    fleet.monitor(args.config, args.peer, args.interval, args.json)
    return 0


def cmd_events(args: argparse.Namespace) -> int:
    fleet.events(args.config, args.peer)
    return 0


def _check_managed_backend(backend):
    if backend == "ipsecconf":
        raise ConfigError("Managed fleets require the swanctl/VICI backend.")


def _render_for_backend(cfg, backend: str):
    if backend == "swanctl":
        return render_swanctl(cfg)
    if backend == "ipsecconf":
        return render_ipsecconf(cfg)
    raise ConfigError(f"Unsupported backend: {backend}")


def _default_output_dir(cfg, backend: str) -> str:
    if backend == "ipsecconf" and cfg.simulator.config_output_dir == "/etc/swanctl":
        return "/etc"
    return cfg.simulator.config_output_dir


if __name__ == "__main__":
    raise SystemExit(main())
