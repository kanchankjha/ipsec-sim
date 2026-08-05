from __future__ import annotations

import argparse
import sys
import tempfile
from pathlib import Path

from .config import ConfigError, load_config
from .render import render_ipsecconf, render_swanctl, write_rendered_files
from .system import (
    CommandError,
    cleanup_commands,
    collect_status_json,
    detect_backend,
    doctor,
    firewall_commands,
    initiate_commands,
    install_commands,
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


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ipsec-sim", description="strongSwan-based IPsec scale simulator")
    sub = parser.add_subparsers(required=True)

    install = sub.add_parser("install", help="install Linux/strongSwan dependencies")
    install.add_argument("--dry-run", action="store_true", help="print commands without executing")
    install.set_defaults(func=cmd_install)

    doctor_cmd = sub.add_parser("doctor", help="check local strongSwan/Linux capabilities")
    doctor_cmd.set_defaults(func=cmd_doctor)

    validate = sub.add_parser("validate", help="validate simulator YAML config")
    validate.add_argument("config")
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
    status.add_argument("--backend", choices=["auto", "swanctl", "ipsecconf"], default="auto")
    status.add_argument("--json", action="store_true")
    status.add_argument("--dry-run", action="store_true")
    status.set_defaults(func=cmd_status)

    return parser


def cmd_install(args: argparse.Namespace) -> int:
    run_commands(install_commands(), dry_run=args.dry_run)
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    del args
    for line in doctor():
        print(line)
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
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
    cfg, _warnings = load_config(args.config)
    run_commands(cleanup_commands(cfg), dry_run=args.dry_run, continue_on_error=args.continue_on_error)
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    backend = None if args.backend == "auto" else args.backend
    if args.json and not args.dry_run:
        print(collect_status_json(backend))
        return 0
    run_commands(status_commands(backend), dry_run=args.dry_run)
    return 0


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
