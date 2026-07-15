"""Unified provisioning and VISCA bridge command line interface."""

from __future__ import annotations

import argparse
import ipaddress
import json
import logging
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .discovery import DiscoveryError, DiscoveredDevice, discover_devices
from .doric import DoricCameraError
from .provision import (
    DATA_DIRECTORY,
    DEFAULT_CONNECT_TIMEOUT,
    ProvisionError,
    provision_camera,
)
from .visca import (
    DEFAULT_MAX_DORIC_SPEED,
    DEFAULT_VISCA_PORT,
    ProtocolMode,
    run_visca_bridge,
)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cisco-camera-visca",
        description="Provision Cisco cameras or expose DORIC control as VISCA over TCP.",
    )
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--verbose", action="store_true", help="enable debug logging")
    commands = parser.add_subparsers(dest="command", required=True)

    discover = commands.add_parser(
        "discover",
        help="find Cisco peripherals using native IPv6 NOD multicast",
    )
    discover.add_argument(
        "--interface",
        action="append",
        default=[],
        metavar="NAME|INDEX",
        help="probe only this interface; repeat to select multiple interfaces",
    )
    discover.add_argument(
        "--timeout",
        type=float,
        default=2.0,
        help="NOD response collection time in seconds (default: 2)",
    )
    discover.add_argument(
        "--connect-timeout",
        type=float,
        default=0.25,
        help="DORIC TCP verification timeout per device (default: 0.25)",
    )
    discover.add_argument(
        "--no-verify-doric",
        action="store_true",
        help="skip the TCP 13496 check used to identify DORIC cameras",
    )
    discover.add_argument(
        "--json",
        action="store_true",
        help="emit machine-readable JSON",
    )

    provision = commands.add_parser(
        "provision",
        help="replay captured CPPMF and DORIC provisioning sessions",
    )
    provision.add_argument("camera", help="camera IPv4/hostname, or scoped IPv6 address")
    provision.add_argument(
        "--cppmf-session",
        type=Path,
        default=DATA_DIRECTORY / "cppmf_session.bin",
        help="CPPMF capture path (default: packaged capture)",
    )
    provision.add_argument(
        "--doric-session",
        type=Path,
        default=DATA_DIRECTORY / "doric_session.bin",
        help="DORIC capture path (default: packaged capture)",
    )
    provision.add_argument(
        "--connect-timeout",
        type=float,
        default=DEFAULT_CONNECT_TIMEOUT,
        help=f"connection timeout in seconds (default: {DEFAULT_CONNECT_TIMEOUT:g})",
    )

    bridge = commands.add_parser(
        "bridge",
        help="serve a TCP VISCA endpoint backed by a DORIC camera",
    )
    bridge.add_argument("camera", help="camera IPv4/hostname, or scoped IPv6 address")
    bridge.add_argument(
        "--host",
        default="127.0.0.1",
        help="VISCA listen address (default: 127.0.0.1)",
    )
    bridge.add_argument(
        "--port",
        type=_port,
        default=DEFAULT_VISCA_PORT,
        help=f"VISCA TCP port (default: {DEFAULT_VISCA_PORT})",
    )
    bridge.add_argument(
        "--protocol",
        choices=("auto", "raw", "visca-ip"),
        default="auto",
        help="TCP framing: raw FF-delimited, 8-byte VISCA-over-IP, or auto (default)",
    )
    bridge.add_argument(
        "--max-speed",
        type=int,
        choices=range(1, 16),
        default=DEFAULT_MAX_DORIC_SPEED,
        metavar="1..15",
        help=f"maximum translated DORIC movement speed (default: {DEFAULT_MAX_DORIC_SPEED})",
    )
    bridge.add_argument(
        "--position-digits",
        type=int,
        choices=(4, 5),
        default=4,
        help="pan/tilt inquiry coordinate width (default: 4)",
    )
    bridge.add_argument(
        "--connect-timeout",
        type=float,
        default=10.0,
        help="DORIC connection timeout in seconds (default: 10)",
    )
    bridge.add_argument(
        "--state-timeout",
        type=float,
        default=2.0,
        help="initial position/capability wait in seconds (default: 2)",
    )
    bridge.add_argument(
        "--no-stop-on-disconnect",
        action="store_true",
        help="do not stop PTZ/zoom/focus when a TCP client disconnects",
    )
    return parser


def _port(value: str) -> int:
    port = int(value)
    if not 1 <= port <= 65_535:
        raise argparse.ArgumentTypeError("port must be in range 1..65535")
    return port


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.split("%", 1)[0]).is_loopback
    except ValueError:
        return False


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )
    if args.command == "discover":
        return _run_discover(args)
    if args.command == "provision":
        return _run_provision(args)
    return _run_bridge(args)


def _run_discover(args: argparse.Namespace) -> int:
    logger = logging.getLogger("discovery")
    try:
        devices = discover_devices(
            timeout=args.timeout,
            interfaces=tuple(args.interface),
            verify_doric=not args.no_verify_doric,
            connect_timeout=args.connect_timeout,
        )
    except (DiscoveryError, OSError, ValueError) as error:
        logger.error("discovery failed: %s", error)
        return 1
    if args.json:
        print(json.dumps([_device_json(device) for device in devices], indent=2))
    elif not devices:
        logger.info("no NOD devices discovered")
    else:
        print(f"{'ADDRESS':<46} {'INTERFACE':<18} {'DORIC':<7} {'TYPE':<10} NODE")
        for device in devices:
            doric = (
                "yes"
                if device.doric_available is True
                else "no" if device.doric_available is False else "unknown"
            )
            print(
                f"{device.scoped_address:<46} {device.interface:<18} "
                f"{doric:<7} 0x{device.device_type:08x} {device.node_name}"
            )
    return 0


def _device_json(device: DiscoveredDevice) -> dict[str, object]:
    return {
        "address": device.address,
        "scoped_address": device.scoped_address,
        "interface": device.interface,
        "scope_id": device.scope_id,
        "node_name": device.node_name,
        "device_type": device.device_type,
        "doric_available": device.doric_available,
    }


def _run_provision(args: argparse.Namespace) -> int:
    logger = logging.getLogger("provision")
    try:
        results = provision_camera(
            args.camera,
            args.cppmf_session,
            args.doric_session,
            connect_timeout=args.connect_timeout,
            logger=logger,
        )
    except ProvisionError as error:
        logger.error("%s", error)
        return 1
    except KeyboardInterrupt:
        logger.error("interrupted; camera may be only partially provisioned")
        return 130
    total_bytes = sum(result.bytes_sent for result in results)
    logger.info(
        "provisioning complete (%d bytes); allow about 60s for camera reboot",
        total_bytes,
    )
    return 0


def _run_bridge(args: argparse.Namespace) -> int:
    logger = logging.getLogger("visca.bridge")
    if not _is_loopback(args.host):
        logger.warning(
            "VISCA has no authentication; exposing %s:%d to the network",
            args.host,
            args.port,
        )
    try:
        run_visca_bridge(
            args.camera,
            host=args.host,
            port=args.port,
            protocol_mode=args.protocol,
            max_speed=args.max_speed,
            position_digits=args.position_digits,
            connect_timeout=args.connect_timeout,
            state_timeout=args.state_timeout,
            stop_on_disconnect=not args.no_stop_on_disconnect,
        )
    except KeyboardInterrupt:
        logger.info("VISCA bridge stopped")
        return 130
    except (DoricCameraError, OSError, ValueError) as error:
        logger.error("VISCA bridge failed: %s", error)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
