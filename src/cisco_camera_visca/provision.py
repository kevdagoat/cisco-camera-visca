"""One-shot Cisco camera provisioning by captured session replay."""

import argparse
import logging
import select
import socket
import ssl
import sys
import threading
import time
from collections.abc import Sequence
from concurrent.futures import Future, ThreadPoolExecutor, wait
from dataclasses import dataclass
from pathlib import Path

from cisco_camera_visca import __version__

CPPMF_PORT = 13491
DORIC_PORT = 13496
DEFAULT_CHUNK_SIZE = 64 * 1024
DEFAULT_CONNECT_TIMEOUT = 10.0
DEFAULT_CPPMF_SETTLE = 120.0
DEFAULT_DORIC_SETTLE = 30.0
DEFAULT_STARTUP_DELAY = 2.0
PROGRESS_INTERVAL = 5_000_000
DATA_DIRECTORY = Path(__file__).resolve().parent / "data"


class ProvisionError(RuntimeError):
    """Raised when camera provisioning cannot complete."""


@dataclass(frozen=True, slots=True)
class SessionSpec:
    """One captured camera session to upload."""

    label: str
    port: int
    path: Path
    settle_seconds: float


@dataclass(frozen=True, slots=True)
class UploadResult:
    """Summary of one completed session upload."""

    label: str
    bytes_sent: int
    elapsed_seconds: float


def _tls_connect(target: str, port: int, timeout: float) -> ssl.SSLSocket:
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.set_ciphers("ALL:@SECLEVEL=0")

    addresses = socket.getaddrinfo(
        target,
        port,
        type=socket.SOCK_STREAM,
        proto=socket.IPPROTO_TCP,
    )
    last_error: OSError | None = None
    for family, socket_type, protocol, _canonical_name, address in addresses:
        raw_socket = socket.socket(family, socket_type, protocol)
        raw_socket.settimeout(timeout)
        try:
            raw_socket.connect(address)
            server_name = target.split("%", 1)[0]
            connection = context.wrap_socket(raw_socket, server_hostname=server_name)
            connection.settimeout(timeout)
            return connection
        except OSError as error:
            last_error = error
            raw_socket.close()

    if last_error is not None:
        raise last_error
    raise OSError(f"unable to resolve/connect to {target}:{port}")


def _drain_replies(
    connection: ssl.SSLSocket,
    stop_event: threading.Event,
    logger: logging.Logger,
    label: str,
) -> None:
    total = 0
    while not stop_event.is_set():
        try:
            readable, _, _ = select.select([connection], [], [], 0.5)
            if not readable:
                continue
            chunk = connection.recv(8192)
            if not chunk:
                logger.debug("%s: camera closed reply stream after %d bytes", label, total)
                return
            total += len(chunk)
        except (ssl.SSLWantReadError, BlockingIOError):
            continue
        except OSError:
            return
    logger.debug("%s: drained %d reply bytes", label, total)


def _validate_session(spec: SessionSpec) -> None:
    if not spec.path.is_file():
        raise ProvisionError(f"{spec.label} session file not found: {spec.path}")
    if spec.path.stat().st_size == 0:
        raise ProvisionError(f"{spec.label} session file is empty: {spec.path}")
    if spec.settle_seconds < 0:
        raise ProvisionError(f"{spec.label} settle time cannot be negative")


def upload_session(
    target: str,
    spec: SessionSpec,
    *,
    connect_timeout: float,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    logger: logging.Logger,
) -> UploadResult:
    """Upload one captured session and drain camera replies concurrently."""
    total_size = spec.path.stat().st_size
    logger.info("%s: connecting to %s:%d", spec.label, target, spec.port)
    started_at = time.monotonic()
    try:
        connection = _tls_connect(target, spec.port, connect_timeout)
    except OSError as error:
        raise ProvisionError(
            f"{spec.label} TLS connection failed: {type(error).__name__}: {error}"
        ) from error

    stop_event = threading.Event()
    drain_thread = threading.Thread(
        target=_drain_replies,
        args=(connection, stop_event, logger, spec.label),
        name=f"{spec.label}-replies",
        daemon=True,
    )
    bytes_sent = 0
    last_report = 0
    try:
        logger.info(
            "%s: TLS %s; uploading %s (%d bytes)",
            spec.label,
            connection.version(),
            spec.path,
            total_size,
        )
        drain_thread.start()
        with spec.path.open("rb") as session_file:
            while chunk := session_file.read(chunk_size):
                connection.sendall(chunk)
                bytes_sent += len(chunk)
                if bytes_sent - last_report >= PROGRESS_INTERVAL or bytes_sent == total_size:
                    elapsed = max(time.monotonic() - started_at, 0.001)
                    logger.info(
                        "%s: %d/%d bytes (%.1f%%, %.1f MiB/s)",
                        spec.label,
                        bytes_sent,
                        total_size,
                        bytes_sent * 100 / total_size,
                        bytes_sent / 1_048_576 / elapsed,
                    )
                    last_report = bytes_sent
        logger.info("%s: upload complete; settling %.1fs", spec.label, spec.settle_seconds)
        time.sleep(spec.settle_seconds)
    except OSError as error:
        raise ProvisionError(
            f"{spec.label} upload failed at {bytes_sent}/{total_size} bytes: "
            f"{type(error).__name__}: {error}"
        ) from error
    finally:
        stop_event.set()
        connection.close()
        if drain_thread.is_alive():
            drain_thread.join(timeout=1)

    elapsed = time.monotonic() - started_at
    logger.info("%s: session complete", spec.label)
    return UploadResult(spec.label, bytes_sent, elapsed)


def provision_camera(
    target: str,
    cppmf_session: Path,
    doric_session: Path,
    *,
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT,
    startup_delay: float = DEFAULT_STARTUP_DELAY,
    cppmf_settle: float = DEFAULT_CPPMF_SETTLE,
    doric_settle: float = DEFAULT_DORIC_SETTLE,
    logger: logging.Logger,
) -> tuple[UploadResult, UploadResult]:
    """Replay both required sessions, starting CPPMF before DORIC."""
    if not target.strip():
        raise ProvisionError("camera address cannot be empty")
    if connect_timeout <= 0:
        raise ProvisionError("connect timeout must be greater than zero")
    if startup_delay < 0:
        raise ProvisionError("startup delay cannot be negative")

    cppmf = SessionSpec("cppmf", CPPMF_PORT, cppmf_session, cppmf_settle)
    doric = SessionSpec("doric", DORIC_PORT, doric_session, doric_settle)
    _validate_session(cppmf)
    _validate_session(doric)

    logger.warning("provisioning %s; camera will reboot and its address may change", target)
    with ThreadPoolExecutor(max_workers=2, thread_name_prefix="provision") as executor:
        cppmf_future = executor.submit(
            upload_session,
            target,
            cppmf,
            connect_timeout=connect_timeout,
            logger=logger,
        )
        time.sleep(startup_delay)
        doric_future = executor.submit(
            upload_session,
            target,
            doric,
            connect_timeout=connect_timeout,
            logger=logger,
        )
        futures: tuple[Future[UploadResult], Future[UploadResult]] = (
            cppmf_future,
            doric_future,
        )
        wait(futures)

    failures = [str(error) for future in futures if (error := future.exception()) is not None]
    if failures:
        raise ProvisionError("; ".join(failures))
    return cppmf_future.result(), doric_future.result()


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cisco-camera-provision",
        description="Provision a Cisco TTC8-07 camera by replaying captured codec sessions.",
        epilog="IPv6 link-local example: fe80::277:8dff:fe90:343a%br0",
    )
    parser.add_argument("camera", help="camera IPv4/hostname, or scoped IPv6 address")
    parser.add_argument(
        "--cppmf-session",
        type=Path,
        default=DATA_DIRECTORY / "cppmf_session.bin",
        help="CPPMF capture path (default: packaged capture)",
    )
    parser.add_argument(
        "--doric-session",
        type=Path,
        default=DATA_DIRECTORY / "doric_session.bin",
        help="DORIC capture path (default: packaged capture)",
    )
    parser.add_argument(
        "--connect-timeout",
        type=float,
        default=DEFAULT_CONNECT_TIMEOUT,
        help=f"TCP/TLS connection timeout in seconds (default: {DEFAULT_CONNECT_TIMEOUT:g})",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="enable debug logging",
    )
    parser.add_argument("--version", action="version", version=__version__)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the provisioning CLI."""
    args = _build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )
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


if __name__ == "__main__":
    sys.exit(main())
