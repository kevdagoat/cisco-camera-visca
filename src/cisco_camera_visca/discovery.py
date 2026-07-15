"""Native Cisco peripheral discovery using the firmware's NOD protocol."""

from __future__ import annotations

import logging
import select
import socket
import struct
import time
from dataclasses import dataclass
from typing import Protocol

from .doric import DORIC_PORT

NOD_PORT = 13491
NOD_MULTICAST_GROUP = "ff02::1"
NOD_MAGIC = b"NOD"
NOD_PROBE = NOD_MAGIC + b"\x01"
NOD_INDICATION_OPCODE = 0x02
NOD_ATTRIBUTE_NAME = 0x0010
NOD_ATTRIBUTE_DEVICE_TYPE = 0x0011
MAX_NOD_PACKET = 4096


class DiscoveryError(RuntimeError):
    """Camera discovery could not be started."""


class NodProtocolError(ValueError):
    """A NOD indication is malformed."""


@dataclass(frozen=True, slots=True)
class NetworkInterface:
    index: int
    name: str


@dataclass(frozen=True, slots=True)
class DiscoveredDevice:
    address: str
    interface: str
    scope_id: int
    node_name: str
    device_type: int
    doric_available: bool | None

    @property
    def scoped_address(self) -> str:
        if self.scope_id and "%" not in self.address:
            return f"{self.address}%{self.interface}"
        return self.address


class SocketFactory(Protocol):
    def __call__(
        self,
        family: socket.AddressFamily,
        type: socket.SocketKind,
        proto: int = 0,
    ) -> socket.socket: ...


def decode_nod_indication(data: bytes) -> tuple[str, int]:
    """Decode the node-name and device-type TLVs from a NOD indication."""
    if len(data) < 4 or data[:3] != NOD_MAGIC or data[3] != NOD_INDICATION_OPCODE:
        raise NodProtocolError("not a NOD indication")
    attributes: dict[int, bytes] = {}
    offset = 4
    while offset < len(data):
        if len(data) - offset < 4:
            raise NodProtocolError("truncated NOD attribute header")
        attribute_type, length = struct.unpack_from(">HH", data, offset)
        offset += 4
        end = offset + length
        if end > len(data):
            raise NodProtocolError("truncated NOD attribute value")
        attributes[attribute_type] = data[offset:end]
        offset = end + (-length % 4)
        if offset > len(data):
            raise NodProtocolError("truncated NOD attribute padding")

    name_value = attributes.get(NOD_ATTRIBUTE_NAME)
    device_type_value = attributes.get(NOD_ATTRIBUTE_DEVICE_TYPE)
    if name_value is None or device_type_value is None:
        raise NodProtocolError("NOD indication lacks identity attributes")
    if len(device_type_value) != 4:
        raise NodProtocolError("invalid NOD device-type length")
    node_name = name_value.rstrip(b"\x00").decode("utf-8", errors="replace")
    device_type = int.from_bytes(device_type_value, "big")
    return node_name, device_type


def resolve_interfaces(requested: tuple[str, ...] = ()) -> tuple[NetworkInterface, ...]:
    """Resolve interface names or numeric indices using the OS interface table."""
    available = tuple(NetworkInterface(index, name) for index, name in socket.if_nameindex())
    if not requested:
        return available
    by_name = {interface.name: interface for interface in available}
    by_index = {interface.index: interface for interface in available}
    resolved: list[NetworkInterface] = []
    for value in requested:
        interface = by_name.get(value)
        if interface is None:
            try:
                interface = by_index.get(int(value))
            except ValueError:
                interface = None
        if interface is None:
            raise DiscoveryError(f"unknown network interface: {value}")
        if interface not in resolved:
            resolved.append(interface)
    return tuple(resolved)


def discover_devices(
    *,
    timeout: float = 2.0,
    interfaces: tuple[str, ...] = (),
    verify_doric: bool = True,
    connect_timeout: float = 0.25,
    socket_factory: SocketFactory = socket.socket,
) -> tuple[DiscoveredDevice, ...]:
    """Probe NOD on each IPv6 interface and return deduplicated indications."""
    if timeout <= 0:
        raise ValueError("discovery timeout must be greater than zero")
    if connect_timeout <= 0:
        raise ValueError("connect timeout must be greater than zero")
    selected = resolve_interfaces(interfaces)
    if not selected:
        raise DiscoveryError("the operating system reported no network interfaces")

    logger = logging.getLogger("discovery")
    probes: list[tuple[socket.socket, NetworkInterface]] = []
    failures: list[str] = []
    try:
        for interface in selected:
            probe: socket.socket | None = None
            try:
                probe = socket_factory(socket.AF_INET6, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                probe.setsockopt(
                    socket.IPPROTO_IPV6,
                    socket.IPV6_MULTICAST_IF,
                    struct.pack("=I", interface.index),
                )
                probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 1)
                probe.bind(("::", 0))
                probe.setblocking(False)
                probe.sendto(
                    NOD_PROBE,
                    (NOD_MULTICAST_GROUP, NOD_PORT, 0, interface.index),
                )
                probes.append((probe, interface))
                logger.debug("sent NOD probe on %s (%d)", interface.name, interface.index)
            except OSError as error:
                if probe is not None:
                    probe.close()
                failures.append(f"{interface.name}: {error}")
        if not probes:
            detail = "; ".join(failures) if failures else "IPv6 unavailable"
            raise DiscoveryError(f"could not send a NOD probe: {detail}")
        return _collect_indications(
            probes,
            timeout=timeout,
            verify_doric=verify_doric,
            connect_timeout=connect_timeout,
            socket_factory=socket_factory,
        )
    finally:
        for probe, _interface in probes:
            probe.close()


def _collect_indications(
    probes: list[tuple[socket.socket, NetworkInterface]],
    *,
    timeout: float,
    verify_doric: bool,
    connect_timeout: float,
    socket_factory: SocketFactory,
) -> tuple[DiscoveredDevice, ...]:
    logger = logging.getLogger("discovery")
    sockets = [probe for probe, _interface in probes]
    interface_by_socket = {probe: interface for probe, interface in probes}
    started = time.monotonic()
    deadline = started + timeout
    resend_at = started + timeout / 2
    resent = False
    found: dict[tuple[str, int, str, int], DiscoveredDevice] = {}
    while True:
        now = time.monotonic()
        if now >= deadline:
            break
        wait_until = deadline if resent else min(deadline, resend_at)
        readable, _writable, _exceptional = select.select(
            sockets,
            [],
            [],
            max(0.0, wait_until - now),
        )
        for probe in readable:
            interface = interface_by_socket[probe]
            while True:
                try:
                    data, source = probe.recvfrom(MAX_NOD_PACKET)
                except BlockingIOError:
                    break
                except OSError as error:
                    logger.debug("NOD receive failed on %s: %s", interface.name, error)
                    break
                try:
                    node_name, device_type = decode_nod_indication(data)
                except NodProtocolError as error:
                    logger.debug("ignored malformed NOD packet from %s: %s", source, error)
                    continue
                address = str(source[0]).split("%", 1)[0]
                source_scope = int(source[3]) if len(source) >= 4 else 0
                scope_id = source_scope or interface.index
                key = (address, scope_id, node_name, device_type)
                if key in found:
                    continue
                found[key] = DiscoveredDevice(
                    address=address,
                    interface=interface.name,
                    scope_id=scope_id,
                    node_name=node_name,
                    device_type=device_type,
                    doric_available=None,
                )
        if not resent and time.monotonic() >= resend_at:
            for probe, interface in probes:
                try:
                    probe.sendto(
                        NOD_PROBE,
                        (NOD_MULTICAST_GROUP, NOD_PORT, 0, interface.index),
                    )
                except OSError as error:
                    logger.debug("NOD retry failed on %s: %s", interface.name, error)
            resent = True
    devices = tuple(found.values())
    if verify_doric:
        devices = tuple(
            DiscoveredDevice(
                address=device.address,
                interface=device.interface,
                scope_id=device.scope_id,
                node_name=device.node_name,
                device_type=device.device_type,
                doric_available=_is_doric_available(
                    device.address,
                    device.scope_id,
                    connect_timeout,
                    socket_factory,
                ),
            )
            for device in devices
        )
    return tuple(
        sorted(
            devices,
            key=lambda device: (
                not bool(device.doric_available),
                device.interface,
                device.address,
                device.node_name,
            ),
        )
    )


def _is_doric_available(
    address: str,
    scope_id: int,
    timeout: float,
    socket_factory: SocketFactory = socket.socket,
) -> bool:
    candidate = socket_factory(socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP)
    try:
        candidate.settimeout(timeout)
        candidate.connect((address, DORIC_PORT, 0, scope_id))
        return True
    except OSError:
        return False
    finally:
        candidate.close()
