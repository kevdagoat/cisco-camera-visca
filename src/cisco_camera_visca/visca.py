"""Dependency-free TCP VISCA bridge backed by the DORIC camera API."""

from __future__ import annotations

import logging
import math
import socket
import socketserver
import threading
import time
from dataclasses import dataclass
from typing import Literal, cast

from .doric import CameraCapabilities, CameraPosition, DoricCamera, DoricCameraError

DEFAULT_VISCA_PORT = 5678
DEFAULT_MAX_DORIC_SPEED = 8
MAX_VISCA_PACKET = 1024
VISCA_PAN_MIN = -2448
VISCA_PAN_MAX = 2448
VISCA_TILT_MIN = -1296
VISCA_TILT_MAX = 1296
VISCA_ZOOM_MIN = 0
VISCA_ZOOM_MAX = 0x4000
VISCA_FOCUS_MIN = 0
VISCA_FOCUS_MAX = 0xFFFF

ProtocolMode = Literal["auto", "raw", "visca-ip"]

ACK = bytes.fromhex("90 41 FF")
COMPLETION = bytes.fromhex("90 51 FF")
SYNTAX_ERROR = bytes.fromhex("90 60 02 FF")
NOT_EXECUTABLE = bytes.fromhex("90 61 41 FF")


@dataclass(frozen=True, slots=True)
class ViscaPacket:
    payload: bytes
    sequence: int = 0
    message_type: int | None = None

    @property
    def encapsulated(self) -> bool:
        return self.message_type is not None


class ViscaStreamDecoder:
    """Incrementally decode raw FF-delimited or 8-byte VISCA-over-IP frames."""

    __slots__ = ("_buffer", "_configured_mode", "_detected_mode")

    def __init__(self, mode: ProtocolMode = "auto") -> None:
        if mode not in ("auto", "raw", "visca-ip"):
            raise ValueError(f"invalid VISCA protocol mode: {mode}")
        self._configured_mode = mode
        self._detected_mode: ProtocolMode | None = None if mode == "auto" else mode
        self._buffer = bytearray()

    @property
    def detected_mode(self) -> ProtocolMode | None:
        return self._detected_mode

    def feed(self, data: bytes) -> list[ViscaPacket]:
        self._buffer.extend(data)
        if len(self._buffer) > MAX_VISCA_PACKET and 0xFF not in self._buffer:
            self._buffer.clear()
            raise ValueError("VISCA frame exceeds maximum size")
        if self._detected_mode is None and self._buffer:
            if len(self._buffer) < 2:
                return []
            message_type = int.from_bytes(self._buffer[:2], "big")
            self._detected_mode = (
                "visca-ip" if message_type in (0x0100, 0x0110, 0x0120, 0x0200) else "raw"
            )
        return (
            self._decode_encapsulated()
            if self._detected_mode == "visca-ip"
            else self._decode_raw()
        )

    def _decode_raw(self) -> list[ViscaPacket]:
        packets: list[ViscaPacket] = []
        while True:
            try:
                end = self._buffer.index(0xFF)
            except ValueError:
                break
            if end + 1 > MAX_VISCA_PACKET:
                self._buffer.clear()
                raise ValueError("VISCA frame exceeds maximum size")
            payload = bytes(self._buffer[: end + 1])
            del self._buffer[: end + 1]
            if payload:
                packets.append(ViscaPacket(payload))
        return packets

    def _decode_encapsulated(self) -> list[ViscaPacket]:
        packets: list[ViscaPacket] = []
        while len(self._buffer) >= 8:
            message_type = int.from_bytes(self._buffer[:2], "big")
            if message_type not in (0x0100, 0x0110, 0x0120, 0x0200):
                self._buffer.clear()
                raise ValueError("unsupported VISCA-over-IP message type")
            length = int.from_bytes(self._buffer[2:4], "big")
            if length > MAX_VISCA_PACKET:
                self._buffer.clear()
                raise ValueError("VISCA-over-IP payload exceeds maximum size")
            frame_length = 8 + length
            if len(self._buffer) < frame_length:
                break
            sequence = int.from_bytes(self._buffer[4:8], "big")
            payload = bytes(self._buffer[8:frame_length])
            del self._buffer[:frame_length]
            packets.append(ViscaPacket(payload, sequence, message_type))
        return packets


def encode_packet_reply(packet: ViscaPacket, payload: bytes) -> bytes:
    if not packet.encapsulated:
        return payload
    reply_type = 0x0201 if packet.message_type == 0x0200 else 0x0111
    return (
        reply_type.to_bytes(2, "big")
        + len(payload).to_bytes(2, "big")
        + packet.sequence.to_bytes(4, "big")
        + payload
    )


def _decode_nibbles(values: bytes, *, signed: bool = False) -> int:
    if not values or any(value > 0x0F for value in values):
        raise ValueError("VISCA position contains a non-nibble value")
    result = 0
    for value in values:
        result = (result << 4) | value
    if signed and result & (1 << (len(values) * 4 - 1)):
        result -= 1 << (len(values) * 4)
    return result


def _encode_nibbles(value: int, digits: int) -> bytes:
    mask = (1 << (digits * 4)) - 1
    encoded = value & mask
    return bytes((encoded >> shift) & 0x0F for shift in range((digits - 1) * 4, -1, -4))


def _scale(value: int, source_min: int, source_max: int, target_min: int, target_max: int) -> int:
    if source_max == source_min:
        return target_min
    ratio = (value - source_min) / (source_max - source_min)
    ratio = max(0.0, min(1.0, ratio))
    return round(target_min + ratio * (target_max - target_min))


def _position_ranges(digits: int) -> tuple[int, int, int, int]:
    if digits == 4:
        return VISCA_PAN_MIN, VISCA_PAN_MAX, VISCA_TILT_MIN, VISCA_TILT_MAX
    limit = (1 << (digits * 4 - 1)) - 1
    return -limit - 1, limit, -limit - 1, limit


class ViscaDispatcher:
    """Translate common Sony VISCA PTZ/focus/power operations to DORIC."""

    __slots__ = ("_camera", "_lock", "_max_speed", "_position_digits", "_presets")

    def __init__(
        self,
        camera: DoricCamera,
        *,
        max_speed: int = DEFAULT_MAX_DORIC_SPEED,
        position_digits: int = 4,
    ) -> None:
        if not 1 <= max_speed <= 15:
            raise ValueError("max DORIC speed must be in range 1..15")
        if position_digits not in (4, 5):
            raise ValueError("VISCA position digits must be 4 or 5")
        self._camera = camera
        self._max_speed = max_speed
        self._position_digits = position_digits
        self._lock = threading.RLock()
        self._presets: dict[int, CameraPosition] = {}

    def handle(self, packet: ViscaPacket) -> list[bytes]:
        if packet.message_type == 0x0200:
            return [b"\x01"] if packet.payload == b"\x01" else [b"\x0f\x02"]
        payload = packet.payload
        if len(payload) < 4 or payload[-1] != 0xFF or payload[0] & 0xF0 != 0x80:
            return [SYNTAX_ERROR]
        body = payload[1:-1]
        try:
            with self._lock:
                if body[0] == 0x09:
                    return [self._inquiry(body)]
                if body[0] != 0x01:
                    return [SYNTAX_ERROR]
                self._command(body)
            return [ACK, COMPLETION]
        except (ValueError, IndexError):
            return [SYNTAX_ERROR]
        except (DoricCameraError, RuntimeError):
            logging.getLogger("visca.bridge").exception("VISCA command was not executable")
            return [NOT_EXECUTABLE]

    def stop_motion(self) -> None:
        if not self._camera.connected:
            return
        with self._lock:
            for stop in (
                self._camera.stop_pan_tilt,
                self._camera.stop_zoom,
                self._camera.stop_focus,
            ):
                try:
                    stop()
                except DoricCameraError:
                    logging.getLogger("visca.bridge").debug(
                        "camera disconnected while stopping motion"
                    )
                    return

    def _command(self, body: bytes) -> None:
        if body[:3] == b"\x01\x06\x01" and len(body) == 7:
            self._pan_tilt_drive(body[3:])
        elif body[:3] == b"\x01\x04\x07" and len(body) == 4:
            self._zoom_drive(body[3])
        elif body[:3] == b"\x01\x04\x08" and len(body) == 4:
            self._focus_drive(body[3])
        elif body == b"\x01\x04\x18\x01":
            self._camera.trigger_autofocus()
        elif body[:3] == b"\x01\x04\x00" and len(body) == 4:
            self._power(body[3])
        elif body[:3] == b"\x01\x04\x47" and len(body) == 7:
            self._set_zoom(_decode_nibbles(body[3:7]))
        elif body[:3] == b"\x01\x04\x48" and len(body) == 7:
            self._set_focus(_decode_nibbles(body[3:7]))
        elif body[:3] in (b"\x01\x06\x02", b"\x01\x06\x03"):
            self._position_command(body, relative=body[2] == 0x03)
        elif body == b"\x01\x06\x04":
            self._camera.set_position(pan=0, tilt=0)
        elif body == b"\x01\x06\x05":
            self._camera.reset_pan_tilt()
        elif body[:3] == b"\x01\x04\x3f" and len(body) == 5:
            self._preset(body[3], body[4])
        elif body == b"\x01\x00\x01":
            self.stop_motion()
        else:
            raise ValueError("unsupported VISCA command")

    def _inquiry(self, body: bytes) -> bytes:
        if body == b"\x09\x04\x00":
            status = self._camera.latest_status
            if status is None:
                raise RuntimeError("camera status is not available")
            return b"\x90\x50" + bytes((0x02 if status.powered else 0x03, 0xFF))
        if body == b"\x09\x04\x47":
            position, capabilities = self._state()
            value = _scale(
                position.zoom,
                capabilities.zoom_max,
                capabilities.zoom_min,
                VISCA_ZOOM_MIN,
                VISCA_ZOOM_MAX,
            )
            return b"\x90\x50" + _encode_nibbles(value, 4) + b"\xff"
        if body == b"\x09\x04\x48":
            position, capabilities = self._state()
            value = _scale(
                position.focus,
                capabilities.focus_min,
                capabilities.focus_max,
                VISCA_FOCUS_MIN,
                VISCA_FOCUS_MAX,
            )
            return b"\x90\x50" + _encode_nibbles(value, 4) + b"\xff"
        if body == b"\x09\x04\x38":
            status = self._camera.latest_status
            if status is None:
                raise RuntimeError("camera status is not available")
            automatic = status.focus_mode != 0
            return b"\x90\x50" + bytes((0x02 if automatic else 0x03, 0xFF))
        if body == b"\x09\x06\x12":
            return self._position_reply()
        if body == b"\x09\x06\x11":
            return bytes((0x90, 0x50, 0x18, 0x14, 0xFF))
        if body == b"\x09\x00\x02":
            return bytes.fromhex("90 50 00 01 00 01 00 01 01 FF")
        raise ValueError("unsupported VISCA inquiry")

    def _pan_tilt_drive(self, values: bytes) -> None:
        pan_speed, tilt_speed, pan_direction, tilt_direction = values
        if pan_direction not in (1, 2, 3) or tilt_direction not in (1, 2, 3):
            raise ValueError("invalid VISCA pan/tilt direction")
        pan = self._speed(pan_speed, 0x18)
        tilt = self._speed(tilt_speed, 0x14)
        directions = (pan_direction, tilt_direction)
        actions = {
            (1, 1): lambda: self._camera.move_up_left(pan, tilt),
            (2, 1): lambda: self._camera.move_up_right(pan, tilt),
            (1, 2): lambda: self._camera.move_down_left(pan, tilt),
            (2, 2): lambda: self._camera.move_down_right(pan, tilt),
            (1, 3): lambda: self._camera.pan_left(pan),
            (2, 3): lambda: self._camera.pan_right(pan),
            (3, 1): lambda: self._camera.tilt_up(tilt),
            (3, 2): lambda: self._camera.tilt_down(tilt),
            (3, 3): self._camera.stop_pan_tilt,
        }
        actions[directions]()

    def _zoom_drive(self, value: int) -> None:
        if value == 0x00:
            self._camera.stop_zoom()
        elif value in (0x02, 0x03):
            (self._camera.zoom_in if value == 0x02 else self._camera.zoom_out)(
                min(3, self._max_speed)
            )
        elif value & 0xF8 == 0x20:
            self._camera.zoom_in(self._lens_speed(value & 0x07))
        elif value & 0xF8 == 0x30:
            self._camera.zoom_out(self._lens_speed(value & 0x07))
        else:
            raise ValueError("invalid VISCA zoom command")

    def _focus_drive(self, value: int) -> None:
        if value == 0x00:
            self._camera.stop_focus()
        elif value in (0x02, 0x03):
            (self._camera.focus_far if value == 0x02 else self._camera.focus_near)(
                min(3, self._max_speed)
            )
        elif value & 0xF8 == 0x20:
            self._camera.focus_far(self._lens_speed(value & 0x07))
        elif value & 0xF8 == 0x30:
            self._camera.focus_near(self._lens_speed(value & 0x07))
        else:
            raise ValueError("invalid VISCA focus command")

    def _power(self, value: int) -> None:
        if value == 0x02:
            self._camera.power_on()
        elif value == 0x03:
            self._camera.power_off()
        else:
            raise ValueError("invalid VISCA power command")

    def _set_zoom(self, value: int) -> None:
        _position, capabilities = self._state()
        self._camera.set_position(
            zoom=_scale(
                value,
                VISCA_ZOOM_MIN,
                VISCA_ZOOM_MAX,
                capabilities.zoom_max,
                capabilities.zoom_min,
            )
        )

    def _set_focus(self, value: int) -> None:
        _position, capabilities = self._state()
        self._camera.set_position(
            focus=_scale(
                value,
                VISCA_FOCUS_MIN,
                VISCA_FOCUS_MAX,
                capabilities.focus_min,
                capabilities.focus_max,
            )
        )

    def _position_command(self, body: bytes, *, relative: bool) -> None:
        coordinate_count = len(body) - 5
        if coordinate_count not in (8, 10) or coordinate_count % 2:
            raise ValueError("invalid VISCA position command length")
        digits = coordinate_count // 2
        pan_value = _decode_nibbles(body[5 : 5 + digits], signed=True)
        tilt_value = _decode_nibbles(body[5 + digits :], signed=True)
        position, capabilities = self._state()
        if relative:
            current_pan, current_tilt = self._camera_to_visca_position(
                position,
                capabilities,
                digits,
            )
            pan_value += current_pan
            tilt_value += current_tilt
        pan_min, pan_max, tilt_min, tilt_max = _position_ranges(digits)
        pan = _scale(
            pan_value,
            pan_min,
            pan_max,
            capabilities.pan_min,
            capabilities.pan_max,
        )
        tilt = _scale(
            tilt_value,
            tilt_min,
            tilt_max,
            capabilities.tilt_min,
            capabilities.tilt_max,
        )
        self._camera.set_position(pan=pan, tilt=tilt)

    def _preset(self, action: int, number: int) -> None:
        if action == 0x00:
            self._presets.pop(number, None)
        elif action == 0x01:
            position = self._camera.latest_position
            if position is None:
                raise RuntimeError("camera position is not available")
            self._presets[number] = position
        elif action == 0x02:
            position = self._presets.get(number)
            if position is None:
                raise RuntimeError("preset is not stored")
            self._camera.set_position(
                pan=position.pan,
                tilt=position.tilt,
                zoom=position.zoom,
                focus=position.focus,
            )
        else:
            raise ValueError("invalid VISCA preset action")

    def _position_reply(self) -> bytes:
        position, capabilities = self._state()
        pan, tilt = self._camera_to_visca_position(
            position,
            capabilities,
            self._position_digits,
        )
        return (
            b"\x90\x50"
            + _encode_nibbles(pan, self._position_digits)
            + _encode_nibbles(tilt, self._position_digits)
            + b"\xff"
        )

    @staticmethod
    def _camera_to_visca_position(
        position: CameraPosition,
        capabilities: CameraCapabilities,
        digits: int,
    ) -> tuple[int, int]:
        pan_min, pan_max, tilt_min, tilt_max = _position_ranges(digits)
        return (
            _scale(
                position.pan,
                capabilities.pan_min,
                capabilities.pan_max,
                pan_min,
                pan_max,
            ),
            _scale(
                position.tilt,
                capabilities.tilt_min,
                capabilities.tilt_max,
                tilt_min,
                tilt_max,
            ),
        )

    def _state(self) -> tuple[CameraPosition, CameraCapabilities]:
        position = self._camera.latest_position
        capabilities = self._camera.latest_capabilities
        if position is None or capabilities is None:
            self._camera.refresh_state()
            raise RuntimeError("camera position/capabilities are not available")
        return position, capabilities

    def _speed(self, value: int, maximum: int) -> int:
        if not 1 <= value <= maximum:
            raise ValueError("VISCA speed is outside the supported range")
        return max(1, math.ceil(value / maximum * self._max_speed))

    def _lens_speed(self, value: int) -> int:
        return max(1, round((value + 1) / 8 * self._max_speed))


class _ViscaTCPHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        logger = logging.getLogger("visca.tcp")
        server = cast(ViscaTCPServer, self.server)
        decoder = ViscaStreamDecoder(server.protocol_mode)
        logger.info("VISCA client connected: %s", self.client_address)
        try:
            while True:
                data = self.request.recv(4096)
                if not data:
                    return
                try:
                    packets = decoder.feed(data)
                except ValueError as error:
                    logger.warning("invalid VISCA stream from %s: %s", self.client_address, error)
                    self.request.sendall(SYNTAX_ERROR)
                    return
                for packet in packets:
                    for response in server.dispatcher.handle(packet):
                        self.request.sendall(encode_packet_reply(packet, response))
        except (ConnectionError, OSError):
            logger.debug("VISCA client disconnected: %s", self.client_address)
        finally:
            if server.stop_on_disconnect:
                server.dispatcher.stop_motion()


class ViscaTCPServer(socketserver.ThreadingTCPServer):
    """Thread-per-client TCP server for raw or encapsulated VISCA."""

    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 8

    dispatcher: ViscaDispatcher
    protocol_mode: ProtocolMode
    stop_on_disconnect: bool

    def __init__(
        self,
        server_address: tuple[str, int],
        dispatcher: ViscaDispatcher,
        *,
        protocol_mode: ProtocolMode = "auto",
        stop_on_disconnect: bool = True,
    ) -> None:
        host, _port = server_address
        if ":" in host:
            self.address_family = socket.AF_INET6
        self.dispatcher = dispatcher
        self.protocol_mode = protocol_mode
        self.stop_on_disconnect = stop_on_disconnect
        super().__init__(server_address, _ViscaTCPHandler)

    def server_close(self) -> None:
        self.dispatcher.stop_motion()
        super().server_close()


def run_visca_bridge(
    camera_address: str,
    *,
    host: str = "127.0.0.1",
    port: int = DEFAULT_VISCA_PORT,
    protocol_mode: ProtocolMode = "auto",
    max_speed: int = DEFAULT_MAX_DORIC_SPEED,
    position_digits: int = 4,
    connect_timeout: float = 10.0,
    state_timeout: float = 2.0,
    stop_on_disconnect: bool = True,
) -> None:
    """Connect to DORIC and serve VISCA until interrupted."""
    logger = logging.getLogger("visca.bridge")
    with DoricCamera(camera_address, connect_timeout=connect_timeout) as camera:
        camera.refresh_state()
        deadline = time.monotonic() + state_timeout
        while (
            (camera.latest_position is None or camera.latest_capabilities is None)
            and time.monotonic() < deadline
        ):
            time.sleep(0.05)
        if camera.latest_capabilities is None:
            logger.warning("camera capabilities unavailable; absolute commands will wait")
        dispatcher = ViscaDispatcher(
            camera,
            max_speed=max_speed,
            position_digits=position_digits,
        )
        with ViscaTCPServer(
            (host, port),
            dispatcher,
            protocol_mode=protocol_mode,
            stop_on_disconnect=stop_on_disconnect,
        ) as server:
            bound_host, bound_port = server.server_address[:2]
            logger.info(
                "VISCA TCP bridge listening on %s:%s (%s); camera=%s",
                bound_host,
                bound_port,
                protocol_mode,
                camera_address,
            )
            server.serve_forever(poll_interval=0.25)
