"""Thread-safe TLS transport and high-level API for a DORIC camera."""

import logging
import queue
import socket
import ssl
import threading
from collections.abc import Callable, Iterable
from types import TracebackType
from typing import Protocol

from cisco_camera_visca.doric.binary import DoricProtocolError
from cisco_camera_visca.doric.models import (
    CallLedState,
    CameraCapabilities,
    CameraConfig,
    CameraPosition,
    CameraPositionSet,
    CameraStatus,
    DoricCallback,
    FaceDetection,
    HalleyControllerMethod,
    HalleyObserverMethod,
    Invocation,
)
from cisco_camera_visca.doric.protocol import (
    DEFAULT_MAX_FRAME_SIZE,
    DORIC_PORT,
    SALUTATION,
    DoricCameraProtocol,
)

DEFAULT_CONNECT_TIMEOUT = 5.0
DEFAULT_IO_TIMEOUT = 5.0
MAX_INTRODUCTION_SIZE = 64 * 1024


class DoricCameraError(RuntimeError):
    """Base error for DORIC camera transport failures."""


class DoricConnectionError(DoricCameraError):
    """Raised when the camera cannot connect or disconnects."""


class DoricHandshakeError(DoricConnectionError):
    """Raised when DORIC session negotiation fails."""


class DoricSocket(Protocol):
    """Socket operations required by the camera transport."""

    def sendall(self, data: bytes, flags: int = 0, /) -> None: ...

    def recv(self, buflen: int = 1024, flags: int = 0, /) -> bytes: ...

    def settimeout(self, value: float | None, /) -> None: ...

    def shutdown(self, how: int, /) -> None: ...

    def close(self) -> None: ...

    def version(self) -> str | None: ...


ConnectionFactory = Callable[[str, int, float, float, ssl.SSLContext], DoricSocket]
CallbackHandler = Callable[[DoricCallback], None]


def create_legacy_tls_context() -> ssl.SSLContext:
    """Create the legacy unauthenticated TLS profile required by recovered cameras."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.set_ciphers("ALL:@SECLEVEL=0")
    return context


def _default_connection_factory(
    address: str,
    port: int,
    connect_timeout: float,
    io_timeout: float,
    context: ssl.SSLContext,
) -> DoricSocket:
    addresses = socket.getaddrinfo(
        address,
        port,
        type=socket.SOCK_STREAM,
        proto=socket.IPPROTO_TCP,
    )
    last_error: OSError | None = None
    for family, socket_type, protocol, _canonical_name, socket_address in addresses:
        raw_socket = socket.socket(family, socket_type, protocol)
        raw_socket.settimeout(connect_timeout)
        raw_socket.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        try:
            raw_socket.connect(socket_address)
            server_name = address.split("%", 1)[0]
            connection = context.wrap_socket(raw_socket, server_hostname=server_name)
            connection.settimeout(io_timeout)
            return connection
        except OSError as error:
            last_error = error
            raw_socket.close()

    if last_error is not None:
        raise last_error
    raise OSError(f"unable to resolve/connect to {address}:{port}")


def _read_exact(connection: DoricSocket, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = connection.recv(size - len(data))
        if not chunk:
            raise DoricConnectionError("camera closed connection during DORIC handshake")
        data.extend(chunk)
    return bytes(data)


def _read_introduction(connection: DoricSocket) -> bytes:
    salutation = _read_exact(connection, len(SALUTATION))
    if salutation != SALUTATION:
        raise DoricHandshakeError(
            f"invalid DORIC salutation: expected {SALUTATION!r}, got {salutation!r}"
        )

    prefix = bytearray()
    body_size = 0
    for _ in range(10):
        byte = _read_exact(connection, 1)[0]
        prefix.append(byte)
        body_size = (body_size << 7) | (byte & 0x7F)
        if not byte & 0x80:
            break
    else:
        raise DoricHandshakeError("DORIC introduction length exceeds 10 bytes")

    if body_size > MAX_INTRODUCTION_SIZE:
        raise DoricHandshakeError(
            f"DORIC introduction size {body_size} exceeds limit {MAX_INTRODUCTION_SIZE}"
        )
    return salutation + bytes(prefix) + _read_exact(connection, body_size)


def _close_socket(connection: DoricSocket) -> None:
    try:
        connection.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    try:
        connection.close()
    except OSError:
        pass


class DoricCamera:
    """Synchronous control API with asynchronous typed callback delivery.

    ``connect()`` performs TLS and DORIC negotiation synchronously. A daemon
    reader then decodes camera callbacks. Commands are thread-safe. Callbacks
    are available through ``next_callback()`` and optional handlers.
    """

    __slots__ = (
        "_address",
        "_callback_handlers",
        "_callback_queue",
        "_connect_timeout",
        "_connected",
        "_connection",
        "_connection_factory",
        "_io_timeout",
        "_l",
        "_last_error",
        "_latest_capabilities",
        "_latest_position",
        "_latest_status",
        "_max_frame_size",
        "_object_id",
        "_observer_object_id",
        "_port",
        "_protocol",
        "_reader_thread",
        "_send_lock",
        "_state_lock",
        "_stop",
        "_tls_context",
    )

    def __init__(
        self,
        address: str,
        *,
        port: int = DORIC_PORT,
        connect_timeout: float = DEFAULT_CONNECT_TIMEOUT,
        io_timeout: float = DEFAULT_IO_TIMEOUT,
        object_id: int = 1,
        observer_object_id: int = 1,
        max_frame_size: int = DEFAULT_MAX_FRAME_SIZE,
        callback_queue_size: int = 256,
        tls_context: ssl.SSLContext | None = None,
        connection_factory: ConnectionFactory = _default_connection_factory,
    ) -> None:
        if not address.strip():
            raise ValueError("camera address cannot be empty")
        if not 1 <= port <= 65_535:
            raise ValueError("camera port must be in range 1..65535")
        if connect_timeout <= 0 or io_timeout <= 0:
            raise ValueError("connection and I/O timeouts must be greater than zero")
        if callback_queue_size <= 0:
            raise ValueError("callback queue size must be greater than zero")

        self._address = address
        self._port = port
        self._connect_timeout = connect_timeout
        self._io_timeout = io_timeout
        self._object_id = object_id
        self._observer_object_id = observer_object_id
        self._max_frame_size = max_frame_size
        self._tls_context = tls_context or create_legacy_tls_context()
        self._connection_factory = connection_factory
        self._protocol = self._new_protocol()
        self._connection: DoricSocket | None = None
        self._reader_thread: threading.Thread | None = None
        self._connected = threading.Event()
        self._stop = threading.Event()
        self._send_lock = threading.Lock()
        self._state_lock = threading.RLock()
        self._callback_queue: queue.Queue[DoricCallback] = queue.Queue(
            maxsize=callback_queue_size
        )
        self._callback_handlers: list[CallbackHandler] = []
        self._latest_status: CameraStatus | None = None
        self._latest_position: CameraPosition | None = None
        self._latest_capabilities: CameraCapabilities | None = None
        self._last_error: DoricCameraError | DoricProtocolError | OSError | None = None
        self._l = logging.getLogger(f"doric.camera.{address}")

    @property
    def address(self) -> str:
        return self._address

    @property
    def connected(self) -> bool:
        return self._connected.is_set()

    @property
    def latest_status(self) -> CameraStatus | None:
        with self._state_lock:
            return self._latest_status

    @property
    def latest_position(self) -> CameraPosition | None:
        with self._state_lock:
            return self._latest_position

    @property
    def latest_capabilities(self) -> CameraCapabilities | None:
        with self._state_lock:
            return self._latest_capabilities

    @property
    def last_error(self) -> DoricCameraError | DoricProtocolError | OSError | None:
        with self._state_lock:
            return self._last_error

    def __enter__(self) -> "DoricCamera":
        self.connect()
        return self

    def __exit__(
        self,
        exception_type: type[BaseException] | None,
        exception: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    def connect(self) -> None:
        """Connect, negotiate interfaces, subscribe, and request initial state."""
        with self._state_lock:
            if self._connection is not None:
                return
            self._protocol = self._new_protocol()
            self._stop.clear()
            self._last_error = None
            self._latest_status = None
            self._latest_position = None
            self._latest_capabilities = None
            self._clear_callback_queue()

        try:
            connection = self._connection_factory(
                self._address,
                self._port,
                self._connect_timeout,
                self._io_timeout,
                self._tls_context,
            )
        except OSError as error:
            raise DoricConnectionError(
                f"failed to connect to {self._address}:{self._port}: {error}"
            ) from error

        try:
            connection.sendall(self._protocol.open_session())
            peer_introduction = _read_introduction(connection)
            self._protocol.accept_peer_introduction(peer_introduction)
            for command in self._protocol.initial_commands():
                connection.sendall(command)
        except (OSError, DoricCameraError, DoricProtocolError) as error:
            _close_socket(connection)
            if isinstance(error, DoricHandshakeError):
                raise
            raise DoricHandshakeError(f"DORIC negotiation failed: {error}") from error

        reader = threading.Thread(
            target=self._reader_loop,
            args=(connection, self._protocol),
            name=f"doric-{self._address}",
            daemon=True,
        )
        with self._state_lock:
            self._connection = connection
            self._reader_thread = reader
            self._connected.set()
        reader.start()
        self._l.info(
            "connected to %s:%d (TLS %s)",
            self._address,
            self._port,
            connection.version() or "unknown",
        )

    def close(self) -> None:
        """Close the session and stop callback delivery. Safe to call repeatedly."""
        self._stop.set()
        with self._state_lock:
            connection = self._connection
            reader = self._reader_thread
            self._connection = None
            self._reader_thread = None
            self._connected.clear()
        if connection is not None:
            _close_socket(connection)
        if reader is not None and reader is not threading.current_thread():
            reader.join(timeout=self._io_timeout + 1)

    def add_callback_handler(self, handler: CallbackHandler) -> None:
        """Register a handler invoked on the reader thread."""
        with self._state_lock:
            if handler not in self._callback_handlers:
                self._callback_handlers.append(handler)

    def remove_callback_handler(self, handler: CallbackHandler) -> None:
        with self._state_lock:
            if handler in self._callback_handlers:
                self._callback_handlers.remove(handler)

    def next_callback(self, timeout: float | None = None) -> DoricCallback:
        """Return the next callback or raise ``TimeoutError``."""
        try:
            return self._callback_queue.get(timeout=timeout)
        except queue.Empty as error:
            raise TimeoutError("timed out waiting for DORIC callback") from error

    def refresh_state(self) -> None:
        self._send(self._protocol.get_status())
        self._send(self._protocol.get_position())
        self._send(self._protocol.get_capabilities())

    def configure(self, config: CameraConfig) -> None:
        self._send(self._protocol.configure(config))

    def send_command(
        self,
        method: HalleyControllerMethod | int,
        parameters: bytes = b"",
    ) -> None:
        """Send a recovered or future HalleyController method directly."""
        self._send(self._protocol.command(method, parameters))

    def pan_tilt_optical_digital(
        self,
        pan: float,
        tilt: float,
        optical_zoom: float,
        digital_zoom: float,
    ) -> None:
        self._send(
            self._protocol.pan_tilt_optical_digital(
                pan,
                tilt,
                optical_zoom,
                digital_zoom,
            )
        )

    def pan_tilt_optical_digital_step(
        self,
        *,
        pan_present: bool,
        pan: int,
        tilt_present: bool,
        tilt: int,
        optical_zoom_present: bool,
        optical_zoom: int,
        digital_zoom_present: bool,
        digital_zoom: int,
    ) -> None:
        self._send(
            self._protocol.pan_tilt_optical_digital_step(
                pan_present=pan_present,
                pan=pan,
                tilt_present=tilt_present,
                tilt=tilt,
                optical_zoom_present=optical_zoom_present,
                optical_zoom=optical_zoom,
                digital_zoom_present=digital_zoom_present,
                digital_zoom=digital_zoom,
            )
        )

    def set_focus_distance(self, distance: float) -> None:
        self._send(self._protocol.set_focus_distance(distance))

    def hunter_crop(self, x: int, y: int, width: int, height: int) -> None:
        self._send(self._protocol.hunter_crop(x, y, width, height))

    def enable_hunter_mode(self) -> None:
        self._send(self._protocol.enable_hunter_mode())

    def disable_hunter_mode(self) -> None:
        self._send(self._protocol.disable_hunter_mode())

    def show_osd_text(
        self,
        text: str,
        x: int,
        y: int,
        width: int,
        height: int,
    ) -> None:
        self._send(self._protocol.show_osd_text(text, x, y, width, height))

    def draw_osd_square(
        self,
        x: int,
        y: int,
        width: int,
        height: int,
        *,
        visible: bool = True,
    ) -> None:
        self._send(
            self._protocol.draw_osd_square(
                x,
                y,
                width,
                height,
                visible=visible,
            )
        )

    def clear_osd(self) -> None:
        self._send(self._protocol.clear_osd())

    def draw_detected_face(
        self,
        face: FaceDetection,
        *,
        visible: bool = True,
    ) -> None:
        """Draw one calibrated square face box on the camera OSD."""
        self.draw_osd_square(
            face.field0,
            face.field1,
            face.field2,
            face.field2,
            visible=visible,
        )

    def draw_detected_faces(
        self,
        faces: Iterable[FaceDetection],
        *,
        clear_first: bool = True,
    ) -> None:
        """Draw calibrated 1920x1080 face boxes on the camera OSD."""
        if clear_first:
            self.clear_osd()
        for face in faces:
            self.draw_detected_face(face)

    def set_system_led(self, state: int) -> None:
        self._send(self._protocol.set_system_led(state))

    def convert_preset_position(self, pan: int, tilt: int, zoom: int) -> None:
        self._send(self._protocol.convert_preset_position(pan, tilt, zoom))

    def enable_speakertrack(self) -> None:
        self._send(self._protocol.enable_speakertrack())

    def disable_speakertrack(self) -> None:
        self._send(self._protocol.disable_speakertrack())

    def start_face_detection(self) -> None:
        self._send(self._protocol.start_face_detection())

    def set_position(
        self,
        *,
        pan: int | None = None,
        tilt: int | None = None,
        zoom: int | None = None,
        focus: int | None = None,
    ) -> None:
        if all(value is None for value in (pan, tilt, zoom, focus)):
            raise ValueError("at least one camera axis must be provided")
        position = CameraPositionSet.from_optional(
            pan=pan,
            tilt=tilt,
            zoom=zoom,
            focus=focus,
        )
        self._send(self._protocol.set_position(position))

    def pan_left(self, speed: int) -> None:
        self._send(self._protocol.ramp_left(speed))

    def pan_right(self, speed: int) -> None:
        self._send(self._protocol.ramp_right(speed))

    def tilt_up(self, speed: int) -> None:
        self._send(self._protocol.ramp_up(speed))

    def tilt_down(self, speed: int) -> None:
        self._send(self._protocol.ramp_down(speed))

    def move_up_left(self, pan_speed: int, tilt_speed: int) -> None:
        self._send(self._protocol.ramp_up_left(pan_speed, tilt_speed))

    def move_up_right(self, pan_speed: int, tilt_speed: int) -> None:
        self._send(self._protocol.ramp_up_right(pan_speed, tilt_speed))

    def move_down_left(self, pan_speed: int, tilt_speed: int) -> None:
        self._send(self._protocol.ramp_down_left(pan_speed, tilt_speed))

    def move_down_right(self, pan_speed: int, tilt_speed: int) -> None:
        self._send(self._protocol.ramp_down_right(pan_speed, tilt_speed))

    def stop_pan_tilt(self) -> None:
        self._send(self._protocol.ramp_pan_tilt_stop())

    def reset_pan_tilt(self) -> None:
        self._send(self._protocol.pan_tilt_reset())

    def zoom_in(self, speed: int) -> None:
        self._send(self._protocol.zoom_in(speed))

    def zoom_out(self, speed: int) -> None:
        self._send(self._protocol.zoom_out(speed))

    def stop_zoom(self) -> None:
        self._send(self._protocol.zoom_stop())

    def reset_zoom(self) -> None:
        self._send(self._protocol.zoom_reset())

    def focus_near(self, speed: int) -> None:
        self._send(self._protocol.focus_near(speed))

    def focus_far(self, speed: int) -> None:
        self._send(self._protocol.focus_far(speed))

    def stop_focus(self) -> None:
        self._send(self._protocol.focus_stop())

    def reset_focus(self) -> None:
        self._send(self._protocol.focus_reset())

    def trigger_autofocus(self) -> None:
        self._send(self._protocol.trigger_autofocus())

    def set_focus_logging(self, level: int) -> None:
        self._send(self._protocol.set_focus_logging(level))

    def set_call_led(self, state: CallLedState) -> None:
        self._send(self._protocol.set_call_led(state))

    def power_on(self) -> None:
        self._send(self._protocol.power_on())

    def power_off(self) -> None:
        self._send(self._protocol.power_off())

    def reboot(self) -> None:
        self._send(self._protocol.reboot())

    def _new_protocol(self) -> DoricCameraProtocol:
        return DoricCameraProtocol(
            object_id=self._object_id,
            observer_object_id=self._observer_object_id,
            max_frame_size=self._max_frame_size,
        )

    def _send(self, data: bytes) -> None:
        with self._send_lock:
            with self._state_lock:
                connection = self._connection
            if connection is None or not self._connected.is_set():
                raise DoricConnectionError("camera is not connected")
            try:
                connection.sendall(data)
            except OSError as error:
                self._set_disconnected(connection, error)
                raise DoricConnectionError(f"camera command failed: {error}") from error

    def _reader_loop(
        self,
        connection: DoricSocket,
        protocol: DoricCameraProtocol,
    ) -> None:
        error: DoricCameraError | DoricProtocolError | OSError | None = None
        try:
            while not self._stop.is_set():
                try:
                    data = connection.recv(65_536)
                except (socket.timeout, ssl.SSLWantReadError):
                    continue
                if not data:
                    raise DoricConnectionError("camera closed DORIC connection")
                for message in protocol.feed_data(data):
                    if isinstance(message, DoricCallback):
                        self._dispatch_callback(message)
                    elif isinstance(message, Invocation):
                        self._l.debug(
                            "unhandled service=%d object=%d method=%d payload=%s",
                            message.service_type_id,
                            message.object_id,
                            message.method_id,
                            message.parameters.hex(" "),
                        )
        except (OSError, DoricCameraError, DoricProtocolError) as caught:
            error = caught
            if not self._stop.is_set():
                self._l.warning("reader stopped: %s", caught)
        finally:
            self._set_disconnected(connection, error)

    def _dispatch_callback(self, callback: DoricCallback) -> None:
        with self._state_lock:
            if callback.method is HalleyObserverMethod.STATUS and isinstance(
                callback.payload, CameraStatus
            ):
                self._latest_status = callback.payload
            elif callback.method is HalleyObserverMethod.POSITION and isinstance(
                callback.payload, CameraPosition
            ):
                self._latest_position = callback.payload
            elif callback.method is HalleyObserverMethod.CAPABILITIES and isinstance(
                callback.payload, CameraCapabilities
            ):
                self._latest_capabilities = callback.payload
            handlers = tuple(self._callback_handlers)
        try:
            self._callback_queue.put_nowait(callback)
        except queue.Full:
            try:
                self._callback_queue.get_nowait()
            except queue.Empty:
                pass
            try:
                self._callback_queue.put_nowait(callback)
            except queue.Full:
                pass
            self._l.debug("callback queue full; dropped oldest event")
        for handler in handlers:
            try:
                handler(callback)
            except Exception:  # User callback boundary: one handler must not kill the reader.
                self._l.exception("DORIC callback handler failed")

    def _set_disconnected(
        self,
        connection: DoricSocket,
        error: DoricCameraError | DoricProtocolError | OSError | None,
    ) -> None:
        with self._state_lock:
            if self._connection is not connection:
                return
            self._connection = None
            self._reader_thread = None
            self._connected.clear()
            self._last_error = error
        _close_socket(connection)

    def _clear_callback_queue(self) -> None:
        while True:
            try:
                self._callback_queue.get_nowait()
            except queue.Empty:
                return
