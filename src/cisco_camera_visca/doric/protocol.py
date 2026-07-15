"""Stateful DORIC camera protocol encoder and callback decoder."""

from dataclasses import dataclass
from typing import cast

from cisco_camera_visca.doric.binary import (
    BLOB,
    BOOL,
    BYTE,
    FLOAT32,
    STRING,
    SVAR,
    UVAR,
    DecodeCursor,
    DoricProtocolError,
    StructCodec,
    decode_as,
)
from cisco_camera_visca.doric.models import (
    CAMERA_CAPABILITIES_CODEC,
    CAMERA_CONFIG_CODEC,
    CAMERA_MALFUNCTION_CODEC,
    CAMERA_POSITION_CODEC,
    CAMERA_POSITION_SET_CODEC,
    CAMERA_PTZF_CODEC,
    CAMERA_STATUS_CODEC,
    FACE_DETECTION_CODEC,
    SOURCE_PHYSICAL_ADDRESS_CODEC,
    CallLedState,
    CallbackPayload,
    CameraCapabilities,
    CameraConfig,
    CameraMalfunction,
    CameraPosition,
    CameraPositionSet,
    CameraPtzf,
    CameraStatus,
    DoricCallback,
    FaceDetection,
    HalleyControllerMethod,
    HalleyObserverMethod,
    Invocation,
    SourcePhysicalAddress,
    TypeIntroduction,
)

SALUTATION = b"DORIC\n\x1b"
DORIC_PORT = 13496
DEFAULT_MAX_FRAME_SIZE = 16 * 1024 * 1024

SOFTWARE_UPDATER_HASH = bytes.fromhex(
    "142176358c1ef069ced27be3c1d796929737dbb56b479a29fcea1be6200bccfb"
)
HALLEY_CONTROLLER_HASH = bytes.fromhex(
    "2b2f251870aabde90fb7bd0427fe762feba01c4f41dbb48aa6c3e2af32592110"
)
HALLEY_OBSERVER_HASH = bytes.fromhex(
    "4d5a6de53873433a3088fb770e5651f0b5a5eca3cf7f0845f8d8061fc0382905"
)
SOFTWARE_UPDATE_OBSERVER_HASH = bytes.fromhex(
    "9bab1c04b4bb64fd14210e47561c87ca88d251ede373fe956452e729e314092c"
)

DEFAULT_INTRODUCTION = TypeIntroduction(
    receive_types=tuple(sorted((SOFTWARE_UPDATER_HASH, HALLEY_CONTROLLER_HASH))),
    transmit_types=tuple(sorted((HALLEY_OBSERVER_HASH, SOFTWARE_UPDATE_OBSERVER_HASH))),
)


@dataclass(frozen=True, slots=True)
class ProtocolServices:
    """Numeric interface IDs derived from introduction wire order."""

    software_updater: int
    halley_controller: int
    halley_observer: int
    software_update_observer: int


type IncomingMessage = DoricCallback | Invocation


def encode_frame(body: bytes) -> bytes:
    return UVAR.encode(len(body)) + body


def decode_frame(packet: bytes, *, max_frame_size: int = DEFAULT_MAX_FRAME_SIZE) -> bytes:
    cursor = DecodeCursor(packet)
    size = decode_as(UVAR, cursor, int)
    if size > max_frame_size:
        raise DoricProtocolError(f"frame size {size} exceeds limit {max_frame_size}")
    body = cursor.read(size)
    cursor.require_end("DORIC frame")
    return body


def encode_invocation(invocation: Invocation) -> bytes:
    body = (
        UVAR.encode(int(invocation.service_type_id))
        + UVAR.encode(int(invocation.object_id))
        + UVAR.encode(int(invocation.method_id))
        + invocation.parameters
    )
    return encode_frame(body)


def decode_invocation(body: bytes) -> Invocation:
    cursor = DecodeCursor(body)
    service_type_id = decode_as(UVAR, cursor, int)
    object_id = decode_as(UVAR, cursor, int)
    method_id = decode_as(UVAR, cursor, int)
    return Invocation(
        service_type_id=service_type_id,
        object_id=object_id,
        method_id=method_id,
        parameters=cursor.read(cursor.remaining),
    )


def _encode_hash_set(values: tuple[bytes, ...]) -> bytes:
    output = bytearray(UVAR.encode(len(values)))
    for value in sorted(values):
        if len(value) != 32:
            raise ValueError("DORIC interface hashes must contain exactly 32 bytes")
        output.extend(BLOB.encode(value))
    return bytes(output)


def encode_introduction(introduction: TypeIntroduction = DEFAULT_INTRODUCTION) -> bytes:
    body = _encode_hash_set(introduction.receive_types) + _encode_hash_set(
        introduction.transmit_types
    )
    return SALUTATION + encode_frame(body)


def _decode_hash_set(cursor: DecodeCursor) -> tuple[bytes, ...]:
    count = decode_as(UVAR, cursor, int)
    values = tuple(decode_as(BLOB, cursor, bytes) for _ in range(count))
    if any(len(value) != 32 for value in values):
        raise DoricProtocolError("DORIC interface hash is not 32 bytes")
    return values


def decode_introduction(data: bytes) -> TypeIntroduction:
    if not data.startswith(SALUTATION):
        raise DoricProtocolError("missing DORIC salutation")
    body = decode_frame(data[len(SALUTATION) :])
    cursor = DecodeCursor(body)
    introduction = TypeIntroduction(
        receive_types=_decode_hash_set(cursor),
        transmit_types=_decode_hash_set(cursor),
    )
    cursor.require_end("DORIC introduction")
    return introduction


def derive_services(introduction: TypeIntroduction) -> ProtocolServices:
    """Map known interface hashes to their negotiated numeric IDs."""
    try:
        return ProtocolServices(
            software_updater=introduction.receive_types.index(SOFTWARE_UPDATER_HASH),
            halley_controller=introduction.receive_types.index(HALLEY_CONTROLLER_HASH),
            halley_observer=introduction.transmit_types.index(HALLEY_OBSERVER_HASH),
            software_update_observer=introduction.transmit_types.index(
                SOFTWARE_UPDATE_OBSERVER_HASH
            ),
        )
    except ValueError as error:
        raise DoricProtocolError("introduction is missing a required camera interface") from error


class DoricFrameDecoder:
    """Incrementally split an arbitrary TCP byte stream into DORIC bodies."""

    __slots__ = ("_buffer", "_max_frame_size")

    def __init__(self, *, max_frame_size: int = DEFAULT_MAX_FRAME_SIZE) -> None:
        if max_frame_size <= 0:
            raise ValueError("max frame size must be greater than zero")
        self._buffer = bytearray()
        self._max_frame_size = max_frame_size

    def clear(self) -> None:
        self._buffer.clear()

    def feed(self, data: bytes) -> list[bytes]:
        self._buffer.extend(data)
        bodies: list[bytes] = []
        while True:
            header = self._read_length_prefix()
            if header is None:
                return bodies
            body_size, prefix_size = header
            if body_size > self._max_frame_size:
                self.clear()
                raise DoricProtocolError(
                    f"frame size {body_size} exceeds limit {self._max_frame_size}"
                )
            frame_size = prefix_size + body_size
            if len(self._buffer) < frame_size:
                return bodies
            bodies.append(bytes(self._buffer[prefix_size:frame_size]))
            del self._buffer[:frame_size]

    def _read_length_prefix(self) -> tuple[int, int] | None:
        value = 0
        for index in range(min(len(self._buffer), 10)):
            byte = self._buffer[index]
            value = (value << 7) | (byte & 0x7F)
            if not byte & 0x80:
                return value, index + 1
        if len(self._buffer) >= 10:
            self.clear()
            raise DoricProtocolError("frame length varint exceeds 10 bytes")
        return None


class DoricCameraProtocol:
    """Build camera commands and decode HalleyObserver callbacks.

    The class is transport-independent: callers send ``open_session()`` first,
    pass the peer's 143-byte introduction to ``accept_peer_introduction()``,
    then send command bytes returned by methods such as ``set_position()``.
    Incoming post-negotiation TCP data is passed to ``feed_data()``.
    """

    __slots__ = (
        "_decoder",
        "_introduction",
        "_peer_introduction",
        "_services",
        "_object_id",
        "_observer_object_id",
    )

    def __init__(
        self,
        *,
        object_id: int = 1,
        observer_object_id: int = 1,
        max_frame_size: int = DEFAULT_MAX_FRAME_SIZE,
        introduction: TypeIntroduction = DEFAULT_INTRODUCTION,
    ) -> None:
        if object_id < 0 or observer_object_id < 0:
            raise ValueError("DORIC object IDs cannot be negative")
        self._decoder = DoricFrameDecoder(max_frame_size=max_frame_size)
        self._introduction = introduction
        self._peer_introduction: TypeIntroduction | None = None
        self._services = derive_services(introduction)
        self._object_id = object_id
        self._observer_object_id = observer_object_id

    @property
    def peer_introduction(self) -> TypeIntroduction | None:
        return self._peer_introduction

    @property
    def services(self) -> ProtocolServices:
        return self._services

    def open_session(self) -> bytes:
        """Return salutation and local type introduction."""
        return encode_introduction(self._introduction)

    def accept_peer_introduction(self, data: bytes) -> TypeIntroduction:
        introduction = decode_introduction(data)
        self._peer_introduction = introduction
        return introduction

    def initial_commands(self) -> tuple[bytes, ...]:
        """Subscribe for callbacks, then request initial camera state."""
        return (
            self.command(HalleyControllerMethod.SUBSCRIBE, UVAR.encode(self._observer_object_id)),
            self.get_status(),
            self.get_position(),
            self.get_capabilities(),
        )

    def command(
        self,
        method: HalleyControllerMethod | int,
        parameters: bytes = b"",
    ) -> bytes:
        """Build one HalleyController invocation frame."""
        method_id = int(method)
        if method_id <= 0:
            raise ValueError("method ID must be greater than zero")
        return encode_invocation(
            Invocation(
                service_type_id=self._services.halley_controller,
                object_id=self._object_id,
                method_id=method_id,
                parameters=parameters,
            )
        )

    def configure(self, config: CameraConfig) -> bytes:
        return self.command(HalleyControllerMethod.CONFIGURE, CAMERA_CONFIG_CODEC.encode(config))

    def pan_tilt_optical_digital(
        self,
        pan: float,
        tilt: float,
        optical_zoom: float,
        digital_zoom: float,
    ) -> bytes:
        parameters = b"".join(
            FLOAT32.encode(value)
            for value in (pan, tilt, optical_zoom, digital_zoom)
        )
        return self.command(
            HalleyControllerMethod.PAN_TILT_OPTICAL_DIGITAL,
            parameters,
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
    ) -> bytes:
        parameters = bytearray()
        for present, value in (
            (pan_present, pan),
            (tilt_present, tilt),
            (optical_zoom_present, optical_zoom),
            (digital_zoom_present, digital_zoom),
        ):
            parameters.extend(BOOL.encode(present))
            parameters.extend(SVAR.encode(value))
        return self.command(
            HalleyControllerMethod.PAN_TILT_OPTICAL_DIGITAL_STEP,
            bytes(parameters),
        )

    def set_focus_distance(self, distance: float) -> bytes:
        return self.command(
            HalleyControllerMethod.SET_FOCUS_DISTANCE,
            FLOAT32.encode(distance),
        )

    def hunter_crop(self, x: int, y: int, width: int, height: int) -> bytes:
        parameters = b"".join(SVAR.encode(value) for value in (x, y, width, height))
        return self.command(HalleyControllerMethod.HUNTER_CROP, parameters)

    def enable_hunter_mode(self) -> bytes:
        return self.command(HalleyControllerMethod.ENABLE_HUNTER_MODE)

    def disable_hunter_mode(self) -> bytes:
        return self.command(HalleyControllerMethod.DISABLE_HUNTER_MODE)

    def show_osd_text(
        self,
        text: str,
        x: int,
        y: int,
        width: int,
        height: int,
    ) -> bytes:
        parameters = STRING.encode(text) + b"".join(
            SVAR.encode(value) for value in (x, y, width, height)
        )
        return self.command(HalleyControllerMethod.OSD_SHOW_TEXT, parameters)

    def draw_osd_square(
        self,
        x: int,
        y: int,
        width: int,
        height: int,
        *,
        visible: bool = True,
    ) -> bytes:
        parameters = b"".join(
            SVAR.encode(value) for value in (x, y, width, height)
        ) + BOOL.encode(visible)
        return self.command(HalleyControllerMethod.OSD_DRAW_SQUARE, parameters)

    def clear_osd(self) -> bytes:
        return self.command(HalleyControllerMethod.OSD_CLEAR)

    def set_system_led(self, state: int) -> bytes:
        return self.command(HalleyControllerMethod.SET_SYSTEM_LED, SVAR.encode(state))

    def convert_preset_position(self, pan: int, tilt: int, zoom: int) -> bytes:
        parameters = b"".join(SVAR.encode(value) for value in (pan, tilt, zoom))
        return self.command(HalleyControllerMethod.CONVERT_PRESET_POSITION, parameters)

    def enable_speakertrack(self) -> bytes:
        return self.command(HalleyControllerMethod.ENABLE_SPEAKERTRACK)

    def disable_speakertrack(self) -> bytes:
        return self.command(HalleyControllerMethod.DISABLE_SPEAKERTRACK)

    def start_face_detection(self) -> bytes:
        return self.command(HalleyControllerMethod.START_FACE_DETECTION)

    def set_position(self, position: CameraPositionSet) -> bytes:
        return self.command(
            HalleyControllerMethod.SET_PTZF,
            CAMERA_POSITION_SET_CODEC.encode(position),
        )

    def get_status(self) -> bytes:
        return self.command(HalleyControllerMethod.GET_STATUS)

    def get_position(self) -> bytes:
        return self.command(HalleyControllerMethod.GET_POSITION)

    def get_capabilities(self) -> bytes:
        return self.command(HalleyControllerMethod.GET_CAPABILITIES)

    def ramp_left(self, speed: int) -> bytes:
        return self._speed_command(HalleyControllerMethod.RAMP_LEFT, speed)

    def ramp_right(self, speed: int) -> bytes:
        return self._speed_command(HalleyControllerMethod.RAMP_RIGHT, speed)

    def ramp_up(self, speed: int) -> bytes:
        return self._speed_command(HalleyControllerMethod.RAMP_UP, speed)

    def ramp_down(self, speed: int) -> bytes:
        return self._speed_command(HalleyControllerMethod.RAMP_DOWN, speed)

    def ramp_up_left(self, pan_speed: int, tilt_speed: int) -> bytes:
        return self._dual_speed_command(
            HalleyControllerMethod.RAMP_UP_LEFT,
            pan_speed,
            tilt_speed,
        )

    def ramp_up_right(self, pan_speed: int, tilt_speed: int) -> bytes:
        return self._dual_speed_command(
            HalleyControllerMethod.RAMP_UP_RIGHT,
            pan_speed,
            tilt_speed,
        )

    def ramp_down_left(self, pan_speed: int, tilt_speed: int) -> bytes:
        return self._dual_speed_command(
            HalleyControllerMethod.RAMP_DOWN_LEFT,
            pan_speed,
            tilt_speed,
        )

    def ramp_down_right(self, pan_speed: int, tilt_speed: int) -> bytes:
        return self._dual_speed_command(
            HalleyControllerMethod.RAMP_DOWN_RIGHT,
            pan_speed,
            tilt_speed,
        )

    def ramp_pan_tilt_stop(self) -> bytes:
        return self.command(HalleyControllerMethod.RAMP_PT_STOP)

    def pan_tilt_reset(self) -> bytes:
        return self.command(HalleyControllerMethod.PAN_TILT_RESET)

    def zoom_in(self, speed: int) -> bytes:
        return self._speed_command(HalleyControllerMethod.RAMP_ZOOM_IN, speed)

    def zoom_out(self, speed: int) -> bytes:
        return self._speed_command(HalleyControllerMethod.RAMP_ZOOM_OUT, speed)

    def zoom_stop(self) -> bytes:
        return self.command(HalleyControllerMethod.RAMP_ZOOM_STOP)

    def zoom_reset(self) -> bytes:
        return self.command(HalleyControllerMethod.ZOOM_RESET)

    def focus_near(self, speed: int) -> bytes:
        return self._speed_command(HalleyControllerMethod.FOCUS_NEAR, speed)

    def focus_far(self, speed: int) -> bytes:
        return self._speed_command(HalleyControllerMethod.FOCUS_FAR, speed)

    def focus_stop(self) -> bytes:
        return self.command(HalleyControllerMethod.FOCUS_STOP)

    def focus_reset(self) -> bytes:
        return self.command(HalleyControllerMethod.FOCUS_RESET)

    def trigger_autofocus(self) -> bytes:
        return self.command(HalleyControllerMethod.FOCUS_TRIGGER_AUTO)

    def set_focus_logging(self, level: int) -> bytes:
        return self.command(HalleyControllerMethod.FOCUS_LOGGING, SVAR.encode(level))

    def set_call_led(self, state: CallLedState) -> bytes:
        return self.command(HalleyControllerMethod.SET_CALL_LED, UVAR.encode(int(state)))

    def power_on(self) -> bytes:
        return self.command(HalleyControllerMethod.POWER_ON)

    def power_off(self) -> bytes:
        return self.command(HalleyControllerMethod.POWER_OFF)

    def reboot(self) -> bytes:
        return self.command(HalleyControllerMethod.REBOOT)

    def feed_data(self, data: bytes) -> list[IncomingMessage]:
        """Decode zero or more complete post-negotiation messages."""
        messages: list[IncomingMessage] = []
        for body in self._decoder.feed(data):
            invocation = decode_invocation(body)
            if invocation.service_type_id == self._services.halley_observer:
                messages.append(self._decode_halley_callback(invocation))
            else:
                messages.append(invocation)
        return messages

    def _speed_command(self, method: HalleyControllerMethod, speed: int) -> bytes:
        if speed < 0:
            raise ValueError("camera speed cannot be negative")
        return self.command(method, SVAR.encode(speed))

    def _dual_speed_command(
        self,
        method: HalleyControllerMethod,
        first_speed: int,
        second_speed: int,
    ) -> bytes:
        if first_speed < 0 or second_speed < 0:
            raise ValueError("camera speeds cannot be negative")
        return self.command(
            method,
            SVAR.encode(first_speed) + SVAR.encode(second_speed),
        )

    @staticmethod
    def _decode_model(
        codec: StructCodec,
        cursor: DecodeCursor,
        expected: type[CameraPtzf]
        | type[CameraMalfunction]
        | type[SourcePhysicalAddress]
        | type[CameraStatus]
        | type[CameraPosition]
        | type[CameraCapabilities]
        | type[FaceDetection],
    ) -> object:
        return decode_as(codec, cursor, expected)

    def _decode_halley_callback(self, invocation: Invocation) -> DoricCallback:
        try:
            method = HalleyObserverMethod(invocation.method_id)
        except ValueError as error:
            raise DoricProtocolError(
                f"unknown HalleyObserver method {invocation.method_id}"
            ) from error

        cursor = DecodeCursor(invocation.parameters)
        payload: object | None
        if method in (
            HalleyObserverMethod.CAMERA_PTZF,
            HalleyObserverMethod.CONVERTED_PRESET_POSITION,
        ):
            payload = self._decode_model(CAMERA_PTZF_CODEC, cursor, CameraPtzf)
        elif method is HalleyObserverMethod.CAMERA_MALFUNCTION:
            payload = self._decode_model(
                CAMERA_MALFUNCTION_CODEC,
                cursor,
                CameraMalfunction,
            )
        elif method is HalleyObserverMethod.FACES:
            count = decode_as(UVAR, cursor, int)
            payload = tuple(
                self._decode_model(FACE_DETECTION_CODEC, cursor, FaceDetection)
                for _ in range(count)
            )
        elif method is HalleyObserverMethod.MOTION_REPORT:
            count = decode_as(UVAR, cursor, int)
            payload = tuple(decode_as(BOOL, cursor, bool) for _ in range(count))
        elif method is HalleyObserverMethod.SOURCE_PHYSICAL_ADDRESS:
            payload = self._decode_model(
                SOURCE_PHYSICAL_ADDRESS_CODEC,
                cursor,
                SourcePhysicalAddress,
            )
        elif method is HalleyObserverMethod.STATUS:
            payload = self._decode_model(CAMERA_STATUS_CODEC, cursor, CameraStatus)
        elif method is HalleyObserverMethod.POSITION:
            payload = self._decode_model(CAMERA_POSITION_CODEC, cursor, CameraPosition)
        elif method is HalleyObserverMethod.CAPABILITIES:
            payload = self._decode_model(
                CAMERA_CAPABILITIES_CODEC,
                cursor,
                CameraCapabilities,
            )
        elif method is HalleyObserverMethod.VIDEO_FORMAT:
            payload = decode_as(SVAR, cursor, int)
        elif method is HalleyObserverMethod.INFRARED:
            payload = decode_as(BYTE, cursor, int)
        else:
            payload = None
        cursor.require_end(f"HalleyObserver.{method.name}")
        # Each dynamic struct codec validates the concrete callback model above.
        typed_payload = cast(CallbackPayload, payload)
        return DoricCallback(
            method=method,
            payload=typed_payload,
            object_id=invocation.object_id,
        )
