"""Typed DORIC interfaces, messages, and declarative struct schemas."""

from dataclasses import dataclass
from enum import IntEnum

from cisco_camera_visca.doric.binary import (
    BOOL,
    FLOAT32,
    STRING,
    SVAR,
    UVAR,
    Field,
    StructCodec,
)


class HalleyControllerMethod(IntEnum):
    SUBSCRIBE = 0x01
    PAN_TILT_OPTICAL_DIGITAL = 0x02
    PAN_TILT_OPTICAL_DIGITAL_STEP = 0x03
    SET_FOCUS_DISTANCE = 0x04
    HUNTER_CROP = 0x05
    ENABLE_HUNTER_MODE = 0x06
    DISABLE_HUNTER_MODE = 0x07
    OSD_SHOW_TEXT = 0x08
    OSD_DRAW_SQUARE = 0x09
    OSD_CLEAR = 0x0A
    SET_SYSTEM_LED = 0x0B
    SET_CALL_LED = 0x0C
    CONVERT_PRESET_POSITION = 0x0D
    ENABLE_SPEAKERTRACK = 0x0E
    DISABLE_SPEAKERTRACK = 0x0F
    START_FACE_DETECTION = 0x10
    REBOOT = 0x11
    CONFIGURE = 0x12
    SET_PTZF = 0x13
    GET_STATUS = 0x14
    GET_POSITION = 0x15
    GET_CAPABILITIES = 0x16
    RAMP_LEFT = 0x17
    RAMP_RIGHT = 0x18
    RAMP_UP = 0x19
    RAMP_DOWN = 0x1A
    RAMP_UP_LEFT = 0x1B
    RAMP_UP_RIGHT = 0x1C
    RAMP_DOWN_LEFT = 0x1D
    RAMP_DOWN_RIGHT = 0x1E
    RAMP_PT_STOP = 0x1F
    PAN_TILT_RESET = 0x20
    RAMP_ZOOM_IN = 0x21
    RAMP_ZOOM_OUT = 0x22
    RAMP_ZOOM_STOP = 0x23
    ZOOM_RESET = 0x24
    FOCUS_NEAR = 0x25
    FOCUS_FAR = 0x26
    FOCUS_STOP = 0x27
    FOCUS_RESET = 0x28
    FOCUS_TRIGGER_AUTO = 0x29
    FOCUS_LOGGING = 0x2A
    POWER_ON = 0x2B
    POWER_OFF = 0x2C


class HalleyObserverMethod(IntEnum):
    CAMERA_PTZF = 0x01
    CONVERTED_PRESET_POSITION = 0x02
    CAMERA_MALFUNCTION = 0x03
    FACES = 0x04
    INVALID_GAIN = 0x05
    MOTION_REPORT = 0x06
    SOURCE_PHYSICAL_ADDRESS = 0x07
    CONFIG_COMPLETE = 0x08
    STATUS = 0x09
    POSITION = 0x0A
    CAPABILITIES = 0x0B
    POWER_ON_COMPLETE = 0x0C
    VIDEO_FORMAT = 0x0D
    INFRARED = 0x0E


class CallLedState(IntEnum):
    ON = 0
    OFF = 1
    BLINK = 2


@dataclass(frozen=True, slots=True)
class Invocation:
    service_type_id: int
    object_id: int
    method_id: int
    parameters: bytes = b""


@dataclass(frozen=True, slots=True)
class TypeIntroduction:
    receive_types: tuple[bytes, ...]
    transmit_types: tuple[bytes, ...]


@dataclass(frozen=True, slots=True)
class CameraPositionSet:
    pan: int = 0
    pan_present: bool = False
    tilt: int = 0
    tilt_present: bool = False
    zoom: int = 0
    zoom_present: bool = False
    focus: int = 0
    focus_present: bool = False

    @classmethod
    def from_optional(
        cls,
        *,
        pan: int | None = None,
        tilt: int | None = None,
        zoom: int | None = None,
        focus: int | None = None,
    ) -> "CameraPositionSet":
        """Create an update where ``None`` leaves an axis unchanged."""
        return cls(
            pan=pan or 0,
            pan_present=pan is not None,
            tilt=tilt or 0,
            tilt_present=tilt is not None,
            zoom=zoom or 0,
            zoom_present=zoom is not None,
            focus=focus or 0,
            focus_present=focus is not None,
        )


@dataclass(frozen=True, slots=True)
class CameraConfig:
    brightness_auto: bool
    brightness_level: int
    whitebalance_auto: bool
    whitebalance_level: int
    focus_mode: int
    backlight_on: bool
    exposure_compensation_level: int
    mirror_mode: int
    flip_mode: int
    gamma_auto: bool
    gamma_level: int
    ir_mode_on: bool
    power_line_frequency_mode: int
    video_format: int
    reserved: bool = False


@dataclass(frozen=True, slots=True)
class CameraStatus:
    flipped: bool
    mirrored: bool
    focus_mode: int
    powered: bool
    upside_down: bool


@dataclass(frozen=True, slots=True)
class CameraCapabilities:
    camera_id: int
    serial_number: str
    software_id: str
    pan_min: int
    pan_max: int
    tilt_min: int
    tilt_max: int
    zoom_min: int
    zoom_max: int
    focus_min: int
    focus_max: int


@dataclass(frozen=True, slots=True)
class SourcePhysicalAddress:
    a: int
    b: int
    c: int
    d: int


@dataclass(frozen=True, slots=True)
class FaceDetection:
    field0: int
    field1: int
    field2: int
    field3: int
    field4: int


@dataclass(frozen=True, slots=True)
class CameraPtzf:
    pan: float
    tilt: float
    optical_zoom: float
    digital_zoom: float


@dataclass(frozen=True, slots=True)
class CameraMalfunction:
    message: str
    code: int
    fatal: bool


@dataclass(frozen=True, slots=True)
class CameraPosition:
    pan: int
    tilt: int
    zoom: int
    focus: int


CallbackPayload = (
    CameraPtzf
    | CameraMalfunction
    | tuple[FaceDetection, ...]
    | tuple[bool, ...]
    | SourcePhysicalAddress
    | CameraStatus
    | CameraPosition
    | CameraCapabilities
    | int
    | None
)


@dataclass(frozen=True, slots=True)
class DoricCallback:
    method: HalleyObserverMethod
    payload: CallbackPayload
    object_id: int


CAMERA_POSITION_SET_CODEC = StructCodec(
    CameraPositionSet,
    (
        Field("pan", SVAR),
        Field("pan_present", BOOL),
        Field("tilt", SVAR),
        Field("tilt_present", BOOL),
        Field("zoom", SVAR),
        Field("zoom_present", BOOL),
        Field("focus", SVAR),
        Field("focus_present", BOOL),
    ),
)

CAMERA_CONFIG_CODEC = StructCodec(
    CameraConfig,
    (
        Field("brightness_auto", BOOL),
        Field("brightness_level", SVAR),
        Field("whitebalance_auto", BOOL),
        Field("whitebalance_level", SVAR),
        Field("focus_mode", UVAR),
        Field("backlight_on", BOOL),
        Field("exposure_compensation_level", SVAR),
        Field("mirror_mode", SVAR),
        Field("flip_mode", SVAR),
        Field("gamma_auto", BOOL),
        Field("gamma_level", SVAR),
        Field("ir_mode_on", BOOL),
        Field("power_line_frequency_mode", SVAR),
        Field("video_format", SVAR),
        Field("reserved", BOOL),
    ),
)

CAMERA_STATUS_CODEC = StructCodec(
    CameraStatus,
    (
        Field("flipped", BOOL),
        Field("mirrored", BOOL),
        Field("focus_mode", UVAR),
        Field("powered", BOOL),
        Field("upside_down", BOOL),
    ),
)

CAMERA_CAPABILITIES_CODEC = StructCodec(
    CameraCapabilities,
    (
        Field("camera_id", SVAR),
        Field("serial_number", STRING),
        Field("software_id", STRING),
        Field("pan_min", SVAR),
        Field("pan_max", SVAR),
        Field("tilt_min", SVAR),
        Field("tilt_max", SVAR),
        Field("zoom_min", SVAR),
        Field("zoom_max", SVAR),
        Field("focus_min", SVAR),
        Field("focus_max", SVAR),
    ),
)

SOURCE_PHYSICAL_ADDRESS_CODEC = StructCodec(
    SourcePhysicalAddress,
    (Field("a", SVAR), Field("b", SVAR), Field("c", SVAR), Field("d", SVAR)),
)

FACE_DETECTION_CODEC = StructCodec(
    FaceDetection,
    (
        Field("field0", SVAR),
        Field("field1", SVAR),
        Field("field2", SVAR),
        Field("field3", SVAR),
        Field("field4", SVAR),
    ),
)

CAMERA_PTZF_CODEC = StructCodec(
    CameraPtzf,
    (
        Field("pan", FLOAT32),
        Field("tilt", FLOAT32),
        Field("optical_zoom", FLOAT32),
        Field("digital_zoom", FLOAT32),
    ),
)

CAMERA_MALFUNCTION_CODEC = StructCodec(
    CameraMalfunction,
    (Field("message", STRING), Field("code", SVAR), Field("fatal", BOOL)),
)

CAMERA_POSITION_CODEC = StructCodec(
    CameraPosition,
    (
        Field("pan", SVAR),
        Field("tilt", SVAR),
        Field("zoom", SVAR),
        Field("focus", SVAR),
    ),
)
