"""Declarative binary codecs for the recovered DORIC wire format.

ByteChomp inspired this small codec layer, but DORIC needs dynamic blobs and
custom big-endian signed/unsigned varints that ByteChomp's fixed ``struct``
schemas cannot represent.
"""

import struct
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Protocol, TypeVar, cast


class DoricProtocolError(ValueError):
    """Raised when bytes violate the recovered DORIC wire format."""


class DecodeCursor:
    """Bounds-checked cursor over one DORIC message body."""

    __slots__ = ("_data", "_offset")

    def __init__(self, data: bytes | bytearray | memoryview) -> None:
        self._data = memoryview(data)
        self._offset = 0

    @property
    def offset(self) -> int:
        return self._offset

    @property
    def remaining(self) -> int:
        return len(self._data) - self._offset

    def read(self, size: int) -> bytes:
        if size < 0:
            raise DoricProtocolError("read size cannot be negative")
        end = self._offset + size
        if end > len(self._data):
            raise DoricProtocolError(
                f"truncated value at offset {self._offset}: need {size} bytes, "
                f"have {self.remaining}"
            )
        value = bytes(self._data[self._offset:end])
        self._offset = end
        return value

    def read_byte(self) -> int:
        return self.read(1)[0]

    def require_end(self, context: str = "value") -> None:
        if self.remaining:
            raise DoricProtocolError(
                f"{context} has {self.remaining} trailing byte(s) at offset {self._offset}"
            )


class ValueCodec(Protocol):
    """Runtime codec used by declarative struct fields."""

    def encode(self, value: object) -> bytes: ...

    def decode(self, cursor: DecodeCursor) -> object: ...


class UnsignedVarIntCodec:
    """Big-endian base-128 unsigned integer codec."""

    def encode(self, value: object) -> bytes:
        if type(value) is not int:
            raise TypeError("unsigned varint requires int")
        if value < 0:
            raise ValueError("unsigned varint cannot encode a negative value")
        if value == 0:
            return b"\x00"

        groups: list[int] = []
        while value:
            groups.append(value & 0x7F)
            value >>= 7
        groups.reverse()
        for index in range(len(groups) - 1):
            groups[index] |= 0x80
        return bytes(groups)

    def decode(self, cursor: DecodeCursor) -> object:
        value = 0
        for _ in range(10):
            byte = cursor.read_byte()
            value = (value << 7) | (byte & 0x7F)
            if not byte & 0x80:
                return value
        raise DoricProtocolError("unsigned varint exceeds 10 bytes")


class SignedVarIntCodec:
    """DORIC sign-magnitude, big-endian base-128 integer codec."""

    def encode(self, value: object) -> bytes:
        if type(value) is not int:
            raise TypeError("signed varint requires int")
        negative = value < 0
        magnitude = abs(value)
        groups: list[int] = []
        while magnitude >= 0x40:
            groups.append(magnitude & 0x7F)
            magnitude >>= 7

        first = magnitude | (0x40 if negative else 0)
        groups.reverse()
        if not groups:
            return bytes([first])

        output = bytearray([first | 0x80])
        for index, group in enumerate(groups):
            if index != len(groups) - 1:
                group |= 0x80
            output.append(group)
        return bytes(output)

    def decode(self, cursor: DecodeCursor) -> object:
        byte = cursor.read_byte()
        negative = bool(byte & 0x40)
        magnitude = byte & 0x3F
        for _ in range(9):
            if not byte & 0x80:
                return -magnitude if negative and magnitude else magnitude
            byte = cursor.read_byte()
            magnitude = (magnitude << 7) | (byte & 0x7F)
        if byte & 0x80:
            raise DoricProtocolError("signed varint exceeds 10 bytes")
        return -magnitude if negative and magnitude else magnitude


class BooleanCodec:
    def encode(self, value: object) -> bytes:
        if type(value) is not bool:
            raise TypeError("boolean codec requires bool")
        return b"\x01" if value else b"\x00"

    def decode(self, cursor: DecodeCursor) -> object:
        return bool(cursor.read_byte())


class RawByteCodec:
    def encode(self, value: object) -> bytes:
        if type(value) is not int:
            raise TypeError("raw byte codec requires int")
        if not 0 <= value <= 0xFF:
            raise ValueError("raw byte must be in range 0..255")
        return bytes([value])

    def decode(self, cursor: DecodeCursor) -> object:
        return cursor.read_byte()


class Float32Codec:
    def encode(self, value: object) -> bytes:
        if not isinstance(value, (int, float)) or isinstance(value, bool):
            raise TypeError("float32 codec requires int or float")
        return struct.pack(">f", value)

    def decode(self, cursor: DecodeCursor) -> object:
        return struct.unpack(">f", cursor.read(4))[0]


class Int32Codec:
    def encode(self, value: object) -> bytes:
        if type(value) is not int:
            raise TypeError("int32 codec requires int")
        return struct.pack(">i", value)

    def decode(self, cursor: DecodeCursor) -> object:
        return struct.unpack(">i", cursor.read(4))[0]


class BlobCodec:
    def encode(self, value: object) -> bytes:
        if not isinstance(value, bytes):
            raise TypeError("blob codec requires bytes")
        return UVAR.encode(len(value)) + value

    def decode(self, cursor: DecodeCursor) -> object:
        length = decode_as(UVAR, cursor, int)
        return cursor.read(length)


class StringCodec:
    def encode(self, value: object) -> bytes:
        if not isinstance(value, str):
            raise TypeError("string codec requires str")
        return BLOB.encode(value.encode("utf-8"))

    def decode(self, cursor: DecodeCursor) -> object:
        raw = decode_as(BLOB, cursor, bytes)
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as error:
            raise DoricProtocolError(f"invalid UTF-8 string: {error}") from error


@dataclass(frozen=True, slots=True)
class Field:
    """Dataclass attribute and its wire codec."""

    name: str
    codec: ValueCodec


Model = TypeVar("Model")


class StructCodec:
    """Declarative codec for a dataclass-like model."""

    __slots__ = ("_factory", "_fields")

    def __init__(self, factory: Callable[..., Model], fields: Iterable[Field]) -> None:
        self._factory = factory
        self._fields = tuple(fields)

    def encode(self, value: object) -> bytes:
        output = bytearray()
        for field in self._fields:
            try:
                field_value = getattr(value, field.name)
            except AttributeError as error:
                raise TypeError(f"value has no field {field.name!r}") from error
            output.extend(field.codec.encode(field_value))
        return bytes(output)

    def decode(self, cursor: DecodeCursor) -> object:
        values = {field.name: field.codec.decode(cursor) for field in self._fields}
        # The field schema supplies the dynamically checked constructor values.
        return self._factory(**values)


UVAR = UnsignedVarIntCodec()
SVAR = SignedVarIntCodec()
BOOL = BooleanCodec()
BYTE = RawByteCodec()
FLOAT32 = Float32Codec()
INT32 = Int32Codec()
BLOB = BlobCodec()
STRING = StringCodec()

Expected = TypeVar("Expected")


def decode_as(codec: ValueCodec, cursor: DecodeCursor, expected: type[Expected]) -> Expected:
    """Decode and enforce the expected runtime model type."""
    value = codec.decode(cursor)
    if not isinstance(value, expected):
        raise DoricProtocolError(
            f"codec returned {type(value).__name__}; expected {expected.__name__}"
        )
    return cast(Expected, value)


def decode_exact(codec: ValueCodec, data: bytes, expected: type[Expected]) -> Expected:
    """Decode one value and reject trailing bytes."""
    cursor = DecodeCursor(data)
    value = decode_as(codec, cursor, expected)
    cursor.require_end(expected.__name__)
    return value
