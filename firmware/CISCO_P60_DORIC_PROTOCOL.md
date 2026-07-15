# Cisco Precision 60 DORIC Protocol

**Reverse-engineering draft for verification**  
**Target firmware:** `HC9.15.0.11 aec227943ed 2021-01-28`  
**Camera family observed:** Cisco Precision 60 / Halley (`102110` variants)  
**Application binary:** 32-bit little-endian ARM EABI5 Linux, unstripped  
**Document date:** 2026-07-14  
**Status:** Substantial wire format recovered; live bidirectional verification still recommended

## 1. Evidence and confidence notation

This document is based on two independent evidence sources:

- **[C] Capture verified:** decoded from the complete client-to-camera application stream in `doric_session.bin`. The parser consumes the stream exactly through EOF and reconstructs the uploaded package with the expected byte count and SHA-256.
- **[S] Static verified:** recovered from named functions, generated stubs, serializers and implementations in the unstripped ARM firmware binary `main.bin`.
- **[I] Inferred:** semantic naming or behaviour inferred from surrounding code and strings but not yet confirmed with a controlled live capture.

Where a field is marked unknown, its wire type and position are known but its meaning is not.

### Reference hashes

| Artifact | Size | SHA-256 |
|---|---:|---|
| `doric_session.bin` | 42,602,407 | `6f8d8a7ac14f2705ced8d1f7d0922929d7078e5f4253b0f16e161b9ec54f666b` |
| Reassembled `/mnt/base/active/peripherals/halley.pkg` | 42,595,529 | `7cd7e72f9bc278f2f8c33c13d146f9e55189665cb2c47450dbde0c479707a68c` |

## 2. Protocol overview

DORIC is a compact binary RPC protocol carried inside TLS. It is not VISCA and it is not the Cisco codec xAPI. The codec exposes xAPI externally and translates those operations into DORIC invocations sent to the camera.

```text
controller / codec                         Precision 60 camera
------------------                         -------------------
TCP connection --------------------------> TCP 13496
TLS handshake <--------------------------> TLS server
"DORIC\n\x1b" ---------------------------> application salutation
framed type introduction ----------------> receive/transmit interface hashes
camera introduction <--------------------- corresponding peer introduction
framed RPC invocations ------------------> HalleyController / SoftwareUpdater
framed RPC callbacks <-------------------- HalleyObserver / SoftwareUpdateObserver
```

**Important:** `doric_session.bin` is the decrypted **codec-to-camera application byte stream**, not a TLS capture. It therefore contains the client salutation, client type introduction and client invocations, but not the camera-to-codec replies.

## 3. Transport and top-level framing

### 3.1 TCP/TLS

| Property | Value | Evidence |
|---|---|---|
| TCP port | `13496` (`0x34B8`) | [S] DORIC server binary and connection code |
| Transport security | TLS | [S/C] client implementation and captured post-TLS stream |
| Application framing | Length-prefixed messages | [S/C] `Bus::sendPacket`, full capture parse |
| TLS version/cipher | Not yet specified | Requires live handshake capture |

A separate service named CPPMF uses TCP `13491`; that protocol is outside the scope of this document.

### 3.2 Salutation

The first seven application bytes are fixed:

```hex
44 4f 52 49 43 0a 1b
```

```text
D O R I C \n ESC
```

That is the byte string:

```python
b"DORIC\n\x1b"
```

After this salutation, all messages use the same unsigned-varint length framing.

### 3.3 Frame format

```text
+-------------------------------+------------------------+
| body_length : UVARINT_BE      | body : body_length B   |
+-------------------------------+------------------------+
```

There is no fixed frame header and no checksum at this layer. The body interpretation depends on the current bus/session state:

1. Type introduction during negotiation.
2. Invocation envelope once negotiation is complete.

The complete reference capture parses into **656 frames** after the seven-byte salutation and ends exactly at EOF.

## 4. Primitive serialization

DORIC uses a custom compact serializer. No padding or alignment bytes occur on the wire.

### 4.1 Unsigned integer: `UVARINT_BE`

Unsigned values use **big-endian base-128 varints**:

- Bits `6..0` carry data.
- Bit `7` indicates another byte follows.
- Most-significant seven-bit group appears first.

```text
value = 0
for each byte:
    value = (value << 7) | (byte & 0x7f)
    stop when (byte & 0x80) == 0
```

| Value | Encoding |
|---:|---|
| 0 | `00` |
| 1 | `01` |
| 127 | `7f` |
| 128 | `81 00` |
| 134 | `81 06` |
| 16,383 | `ff 7f` |
| 16,384 | `81 80 00` |
| 65,536 | `84 80 00` |
| 65,543 | `84 80 07` |

Used for frame lengths, service/object/method IDs, collection counts, string/blob lengths and unsigned enums.

### 4.2 Signed integer: `SVARINT_SM_BE`

Signed values use a **sign-magnitude, big-endian base-128 varint**. This is neither zigzag nor two's-complement LEB128.

First byte:

```text
bit 7       continuation
bit 6       sign: 1 = negative
bits 5..0   most-significant six magnitude bits
```

Continuation bytes:

```text
bit 7       continuation
bits 6..0   next seven magnitude bits
```

| Value | Encoding |
|---:|---|
| 0 | `00` |
| +63 | `3f` |
| -63 | `7f` |
| +64 | `80 40` |
| -64 | `c0 40` |
| +128 | `81 00` |
| -128 | `c1 00` |
| +1,000 | `87 68` |
| -500 | `c3 74` |
| +5,000 | `a7 08` |
| 42,595,529 | `94 a7 e9 49` |

Negative zero is not meaningfully distinct and should be encoded as `00`.

### 4.3 Other primitives

| Type | Wire representation |
|---|---|
| `bool` | One byte. Encoder uses `00` false, `01` true; decoder treats any non-zero byte as true. |
| `uint8_t` / character | One raw byte. |
| `int32_t` | Four-byte signed value, big-endian. |
| `float` | IEEE-754 binary32, big-endian byte order. |
| `string` | `UVARINT_BE(byte_length) || raw bytes`; no NUL terminator. |
| binary blob | Same representation as string; data need not be UTF-8. |
| `vector<T>` | `UVARINT_BE(element_count) || element[0] ...`. |
| `vector<uint8_t>` | Count followed by contiguous raw bytes. |
| `vector<bool>` | Count followed by one byte per boolean. |
| `set<string>` | Count followed by length-prefixed strings in `std::set` ordering. |

## 5. Type introduction and negotiated service IDs

### 5.1 Introduction body

The first framed body after the salutation contains two serialized `set<string>` values:

```text
receive_type_hashes : set<string>
transmit_type_hashes: set<string>
```

Each “string” is exactly 32 binary bytes and appears to be a stable interface/type identifier.

The reference introduction is:

```text
02                                      receive type count
20 <32-byte SoftwareUpdater hash>
20 <32-byte HalleyController hash>
02                                      transmit type count
20 <32-byte HalleyObserver hash>
20 <32-byte SoftwareUpdateObserver hash>
```

Its body is 134 bytes. The length prefix is `81 06`, so the complete initial client introduction is:

```text
7-byte salutation + 2-byte length + 134-byte body = 143 bytes
```

### 5.2 Recovered type hashes

| Interface | Direction from camera's perspective | 32-byte identifier |
|---|---|---|
| `SoftwareUpdater` | camera receives calls | `142176358c1ef069ced27be3c1d796929737dbb56b479a29fcea1be6200bccfb` |
| `HalleyController` | camera receives calls | `2b2f251870aabde90fb7bd0427fe762feba01c4f41dbb48aa6c3e2af32592110` |
| `HalleyObserver` | camera transmits callbacks | `4d5a6de53873433a3088fb770e5651f0b5a5eca3cf7f0845f8d8061fc0382905` |
| `SoftwareUpdateObserver` | camera transmits callbacks | `9bab1c04b4bb64fd14210e47561c87ca88d251ede373fe956452e729e314092c` |

### 5.3 Numeric IDs in this negotiated session

| Direction | Numeric ID | Interface |
|---|---:|---|
| codec → camera | 0 | `SoftwareUpdater` |
| codec → camera | 1 | `HalleyController` |
| camera → codec | 0 | `HalleyObserver` |
| camera → codec | 1 | `SoftwareUpdateObserver` |

The IDs correspond to each negotiated set's order. A robust implementation should derive IDs from the negotiated hashes rather than hard-code them, although this mapping is stable for the recovered firmware/interface set.

## 6. Invocation envelope

After type negotiation, every invocation body begins with three unsigned varints:

```text
service_type_id : UVARINT_BE
object_id       : UVARINT_BE
method_id       : UVARINT_BE
parameters      : method-specific serialized values
```

The full wire message is:

```text
UVARINT_BE(invocation_body_length)
UVARINT_BE(service_type_id)
UVARINT_BE(object_id)
UVARINT_BE(method_id)
parameters...
```

In the reference session all type, object and method IDs are below 128, so each occupies one byte. The single service instance uses `object_id = 1`.

There is no request sequence number or response correlation field in the recovered invocation envelope. Operations are one-way dispatches; asynchronous results are delivered through observer interfaces.

### 6.1 Small no-argument command

For `HalleyController.get_status()`:

```hex
03 01 01 14
```

| Byte | Meaning |
|---|---|
| `03` | body length = 3 |
| `01` | receive service type 1 = HalleyController |
| `01` | object ID 1 |
| `14` | method ID 20 = get_status |

## 7. Struct layouts

### 7.1 `CameraPositionSet` [S]

Used by `HalleyController.set_ptzf`, method `19 / 0x13`.

```text
pan_value      : SVARINT_SM_BE
pan_present    : bool
tilt_value     : SVARINT_SM_BE
tilt_present   : bool
zoom_value     : SVARINT_SM_BE
zoom_present   : bool
focus_value    : SVARINT_SM_BE
focus_present  : bool
```

The boolean following each motor value means “apply/present” for that axis. All four value/presence pairs are always serialized, even when a field is absent.

C++ layout used to verify order:

| Offset | Field |
|---:|---|
| `0x00` | pan value |
| `0x04` | pan present |
| `0x08` | tilt value |
| `0x0c` | tilt present |
| `0x10` | zoom value |
| `0x14` | zoom present |
| `0x18` | focus value |
| `0x1c` | focus present |

Example: pan `1000`, tilt `-500`, zoom `5000`, focus omitted:

```hex
0e 01 01 13 87 68 01 c3 74 01 a7 08 01 00 00
```

The motor values are native camera motor positions. Conversions from xAPI values in the public proof-of-concept controller are application-level transforms, not part of DORIC serialization.

### 7.2 `CameraConfig` [S/I]

Used by `HalleyController.configure`, method `18 / 0x12`.

| Order | C++ offset | Field | Wire type | Confidence/notes |
|---:|---:|---|---|---|
| 1 | `0x00` | `brightness_auto` | bool | [S] |
| 2 | `0x04` | `brightness_level` | sint | [S] |
| 3 | `0x08` | `whitebalance_auto` | bool | [S] |
| 4 | `0x0c` | `whitebalance_level` | sint | [S] |
| 5 | `0x10` | `focus_mode` | uvarint enum | [S] |
| 6 | `0x14` | `backlight_on` | bool | [S] |
| 7 | `0x18` | `exposure_compensation_level` | sint | [S] |
| 8 | `0x1c` | `mirror_mode` | sint enum | [S] |
| 9 | `0x20` | `flip_mode` | sint enum | [S] |
| 10 | `0x24` | `gamma_auto` | bool | [S] |
| 11 | `0x28` | `gamma_level` | sint | [S] |
| 12 | `0x2c` | `ir_mode_on` | bool | [S] |
| 13 | `0x30` | `power_line_frequency_mode` | sint enum | [S] |
| 14 | `0x34` | `video_format` | sint enum | [S] |
| 15 | `0x38` | unknown/reserved | bool | [S wire, I meaning] not named by config dump |

Recovered enum behaviour:

- `set_call_led` is not part of this struct; its enum is documented below.
- `focus_mode`: wire values `0` and `1` are passed directly to `focusSetMode`; wire value `3` is translated to internal mode `2`; other values are rejected. Status maps internal mode `0→0`, `1→1`, `2→3`, other→`2`. Exact human names should be confirmed live.
- `mirror_mode`: `0 = on`, `1 = off`, `2 = auto` [S].
- `flip_mode`: `0 = on`, `1 = off`, `2 = auto` [S].
- `power_line_frequency_mode`: `0 = 50 Hz`, `1 = 60 Hz`, `2 = auto` [S].
- `video_format`: implementation accepts enum values `1` and `3`; exact format names are not yet mapped.

### 7.3 `CameraStatus` [S]

Returned asynchronously through `HalleyObserver.on_status`, method `9`.

```text
flipped       : bool
mirrored      : bool
focus_mode    : UVARINT_BE enum
powered       : bool
upside_down   : bool
```

| C++ offset | Field |
|---:|---|
| `0x00` | flipped |
| `0x01` | mirrored |
| `0x04` | focus mode |
| `0x08` | powered |
| `0x09` | upside down |

### 7.4 `CameraCapabilities` [S]

Returned through `HalleyObserver.on_capabilities`, method `11`.

```text
camera_id      : sint
serial_number  : string
software_id    : string
pan_min        : sint
pan_max        : sint
tilt_min       : sint
tilt_max       : sint
zoom_min       : sint
zoom_max       : sint
focus_min      : sint
focus_max      : sint
```

Motor ID mapping is statically verified:

| Internal motor ID | Motor |
|---:|---|
| 2 | pan |
| 3 | tilt |
| 4 | zoom |
| 0 | focus |

### 7.5 `SoftwareInfo` [S/C]

```text
name              : string
version_or_value  : string
```

Observed instances:

```text
("Precision 60 Camera", "HC9.15.0.11 aec227943ed 2021-01-28")
("targets", "102110,102110-1,102110-2,102110-3")
```

### 7.6 `SourcePhysicalAddress` [S]

Four signed integers, representing an HDMI/EDID physical address:

```text
a : sint
b : sint
c : sint
d : sint
```

Rendered semantically as `A.B.C.D`.

### 7.7 `FaceDetection` [S/I]

The wire struct consists of five consecutive signed integers:

```text
field0 : sint
field1 : sint
field2 : sint
field3 : sint
field4 : sint
```

The camera copies each native 20-byte `face_t` record directly into the DORIC struct before serialization. Four fields are likely rectangle coordinates/dimensions and one likely confidence or ID, but exact names are deliberately left unassigned pending controlled face-detection output.

## 8. Service method tables

### 8.1 `HalleyController` — codec → camera, service type 1

All signed `int` parameters use `SVARINT_SM_BE`; floats are big-endian binary32.

| ID | Hex | Method and wire parameters |
|---:|---:|---|
| 1 | `0x01` | `subscribe(observer_object_id:uvar)` |
| 2 | `0x02` | `pan_tilt_optical_digital(float, float, float, float)` |
| 3 | `0x03` | `pan_tilt_optical_digital_step(bool, sint, bool, sint, bool, sint, bool, sint)` |
| 4 | `0x04` | `set_focus_distance(float)` |
| 5 | `0x05` | `hunter_crop(sint, sint, sint, sint)` |
| 6 | `0x06` | `enable_hunter_mode()` |
| 7 | `0x07` | `disable_hunter_mode()` |
| 8 | `0x08` | `osd_show_text(string, sint, sint, sint, sint)` |
| 9 | `0x09` | `osd_draw_square(sint, sint, sint, sint, bool)` |
| 10 | `0x0a` | `osd_clear()` |
| 11 | `0x0b` | `set_system_led(sint)` |
| 12 | `0x0c` | `set_call_led(state:uvar)` — `0=on`, `1=off`, `2=blink` |
| 13 | `0x0d` | `convert_preset_motor_positions_to_angles_and_zoom(sint, sint, sint)` |
| 14 | `0x0e` | `enable_speakertrack_mode()` |
| 15 | `0x0f` | `disable_speakertrack_mode()` |
| 16 | `0x10` | `start_facedetection()` |
| 17 | `0x11` | `reboot()` |
| 18 | `0x12` | `configure(CameraConfig)` |
| 19 | `0x13` | `set_ptzf(CameraPositionSet)` |
| 20 | `0x14` | `get_status()` |
| 21 | `0x15` | `get_position()` |
| 22 | `0x16` | `get_capabilities()` |
| 23 | `0x17` | `ramp_left(speed:sint)` |
| 24 | `0x18` | `ramp_right(speed:sint)` |
| 25 | `0x19` | `ramp_up(speed:sint)` |
| 26 | `0x1a` | `ramp_down(speed:sint)` |
| 27 | `0x1b` | `ramp_up_left(pan_speed:sint, tilt_speed:sint)` |
| 28 | `0x1c` | `ramp_up_right(pan_speed:sint, tilt_speed:sint)` |
| 29 | `0x1d` | `ramp_down_left(pan_speed:sint, tilt_speed:sint)` |
| 30 | `0x1e` | `ramp_down_right(pan_speed:sint, tilt_speed:sint)` |
| 31 | `0x1f` | `ramp_pt_stop()` |
| 32 | `0x20` | `pan_tilt_reset()` |
| 33 | `0x21` | `ramp_zoom_in(speed:sint)` |
| 34 | `0x22` | `ramp_zoom_out(speed:sint)` |
| 35 | `0x23` | `ramp_zoom_stop()` |
| 36 | `0x24` | `zoom_reset()` |
| 37 | `0x25` | `focus_near(speed:sint)` |
| 38 | `0x26` | `focus_far(speed:sint)` |
| 39 | `0x27` | `focus_stop()` |
| 40 | `0x28` | `focus_reset()` |
| 41 | `0x29` | `focus_trigger_auto()` |
| 42 | `0x2a` | `focus_logging(level:sint)` |
| 43 | `0x2b` | `power_on()` |
| 44 | `0x2c` | `power_off()` |

Speed domains are not encoded in the protocol metadata. Cisco xAPI commonly presents `1..15`, but the native daemon's accepted range should be tested before treating that as a DORIC constraint.

### 8.2 `HalleyObserver` — camera → codec, transmit service type 0

| ID | Hex | Callback and wire parameters |
|---:|---:|---|
| 1 | `0x01` | `on_camera_ptod(float, float, float, float)` |
| 2 | `0x02` | `on_converted_preset_motor_positions_to_angles_and_zoom(float, float, float, float)` |
| 3 | `0x03` | `on_camera_malfunction(string, sint, bool)` |
| 4 | `0x04` | `on_faces(vector<FaceDetection>)` |
| 5 | `0x05` | `on_invalid_gain()` |
| 6 | `0x06` | `on_motion_report(vector<bool>)` |
| 7 | `0x07` | `on_source_physical_address(SourcePhysicalAddress)` |
| 8 | `0x08` | `on_config_complete()` |
| 9 | `0x09` | `on_status(CameraStatus)` |
| 10 | `0x0a` | `on_position(pan:sint, tilt:sint, zoom:sint, focus:sint)` |
| 11 | `0x0b` | `on_capabilities(CameraCapabilities)` |
| 12 | `0x0c` | `on_power_on_complete()` |
| 13 | `0x0d` | `on_video_format(format:sint)` |
| 14 | `0x0e` | `on_ir(code:uint8)` |

### 8.3 `SoftwareUpdater` — codec → camera, receive service type 0

| ID | Hex | Method and wire parameters |
|---:|---:|---|
| 1 | `0x01` | `subscribe(observer_object_id:uvar)` |
| 2 | `0x02` | `check_upgrade(vector<SoftwareInfo>)` |
| 3 | `0x03` | `start_download(string, string, string, string, string)` |
| 4 | `0x04` | `pause_download(string)` |
| 5 | `0x05` | `resume_download(string)` |
| 6 | `0x06` | `start_install(version:string)` |
| 7 | `0x07` | `start_upload(upload_id:sint, destination_path:string, total_size:sint)` |
| 8 | `0x08` | `upload_chunk(upload_id:sint, data:blob)` |
| 9 | `0x09` | `end_upload(upload_id:sint, version:string)` |

### 8.4 `SoftwareUpdateObserver` — camera → codec, transmit service type 1

| ID | Hex | Callback and wire parameters |
|---:|---:|---|
| 1 | `0x01` | `on_subscribe(string)` |
| 2 | `0x02` | `do_upgrade_peripheral()` |
| 3 | `0x03` | `on_download_succeeded()` |
| 4 | `0x04` | `on_download_failed(sint, string, sint)` |
| 5 | `0x05` | `on_verification_failed(string)` |
| 6 | `0x06` | `on_download_paused(string)` |
| 7 | `0x07` | `on_download_resumed(string)` |
| 8 | `0x08` | `on_install_progress(sint)` |
| 9 | `0x09` | `on_install_failed(string)` |
| 10 | `0x0a` | `on_chunk_stored(sint)` |

## 9. Packet size formulas

Let:

- `U(x)` be the encoded byte length of an unsigned varint.
- `S(x)` be the encoded byte length of a signed DORIC varint.
- `STR(x) = U(len(x)) + len(x)`.
- `P` be the total encoded parameter length.

For type/object/method IDs all below 128:

```text
body_size = 3 + P
wire_size = U(body_size) + body_size
```

General form:

```text
body_size = U(type_id) + U(object_id) + U(method_id) + P
wire_size = U(body_size) + body_size
```

### Common commands

| Command shape | Body size | Typical total wire size |
|---|---:|---:|
| No parameters | 3 | 4 |
| One small signed integer | `3 + S(v)` | 5–9 |
| Two signed integers | `3 + S(a) + S(b)` | 6–14 |
| Four floats | 19 | 20 |
| `CameraPositionSet` | `3 + Σ(S(value)+1)` over four axes | 12–28 |
| `CameraConfig` | `3 + 6 bool + 8 signed + 1 unsigned` | 19–55 |
| `CameraStatus` callback | `3 + 4 bool + U(focus_mode)` | 9–13 |
| `on_position` callback | `3 + Σ S(four motors)` | 8–24 |

The ranges above assume 32-bit values, for which signed/unsigned varints occupy at most five bytes.

## 10. Exact firmware-upload transaction in the reference capture

The stream consists of:

| Frame index | Method | Body bytes | Prefix bytes | Whole frame bytes |
|---:|---|---:|---:|---:|
| 0 | Type introduction | 134 | 2 | 136, plus preceding 7-byte salutation |
| 1 | `SoftwareUpdater.subscribe(1)` | 4 | 1 | 5 |
| 2 | `check_upgrade(...)` | 101 | 1 | 102 |
| 3 | `start_upload(...)` | 48 | 1 | 49 |
| 4–652 | 649 full `upload_chunk` calls | 65,543 each | 3 each | 65,546 each |
| 653 | final partial `upload_chunk` | 62,672 | 3 | 62,675 |
| 654 | `end_upload(...)` | 39 | 1 | 40 |
| 655 | `start_install(...)` | 38 | 1 | 39 |

Exact accounting:

```text
143
+ 5
+ 102
+ 49
+ (649 × 65,546)
+ 62,675
+ 40
+ 39
= 42,602,407 bytes
```

### 10.1 `start_upload`

Decoded body:

```text
service_type_id = 0                  SoftwareUpdater
object_id       = 1
method_id       = 7                  start_upload
upload_id       = 1
path            = "/mnt/base/active/peripherals/halley.pkg"
total_size      = 42,595,529
```

Raw frame:

```hex
30 00 01 07 01 27
2f 6d 6e 74 2f 62 61 73 65 2f 61 63 74 69 76 65
2f 70 65 72 69 70 68 65 72 61 6c 73 2f 68 61 6c
6c 65 79 2e 70 6b 67
94 a7 e9 49
```

`30` is body length 48; `27` is path length 39; `94 a7 e9 49` is signed-varint 42,595,529.

### 10.2 Full `upload_chunk`

A 65,536-byte chunk uses:

```text
body:
  service type       00                 1 byte
  object ID          01                 1 byte
  method ID          08                 1 byte
  upload ID          01                 1 byte
  blob length        84 80 00           3 bytes = 65,536
  data                                  65,536 bytes

body length          65,543
outer length         84 80 07           3 bytes = 65,543
whole frame          65,546 bytes
```

Therefore the ten bytes immediately before every full firmware chunk are:

```hex
84 80 07 00 01 08 01 84 80 00
```

These are not arbitrary separators. They are the complete outer frame length, invocation envelope, upload ID and blob length.

### 10.3 Chunk counts

```text
649 × 65,536 + 62,665 = 42,595,529 bytes
```

The final chunk has a blob length of 62,665 and a body length of 62,672.

### 10.4 Finalization

```text
end_upload(1, "HC9.15.0.11 aec227943ed 2021-01-28")
start_install("HC9.15.0.11 aec227943ed 2021-01-28")
```

## 11. Ready-to-send HalleyController examples

These examples assume the negotiated receive mapping `HalleyController = 1` and object ID `1`.

| Operation | Complete framed bytes |
|---|---|
| Get status | `03 01 01 14` |
| Get motor position | `03 01 01 15` |
| Get capabilities | `03 01 01 16` |
| Pan left, speed 5 | `04 01 01 17 05` |
| Stop pan/tilt | `03 01 01 1f` |
| Zoom in, speed 5 | `04 01 01 21 05` |
| Stop zoom | `03 01 01 23` |
| Focus near, speed 5 | `04 01 01 25 05` |
| Stop focus | `03 01 01 27` |
| Trigger autofocus | `03 01 01 29` |
| Power on | `03 01 01 2b` |
| Power off | `03 01 01 2c` |

A client should first register a local `HalleyObserver` object and invoke:

```text
HalleyController.subscribe(observer_object_id)
```

Without the observer, query methods may execute but their asynchronous status/position/capabilities callbacks have nowhere to be delivered.

## 12. Verification parser

The accompanying standard-library Python script validates the complete reference capture:

```bash
python3 doric_proto_verify.py doric_session.bin
```

Optional JSON output:

```bash
python3 doric_proto_verify.py --json doric_session.bin
```

Reassemble the verified upload:

```bash
python3 doric_proto_verify.py \
  --write-upload halley.pkg \
  doric_session.bin
```

Expected headline results:

```text
Parsed frames: 656
Frames terminate exactly at EOF: True
upload_chunk count: 650
chunk sizes: 649 × 65536, 1 × 62665
reassembled size: 42595529
reassembled SHA-256:
7cd7e72f9bc278f2f8c33c13d146f9e55189665cb2c47450dbde0c479707a68c
Verification result: PASS
```

The script also includes reusable encoders/decoders and builders for HalleyController frames.

## 13. Static evidence index

Addresses refer to the recovered `main.bin` image for this firmware.

| Address | Symbol / evidence |
|---:|---|
| `0x1975f8` | `doric::Bus::sendPacket` — serializes body length and transmits prefix + body |
| `0x198298` | `doric::Bus::sendIntroduction` |
| `0x198938` | `doric::Bus::processSalutation` |
| `0x198a80` | `doric::Bus::processInvocation` |
| `0x1a7118` | `doric::internal::DoricStub::startMessage` — type/object envelope |
| `0x19bc4c` | `Packet::serialize_bool` |
| `0x19c1ac` | `Packet::serialize_int` |
| `0x19c314` | `Packet::serialize_unsigned` |
| `0x19bd7c` | `Packet::serialize_float` |
| `0x19bce4` | `Packet::serialize_int32_t` |
| `0x19b2f8` | `Packet::serialize_uint8_t` |
| `0x19c3f8` | `Packet::serialize_string` |
| `0x19c468` | `Packet::serialize_stringset` |
| `0x1b4230` | serializer for `CameraPositionSet` |
| `0x1b4038` | serializer for `CameraConfig` |
| `0x1b3980` | serializer for `CameraStatus` |
| `0x1b364c` | serializer for `CameraCapabilities` |
| `0x1b355c` | serializer for `SourcePhysicalAddress` |
| `0x1b3f30` | serializer for `FaceDetection` |
| `0x1b4380` | serializer for `SoftwareInfo` |
| `0x18d4b4` | `HalleyControllerImpl::set_ptzf` |
| `0x18bc70` | `HalleyControllerImpl::get_status` |
| `0x18c61c` | `HalleyControllerImpl::get_position` |
| `0x18e720` | `HalleyControllerImpl::get_capabilities` |
| `0x18b8e0` | `HalleyControllerImpl::set_call_led` — enum mapping |
| `0x18f090` | `HalleyConfig::config_focus_mode` |
| `0x18f740` | `HalleyConfig::dump_config` — semantic field names |
| `0x18970c` | face detector record → DORIC callback bridge |

## 14. Items still requiring live verification

The core framing, serializers, service hashes and method IDs are strongly verified. The following remain open or version-sensitive:

1. **Full camera introduction/reply bytes.** The outbound capture contains only the codec's direction. Capture both directions after TLS or instrument a client to log the camera's 143-byte response.
2. **TLS profile.** Record supported protocol versions, cipher suites, certificate behaviour and whether client certificates are ever requested.
3. **Observer registration lifecycle.** Verify object ID allocation and whether IDs other than `1` are accepted.
4. **Motor units and allowed ranges.** `get_capabilities` should provide exact min/max native values; confirm speed ranges and direction conventions live.
5. **Focus enum names.** Numeric mapping is recovered, but human meanings for all four status values require live comparison with xAPI focus modes.
6. **`CameraConfig` final boolean.** Wire position is verified; meaning is unknown.
7. **Video-format enum.** Values `1` and `3` are accepted; map each to an HDMI format.
8. **FaceDetection field semantics.** Capture known face positions or inspect the native detector's `face_t` definition more deeply.
9. **Error handling.** Deliberately send unknown type/object/method IDs and malformed/truncated fields in a safe lab environment to recover disconnect/error behaviour.
10. **Firmware-version compatibility.** Hashes, method tables and struct layouts may change between firmware builds.

## 15. Security and operational caution

The public proof-of-concept provisioning stream embeds one captured codec identity and installs it as a trust anchor. Treat those identity values and any camera provisioned with them as sharing a credential. Keep DORIC control on an isolated management network and do not expose TCP 13496 beyond a trusted segment.

When fuzzing or verifying unknown methods, use a spare camera with recoverable firmware. Several methods can reboot, reconfigure, update or power down the unit.
