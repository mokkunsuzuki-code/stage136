# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import asyncio
import enum
import struct
from dataclasses import dataclass
from typing import Tuple

MAGIC = b"QSP1"
VERSION = 1

class FrameType(enum.IntEnum):
    HELLO = 1         # plain
    HELLO_ACK = 2     # plain
    TEXT = 10         # encrypted
    REKEY = 20        # signed + plain payload
    CLOSE = 250       # plain
    ERROR = 251       # plain

@dataclass
class FrameHeader:
    ftype: int
    flags: int
    sid: int
    seq: int
    epoch: int
    payload_len: int
    sig_len: int

@dataclass
class Frame:
    header: FrameHeader
    payload: bytes
    signature: bytes = b""

_HDR_STRUCT = struct.Struct("!4sBB B B I I I I H")  # MAGIC, ver, type, flags, sid, seq, epoch, payload_len, sig_len
# fields: magic(4) ver(1) type(1) flags(1) pad? -> we packed as BB B B ... keep consistent
# Actually: "!4sBB B B I I I I H" = magic, ver, type, flags, reserved, sid, seq, epoch, payload_len, sig_len
# We'll use "reserved" as 0 always.

def encode_frame(ftype: int, flags: int, sid: int, seq: int, epoch: int, payload: bytes, signature: bytes = b"") -> bytes:
    if payload is None:
        payload = b""
    if signature is None:
        signature = b""
    if len(signature) > 65535:
        raise ValueError("signature too large")

    header = _HDR_STRUCT.pack(
        MAGIC,
        VERSION,
        int(ftype),
        int(flags),
        0,
        int(sid),
        int(seq),
        int(epoch),
        int(len(payload)),
        int(len(signature)),
    )
    return header + payload + signature

def decode_frame_from_bytes(buf: bytes) -> Frame:
    if len(buf) < _HDR_STRUCT.size:
        raise ValueError("short header")
    magic, ver, ftype, flags, _reserved, sid, seq, epoch, payload_len, sig_len = _HDR_STRUCT.unpack_from(buf, 0)
    if magic != MAGIC:
        raise ValueError("bad magic")
    if ver != VERSION:
        raise ValueError("bad version")
    total = _HDR_STRUCT.size + payload_len + sig_len
    if len(buf) != total:
        raise ValueError("length mismatch")
    payload = buf[_HDR_STRUCT.size:_HDR_STRUCT.size + payload_len]
    sig = buf[_HDR_STRUCT.size + payload_len: total]
    h = FrameHeader(ftype=ftype, flags=flags, sid=sid, seq=seq, epoch=epoch, payload_len=payload_len, sig_len=sig_len)
    return Frame(header=h, payload=payload, signature=sig)

async def read_exact(reader: asyncio.StreamReader, n: int) -> bytes:
    data = await reader.readexactly(n)
    return data

async def read_frame(reader: asyncio.StreamReader) -> Frame:
    header_bytes = await read_exact(reader, _HDR_STRUCT.size)
    magic, ver, ftype, flags, _reserved, sid, seq, epoch, payload_len, sig_len = _HDR_STRUCT.unpack(header_bytes)
    if magic != MAGIC:
        raise ValueError("bad magic")
    if ver != VERSION:
        raise ValueError("bad version")
    payload = b""
    sig = b""
    if payload_len:
        payload = await read_exact(reader, payload_len)
    if sig_len:
        sig = await read_exact(reader, sig_len)
    h = FrameHeader(ftype=ftype, flags=flags, sid=sid, seq=seq, epoch=epoch, payload_len=payload_len, sig_len=sig_len)
    return Frame(header=h, payload=payload, signature=sig)
