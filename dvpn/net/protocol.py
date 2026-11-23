"""
dVPN 自定义二进制线协议（Wire Frame Protocol）：
固定 24 字节协议头 + 变长载荷，支持 TCP 流分帧与多跳洋葱嵌套封装。

Header Format (!4sBBHQII = 24 bytes):
+----------+---------+-----------+-------+------------+---------+------------+
|  Magic   | Version | FrameType | Flags | SessionID  | SeqNum  | PayloadLen |
|  4 bytes | 1 byte  |  1 byte   | 2 B   |  8 bytes   | 4 bytes |  4 bytes   |
+----------+---------+-----------+-------+------------+---------+------------+
"""

from __future__ import annotations

import asyncio
import json
import struct
from dataclasses import dataclass
from enum import IntEnum
from typing import Any, Dict, Protocol, runtime_checkable

MAGIC = b"DVPN"
PROTOCOL_VERSION = 1
HEADER_FMT = "!4sBBHQII"
HEADER_SIZE = struct.calcsize(HEADER_FMT)  # 24 bytes
MAX_PAYLOAD_SIZE = 4 * 1024 * 1024  # 4 MB 帧上限保护内存


class FrameType(IntEnum):
    HANDSHAKE_INIT = 0x01
    HANDSHAKE_RESP = 0x02
    DATA = 0x03
    RECEIPT = 0x04
    PING = 0x05
    PONG = 0x06
    CLOSE = 0x07
    ERROR = 0x08


@dataclass
class Frame:
    frame_type: FrameType
    session_id: int
    seq_num: int
    payload: bytes
    flags: int = 0

    def encode(self) -> bytes:
        header = struct.pack(
            HEADER_FMT,
            MAGIC,
            PROTOCOL_VERSION,
            int(self.frame_type),
            self.flags,
            self.session_id,
            self.seq_num,
            len(self.payload),
        )
        return header + self.payload

    def payload_json(self) -> Dict[str, Any]:
        return json.loads(self.payload.decode("utf-8"))

    @classmethod
    def from_json(
        cls,
        frame_type: FrameType,
        session_id: int,
        data: Dict[str, Any],
        seq_num: int = 0,
        flags: int = 0,
    ) -> "Frame":
        raw = json.dumps(data, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        return cls(
            frame_type=frame_type,
            session_id=session_id,
            seq_num=seq_num,
            payload=raw,
            flags=flags,
        )


@runtime_checkable
class AsyncByteChannel(Protocol):
    """统一底层传输抽象：既可是原始 TCP Stream，也可是一层加密隧道（用于 2-Hop 洋葱嵌套）。"""

    async def read_exact(self, n: int) -> bytes: ...
    async def write_bytes(self, data: bytes) -> None: ...
    async def close(self) -> None: ...


class TCPByteChannel:
    """基于 asyncio TCP StreamReader/StreamWriter 的字节流封装。"""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        self.reader = reader
        self.writer = writer

    async def read_exact(self, n: int) -> bytes:
        return await self.reader.readexactly(n)

    async def write_bytes(self, data: bytes) -> None:
        self.writer.write(data)
        await self.writer.drain()

    async def close(self) -> None:
        try:
            self.writer.close()
            await self.writer.wait_closed()
        except Exception:
            pass


async def write_frame(channel: AsyncByteChannel, frame: Frame) -> None:
    await channel.write_bytes(frame.encode())


async def read_frame(channel: AsyncByteChannel) -> Frame:
    header = await channel.read_exact(HEADER_SIZE)
    magic, version, ftype, flags, session_id, seq_num, payload_len = struct.unpack(
        HEADER_FMT, header
    )
    if magic != MAGIC:
        raise ValueError(f"Invalid dVPN frame magic: {magic!r}")
    if version != PROTOCOL_VERSION:
        raise ValueError(f"Unsupported protocol version: {version}")
    if payload_len > MAX_PAYLOAD_SIZE:
        raise ValueError(f"Frame payload too large: {payload_len}")
    payload = await channel.read_exact(payload_len) if payload_len > 0 else b""
    return Frame(
        frame_type=FrameType(ftype),
        session_id=session_id,
        seq_num=seq_num,
        payload=payload,
        flags=flags,
    )
