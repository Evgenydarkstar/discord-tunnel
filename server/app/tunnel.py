from __future__ import annotations

import asyncio
import hmac
import ipaddress
import logging
import os
import socket
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, H3Event, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import (
    DatagramFrameReceived,
    ProtocolNegotiated,
    QuicEvent,
    StopSendingReceived,
    StreamReset,
)
from .discord_protocol import (
    FRAGMENT_MAGIC,
    DatagramPacket,
    ProtocolError,
    decode_datagram,
    encode_datagram,
    fragment_datagram,
    is_allowed_destination,
    reassemble_datagram,
)

logger = logging.getLogger(__name__)
BUFFER_SIZE = 64 * 1024
MAX_PENDING_TCP_BYTES = 1024 * 1024
MAX_CONNECTION_TCP_BYTES = 4 * 1024 * 1024
MAX_TCP_STREAMS = 64
MAX_UDP_FLOWS = 128
UDP_FLOW_IDLE_SECONDS = 120
UDP_FLOW_CLEANUP_INTERVAL_SECONDS = 30
HEARTBEAT_INTERVAL_SECONDS = 5
DATAGRAM_SEND_BUFFER_SIZE = 64 * 1024
REALTIME_DATAGRAM_RESERVE = 8 * 1024
REALTIME_PAYLOAD_MAX = 512


@dataclass(frozen=True)
class ServerConfig:
    host: str
    port: int
    tokens_file: Path | None
    cert_path: Path
    key_path: Path
    state_dir: Path

    @classmethod
    def from_env(cls) -> ServerConfig:
        cert_path, key_path = _tls_paths_from_env()
        tokens_file = Path(_required_env("DISCORD_HTTP3_TOKENS_FILE"))
        config = cls(
            host=os.environ.get("DISCORD_HTTP3_HOST", "0.0.0.0"),
            port=_port_from_env(),
            tokens_file=tokens_file,
            cert_path=cert_path,
            key_path=key_path,
            state_dir=Path(os.environ.get("DISCORD_HTTP3_STATE_DIR", "/data")),
        )
        if not config.cert_path.is_file() or not config.key_path.is_file():
            raise RuntimeError(
                "Discord HTTP/3 TLS files are missing: "
                f"cert={config.cert_path} key={config.key_path}"
            )
        _load_tokens(tokens_file)
        return config


@dataclass
class TcpTunnel:
    pending: bytearray = field(default_factory=bytearray)
    writer: asyncio.StreamWriter | None = None
    task: asyncio.Task[None] | None = None
    input_ended: bool = False
    upstream_eof: bool = False
    drain_task: asyncio.Task[None] | None = None


class UdpRelay(asyncio.DatagramProtocol):
    def __init__(self, owner: DiscordHttp3Protocol, flow_id: int) -> None:
        self.owner = owner
        self.flow_id = flow_id
        self.transport: asyncio.DatagramTransport | None = None
        self.last_used = time.monotonic()
        self._dropped = 0
        self._last_drop_report: float | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        self.last_used = time.monotonic()
        try:
            packet = DatagramPacket(self.flow_id, addr[0], addr[1], data)
            message_id = self.owner._next_udp_message_id()
            wires = [
                encode_datagram(fragment)
                for fragment in fragment_datagram(packet, message_id=message_id)
            ]
            # aioquic 1.7.2 has an unbounded DATAGRAM deque, ahead of H3 streams.
            # Match the client's bounded budget and keep audio/discovery ahead
            # of queued video, preserving FIFO order among small packets.
            pending = self.owner._quic._datagrams_pending
            queued_bytes = sum(map(len, pending))
            wire_bytes = sum(map(len, wires))
            realtime = len(data) <= REALTIME_PAYLOAD_MAX
            limit = DATAGRAM_SEND_BUFFER_SIZE - (
                0 if realtime else REALTIME_DATAGRAM_RESERVE
            )
            if queued_bytes + wire_bytes > limit and not realtime:
                self._dropped += 1
                if (
                    self._last_drop_report is None
                    or self.last_used - self._last_drop_report >= 30
                ):
                    logger.warning(
                        "Discord UDP backpressure: dropped=%d queued_bytes=%d",
                        self._dropped,
                        queued_bytes,
                    )
                    self._last_drop_report = self.last_used
                    self._dropped = 0
                return
            if realtime:
                while pending and queued_bytes + wire_bytes > limit:
                    queued_bytes -= len(pending.pop())
                index = 0
                for wire in pending:
                    payload = decode_datagram(wire).payload
                    if len(payload) > REALTIME_PAYLOAD_MAX or payload.startswith(
                        FRAGMENT_MAGIC
                    ):
                        break
                    index += 1
                pending.insert(index, wires[0])
            else:
                for wire in wires:
                    self.owner._quic.send_datagram_frame(wire)
            self.owner.transmit()
        except (ProtocolError, ValueError):
            logger.debug("dropping oversized UDP response for flow %d", self.flow_id)

    def close(self) -> None:
        if self.transport is not None:
            self.transport.close()


class DiscordHttp3Protocol(QuicConnectionProtocol):
    def __init__(
        self, *args, tokens_file: Path | None, token: str | None = None,
        allowed_destination: Callable[[str], bool] = is_allowed_destination, **kwargs,
    ) -> None:
        super().__init__(*args, **kwargs)
        self._tokens_file = tokens_file
        self._token = token
        self._allowed_destination = allowed_destination
        self._http: H3Connection | None = None
        self._authenticated = False
        self._tcp: dict[int, TcpTunnel] = {}
        self._udp: dict[int, UdpRelay] = {}
        self._udp_lock = asyncio.Lock()
        self._udp_fragments: dict[tuple[int, str, int, int], list[bytes | None]] = {}
        self._udp_message_id = 0
        self._prefer_streams = True
        self._send_progress = asyncio.Event()
        self._udp_cleanup_task = asyncio.create_task(self._udp_cleanup_loop())

    def transmit(self) -> None:
        # aioquic 1.7.2 writes DATAGRAM before STREAM frames. Permanently giving
        # either class priority starves the other under sustained mixed load.
        # Alternate precedence only after consuming actual congestion credit;
        # calls blocked by pacing or a full window must not change the turn.
        pending = self._quic._datagrams_pending
        competing = bool(pending) and any(
            not stream.sender.buffer_is_empty or stream.sender.reset_pending
            for stream in self._quic._streams.values()
        )
        before = self._quic._loss.bytes_in_flight
        if competing and self._prefer_streams:
            self._quic._datagrams_pending = deque()
            try:
                super().transmit()
            finally:
                self._quic._datagrams_pending = pending
        # Use remaining congestion credit for audio/video without discarding
        # packets or bypassing QUIC pacing, loss recovery or flow control.
        super().transmit()
        if competing and self._quic._loss.bytes_in_flight > before:
            self._prefer_streams = not self._prefer_streams
        self._send_progress.set()

    def _next_udp_message_id(self) -> int:
        self._udp_message_id = (self._udp_message_id + 1) & 0xFFFFFFFF
        return self._udp_message_id

    def quic_event_received(self, event: QuicEvent) -> None:
        if isinstance(event, (StreamReset, StopSendingReceived)):
            self._close_tcp(event.stream_id)
            return
        if isinstance(event, ProtocolNegotiated):
            self._http = H3Connection(self._quic)
        if isinstance(event, DatagramFrameReceived):
            if self._authenticated:
                asyncio.create_task(self._handle_udp(event.data))
            return
        if self._http is not None:
            for http_event in self._http.handle_event(event):
                self._handle_http_event(http_event)

    def connection_lost(self, exc: Exception | None) -> None:
        self._udp_cleanup_task.cancel()
        for tunnel in self._tcp.values():
            if tunnel.writer is not None:
                tunnel.writer.close()
            if tunnel.task is not None:
                tunnel.task.cancel()
            if tunnel.drain_task is not None:
                tunnel.drain_task.cancel()
        for relay in self._udp.values():
            relay.close()
        super().connection_lost(exc)

    def _expire_udp_flows(self, now: float | None = None) -> None:
        cutoff = (time.monotonic() if now is None else now) - UDP_FLOW_IDLE_SECONDS
        for flow_id, relay in tuple(self._udp.items()):
            if relay.last_used <= cutoff:
                relay.close()
                del self._udp[flow_id]

    async def _udp_cleanup_loop(self) -> None:
        while True:
            await asyncio.sleep(UDP_FLOW_CLEANUP_INTERVAL_SECONDS)
            self._expire_udp_flows()

    def _handle_http_event(self, event: H3Event) -> None:
        if isinstance(event, HeadersReceived):
            headers = dict(event.headers)
            if not self._authorize(headers):
                self._respond(event.stream_id, 401, end_stream=True)
                return
            self._authenticated = True
            method = headers.get(b":method", b"")
            path = headers.get(b":path", b"")
            if method == b"GET" and path == b"/v1/session":
                self._respond(event.stream_id, 200, end_stream=True)
                return
            if method != b"CONNECT" or path != b"/v1/tcp":
                self._respond(event.stream_id, 404, end_stream=True)
                return
            if len(self._tcp) >= MAX_TCP_STREAMS:
                self._respond(event.stream_id, 429, end_stream=True)
                return
            try:
                host = headers[b"x-target-host"].decode("idna")
                port = int(headers[b"x-target-port"])
            except (KeyError, UnicodeError, ValueError):
                self._respond(event.stream_id, 400, end_stream=True)
                return
            if not 1 <= port <= 65535 or not self._allowed_destination(host):
                self._respond(event.stream_id, 403, end_stream=True)
                return
            tunnel = TcpTunnel()
            self._tcp[event.stream_id] = tunnel
            tunnel.task = asyncio.create_task(
                self._open_tcp(event.stream_id, host, port, tunnel)
            )
        elif isinstance(event, DataReceived):
            tunnel = self._tcp.get(event.stream_id)
            if tunnel is None:
                return
            if event.data:
                if tunnel.writer is None:
                    pending = sum(len(t.pending) for t in self._tcp.values())
                    if (len(tunnel.pending) + len(event.data) > MAX_PENDING_TCP_BYTES
                            or pending + len(event.data) > MAX_CONNECTION_TCP_BYTES):
                        self._quic.reset_stream(event.stream_id, 0x107)
                        self._quic.stop_stream(event.stream_id, 0x107)
                        self._close_tcp(event.stream_id)
                        return
                    tunnel.pending.extend(event.data)
                else:
                    buffered = tunnel.writer.transport.get_write_buffer_size()
                    total = sum(
                        t.writer.transport.get_write_buffer_size()
                        for t in self._tcp.values() if t.writer is not None
                    )
                    if (buffered + len(event.data) > MAX_PENDING_TCP_BYTES
                            or total + len(event.data) > MAX_CONNECTION_TCP_BYTES):
                        self._quic.reset_stream(event.stream_id, 0x107)
                        self._quic.stop_stream(event.stream_id, 0x107)
                        self._close_tcp(event.stream_id)
                        return
                    tunnel.writer.write(event.data)
                    if tunnel.drain_task is None or tunnel.drain_task.done():
                        tunnel.drain_task = asyncio.create_task(self._drain_tcp_writer(tunnel.writer))
            if event.stream_ended:
                tunnel.input_ended = True
                if tunnel.writer is not None and tunnel.writer.can_write_eof():
                    tunnel.writer.write_eof()
                if tunnel.upstream_eof and self._http is not None:
                    self._close_tcp(event.stream_id)

    def _authorize(self, headers: dict[bytes, bytes]) -> bool:
        supplied = headers.get(b"authorization", b"")
        if self._token is not None:
            return _token_matches(supplied, (self._token,))
        if self._tokens_file is None:
            return False
        try:
            tokens = _load_tokens(self._tokens_file)
        except (OSError, RuntimeError):
            logger.exception("could not reload Discord token file")
            return False
        return _token_matches(supplied, tokens)

    def _respond(self, stream_id: int, status: int, *, end_stream: bool) -> None:
        if self._http is None:
            return
        self._http.send_headers(
            stream_id,
            [(b":status", str(status).encode()), (b"server", b"remnawave-h3")],
            end_stream=end_stream,
        )
        self.transmit()

    async def _drain_tcp_writer(self, writer: asyncio.StreamWriter) -> None:
        try:
            await writer.drain()
        except (ConnectionError, OSError):
            pass

    async def _open_tcp(
        self, stream_id: int, host: str, port: int, tunnel: TcpTunnel
    ) -> None:
        connected = False
        upstream_eof = False
        try:
            address = await _resolve_global(host, port, socket.SOCK_STREAM)
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(address, port), timeout=10
            )
            connected = True
            tunnel.writer = writer
            if tunnel.pending:
                writer.write(tunnel.pending)
                tunnel.pending.clear()
                await writer.drain()
            self._respond(stream_id, 200, end_stream=False)
            while True:
                await self._wait_send_capacity(stream_id)
                data = await reader.read(BUFFER_SIZE)
                if not data:
                    break
                if self._http is None:
                    break
                self._http.send_data(stream_id, data, end_stream=False)
                self.transmit()
            if self._http is not None:
                upstream_eof = True
                tunnel.upstream_eof = True
                self._http.send_data(stream_id, b"", end_stream=True)
                self.transmit()
                if tunnel.input_ended:
                    self._close_tcp(stream_id)
        except (OSError, asyncio.TimeoutError):
            if not connected:
                self._respond(stream_id, 502, end_stream=True)
            elif self._http is not None:
                self._http.send_data(stream_id, b"", end_stream=True)
                self.transmit()
        finally:
            if not connected or not upstream_eof or tunnel.input_ended:
                self._close_tcp(stream_id)

    def _close_tcp(self, stream_id: int) -> None:
        tunnel = self._tcp.pop(stream_id, None)
        if tunnel is None:
            return
        if tunnel.writer is not None:
            tunnel.writer.close()
        if tunnel.task is not None and tunnel.task is not asyncio.current_task():
            tunnel.task.cancel()
        if tunnel.drain_task is not None:
            tunnel.drain_task.cancel()

    async def _wait_send_capacity(self, stream_id: int) -> None:
        # aioquic send_data queues even when the peer provides no flow-control
        # credit. Include unacknowledged bytes and H3 framing in both budgets.
        reserve = BUFFER_SIZE + 32
        async with asyncio.timeout(30):
            while True:
                self._send_progress.clear()
                stream = self._quic._streams.get(stream_id)
                if stream_id not in self._tcp or stream is None:
                    raise ConnectionError("TCP stream closed")
                total = sum(len(s.sender._buffer) for s in self._quic._streams.values())
                if (len(stream.sender._buffer) + reserve <= MAX_PENDING_TCP_BYTES
                        and total + reserve <= MAX_CONNECTION_TCP_BYTES):
                    return
                await self._send_progress.wait()

    async def _handle_udp(self, data: bytes) -> None:
        try:
            packet = reassemble_datagram(decode_datagram(data), self._udp_fragments)
        except ProtocolError:
            return
        if packet is None or not self._allowed_destination(packet.host):
            return
        try:
            address = await _resolve_global(packet.host, packet.port, socket.SOCK_DGRAM)
        except (OSError, asyncio.TimeoutError):
            return
        async with self._udp_lock:
            relay = self._udp.get(packet.flow_id)
            if relay is None:
                if len(self._udp) >= MAX_UDP_FLOWS:
                    oldest_flow_id, oldest = min(
                        self._udp.items(), key=lambda item: item[1].last_used
                    )
                    oldest.close()
                    del self._udp[oldest_flow_id]
                relay = UdpRelay(self, packet.flow_id)
                try:
                    await asyncio.get_running_loop().create_datagram_endpoint(
                        lambda: relay, local_addr=("0.0.0.0", 0)
                    )
                except OSError:
                    logger.warning("could not create Discord UDP relay")
                    return
                self._udp[packet.flow_id] = relay
        relay.last_used = time.monotonic()
        if relay.transport is not None:
            relay.transport.sendto(packet.payload, (address, packet.port))


async def _resolve_global(host: str, port: int, sock_type: int) -> str:
    try:
        address = ipaddress.ip_address(host)
        if not is_allowed_destination(str(address)):
            raise OSError("destination address is not global")
        return str(address)
    except ValueError:
        pass

    results = await asyncio.wait_for(
        asyncio.get_running_loop().getaddrinfo(
            host, port, family=socket.AF_INET, type=sock_type
        ),
        timeout=5,
    )
    for _, _, _, _, sockaddr in results:
        address = ipaddress.ip_address(sockaddr[0])
        if is_allowed_destination(str(address)):
            return str(address)
    raise OSError("destination hostname did not resolve to a global IPv4 address")


def _required_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"{name} is required")
    return value


def _load_tokens(path: Path) -> tuple[str, ...]:
    tokens = tuple(
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    )
    if not tokens:
        raise RuntimeError("DISCORD_HTTP3_TOKENS_FILE contains no tokens")
    return tokens


def _token_matches(supplied: bytes, tokens: tuple[str, ...]) -> bool:
    matched = False
    for token in tokens:
        matched |= hmac.compare_digest(supplied, f"Bearer {token}".encode())
    return matched


def _port_from_env() -> int:
    raw = os.environ.get("DISCORD_HTTP3_PORT", "8443").strip()
    try:
        port = int(raw)
    except ValueError as exc:
        raise RuntimeError("DISCORD_HTTP3_PORT must be an integer") from exc
    if not 1 <= port <= 65535:
        raise RuntimeError("DISCORD_HTTP3_PORT must be between 1 and 65535")
    return port


def _tls_paths_from_env() -> tuple[Path, Path]:
    cert_path = Path(os.environ.get("DISCORD_HTTP3_CERT_PATH", "/certs/tls.crt"))
    key_path = Path(os.environ.get("DISCORD_HTTP3_KEY_PATH", "/certs/tls.key"))
    return cert_path, key_path


def _heartbeat_path(state_dir: Path) -> Path:
    return state_dir / "run" / "discord-http3" / "heartbeat"


async def _heartbeat_loop(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    while True:
        path.write_text(str(int(time.time())), encoding="utf-8")
        await asyncio.sleep(HEARTBEAT_INTERVAL_SECONDS)


async def run_server(
    config: ServerConfig, *,
    token: str | None = None,
    allowed_destination: Callable[[str], bool] = is_allowed_destination,
) -> None:
    quic_configuration = QuicConfiguration(
        is_client=False,
        alpn_protocols=H3_ALPN,
        max_datagram_frame_size=65536,
        idle_timeout=120,
    )
    quic_configuration.load_cert_chain(config.cert_path, config.key_path)
    server = await serve(
        config.host,
        config.port,
        configuration=quic_configuration,
        create_protocol=lambda *args, **kwargs: DiscordHttp3Protocol(
            *args,
            tokens_file=config.tokens_file,
            token=token,
            allowed_destination=allowed_destination,
            **kwargs,
        ),
    )
    heartbeat = asyncio.create_task(_heartbeat_loop(_heartbeat_path(config.state_dir)))
    logger.info(
        "Discord HTTP/3 tunnel listening on %s:%d/udp", config.host, config.port
    )
    try:
        await heartbeat
    finally:
        server.close()


async def main() -> None:
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"))
    await run_server(ServerConfig.from_env())


if __name__ == "__main__":
    asyncio.run(main())
