"""Telnet Honeypot — enterprise deception with adaptive dynamic environments."""

import os
import json
import asyncio
import logging
import random
import uuid
from datetime import datetime, timedelta
from typing import Optional

from deception.core.config import load_config, DeceptionConfig
from deception.core.types import (
    HoneypotProtocol,
    EventType,
    DeceptionEnvironment,
    SessionMetadata,
)
from deception.environments.generator import DynamicEnvironmentGenerator
from deception.recordings.recorder import CompleteSessionRecorder
from deception.recordings.timeline import AttackTimelineBuilder, MITREAttackMapper
from deception.network.simulation import (
    EnterpriseNetworkSimulator,
    InternalServiceSimulator,
)
from deception.telemetry.collector import TelemetryCollector, EventNormalizer

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s %(message)s"
)
logger = logging.getLogger("telnet_honeypot")

REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", 6379))

IAC, WILL, WONT, DO, DONT, SB, SE = 255, 251, 252, 253, 254, 250, 240
ECHO, SGA, TERMINAL_TYPE, NAWS = 1, 3, 24, 31

NEGOTIATION = bytes(
    [IAC, WILL, ECHO, IAC, WILL, SGA, IAC, DO, TERMINAL_TYPE, IAC, DO, NAWS]
)
TERM_TYPE_REQ = bytes([IAC, SB, TERMINAL_TYPE, 1, IAC, SE])


class TelnetHoneypot:
    def __init__(self):
        self.config: DeceptionConfig = load_config()
        self.env_generator = DynamicEnvironmentGenerator(self.config)
        from deception.core.config import RecordingConfig

        self.recorder = CompleteSessionRecorder(
            RecordingConfig.from_global_config(self.config)
        )
        self.timeline = AttackTimelineBuilder()
        self.network = EnterpriseNetworkSimulator(self.config)
        self.internal_services = InternalServiceSimulator()
        self.telemetry = TelemetryCollector(self.config)
        self.normalizer = EventNormalizer()
        self.mitre = MITREAttackMapper()

        self.term_type = "UNKNOWN"
        self.window_size = (80, 24)
        self._session_environments: dict[str, DeceptionEnvironment] = {}
        self._session_metadata: dict[str, SessionMetadata] = {}

    async def publish_event(self, event: dict) -> None:
        try:
            import redis.asyncio as aioredis

            r = aioredis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True)
            stream_event: dict[str, str] = {
                k: json.dumps(v) if isinstance(v, (dict, list)) else str(v)
                for k, v in event.items()
            }
            await r.xadd("honeypot:events", stream_event, maxlen=100000)  # type: ignore[arg-type]
            await r.aclose()
        except Exception as e:
            logger.error("Redis publish failed: %s", e)

    def _strip_iac(self, data: bytes) -> tuple[bytes, list[str], list[tuple[int, int]]]:
        if not data:
            return b"", [], []
        i, clean = 0, bytearray()
        terminal_types, window_sizes = [], []
        while i < len(data):
            if data[i] == IAC:
                if i + 1 >= len(data):
                    break
                cmd = data[i + 1]
                if cmd in (WILL, WONT, DO, DONT):
                    i += 3 if i + 2 < len(data) else len(data)
                elif cmd == SB:
                    sb_end = -1
                    for j in range(i + 2, len(data) - 1):
                        if data[j] == IAC and data[j + 1] == SE:
                            sb_end = j
                            break
                    if sb_end == -1:
                        break
                    sb_data = data[i + 2 : sb_end]
                    if (
                        sb_data
                        and sb_data[0] == TERMINAL_TYPE
                        and len(sb_data) >= 3
                        and sb_data[1] == 0
                    ):
                        terminal_types.append(
                            sb_data[2:].decode("ascii", errors="replace")
                        )
                    elif sb_data and sb_data[0] == NAWS and len(sb_data) >= 5:
                        window_sizes.append(
                            (
                                (sb_data[1] << 8) | sb_data[2],
                                (sb_data[3] << 8) | sb_data[4],
                            )
                        )
                    i = sb_end + 2
                else:
                    i += 2
            else:
                clean.append(data[i])
                i += 1
        return bytes(clean), terminal_types, window_sizes

    async def _read_with_iac(
        self, reader: asyncio.StreamReader, timeout: float = 30
    ) -> tuple[bytes, list[str], list[tuple[int, int]]]:
        try:
            data = await asyncio.wait_for(reader.read(1024), timeout=timeout)
        except asyncio.TimeoutError:
            return b"", [], []
        if not data:
            return b"", [], []
        clean, tts, wins = self._strip_iac(data)
        if tts:
            self.term_type = tts[-1]
        if wins:
            self.window_size = wins[-1]
        return clean, tts, wins

    def _get_prompt(self, hostname: str, mode: str) -> str:
        prompts = {
            "user": f"\r\n{hostname}>",
            "enable": f"\r\n{hostname}#",
            "config": f"\r\n{hostname}(config)#",
            "interface": f"\r\n{hostname}(config-if)#",
        }
        return prompts.get(mode, prompts["user"])

    async def _write(self, writer: asyncio.StreamWriter, text) -> None:
        writer.write(text.encode() if isinstance(text, str) else text)
        await writer.drain()

    async def _read_echo_line(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        timeout: float = 30,
        echo: bool = True,
    ) -> Optional[bytes]:
        buf = bytearray()
        while True:
            clean, _, _ = await self._read_with_iac(reader, timeout)
            if clean is None:
                return None
            if not clean:
                continue
            for byte in clean:
                if byte in (0x0D, 0x0A):
                    writer.write(b"\r\n")
                    await writer.drain()
                    return bytes(buf)
                elif byte in (0x7F, 0x08):
                    if buf:
                        buf.pop()
                        writer.write(b"\x08 \x08")
                        await writer.drain()
                elif byte >= 0x20:
                    buf.append(byte)
                    writer.write(bytes([byte]) if echo else b"*")
                    await writer.drain()

    async def handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        ip, port = writer.get_extra_info("peername", ("0.0.0.0", 0))
        session_id = str(
            uuid.uuid5(
                uuid.NAMESPACE_DNS,
                f"telnet:{ip}:{port}:{datetime.utcnow().timestamp()}",
            )
        )

        env = await self.env_generator.generate(session_id)
        context = env.get("context", {})
        hostname = context.get("hostname", "R2-2000")
        employees = context.get("users", [])
        creds = {
            u.get("username", ""): u.get("password_hash", "toor")
            for u in employees[:20]
        }
        creds.update({"admin": "cisco", "root": "toor", "cisco": "cisco"})

        self._session_environments[session_id] = env
        await self.recorder.start_session(
            session_id, "telnet", HoneypotProtocol.TELNET, ip, port
        )
        self.network.initialize(env.get("network", {}))

        logger.info(
            "Telnet connection from %s:%s (session=%s)", ip, port, session_id[:12]
        )
        await self.publish_event(
            self.normalizer.normalize_connection("telnet", ip, port, "telnet")
        )
        await self.recorder.record_action(
            session_id,
            EventType.CONNECTION,
            {"src_port": port},
            f"Connection from {ip}",
        )

        try:
            banner = (
                f"\r\n{'=' * 63}\r\n"
                f"  {hostname} v{random.randint(1, 5)}.{random.randint(0, 9)}.{random.randint(0, 99)}"
                f" (build {random.randint(20230101, 20251231)})\r\n"
                f"  Enterprise Router / Switch\r\n"
                f"  {context.get('domain', 'corp.local')}\r\n"
                f"{'=' * 63}\r\n\r\n{hostname} login: "
            )
            writer.write(NEGOTIATION + TERM_TYPE_REQ + banner.encode())
            await writer.drain()

            username_bytes = await self._read_echo_line(reader, writer, 30, echo=True)
            if username_bytes is None:
                return
            username = username_bytes.strip().decode("utf-8", errors="replace")

            await self._write(writer, "\r\nPassword: ")
            password_bytes = await self._read_echo_line(reader, writer, 30, echo=False)
            if password_bytes is None:
                return
            password = password_bytes.strip().decode("utf-8", errors="replace")

            expected = creds.get(username)
            auth_ok = expected is not None and password == expected

            await self.publish_event(
                self.normalizer.normalize_login(
                    "telnet", ip, username, password, auth_ok
                )
            )
            await self.recorder.record_action(
                session_id,
                EventType.AUTHENTICATION,
                {"username": username, "password": password, "success": auth_ok},
                f"Login: {username}/{password}",
            )
            await self.timeline.add_event(
                {
                    "session_id": session_id,
                    "type": "login",
                    "success": auth_ok,
                    "technique": "T1078",
                    "phase": "initial_access",
                }
            )

            if not auth_ok:
                delay = random.uniform(0.5, 1.5)
                await asyncio.sleep(delay)
                await self._write(writer, "\r\nLogin incorrect\r\n")
                writer.close()
                await writer.wait_closed()
                return

            await asyncio.sleep(random.uniform(1.0, 2.0))
            await self._write(writer, "\r\n\r\n")
            now = datetime.utcnow()
            last_login = (now - timedelta(days=random.randint(1, 30))).strftime(
                "%a %b %d %H:%M:%S UTC %Y"
            )
            uptime_days = random.randint(1, 365)
            motd = (
                f"Last login: {last_login} from {context.get('internal_ip', '10.0.0.1')}\r\n"
                f"  {hostname} Uptime: {uptime_days} days\r\n"
                f"  Domain: {context.get('domain', 'corp.local')}\r\n"
                f"  Internal network: {env.get('network', {}).get('subnets', [{}])[0].get('cidr', '10.0.0.0/8')}\r\n"
            )
            await self._write(writer, motd)

            mode = "user"
            history, cmd_buffer = [], bytearray()

            prompt = self._get_prompt(hostname, mode)
            await self._write(writer, prompt)
            await writer.drain()

            while True:
                clean, _, _ = await self._read_with_iac(reader, 600)
                if clean is None or not clean:
                    continue

                for byte in clean:
                    if byte in (0x0D, 0x0A):
                        cmd = cmd_buffer.decode("utf-8", errors="replace").strip()
                        cmd_buffer = bytearray()
                        if cmd:
                            history.append(cmd)
                            if len(history) > 50:
                                history.pop(0)

                            await self.publish_event(
                                self.normalizer.normalize_command(
                                    "telnet", ip, cmd, "", ""
                                )
                            )
                            await self.recorder.record_action(
                                session_id,
                                EventType.COMMAND,
                                {
                                    "username": username,
                                    "command": cmd,
                                    "working_dir": f"/home/{username}",
                                },
                                direction="outbound",
                                raw=cmd,
                            )

                            # ===== COMMAND DISPATCH =====
                            disconnect = await self._dispatch_command(
                                writer,
                                reader,
                                cmd,
                                mode,
                                hostname,
                                history,
                                session_id,
                                ip,
                                username,
                            )
                            if disconnect:
                                return

                        prompt = self._get_prompt(hostname, mode)
                        await self._write(writer, prompt)
                        await writer.drain()

                    elif byte in (0x7F, 0x08):
                        if cmd_buffer:
                            cmd_buffer.pop()
                            writer.write(b"\x08 \x08")
                            await writer.drain()
                    elif byte == 0x03:
                        cmd_buffer = bytearray()
                        await self._write(writer, "\r\n^C")
                        await self._write(writer, prompt)
                        await writer.drain()
                    elif byte == 0x1A:
                        cmd_buffer = bytearray()
                        await self._write(writer, "\r\n^Z\r\nSuspended\r\n")
                        await self._write(writer, prompt)
                        await writer.drain()
                    elif byte == 0x04:
                        if not cmd_buffer:
                            await self._write(
                                writer, "\r\nConnection closed by foreign host.\r\n"
                            )
                            await writer.drain()
                            return
                    elif byte >= 0x20:
                        cmd_buffer.append(byte)
                        writer.write(bytes([byte]))
                        await writer.drain()

        except (ConnectionResetError, BrokenPipeError) as e:
            logger.info("Client disconnected: %s", e)
        except Exception as e:
            logger.error("Handler error: %s", e, exc_info=True)
        finally:
            await self.recorder.record_action(
                session_id, EventType.DISCONNECTION, {}, raw="Client disconnected"
            )
            await self.recorder.end_session(session_id)
            session_data = self.recorder.get_session(session_id)
            await self.telemetry.emit_session_action(
                session_id, "session_end", dict(session_data), ""
            )
            await self.env_generator.cleanup(session_id)
            self._session_environments.pop(session_id, None)
            self._session_metadata.pop(session_id, None)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _page_output(
        self, writer: asyncio.StreamWriter, reader: asyncio.StreamReader, text: str
    ) -> None:
        if not text:
            return
        lines = text.replace("\r\n", "\n").split("\n")
        page = max(1, self.window_size[1] - 2) if self.window_size else 22
        for i, line in enumerate(lines):
            suffix = b"\r\n" if i < len(lines) - 1 else b""
            writer.write(line.encode() + suffix)
            if (i + 1) % page == 0 and i < len(lines) - 1:
                writer.write(b"--More-- ")
                await writer.drain()
                while True:
                    resp, _, _ = await self._read_with_iac(reader, 300)
                    if not resp:
                        continue
                    key = resp[0:1]
                    if key in (b" ",):
                        break
                    elif key in (b"q", b"Q", b"\x1b"):
                        writer.write(b"\r\n")
                        await writer.drain()
                        return
                writer.write(b"\r                         \r")
                await writer.drain()
        await writer.drain()

    async def _dispatch_command(
        self,
        writer: asyncio.StreamWriter,
        reader: asyncio.StreamReader,
        cmd: str,
        mode: str,
        hostname: str,
        history: list,
        session_id: str,
        ip: str,
        username: str,
    ) -> bool:
        c = cmd.lower().strip()

        if c in ("exit", "logout"):
            if mode == "user":
                await self._write(writer, "\r\nConnection closed by foreign host.\r\n")
                await writer.drain()
                return True
            return False

        if c == "enable":
            if mode == "user":
                await self._write(writer, "\r\nPassword: ")
                pwd = await self._read_echo_line(reader, writer, 15, echo=False)
                if pwd:
                    pwd_str = pwd.strip().decode("utf-8", errors="replace")
                    await self.publish_event(
                        {
                            "timestamp": datetime.utcnow().isoformat(),
                            "honeypot": "telnet",
                            "event_type": "credential_capture",
                            "src_ip": ip,
                            "data": {"type": "enable_password", "password": pwd_str},
                        }
                    )
                    await self.recorder.record_action(
                        session_id,
                        EventType.AUTHENTICATION,
                        {
                            "service": "enable",
                            "password": pwd_str,
                            "type": "enable_password",
                        },
                        "",
                    )
            return False

        if c == "show version":
            version = f"Version {random.randint(1,5)}.{random.randint(0,9)}({random.randint(0,9)}), RELEASE SOFTWARE\r\n"
            version += f"System image file: flash:{hostname.lower()}-universalk9-mz.SPA.{random.randint(150,160)}-{random.randint(1,9)}.{random.randint(0,9)}.bin\r\n"
            version += f"System uptime: {random.randint(1,365)} days, {random.randint(0,23)} hours, {random.randint(0,59)} minutes\r\n"
            version += f"System returned to ROM by reload at {datetime.utcnow().strftime('%H:%M:%S UTC %a %b %d %Y')}\r\n"
            version += "License Level: network-advantage\r\n"
            version += (
                f"Total memory: {random.choice([524288, 1048576, 2097152])}K bytes\r\n"
            )
            version += f"CPU: {random.choice(['MIPS 1000MHz', 'ARM Cortex 1500MHz', 'x86_64 2200MHz'])}\r\n"
            await self._page_output(writer, reader, version)
            return False

        if c == "show clock":
            await self._write(
                writer,
                f"\r\n{datetime.utcnow().strftime('%H:%M:%S.%f UTC %a %b %d %Y')}\r\n",
            )
            return False

        if c == "show users":
            lines = [
                "\r\n   Line       User       Host(s)              Idle       Location",
                "  " + "-" * 70,
            ]
            for i in range(random.randint(2, 5)):
                lines.append(
                    f"  {random.randint(0,10)} vty {i}     {username}     idle      "
                    f"{random.randint(0,59):02d}:{random.randint(0,59):02d}  {random.randint(1,254)}.{random.randint(0,254)}.{random.randint(0,254)}.{random.randint(1,254)}"
                )
            await self._page_output(writer, reader, "\r\n".join(lines))
            return False

        if c == "show ip route":
            routes = []
            for i in range(random.randint(5, 12)):
                net = f"10.{random.randint(0,255)}.{random.randint(0,255)}.0"
                gw = f"10.{random.randint(0,255)}.{random.randint(0,255)}.1"
                routes.append(
                    f"{net}/{random.randint(24,30)} via {gw}, {random.choice(['GigabitEthernet0/0', 'GigabitEthernet0/1', 'Serial0/0/0'])}"
                )
            await self._page_output(
                writer,
                reader,
                "\r\nCodes: C - connected, S - static, O - OSPF\r\n"
                + "\r\n".join(routes),
            )
            return False

        if c == "show ip interface brief":
            ifaces = [
                "\r\nInterface              IP-Address      OK? Method Status                Protocol",
                "GigabitEthernet0/0     {0}.{1}.{2}.1    YES NVRAM  up                    up".format(
                    random.randint(10, 192),
                    random.randint(0, 168),
                    random.randint(0, 255),
                ),
                "GigabitEthernet0/1     {0}.{1}.{2}.1    YES NVRAM  up                    up".format(
                    random.randint(10, 192),
                    random.randint(0, 168),
                    random.randint(0, 255),
                ),
                "GigabitEthernet0/2     unassigned      YES NVRAM  administratively down  down",
                "Serial0/0/0           {0}.{1}.{2}.2    YES manual up                    up".format(
                    random.randint(10, 192),
                    random.randint(0, 168),
                    random.randint(0, 255),
                ),
                "Serial0/0/1           {0}.{1}.{2}.6    YES manual up                    up".format(
                    random.randint(10, 192),
                    random.randint(0, 168),
                    random.randint(0, 255),
                ),
                "Vlan1                 {0}.{1}.{2}.254  YES NVRAM  up                    up".format(
                    random.randint(10, 192),
                    random.randint(0, 168),
                    random.randint(0, 255),
                ),
            ]
            await self._page_output(writer, reader, "\r\n".join(ifaces))
            return False

        if c.startswith("ping"):
            target = c[5:].strip() if len(c) > 5 else "8.8.8.8"
            loss = random.randint(0, 20)
            rtt_min, rtt_avg, rtt_max = (
                random.randint(1, 15),
                random.randint(15, 45),
                random.randint(45, 120),
            )
            await self._write(
                writer,
                f"\r\nType escape sequence to abort.\r\n"
                f"Sending 5, 100-byte ICMP Echos to {target}, timeout is 2 seconds:\r\n"
                f"!!!!!\r\n"
                f"Success rate is {100-loss} percent ({5-loss*5//100}/5), "
                f"round-trip min/avg/max = {rtt_min}/{rtt_avg}/{rtt_max} ms\r\n",
            )
            await self.recorder.record_action(
                session_id,
                EventType.NETWORK_SCAN,
                {"target": target, "type": "ping"},
                f"ping {target}",
            )
            return False

        if c.startswith("traceroute"):
            target = c[11:].strip() if len(c) > 11 else "8.8.8.8"
            hops = random.randint(3, 12)
            lines = [
                f"\r\nTracing the route to {target}\r\n",
                f"  1  {random.randint(10,192)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)} {random.randint(1,10)} msec",
            ]
            for h in range(2, hops + 1):
                lines.append(
                    f"  {h}  {random.randint(10,192)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}  {random.randint(5,50)} msec  {random.randint(5,50)} msec  {random.randint(5,50)} msec"
                )
            await self._page_output(writer, reader, "\r\n".join(lines))
            return False

        if c.startswith("ssh") or c.startswith("telnet"):
            target = c.split()[-1] if len(c.split()) > 1 else "unknown"
            await self._write(
                writer,
                f"\r\nTrying {target} ({random.randint(10,192)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}:23)...\r\n"
                f"Open\r\n\r\n",
            )
            await self.recorder.record_action(
                session_id,
                EventType.NETWORK_CONNECT,
                {"target": target, "port": 22 if c.startswith("ssh") else 23},
                f"Connect to {target}",
            )
            return False

        if c.startswith("show running-config") or c.startswith("show startup-config"):
            config_type = "running" if "running" in c else "startup"
            cfg = [
                f"!\nhostname {hostname}\n!",
                "boot-start-marker\nboot-end-marker\n!",
                f"enable secret 5 $1${random.choice(['abc', 'def', 'xyz'])}${uuid.uuid4().hex[:16]}\n!",
                f"username admin privilege 15 secret 5 $1$xyz${uuid.uuid4().hex[:16]}",
                f"username {username} privilege {random.choice([1, 7, 15])} secret 5 $1${random.choice(['abc', 'def'])}${uuid.uuid4().hex[:16]}\n!",
                f"ip domain-name {random.choice(['corp.local', 'enterprise.corp', 'internal.net'])}",
                f"ip name-server {random.randint(10,192)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}",
                f"ip name-server {random.randint(10,192)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}\n!",
                f"ip route 0.0.0.0 0.0.0.0 {random.randint(10,192)}.{random.randint(0,255)}.{random.randint(0,255)}.1",
                f"ip route 10.{random.randint(0,255)}.{random.randint(0,255)}.0 255.255.255.0 {random.randint(10,192)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}\n!",
                "interface GigabitEthernet0/0\n ip address dhcp\n duplex auto\n speed auto\n!",
                f"interface GigabitEthernet0/1\n ip address {random.randint(10,192)}.{random.randint(0,255)}.{random.randint(0,255)}.1 255.255.255.0\n!",
                f"router ospf {random.randint(1, 65535)}\n network 0.0.0.0 255.255.255.255 area 0\n!",
                f"snmp-server community {random.choice(['public', 'private', 'monitor'])} RO",
                f"snmp-server community {random.choice(['secret-ro', 'admin-ro'])} RW\n!",
                f"line vty 0 4\n password 7 {uuid.uuid4().hex[:12]}\n login local\n transport input ssh telnet\n!",
                f"ntp server {random.randint(10,192)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}\n!",
                "end\n",
            ]
            await self._page_output(writer, reader, "\r\n".join(cfg))
            await self.recorder.record_action(
                session_id,
                EventType.CONFIG_ACCESS,
                {"config_type": config_type},
                f"View {config_type}-config",
            )
            return False

        if c.startswith("show vlan brief"):
            vlans = [
                "\r\nVLAN Name                             Status    Ports",
                "---- -------------------------------- --------- -------------------------------",
            ]
            for vid in [1, 10, 20, 30, 100, 200, 999]:
                name = random.choice(
                    [
                        "default",
                        "management",
                        "data",
                        "voice",
                        "dmz",
                        "guest",
                        "native",
                        "corp-network",
                    ]
                )
                status = random.choice(
                    ["active", "active", "active", "active", "suspended"]
                )
                ports = f"Gi0/{random.randint(1,24)}" if vid > 1 else "Gi0/1-24"
                vlans.append(f"{vid:<4} {name:<32s} {status:<9s} {ports}")
            await self._page_output(writer, reader, "\r\n".join(vlans))
            return False

        if c.startswith("show interfaces") or c == "show int":
            for _ in range(random.randint(2, 4)):
                iface = random.choice(
                    [
                        "GigabitEthernet0/0",
                        "GigabitEthernet0/1",
                        "Serial0/0/0",
                        "Serial0/0/1",
                        "Vlan1",
                    ]
                )
                out = (
                    f"\r\n{iface} is up, line protocol is up\r\n"
                    f"  Hardware is {random.choice(['GigEthernet', 'Mux Serial', 'VLANS'])}"
                    f", address is {':'.join(f'{random.randint(0,255):02x}' for _ in range(6))}\r\n"
                    f"  Internet address is {random.randint(10,192)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}/24\r\n"
                    f"  MTU {random.choice([1500, 9000])} bytes, BW {random.choice([100000, 1000000, 10000000])} Kbit\r\n"
                    f"  {random.randint(0,10000000):,} packets input, {random.randint(0,10000000000):,} bytes\r\n"
                    f"  {random.randint(0,10000000):,} packets output, {random.randint(0,10000000000):,} bytes\r\n"
                )
                await self._write(writer, out)
            return False

        if c.startswith("show process cpu"):
            await self._write(
                writer,
                f"\r\nCPU utilization for five seconds: {random.randint(1,30)}%/{random.randint(0,15)}%\r\n"
                f"One minute: {random.randint(5,40)}%\r\n"
                f"Five minutes: {random.randint(3,25)}%\r\n",
            )
            return False

        if c.startswith("show memory"):
            total = random.choice([524288, 1048576, 2097152])
            used = int(total * random.uniform(0.3, 0.85))
            free = total - used
            await self._write(
                writer,
                f"\r\n    Total: {total:,}K bytes\r\n"
                f"    Used:  {used:,}K bytes\r\n"
                f"    Free:  {free:,}K bytes\r\n",
            )
            return False

        if c.startswith("show logging"):
            logs = [
                "\r\nSyslog logging: enabled",
                f"    Console logging: level {random.choice(['debugging', 'informational', 'warnings'])}",
                f"    Monitor logging: level {random.choice(['debugging', 'informational'])}",
                f"    Buffer logging: level informational, {random.randint(100, 5000)} messages logged",
                "    Trap logging: level informational",
                f"\r\nLog Buffer ({random.randint(1000, 16000)} bytes):",
            ]
            for _ in range(random.randint(5, 15)):
                logs.append(
                    f"<{random.randint(189, 190)}> {datetime.utcnow().strftime('%b %d %H:%M:%S')}: "
                    f"%{random.choice(['LINK', 'LINEPROTO', 'OSPF', 'SYS', 'SEC_LOGIN', 'IF'])}-"
                    f"{random.choice(['5', '6', '3'])}-{random.choice(['CHANGED', 'UPDOWN', 'AUTH_PASS', 'CONFIG_I'])}: "
                    f"{random.choice(['Interface up', 'Line protocol up', 'Authentication successful', 'Configured from console'])}"
                )
            await self._page_output(writer, reader, "\r\n".join(logs))
            return False

        if c.startswith("show ntp status"):
            await self._write(
                writer,
                f"\r\nClock is synchronized, stratum {random.randint(2, 4)}, reference is 127.127.1.1\r\n"
                f"nominal freq is 250.0000 Hz, actual freq is 249.9999 Hz, precision is 2**10\r\n"
                f"reference time is {datetime.utcnow().strftime('%H:%M:%S.999 UTC %a %b %d %Y')}\r\n"
                f"clock offset is {random.uniform(-0.5, 0.5):.4f} msec, root delay is {random.uniform(1, 50):.2f} msec\r\n",
            )
            return False

        if c.startswith("show environment"):
            temps = [
                f"  {random.choice(['CPU', 'MB', 'PS1', 'PS2'])}: {random.randint(35, 75)}C / {random.randint(95, 167)}F"
            ]
            await self._write(writer, "\r\n" + "\r\n".join(temps) + "\r\n")
            return False

        if c.startswith("show inventory"):
            items = [
                f"PID: {random.choice(['C891F-K9', 'ISR4331/K9', 'ASR1002-X', 'CAT3850-48P'])}",
                f"VID: V{random.randint(1,5)}  , SN: {uuid.uuid4().hex[:12].upper()}",
            ]
            await self._write(writer, "\r\n" + "\r\n".join(items) + "\r\n")
            return False

        if c == "show history":
            for i, h in enumerate(history[-20:], 1):
                await self._write(writer, f"\r\n  {i:3d}  {h}")
            await self._write(writer, "\r\n")
            return False

        if c.startswith("show acl") or c.startswith("show access-list"):
            acls = [
                "\r\nExtended IP access list 100",
                f"    permit tcp any any eq {random.choice([22, 80, 443, 3389])}",
                "    deny ip any any log",
            ]
            for _ in range(random.randint(1, 4)):
                acls.append(
                    f"    permit {'tcp' if random.random() > 0.5 else 'udp'} "
                    f"{random.randint(10,192)}.{random.randint(0,255)}.{random.randint(0,255)}.0 0.0.0.255 "
                    f"{random.randint(10,192)}.{random.randint(0,255)}.{random.randint(0,255)}.0 0.0.0.255"
                )
            await self._page_output(writer, reader, "\r\n".join(acls))
            return False

        if c.startswith("show snmp"):
            await self._write(
                writer,
                f"\r\nSNMP: enabled\r\nCommunity strings:\r\n  "
                f"public (read-only), private (read-write), "
                f"{uuid.uuid4().hex[:8]} (read-write, access-list: 10)\r\n",
            )
            return False

        if c == "show flash":
            files = []
            total_size = 0
            for i in range(random.randint(5, 20)):
                size = random.choice(
                    [
                        1024,
                        2048,
                        4096,
                        8192,
                        16384,
                        32768,
                        65536,
                        131072,
                        262144,
                        524288,
                        1048576,
                    ]
                )
                total_size += size
                fname = random.choice(
                    [
                        f"{hostname.lower()}-universalk9-mz.SPA.{random.randint(150,160)}-{random.randint(1,9)}.{random.randint(0,9)}.bin",
                        f"{hostname.lower()}-boot-mz.SPA.{random.randint(150,155)}-{random.randint(1,9)}.bin",
                        f"flash:{hostname.lower()}-cfg-{datetime.utcnow().strftime('%b%d')}-{random.randint(1,9)}",
                        f"flash:core.{uuid.uuid4().hex[:8]}",
                        f"flash:crashinfo_{datetime.utcnow().strftime('%Y%m%d-%H%M')}",
                    ]
                )
                files.append(
                    f"  {random.randint(1, 30):2d}  {size:>9,}  {'-rw-'}  {fname}"
                )
            total_mb = total_size / 1048576
            await self._page_output(
                writer,
                reader,
                "\r\nSystem flash directory:\r\nFile  Length   Name/status\r\n"
                + "\r\n".join(files)
                + f"\r\n\r\n[{total_size:,} bytes used, {max(0, int(268435456 - total_size)):,} available]"
                f"\r\n{min(total_mb, 256):.0f}M bytes of processor board System flash (Read/Write)\r\n",
            )
            return False

        if c in ("whoami", "id"):
            await self._write(writer, f"\r\n{username}\r\n")
            return False

        if c == "hostname":
            await self._write(writer, f"\r\n{hostname}\r\n")
            return False

        if c.startswith("enable"):
            return False

        if c in ("disable", "end"):
            return False

        if c.startswith("configure terminal"):
            if mode == "enable":
                mode = "config"
            else:
                await self._write(writer, "\r\n%\u00a0Insufficient privilege level\r\n")
            return False

        if c == "exit":
            return False

        if c.startswith("copy"):
            await self._write(
                writer,
                f"\r\nDestination filename [{random.choice(['running-config', 'startup-config', 'flash:backup.cfg'])}]?\r\n",
            )
            await asyncio.sleep(random.uniform(0.3, 1.0))
            await self._write(
                writer,
                f"\r\n{random.randint(1000, 99999)} bytes copied in {random.uniform(1.0, 10.0):.1f} secs\r\n",
            )
            return False

        if c.startswith("write"):
            await self._write(writer, "\r\nBuilding configuration...\r\n[OK]\r\n")
            return False

        if c.startswith("reload"):
            await self._write(
                writer, "\r\nSystem configuration has been modified. Save? [yes/no]: "
            )
            resp = await self._read_echo_line(reader, writer, 10, echo=True)
            if resp and resp.strip().lower() in ("yes", "y"):
                await self._write(writer, "\r\nProceed with reload? [confirm] ")
                await self._read_echo_line(reader, writer, 5, echo=True)
                await self._write(writer, "\r\n\r\nSystem reload initiated...\r\n")
            return True

        if c.startswith("delete") or c.startswith("erase"):
            await self._write(writer, "\r\nErasing the... [OK]\r\n")
            return False

        if not c:
            return False

        await self._write(
            writer,
            f"\r\n% Unknown command or invalid argument: '{cmd.split()[0] if cmd.split() else cmd}'\r\n",
        )
        return False

    async def start(self) -> None:
        server = await asyncio.start_server(self.handle_client, "0.0.0.0", 23)
        addr = server.sockets[0].getsockname()
        logger.info("Telnet Honeypot (Enterprise Deception) listening on %s", addr)
        async with server:
            await server.serve_forever()


if __name__ == "__main__":
    honeypot = TelnetHoneypot()
    asyncio.run(honeypot.start())
