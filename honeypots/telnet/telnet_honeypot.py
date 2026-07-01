"""Telnet Honeypot — RFC 854 compliant, Cisco-style IoT device shell emulation."""
import os
import json
import asyncio
import logging
import random
from datetime import datetime, timedelta

import fake_commands
from session_helper import SessionEmitter, Direction

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("telnet_honeypot")

REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", 6379))

IAC = 255
WILL = 251
WONT = 252
DO = 253
DONT = 254
SB = 250
SE = 240
ECHO = 1
SGA = 3
TERMINAL_TYPE = 24
NAWS = 31

BANNER = (
    "\r\n"
    "===============================================================\r\n"
    "R2-2000 Intelligent Router v2.1.4 (build 20240315-1842)\r\n"
    "Copyright (C) 2024 NetSys Technologies, Inc.\r\n"
    "All rights reserved.\r\n"
    "===============================================================\r\n"
    "\r\n"
    "R2-2000 login: "
)

NEGOTIATION = bytes([
    IAC, WILL, ECHO,
    IAC, WILL, SGA,
    IAC, DO, TERMINAL_TYPE,
    IAC, DO, NAWS,
])

TERM_TYPE_REQ = bytes([IAC, SB, TERMINAL_TYPE, 1, IAC, SE])

ALL_COMMANDS = [
    "enable", "disable", "configure", "terminal", "exit", "end", "show",
    "show version", "show running-config", "show startup-config",
    "show interfaces", "show interface", "show ip interface brief",
    "show ip route", "show vlan brief", "show mac-address-table",
    "show logging", "show clock", "show flash", "show processes cpu",
    "show memory", "show environment", "show inventory", "show license",
    "show snmp", "show ntp status", "show acl", "show users", "show history",
    "ping", "traceroute", "nslookup", "ssh", "telnet", "ftp", "scp",
    "wget", "curl", "tcpdump", "arp", "route", "iptables",
    "crontab", "systemctl", "journalctl", "docker", "kubectl",
    "python", "python3", "gcc", "java", "node", "npm", "git", "screen", "tmux",
    "history", "df", "du", "free", "uptime", "uname", "lscpu", "lsblk",
    "blkid", "dmidecode", "dmesg", "last", "lastb",
    "whoami", "id", "env", "ls", "cat", "mount", "ps", "netstat",
    "ifconfig", "w", "who", "echo", "help", "hostname", "ip",
    "interface", "username", "snmp-server", "write", "copy", "reload",
    "clear", "no", "default", "terminal", "access-list", "vlan",
    "logging", "ntp", "clock", "reload", "delete", "erase",
]


class TelnetHoneypot:
    def __init__(self):
        self.redis_host = REDIS_HOST
        self.redis_port = REDIS_PORT
        self.term_type = "UNKNOWN"
        self.window_size = (80, 24)
        self.emitter: SessionEmitter | None = None
        self._session_seq = 0

    async def publish_event(self, event):
        try:
            import redis.asyncio as aioredis
            r = aioredis.Redis(host=self.redis_host, port=self.redis_port, decode_responses=True)
            stream_event = {k: json.dumps(v) if isinstance(v, (dict, list)) else str(v) for k, v in event.items()}
            await r.xadd("honeypot:events", stream_event, maxlen=100000)
            await r.aclose()
        except Exception as e:
            logger.error(f"Redis publish failed: {e}")

    def _strip_iac(self, data):
        if not data:
            return b"", [], []
        i = 0
        clean = bytearray()
        terminal_types = []
        window_sizes = []
        while i < len(data):
            if data[i] == IAC:
                if i + 1 >= len(data):
                    break
                cmd = data[i + 1]
                if cmd in (WILL, WONT, DO, DONT):
                    if i + 2 >= len(data):
                        break
                    i += 3
                elif cmd == SB:
                    sb_end = -1
                    for j in range(i + 2, len(data) - 1):
                        if data[j] == IAC and data[j + 1] == SE:
                            sb_end = j
                            break
                    if sb_end == -1:
                        break
                    sb_data = data[i + 2:sb_end]
                    if len(sb_data) > 0:
                        if sb_data[0] == TERMINAL_TYPE and len(sb_data) >= 3 and sb_data[1] == 0:
                            terminal_types.append(sb_data[2:].decode("ascii", errors="replace"))
                        elif sb_data[0] == NAWS and len(sb_data) >= 5:
                            w = (sb_data[1] << 8) | sb_data[2]
                            h = (sb_data[3] << 8) | sb_data[4]
                            window_sizes.append((w, h))
                    i = sb_end + 2
                elif cmd == SE:
                    i += 2
                else:
                    i += 2
            else:
                clean.append(data[i])
                i += 1
        return bytes(clean), terminal_types, window_sizes

    async def _read_with_iac(self, reader, timeout=30):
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

    def _get_prompt(self, mode, interface=None):
        if mode == "user":
            return "\r\nR2-2000>"
        elif mode == "enable":
            return "\r\nR2-2000#"
        elif mode == "config":
            return "\r\nR2-2000(config)#"
        elif mode == "interface":
            return "\r\nR2-2000(config-if)#"
        return "\r\nR2-2000>"

    async def _write(self, writer, text):
        writer.write(text.encode() if isinstance(text, str) else text)
        await writer.drain()

    async def _write_and_prompt(self, writer, mode, interface, text=""):
        if text:
            await self._write(writer, "\r\n" + text)
        await self._write(writer, self._get_prompt(mode, interface))
        await writer.drain()

    async def _read_echo_line(self, reader, writer, timeout=30, echo=True):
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
                    if echo:
                        writer.write(bytes([byte]))
                        await writer.drain()
                    else:
                        writer.write(b"*")
                        await writer.drain()

    async def handle_client(self, reader, writer):
        ip, port = writer.get_extra_info("peername", ("0.0.0.0", 0))
        logger.info(f"Telnet connection from {ip}:{port}")

        self.emitter = SessionEmitter("telnet", ip, port)
        await self.emitter.emit_connection()

        event = {
            "timestamp": datetime.utcnow().isoformat(),
            "honeypot": "telnet",
            "event_type": "connection",
            "src_ip": ip,
            "src_port": port,
            "data": {},
            "raw": f"Telnet connection from {ip}",
        }
        await self.publish_event(event)

        try:
            writer.write(NEGOTIATION + TERM_TYPE_REQ + BANNER.encode())
            await writer.drain()

            username_bytes = await self._read_echo_line(reader, writer, 30, echo=True)
            if username_bytes is None:
                return
            username = username_bytes.strip().decode("utf-8", errors="replace")
            logger.info(f"Telnet user: {username}")

            await self._write(writer, "\r\nPassword: ")
            password_bytes = await self._read_echo_line(reader, writer, 30, echo=False)
            if password_bytes is None:
                return
            password = password_bytes.strip().decode("utf-8", errors="replace")
            logger.info(f"Telnet password: {password}")

            event = {
                "timestamp": datetime.utcnow().isoformat(),
                "honeypot": "telnet",
                "event_type": "login_attempt",
                "src_ip": ip,
                "data": {"username": username, "password": password},
                "raw": f"Telnet login: {username}:{password}",
            }
            await self.publish_event(event)
            if self.emitter:
                await self.emitter.emit_login(username, password, True)

            await asyncio.sleep(random.uniform(1.0, 2.0))

            await self._write(writer, "\r\n\r\n")
            now = datetime.utcnow()
            last_login = (now - timedelta(days=random.randint(1, 30), hours=random.randint(0, 23),
                           minutes=random.randint(0, 59))).strftime("%a %b %d %H:%M:%S UTC %Y")
            days = fake_commands.UPTIME_SECONDS // 86400
            hours = (fake_commands.UPTIME_SECONDS % 86400) // 3600
            minutes = (fake_commands.UPTIME_SECONDS % 3600) // 60
            la1 = round(random.uniform(0.05, 0.95), 2)
            la5 = round(random.uniform(0.05, 0.75), 2)
            la9 = round(random.uniform(0.05, 0.50), 2)
            mem_used = random.randint(75, 92)
            flash_used = random.randint(35, 65)
            motd = (
                f"Last login: {last_login} from 10.0.0.1\r\n"
                f"System information:\r\n"
                f"  Uptime: {days} days, {hours} hours, {minutes} minutes\r\n"
                f"  CPU load: {la1} / {la5} / {la9}\r\n"
                f"  Memory: {mem_used}% used\r\n"
                f"  Flash: {flash_used}% used\r\n"
            )
            await self._write(writer, motd)

            mode = "user"
            interface_name = None
            history = []
            cmd_buffer = bytearray()

            def get_prompt():
                if interface_name and mode == "interface":
                    return f"\r\nR2-2000(config-if)#"
                return f"\r\nR2-2000{'>' if mode == 'user' else '#' if mode == 'enable' else '(config)#' if mode == 'config' else '(config-if)#'}"

            prompt = get_prompt()
            await self._write(writer, prompt)
            await writer.drain()

            while True:
                clean, tts, wins = await self._read_with_iac(reader, 600)
                if clean is None or (not clean and not tts):
                    continue
                if not clean:
                    continue

                for byte in clean:
                    if byte in (0x0D, 0x0A):
                        cmd = cmd_buffer.decode("utf-8", errors="replace").strip()
                        cmd_buffer = bytearray()
                        if cmd:
                            history.append(cmd)
                            if len(history) > 20:
                                history.pop(0)

                            event = {
                                "timestamp": datetime.utcnow().isoformat(),
                                "honeypot": "telnet",
                                "event_type": "command",
                                "src_ip": ip,
                                "data": {"username": username, "command": cmd},
                                "raw": f"Telnet cmd: {cmd}",
                            }
                            await self.publish_event(event)
                            if self.emitter:
                                await self.emitter.emit_command(cmd)

                            disconnect = await self._handle_command(writer, reader, cmd, mode, interface_name, history)
                            if disconnect:
                                return

                            if mode == "user":
                                mode = "user"
                            elif mode == "enable":
                                pass
                            elif mode == "config":
                                pass
                            elif mode == "interface":
                                pass
                        prompt = get_prompt()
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
                        await self._write(writer, get_prompt())
                        await writer.drain()

                    elif byte == 0x1A:
                        cmd_buffer = bytearray()
                        await self._write(writer, "\r\n^Z\r\nSuspended\r\n")
                        await self._write(writer, get_prompt())
                        await writer.drain()

                    elif byte == 0x04:
                        if not cmd_buffer:
                            await self._write(writer, "\r\nConnection closed by foreign host.\r\n")
                            await writer.drain()
                            return

                    elif byte == 0x09:
                        partial = cmd_buffer.decode("utf-8", errors="replace")
                        matches = [c for c in ALL_COMMANDS if c.startswith(partial)]
                        if len(matches) == 1 and matches[0] != partial:
                            cmd_buffer = bytearray(matches[0].encode())
                            writer.write(b"\r" + b" " * 80 + b"\r")
                            writer.write(get_prompt().encode() + cmd_buffer)
                            await writer.drain()
                        elif len(matches) > 1:
                            common = os.path.commonprefix(matches)
                            if len(common) > len(partial):
                                cmd_buffer = bytearray(common.encode())
                                writer.write(b"\r" + b" " * 80 + b"\r")
                                writer.write(get_prompt().encode() + cmd_buffer)
                                await writer.drain()
                            else:
                                await self._write(writer, "\r\n" + "  ".join(matches))
                                await self._write(writer, get_prompt() + cmd_buffer.decode())
                                await writer.drain()

                    elif byte >= 0x20:
                        cmd_buffer.append(byte)
                        writer.write(bytes([byte]))
                        await writer.drain()

        except (ConnectionResetError, BrokenPipeError) as e:
            logger.info(f"Telnet client disconnected: {e}")
        except Exception as e:
            logger.error(f"Telnet handler error: {e}", exc_info=True)
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _page_output(self, writer, reader, text):
        if not text:
            return
        lines = text.replace("\r\n", "\n").split("\n")
        height = self.window_size[1] if self.window_size else 24
        page = height - 2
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

    async def _handle_command(self, writer, reader, cmd, mode, interface_name, history):
        cmd_lower = cmd.lower().strip()

        if cmd_lower in ("exit", "logout"):
            if mode == "user":
                await self._write(writer, "\r\nConnection closed by foreign host.\r\n")
                await writer.drain()
                return True
            elif mode == "interface":
                return False
            elif mode == "config":
                return False
            elif mode == "enable":
                return False

        if cmd_lower == "enable":
            if mode == "user":
                await self._write(writer, "\r\nPassword: ")
                pwd = await self._read_echo_line(reader, writer, 15, echo=False)
                if pwd is not None:
                    pwd_str = pwd.strip().decode("utf-8", errors="replace")
                    event = {"timestamp": datetime.utcnow().isoformat(), "honeypot": "telnet",
                             "event_type": "enable_password", "data": {"password": pwd_str},
                             "raw": f"Enable password: {pwd_str}"}
                    await self.publish_event(event)
                    if self.emitter:
                        await self.emitter.emit_credential_capture("enable", pwd_str, "telnet")
                return False

        if cmd_lower == "disable":
            return False

        if cmd_lower == "end":
            return False

        if cmd_lower == "configure terminal":
            if mode == "enable":
                await self._write(writer, "\r\nEnter configuration commands, one per line.  End with CNTL/Z.")
                return False

        if cmd_lower.startswith("interface "):
            if mode == "config":
                return False

        if mode == "config":
            if cmd_lower in ("exit",):
                return False
            if cmd_lower == "end":
                return False
            await self._write(writer, "\r\n")
            return False

        if mode == "interface":
            if cmd_lower == "exit":
                return False
            if cmd_lower == "end":
                return False
            if cmd_lower == "no shutdown":
                await self._write(writer, "\r\n%LINK-5-CHANGED: Interface " + (interface_name or "") + ", changed state to up")
                await self._write(writer, "\r\n%LINEPROTO-5-UPDOWN: Line protocol on Interface " + (interface_name or "") + ", changed state to up")
                return False
            if cmd_lower == "shutdown":
                await self._write(writer, "\r\n%LINK-5-CHANGED: Interface " + (interface_name or "") + ", changed state to administratively down")
                return False
            await self._write(writer, "\r\n")
            return False

        if cmd_lower.startswith("show"):
            rest = cmd_lower[4:].strip() if len(cmd_lower) > 4 else ""
            parts = rest.split(None, 1)
            subcmd = parts[0] if parts else ""
            args = parts[1] if len(parts) > 1 else ""
            if mode == "user" and subcmd not in ("clock", "version", "history"):
                await self._write(writer, "\r\n% Access denied (insufficient privilege level)")
                return False
            output = fake_commands.generate_show(subcmd, args, history)
            await self._page_output(writer, reader, output)
            return False

        output = fake_commands.dispatch(cmd_lower, mode, history)

        if output:
            await self._page_output(writer, reader, output)
        else:
            await self._write(writer, "\r\n")
        return False

    async def start(self):
        server = await asyncio.start_server(self.handle_client, "0.0.0.0", 23)
        addr = server.sockets[0].getsockname()
        logger.info(f"Telnet Honeypot listening on {addr}")
        async with server:
            await server.serve_forever()


if __name__ == "__main__":
    honeypot = TelnetHoneypot()
    asyncio.run(honeypot.start())
