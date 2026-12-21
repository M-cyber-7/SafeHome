from __future__ import annotations

import asyncio
import json
import socket
import subprocess
import threading
from dataclasses import replace
from datetime import UTC, datetime
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import IsolatedAsyncioTestCase, TestCase
from unittest.mock import AsyncMock, MagicMock, Mock, patch

from netguard.core import netinfo, scanner
from netguard.core.config import Config, NetworkConfig, PortsConfig, SafetyConfig, ScanConfig
from netguard.core.models import (
    ConfigError,
    Host,
    InsufficientPrivileges,
    NetguardError,
    PortProto,
    PortStateKind,
    Severity,
    UnsafeNetworkError,
)
from netguard.core.netinfo import NetworkInfo

NOW = datetime(2026, 1, 15, tzinfo=UTC)
LAN = NetworkInfo(
    "eth0", IPv4Network("192.168.1.0/29"), IPv4Address("192.168.1.6"), IPv4Address("192.168.1.1")
)
GATEWAY = Host("192.168.1.1", "00:11:22:33:44:01", NOW)
PC = Host("192.168.1.2", "00:11:22:33:44:02", NOW)
CONFIG = ScanConfig(
    arp_rounds=2,
    arp_timeout_seconds=0.001,
    port_scan_concurrency=2,
    port_connect_timeout_seconds=0.05,
    max_probes_per_second=10000,
)
SSH = scanner.PortSpec(22, PortProto.TCP, "SSH", Severity.LOW, "Remote shell")
TELNET = scanner.PortSpec(23, PortProto.TCP, "Telnet", Severity.HIGH, "Remote login")


def ipv4_link(name: str, ip: str, prefix: int) -> dict[str, object]:
    return {
        "ifname": name,
        "flags": ["UP", "BROADCAST"],
        "addr_info": [{"family": "inet", "local": ip, "prefixlen": prefix}],
    }


class NetworkTests(TestCase):
    def test_linux_single_interface_without_default_route(self) -> None:
        with (
            patch.object(netinfo.sys, "platform", "linux"),
            patch.object(
                netinfo,
                "run_command",
                side_effect=[
                    json.dumps([ipv4_link("eth0", "192.168.1.6", 24)]).encode(),
                    b"[]",
                ],
            ) as command,
        ):
            info = netinfo.resolve_network(Config())
        self.assertEqual(info.interface, "eth0")
        self.assertEqual(str(info.subnet), "192.168.1.0/24")
        self.assertIsNone(info.gateway_ip)
        self.assertEqual(command.call_count, 2)

    def test_linux_auto_and_explicit(self) -> None:
        links = [
            ipv4_link("eth0", "192.168.1.6", 24),
            ipv4_link("wlan0", "10.0.0.12", 24),
        ]
        routes = [
            {"dev": "wlan0", "gateway": "10.0.0.1", "metric": 100},
            {"dev": "eth0", "gateway": "192.168.1.1", "metric": 10},
        ]
        with (
            patch.object(netinfo.sys, "platform", "linux"),
            patch.object(
                netinfo,
                "run_command",
                side_effect=[json.dumps(links).encode(), json.dumps(routes).encode()],
            ) as command,
        ):
            info = netinfo.resolve_network(Config())
            self.assertEqual(info.interface, "eth0")
            self.assertEqual(str(info.subnet), "192.168.1.0/24")
            self.assertEqual(str(info.gateway_ip), "192.168.1.1")
            self.assertEqual(
                command.call_args_list[0].args[0], ["ip", "-j", "-4", "address", "show", "up"]
            )
            self.assertEqual(
                command.call_args_list[1].args[0], ["ip", "-j", "-4", "route", "show", "default"]
            )

        cfg = Config(
            network=NetworkConfig(interface="wlan0", subnet="10.0.0.0/28", gateway_ip="10.0.0.1")
        )
        interfaces = [
            ("eth0", IPv4Interface("192.168.1.6/24")),
            ("wlan0", IPv4Interface("10.0.0.12/24")),
        ]
        selected = netinfo._select_network(cfg, interfaces, [], allow_public=False)
        self.assertEqual(str(selected.subnet), "10.0.0.0/28")
        self.assertEqual(str(selected.local_ip), "10.0.0.12")
        self.assertEqual(str(selected.gateway_ip), "10.0.0.1")

    def test_mac_best_effort(self) -> None:
        ifconfig = (
            b"en0: flags=8863<UP,BROADCAST,RUNNING>\n"
            b"\tinet 192.168.1.6 netmask 0xffffff00 broadcast 192.168.1.255\n"
        )
        route = b"gateway: 192.168.1.1\ninterface: en0\n"
        with (
            patch.object(netinfo.sys, "platform", "darwin"),
            patch.object(netinfo, "run_command", side_effect=[ifconfig, route]),
        ):
            info = netinfo.resolve_network(Config())
        self.assertEqual(info.interface, "en0")
        self.assertEqual(str(info.gateway_ip), "192.168.1.1")
        with patch.object(netinfo.sys, "platform", "win32"):
            with self.assertRaisesRegex(NetguardError, "demo"):
                netinfo.resolve_network(Config())

    def test_scope_guard(self) -> None:
        self.assertTrue(LAN.permits(IPv4Address("192.168.1.1")))
        for ip in ("192.168.1.0", "192.168.1.7", "192.168.1.6", "192.168.1.8", "8.8.8.8"):
            self.assertFalse(LAN.permits(IPv4Address(ip)))
        self.assertEqual(list(scanner._targets(LAN)), [f"192.168.1.{n}" for n in range(1, 6)])
        with self.assertRaises(UnsafeNetworkError):
            replace(LAN, interface="--script")
        with self.assertRaises(UnsafeNetworkError):
            replace(LAN, gateway_ip=IPv4Address("8.8.8.8"))
        with self.assertRaises(UnsafeNetworkError):
            replace(LAN, subnet=IPv4Network("192.168.0.0/16"))
        with self.assertRaises(UnsafeNetworkError):
            replace(LAN, max_hosts=7)
        for allow, owns in ((False, False), (False, True), (True, False)):
            cfg = Config(safety=SafetyConfig(i_own_this_network=owns))
            with self.assertRaises(UnsafeNetworkError):
                netinfo._select_network(
                    cfg, [("eth0", IPv4Interface("203.0.113.2/29"))], [], allow_public=allow
                )
        info = netinfo._select_network(
            Config(safety=SafetyConfig(i_own_this_network=True)),
            [("eth0", IPv4Interface("203.0.113.2/29"))],
            [],
            allow_public=True,
        )
        self.assertEqual(str(info.subnet), "203.0.113.0/29")
        with self.assertRaises(UnsafeNetworkError):
            netinfo._select_network(
                Config(safety=SafetyConfig(i_own_this_network=True, max_hosts=4)),
                [("eth0", IPv4Interface("203.0.113.2/29"))],
                [],
                allow_public=True,
            )
        with self.assertRaises(UnsafeNetworkError):
            netinfo._select_network(
                Config(network=NetworkConfig(subnet="192.168.2.0/24")),
                [("eth0", IPv4Interface("192.168.1.6/24"))],
                [],
                allow_public=False,
            )
        with self.assertRaises(UnsafeNetworkError):
            netinfo._select_network(
                Config(),
                [
                    ("eth0", IPv4Interface("192.168.1.6/24")),
                    ("wlan0", IPv4Interface("10.0.0.2/24")),
                ],
                [],
                allow_public=False,
            )
        with self.assertRaisesRegex(UnsafeNetworkError, "overlaps"):
            netinfo._select_network(
                Config(network=NetworkConfig(interface="eth0")),
                [
                    ("eth0", IPv4Interface("192.168.1.6/24")),
                    ("eth1", IPv4Interface("192.168.1.7/24")),
                ],
                [],
                allow_public=False,
            )
        local = netinfo._select_network(
            Config(), [("eth0", IPv4Interface("169.254.0.2/24"))], [], allow_public=False
        )
        self.assertIsNone(local.gateway_ip)

    def test_command_errors(self) -> None:
        with patch.object(
            subprocess, "run", return_value=subprocess.CompletedProcess([], 0, b"[]")
        ) as run:
            self.assertEqual(netinfo.run_command(["ip", "-j", "route"]), b"[]")
            args, kwargs = run.call_args
            self.assertEqual(args[0], ["ip", "-j", "route"])
            self.assertNotIn("shell", kwargs)
            self.assertTrue(kwargs["check"])
        for exc, message in (
            (FileNotFoundError(), "required command not found: ip"),
            (subprocess.TimeoutExpired("ip", 5), "local network command failed"),
        ):
            with patch.object(subprocess, "run", side_effect=exc):
                with self.assertRaisesRegex(NetguardError, message):
                    netinfo.run_command(["ip"])
        with patch.object(netinfo, "run_command", return_value=b"not json"):
            with self.assertRaises(NetguardError):
                netinfo._linux_interfaces()


class ScannerTests(IsolatedAsyncioTestCase):
    async def test_scapy_rounds_and_filtering(self) -> None:
        scapy = MagicMock()
        scapy.get_if_hwaddr.return_value = "00:11:22:33:44:06"

        def reply(ip: str, mac: str, op: int = 2) -> tuple[object, Mock]:
            packet = Mock()
            packet.getlayer.return_value = Mock(psrc=ip, hwsrc=mac, op=op)
            return object(), packet

        scapy.srp.return_value = (
            [
                reply(PC.ip, PC.mac),
                reply(PC.ip, GATEWAY.mac),
                reply(GATEWAY.ip, GATEWAY.mac),
                reply("8.8.8.8", PC.mac),
                reply("192.168.1.3", "ff:ff:ff:ff:ff:ff"),
                reply("192.168.1.4", PC.mac, 1),
            ],
            [],
        )
        with (
            patch.object(scanner.importlib, "import_module", return_value=scapy),
            patch.object(scanner.time, "sleep"),
        ):
            result = await scanner.ScapyArpScanner(LAN, CONFIG).discover()
        self.assertEqual(
            {(host.ip, host.mac) for host in result},
            {(PC.ip, PC.mac), (PC.ip, GATEWAY.mac), (GATEWAY.ip, GATEWAY.mac)},
        )
        self.assertEqual(scapy.srp.call_count, 2)
        scapy.Ether.assert_called_with(src="00:11:22:33:44:06", dst="ff:ff:ff:ff:ff:ff")
        self.assertEqual(scapy.ARP.call_args.kwargs["pdst"], list(scanner._targets(LAN)))
        self.assertEqual(scapy.ARP.call_args.kwargs["psrc"], str(LAN.local_ip))
        self.assertEqual(scapy.ARP.call_args.kwargs["hwsrc"], "00:11:22:33:44:06")
        self.assertTrue(scapy.srp.call_args.kwargs["multi"])
        self.assertEqual(scapy.srp.call_args.kwargs["inter"], 1 / CONFIG.max_probes_per_second)

    async def test_cancelled_discovery_waits_for_worker(self) -> None:
        entered = threading.Event()
        release = threading.Event()

        def blocking() -> list[Host]:
            entered.set()
            release.wait(2)
            return [PC]

        backend = scanner.ScapyArpScanner(LAN, CONFIG)
        session = scanner.DiscoverySession(backend, LAN)
        with patch.object(backend, "_discover", side_effect=blocking):
            task = asyncio.create_task(session.discover())
            try:
                self.assertTrue(await asyncio.to_thread(entered.wait, 1))
                task.cancel()
                await asyncio.sleep(0)
                self.assertFalse(task.done())
                self.assertTrue(session._lock.locked())
            finally:
                release.set()
            with self.assertRaises(asyncio.CancelledError):
                await task
        self.assertFalse(session._lock.locked())
        self.assertIsNone(session.latest_hosts)

    async def test_privilege_error_and_auto(self) -> None:
        scapy = MagicMock()
        scapy.get_if_hwaddr.return_value = "00:11:22:33:44:06"
        scapy.srp.side_effect = PermissionError()
        with patch.object(scanner.importlib, "import_module", return_value=scapy):
            with self.assertRaisesRegex(InsufficientPrivileges, "CAP_NET_RAW"):
                await scanner.ScapyArpScanner(LAN, CONFIG).discover()
        with patch.object(scanner.importlib, "import_module", side_effect=ImportError):
            with self.assertRaises(scanner.BackendUnavailable):
                await scanner.ScapyArpScanner(LAN, CONFIG).discover()
        primary = Mock(discover=AsyncMock(side_effect=InsufficientPrivileges("test")))
        fallback = Mock(discover=AsyncMock(return_value=[PC]))
        auto = scanner.AutoScanner(primary, fallback)
        with self.assertLogs("netguard.core.scanner", "WARNING"):
            self.assertEqual(await auto.discover(), [PC])
        fallback.discover.assert_awaited_once()
        primary.discover.side_effect = None
        primary.discover.return_value = []
        self.assertEqual(await auto.discover(), [])
        fallback.discover.assert_awaited_once()
        primary.discover.side_effect = scanner.BackendUnavailable("test")
        fallback.discover.side_effect = scanner.BackendUnavailable("test")
        with self.assertLogs("netguard.core.scanner", "WARNING"):
            with self.assertRaisesRegex(scanner.BackendUnavailable, "both"):
                await auto.discover()

    async def test_arp_table(self) -> None:
        entries = [
            {"dst": PC.ip, "lladdr": PC.mac, "dev": "eth0", "state": ["REACHABLE"]},
            {"dst": GATEWAY.ip, "lladdr": GATEWAY.mac, "dev": "eth0", "state": "DELAY"},
            {"dst": "192.168.1.3", "lladdr": PC.mac, "dev": "eth0", "state": ["STALE"]},
            {"dst": "192.168.1.4", "lladdr": PC.mac, "dev": "eth1", "state": ["REACHABLE"]},
            {"dst": "8.8.8.8", "lladdr": PC.mac, "dev": "eth0", "state": ["REACHABLE"]},
            {
                "dst": "192.168.1.5",
                "lladdr": "01:11:22:33:44:55",
                "dev": "eth0",
                "state": ["REACHABLE"],
            },
        ]
        with (
            patch.object(scanner.sys, "platform", "linux"),
            patch.object(scanner, "_touch_sweep", new_callable=AsyncMock) as touch,
            patch.object(scanner, "run_command", return_value=json.dumps(entries).encode()) as cmd,
        ):
            result = await scanner.ArpTableScanner(LAN, CONFIG).discover()
            touch.assert_awaited_once_with(LAN, CONFIG)
            cmd.assert_called_once_with(["ip", "-j", "-4", "neigh", "show", "dev", "eth0"])
        self.assertEqual([host.mac for host in result], [GATEWAY.mac, PC.mac])
        text = (
            "IP address HW type Flags HW address Mask Device\n"
            f"{PC.ip} 0x1 0x2 {PC.mac} * eth0\n"
            f"{GATEWAY.ip} 0x1 0x0 {GATEWAY.mac} * eth0\n"
            f"192.168.1.3 0x1 0x2 {PC.mac} * eth1\n"
        )
        self.assertEqual([host.mac for host in scanner._parse_proc_arp(LAN, text)], [PC.mac])
        with self.assertRaises(scanner.BackendUnavailable):
            scanner._parse_neighbours(LAN, b"{}")
        handle = MagicMock()
        handle.__enter__.return_value.read.return_value = text.encode()
        with (
            patch.object(scanner, "run_command", side_effect=NetguardError("unavailable")),
            patch.object(Path, "open", return_value=handle),
        ):
            self.assertEqual([host.mac for host in scanner._read_neighbours(LAN)], [PC.mac])

    async def test_touch_sweep_uses_only_scope(self) -> None:
        fake_socket = MagicMock()
        fake_socket.__enter__.return_value = fake_socket
        loop = asyncio.get_running_loop()
        with (
            patch.object(scanner, "_udp_socket", return_value=fake_socket),
            patch.object(loop, "sock_sendto", new_callable=AsyncMock) as send,
        ):
            await scanner._touch_sweep(LAN, CONFIG)
        targets = [call.args[2] for call in send.await_args_list]
        self.assertEqual(
            {address for address, port in targets if port == 9}, set(scanner._targets(LAN))
        )
        self.assertEqual(len(targets), 5)
        fake_socket.bind.assert_called_with((str(LAN.local_ip), 0))

    async def test_nmap_safe_discovery(self) -> None:
        payload = f'''<?xml version="1.0"?>
<!DOCTYPE nmaprun>
<nmaprun><host><status state="up"/><address addr="{PC.ip}" addrtype="ipv4"/>
<address addr="{PC.mac}" addrtype="mac"/></host><host><status state="up"/>
<address addr="8.8.8.8" addrtype="ipv4"/><address addr="{GATEWAY.mac}" addrtype="mac"/>
</host></nmaprun>'''.encode()
        with patch.object(scanner, "run_command", return_value=payload) as command:
            result = await scanner.NmapScanner(LAN, CONFIG).discover()
        self.assertEqual([host.mac for host in result], [PC.mac])
        args = command.call_args.args[0]
        self.assertEqual(args[0:4], ["nmap", "-sn", "-PR", "-n"])
        self.assertEqual(args[-1], str(LAN.subnet))
        self.assertEqual(args[args.index("--max-rate") + 1], str(CONFIG.max_probes_per_second))
        self.assertEqual(args[args.index("-e") + 1], LAN.interface)
        for bad in (
            b"<!DOCTYPE nmaprun [<!ENTITY x SYSTEM 'file:///etc/passwd'>]><nmaprun>&x;</nmaprun>",
            b"<notnmap/>",
            b"<nmaprun>",
            b"\xff",
        ):
            with self.assertRaises(scanner.BackendUnavailable):
                scanner._parse_nmap(LAN, bad)
        with patch.object(scanner, "_MAX_XML_BYTES", 5):
            with self.assertRaises(scanner.BackendUnavailable):
                scanner._parse_nmap(LAN, payload)

    async def test_factory_safety_and_demo(self) -> None:
        with patch.object(scanner, "resolve_network", side_effect=UnsafeNetworkError("unsafe")):
            with self.assertRaises(UnsafeNetworkError):
                scanner.create_scanner(Config())
        with patch.object(scanner, "resolve_network", return_value=LAN):
            for kind, backend in (
                ("scapy", scanner.ScapyArpScanner),
                ("arp_table", scanner.ArpTableScanner),
                ("nmap", scanner.NmapScanner),
                ("auto", scanner.AutoScanner),
            ):
                config = Config.model_validate({"scan": {"backend": kind}})
                self.assertIsInstance(scanner.create_scanner(config).backend, backend)
        demo = scanner.DemoScanner(clock=lambda: NOW)
        session = scanner.DiscoverySession(demo, demo.network)
        ports = scanner.PortScanner(session, CONFIG, (SSH, TELNET))
        with patch.object(asyncio, "open_connection", new_callable=AsyncMock) as connect:
            for index in range(1, 7):
                hosts = await session.discover()
                self.assertEqual(len(hosts), 2 + (index >= 3) + (index >= 4))
                expected = scanner._DEMO_GATEWAY if index < 6 else scanner._DEMO_FLIP
                self.assertEqual(hosts[0].mac, expected)
                self.assertEqual(hosts[0].seen_at, NOW)
                if index >= 4:
                    self.assertTrue(scanner.randomized_mac(hosts[-1].mac).is_randomized)
                observations = await ports.scan()
                self.assertEqual(
                    {port.port for port in observations[scanner._DEMO_PC]},
                    {22, 23} if index >= 5 else {22},
                )
            connect.assert_not_awaited()
        with patch.object(scanner, "resolve_network") as resolve:
            session = scanner.create_scanner(Config.model_validate({"scan": {"backend": "demo"}}))
            self.assertIsInstance(session.backend, scanner.DemoScanner)
            resolve.assert_not_called()

    async def test_port_scan_scope_and_results(self) -> None:
        backend = Mock(
            discover=AsyncMock(
                return_value=[
                    PC,
                    GATEWAY,
                    replace(PC, ip="8.8.8.8"),
                    replace(PC, ip=str(LAN.local_ip)),
                    replace(PC, ip="192.168.1.3", mac="01:11:22:33:44:55"),
                    PC,
                ]
            )
        )
        session = scanner.DiscoverySession(backend, LAN)
        port_scanner = scanner.PortScanner(session, CONFIG, (SSH, TELNET), grab_banners=True)
        reader = Mock(read=AsyncMock(return_value=b"SSH-2.0\x1b[31m\r\n\x00" + b"x" * 200))
        writer = Mock(wait_closed=AsyncMock())
        with patch.object(asyncio, "open_connection", new_callable=AsyncMock) as connect:
            with self.assertRaises(UnsafeNetworkError):
                await port_scanner.scan()
            connect.assert_not_awaited()
            hosts = await session.discover()
            self.assertEqual(len(hosts), 2)
            hosts.clear()  # The caller cannot mutate the session snapshot.

            async def connect_mock(ip: str, port: int, **kwargs: object) -> tuple[Mock, Mock]:
                if port == 23:
                    raise ConnectionRefusedError
                return reader, writer

            connect.side_effect = connect_mock
            result = await port_scanner.scan()
            self.assertEqual(set(result), {PC.mac, GATEWAY.mac})
            self.assertEqual(
                {call.args[:2] for call in connect.await_args_list},
                {(PC.ip, 22), (PC.ip, 23), (GATEWAY.ip, 22), (GATEWAY.ip, 23)},
            )
            for call in connect.await_args_list:
                self.assertEqual(call.kwargs["family"], socket.AF_INET)
                self.assertEqual(call.kwargs["local_addr"], (str(LAN.local_ip), 0))
            for states in result.values():
                self.assertEqual(len(states), 1)
                self.assertEqual(states[0].state, PortStateKind.OPEN)
                self.assertEqual(states[0].port, 22)
                self.assertEqual(states[0].service_hint, "SSH")
                self.assertNotIn("\x1b", states[0].banner or "")
                self.assertLessEqual(len(states[0].banner or ""), 128)
            self.assertEqual(writer.close.call_count, 2)
            self.assertEqual(writer.wait_closed.await_count, 2)
            self.assertEqual(port_scanner.severities[(23, PortProto.TCP)], Severity.HIGH)

        backend.discover.side_effect = NetguardError("failed")
        with self.assertRaises(NetguardError):
            await session.discover()
        with self.assertRaises(UnsafeNetworkError):
            await port_scanner.scan()

    async def test_ambiguous_hosts_and_timeout(self) -> None:
        other = replace(PC, ip="192.168.1.3", mac="00:11:22:33:44:03")
        conflict = replace(PC, mac="00:11:22:33:44:04")
        backend = Mock(
            discover=AsyncMock(
                return_value=[PC, conflict, other, replace(other, ip="192.168.1.4"), GATEWAY]
            )
        )
        session = scanner.DiscoverySession(backend, LAN)
        await session.discover()
        port_scanner = scanner.PortScanner(session, CONFIG, (SSH,))
        with patch.object(
            asyncio, "open_connection", new_callable=AsyncMock, side_effect=TimeoutError
        ) as connect:
            result = await port_scanner.scan()
        self.assertEqual(result, {GATEWAY.mac: ()})
        self.assertEqual(connect.await_args.args[:2], (GATEWAY.ip, 22))

    async def test_banner_timeout_and_closed_writer(self) -> None:
        session = scanner.DiscoverySession(Mock(discover=AsyncMock(return_value=[PC])), LAN)
        await session.discover()
        reader = Mock(read=AsyncMock(side_effect=TimeoutError))
        writer = Mock(wait_closed=AsyncMock(side_effect=ConnectionResetError))
        with patch.object(asyncio, "open_connection", return_value=(reader, writer)):
            result = await scanner.PortScanner(session, CONFIG, (SSH,), grab_banners=True).scan()
        self.assertIsNone(result[PC.mac][0].banner)
        reader.read.assert_awaited_once_with(128)
        writer.close.assert_called_once()
        writer.wait_closed.assert_awaited_once()

        async def stalled(*args: object, **kwargs: object) -> None:
            await asyncio.Event().wait()

        with patch.object(asyncio, "open_connection", side_effect=stalled):
            result = await asyncio.wait_for(
                scanner.PortScanner(session, CONFIG, (SSH,)).scan(), timeout=1
            )
        self.assertEqual(result, {PC.mac: ()})
        with self.assertRaises(ConfigError):
            scanner.PortScanner(session, CONFIG, ())
        with self.assertRaises(ConfigError):
            scanner.PortScanner(session, CONFIG, (SSH, SSH))

    async def test_rate_and_concurrency(self) -> None:
        clock = [0.0]
        times: list[float] = []

        async def sleep(delay: float) -> None:
            clock[0] += delay

        limiter = scanner.ProbeLimiter(4, clock=lambda: clock[0], sleep=sleep)

        async def acquire() -> None:
            await limiter.acquire()
            times.append(clock[0])

        await asyncio.gather(*(acquire() for _ in range(6)))
        self.assertEqual(times, [0.0, 0.25, 0.5, 0.75, 1.0, 1.25])
        with self.assertRaises(ValueError):
            scanner.ProbeLimiter(0)

        backend = Mock(discover=AsyncMock(return_value=[PC, GATEWAY]))
        session = scanner.DiscoverySession(backend, LAN)
        await session.discover()
        active = 0
        peak = 0
        ready = asyncio.Event()

        async def connect(ip: str, port: int, **kwargs: object) -> tuple[Mock, Mock]:
            nonlocal active, peak
            active += 1
            peak = max(peak, active)
            if active == CONFIG.port_scan_concurrency:
                ready.set()
            await ready.wait()
            await asyncio.sleep(0)
            active -= 1
            raise ConnectionRefusedError

        # Exercise concurrency independently of timer resolution (especially on Windows).
        # The deterministic fake-clock test above covers the real limiter.
        port_scanner = scanner.PortScanner(session, CONFIG, (SSH, TELNET))
        with (
            patch.object(asyncio, "open_connection", side_effect=connect),
            patch.object(port_scanner._limiter, "acquire", new_callable=AsyncMock),
        ):
            await asyncio.wait_for(port_scanner.scan(), timeout=1)
        self.assertEqual(peak, 2)


class ProfileTests(TestCase):
    def test_profiles(self) -> None:
        risky = scanner.load_port_profile(PortsConfig())
        self.assertEqual(
            {entry.port for entry in risky},
            {
                21,
                22,
                23,
                25,
                53,
                80,
                110,
                135,
                139,
                143,
                445,
                554,
                1883,
                2323,
                3306,
                3389,
                5432,
                5900,
                6379,
                8080,
                8443,
                9100,
                27017,
                37215,
                52869,
            },
        )
        severity = {spec.port: spec.severity for spec in risky}
        for number in (23, 445, 3389, 5900, 6379, 27017):
            self.assertEqual(severity[number], Severity.HIGH)
        for number in (21, 554, 1883):
            self.assertEqual(severity[number], Severity.MEDIUM)
        extended = scanner.load_port_profile(PortsConfig(profile="extended"))
        self.assertGreater(len(extended), len(risky))
        custom = scanner.load_port_profile(PortsConfig(profile="custom", custom=[23, 12345]))
        self.assertEqual([spec.port for spec in custom], [23, 12345])
        self.assertEqual(custom[0].severity, Severity.HIGH)
        self.assertEqual(custom[1].service, "custom")
        with self.assertRaises(ConfigError):
            scanner.PortSpec(0, PortProto.TCP, "bad", Severity.INFO, "bad")
        with self.assertRaises(ConfigError):
            scanner.PortSpec(22, PortProto.UDP, "bad", Severity.INFO, "bad")

    def test_profile_validation_and_banner(self) -> None:
        with TemporaryDirectory() as directory:
            path = Path(directory) / "ports.yaml"
            for text in (
                "bad: []",
                "risky: []\nextended: []",
                "risky: &a []\nextended: *a",
                "risky: [{port: 0}]\nextended: []",
                "[bad",
            ):
                path.write_text(text, encoding="utf-8")
                with self.assertRaises(ConfigError):
                    scanner.load_port_profile(PortsConfig(), path)
            with self.assertRaises(ConfigError):
                scanner.load_port_profile(PortsConfig(), path.with_name("missing"))
        self.assertEqual(scanner.sanitize_banner(b"hi\x00\r\n\x1b\xff"), "hi\ufffd")
        self.assertIsNone(scanner.sanitize_banner(b"\x00\r\n "))
        self.assertEqual(len(scanner.sanitize_banner(b"x" * 300) or ""), 128)
