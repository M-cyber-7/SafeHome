from __future__ import annotations

import asyncio
import csv
import io
import math
import os
import socket
import threading
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import IsolatedAsyncioTestCase, TestCase
from unittest.mock import MagicMock, Mock, patch

from netguard.core import fingerprint as fp
from netguard.core.config import FingerprintConfig, state_directory
from netguard.core.models import Host

MAC = "b8:27:eb:11:22:33"
IP = "192.168.1.23"
NOW = datetime(2026, 1, 15, tzinfo=UTC)
IEEE_HEADER = "Registry,Assignment,Organization Name,Organization Address\n"


def full_registry(rows: int = fp.MIN_FULL_REGISTRY) -> bytes:
    """Construct a synthetic registry response for parser tests only."""
    stream = io.StringIO(newline="")
    writer = csv.writer(stream)
    writer.writerow(IEEE_HEADER.strip().split(","))
    for n in range(rows):
        writer.writerow(("MA-L", f"{n:06X}", "Example, Inc.", "test address"))
    return stream.getvalue().encode("utf-8")


class FingerprintTests(TestCase):
    def test_randomization(self) -> None:
        for mac in ("02:11:22:33:44:55", "AA-BB-CC-DD-EE-FF", "aabb.ccdd.eeff"):
            result = fp.randomized_mac(mac)
            self.assertTrue(result.valid)
            self.assertTrue(result.is_randomized)
            self.assertIn("locally administered", result.reason)
        result = fp.randomized_mac(MAC)
        self.assertTrue(result.valid)
        self.assertFalse(result.is_randomized)
        self.assertIn("universally", result.reason)
        for mac in ("01:11:22:33:44:55", "03:11:22:33:44:55", "FF:FF:FF:FF:FF:FF"):
            result = fp.randomized_mac(mac)
            self.assertFalse(result.valid)
            self.assertFalse(result.is_randomized)
            self.assertIn("multicast", result.reason)
        self.assertFalse(fp.randomized_mac("00:00:00:00:00:00").valid)
        with self.assertRaises(ValueError):
            fp.randomized_mac("b827eb")

    def test_bundled_oui(self) -> None:
        with TemporaryDirectory() as temp, patch.dict(os.environ, {"STATE_DIRECTORY": temp}):
            oui = fp.OUILookup()
        self.assertGreaterEqual(len(oui), 280)
        for mac in (
            MAC,
            "B8-27-EB-11-22-33",
            "B827EB112233",
            "b827.eb11.2233",
            "b8:27:eb",
            "B8-27-EB",
            "b827eb",
            "b827eb.",
        ):
            self.assertIn("Raspberry Pi", oui.lookup(mac) or "")
        self.assertEqual(oui.lookup("00:00:0c"), "Cisco Systems, Inc")
        self.assertEqual(oui.lookup("3c:71:bf"), "Espressif Inc.")
        for mac in ("fc:ff:ff", "ba:27:eb", "b9:27:eb"):
            self.assertIsNone(oui.lookup(mac))
        for invalid in ("", "b8:27-eb", "b8:27:eb:11", "GG1122", "<script>"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                oui.lookup(invalid)
            with self.assertRaises(ValueError):
                fp.randomized_mac(invalid)

    def test_sanitization(self) -> None:
        for value in (
            "<img src=x onerror=alert(1)>",
            "@everyone",
            "hello world",
            "x..org",
            "host.local..",
            "-bad.local",
            "bad-.local",
            "a" * 64 + ".local",
            "höst.local",
            ".",
        ):
            self.assertIsNone(fp.sanitize_hostname(value))
        self.assertEqual(fp.sanitize_hostname("PC\x00\x1b.Local.\u200b"), "pc.local")
        long = ".".join(["a" * 63] * 3 + ["b" * 63])
        self.assertEqual(len(fp.sanitize_hostname(long) or ""), 253)
        self.assertEqual(fp.sanitize_vendor("Acme,\x00  Inc."), "Acme, Inc.")
        self.assertIsNone(fp.sanitize_vendor("<img src=x onerror=alert(1)>"))
        self.assertIsNone(fp.sanitize_vendor("@everyone"))
        self.assertIsNone(fp.sanitize_vendor("[bold]acme[/bold]"))
        self.assertIsNone(fp.sanitize_vendor("\x00"))
        self.assertEqual(len(fp.sanitize_vendor("x" * 300) or ""), 253)

    def test_device_guesses(self) -> None:
        for vendor, ports, expected in (
            ("Axis Communications AB", [554], "camera (guess)"),
            (None, [9100], "printer (guess)"),
            (None, [631], "printer (guess)"),
            (None, [554], "media device (guess)"),
            ("Seiko Epson", [], "printer (guess)"),
            ("Raspberry Pi Trading", [], "single-board computer (guess)"),
            ("Espressif", [], "IoT device (guess)"),
            ("Cisco", [80], None),
        ):
            self.assertEqual(fp.device_type_hint(IP, vendor, ports), expected)
        self.assertEqual(fp.device_type_hint(IP, None, [9100], gateway_ip=IP), "router (guess)")

    def test_custom_registry(self) -> None:
        with TemporaryDirectory() as temp, patch.dict(os.environ, {"STATE_DIRECTORY": temp}):
            path = state_directory() / "oui.csv"
            path.write_text(
                "prefix,vendor\nb8:27:eb,Vendor\n00:00:0c,@everyone\n00:00:0d,Private\n",
                encoding="utf-8",
            )
            lookup = fp.OUILookup()
            self.assertEqual(lookup.lookup(MAC), "Vendor")
            self.assertIsNone(lookup.lookup("00:00:0c"))
            self.assertIsNone(lookup.lookup("00:00:0d"))
            path.write_text("prefix,vendor\nb8:27:eb,Different\n", encoding="utf-8")
            self.assertEqual(lookup.lookup(MAC), "Vendor")
            self.assertEqual(fp.OUILookup(path).lookup(MAC), "Different")
            for bad in (
                "header\nb8:27:eb,X\n",
                "prefix,vendor\nb8:27:eb,X\nb827eb,Y\n",
                "prefix,vendor\nbad,X\n",
                "prefix,vendor\nb8:27:eb:11:22:33,X\n",
                "prefix,vendor\nb8:27:eb\n",
                "prefix,vendor\n",
                'prefix,vendor\n"unterminated',
            ):
                path.write_text(bad, encoding="utf-8")
                with self.assertRaises(fp.OUIError):
                    fp.OUILookup(path)
            with patch.object(fp, "MAX_OUI_BYTES", 8), self.assertRaises(fp.OUIError):
                fp.OUILookup(path)
            path.unlink()
            with self.assertRaises(fp.OUIError):
                fp.OUILookup(path)

    def test_update_replaces_after_validation(self) -> None:
        with TemporaryDirectory() as temp, patch.dict(os.environ, {"STATE_DIRECTORY": temp}):
            path = state_directory() / "oui.csv"
            path.write_text("prefix,vendor\nb8:27:eb,Old\n", encoding="utf-8")
            old = path.read_bytes()
            for bad in (
                b"<html>error</html>",
                b"\xff",
                full_registry(1),
                IEEE_HEADER.encode() + b"MA-M,1234567,Vendor,Address\n",
                IEEE_HEADER.encode() + b"MA-L,123456,Vendor\n",
            ):
                with patch.object(fp, "_download_ieee", return_value=bad):
                    with self.assertRaises(fp.OUIError):
                        fp.update_oui()
                self.assertEqual(path.read_bytes(), old)
                self.assertEqual(list(path.parent.iterdir()), [path])
            with patch.object(fp, "_download_ieee", return_value=full_registry()):
                self.assertEqual(fp.update_oui(), fp.MIN_FULL_REGISTRY)
                self.assertEqual(fp.OUILookup().lookup("00:00:0c"), "Example, Inc.")
                installed = path.read_bytes()
                with patch.object(Path, "replace", side_effect=PermissionError):
                    with self.assertRaises(fp.OUIError):
                        fp.update_oui(path)
                self.assertEqual(path.read_bytes(), installed)
                self.assertEqual(list(path.parent.iterdir()), [path])
            for timeout in (0.0, -1.0, math.inf, math.nan, 121.0):
                with self.assertRaises(ValueError):
                    fp.update_oui(timeout=timeout)

    def test_download_limits(self) -> None:
        with patch.object(fp.http.client, "HTTPSConnection") as connection:
            conn = connection.return_value
            response = MagicMock()
            conn.getresponse.return_value.__enter__.return_value = response
            response.status = 200
            response.getheader.return_value = "3"
            response.read1.side_effect = [b"abc", b""]
            self.assertEqual(fp._download_ieee(1), b"abc")
            connection.assert_called_once_with(fp.IEEE_HOST, timeout=1)
            self.assertEqual(conn.request.call_args.args[:2], ("GET", fp.IEEE_PATH))
            conn.close.assert_called_once()

            for length in ("malformed", str(fp.MAX_OUI_BYTES + 1)):
                response.getheader.return_value = length
                with self.assertRaises(fp.OUIError):
                    fp._download_ieee(1)

            response.getheader.return_value = "4"
            response.read1.side_effect = [b"abc", b""]
            with self.assertRaisesRegex(fp.OUIError, "incomplete"):
                fp._download_ieee(1)

            response.getheader.return_value = None
            response.read1.side_effect = [b"abcd"]
            with patch.object(fp, "MAX_OUI_BYTES", 3):
                with self.assertRaisesRegex(fp.OUIError, "size limit"):
                    fp._download_ieee(1)

            response.status = 302
            with self.assertRaises(fp.OUIError):
                fp._download_ieee(1)

            response.status = 200
            with patch.object(fp.time, "monotonic", side_effect=[0, 2]):
                with self.assertRaisesRegex(fp.OUIError, "timed out"):
                    fp._download_ieee(1)

            response.read1.side_effect = [b""]
            with patch.object(fp.time, "monotonic", side_effect=[0, 0.5, 2]):
                with self.assertRaisesRegex(fp.OUIError, "timed out"):
                    fp._download_ieee(1)

            conn.request.side_effect = TimeoutError
            with self.assertRaises(fp.OUIError):
                fp._download_ieee(1)


class DNSAndEnrichmentTests(IsolatedAsyncioTestCase):
    async def test_cache_expiry_and_mac_identity(self) -> None:
        clock = Mock(return_value=0.0)
        lookup = Mock(side_effect=["First.Local.", "Second.local", "Third.local"])
        resolver = fp.HostnameResolver(resolver=lookup, clock=clock, ttl=10)
        self.assertEqual(await resolver.resolve(IP, MAC), "first.local")
        clock.return_value = 9.9
        self.assertEqual(await resolver.resolve(IP, MAC), "first.local")
        lookup.assert_called_once_with(IP)
        clock.return_value = 10
        self.assertEqual(await resolver.resolve(IP, MAC), "second.local")
        self.assertEqual(await resolver.resolve(IP, "02:00:00:00:00:01"), "third.local")

    async def test_lru_and_negative_cache(self) -> None:
        lookup = Mock(side_effect=["one", "two", "three", socket.herror(), "recovered"])
        clock = Mock(return_value=0.0)
        resolver = fp.HostnameResolver(resolver=lookup, clock=clock, max_entries=2, negative_ttl=2)
        first, second, third = ("192.168.1.1", "192.168.1.2", "192.168.1.3")
        self.assertEqual(await resolver.resolve(first, MAC), "one")
        self.assertEqual(await resolver.resolve(second, MAC), "two")
        self.assertEqual(await resolver.resolve(first, MAC), "one")
        self.assertEqual(await resolver.resolve(third, MAC), "three")
        self.assertEqual(resolver.cache_size, 2)
        self.assertIsNone(await resolver.resolve(second, MAC))
        self.assertIsNone(await resolver.resolve(second, MAC))
        self.assertEqual(lookup.call_count, 4)
        clock.return_value = 2
        self.assertEqual(await resolver.resolve(second, MAC), "recovered")

    async def test_timeout_and_bounded_pending(self) -> None:
        loop = asyncio.get_running_loop()
        started = asyncio.Event()
        release = threading.Event()
        recovery_ip = "192.168.1.99"

        def slow(ip: str) -> str:
            loop.call_soon_threadsafe(started.set)
            release.wait()
            return "late.local"

        lookup = Mock(side_effect=slow)
        resolver = fp.HostnameResolver(resolver=lookup, timeout=0.02, max_pending=1)
        try:
            self.assertIsNone(await asyncio.wait_for(resolver.resolve(IP, MAC), 0.5))
            await asyncio.wait_for(started.wait(), 1)
            self.assertTrue(started.is_set())
            self.assertEqual(len(resolver._pending), 1)
            pending = next(iter(resolver._pending.values()))
            self.assertIsNone(await resolver.resolve(recovery_ip, MAC))
            self.assertIsNone(await resolver.resolve(IP, MAC))
            lookup.assert_called_once_with(IP)
        finally:
            release.set()
        await asyncio.wait_for(asyncio.shield(pending), 1)
        self.assertEqual(len(resolver._pending), 0)
        self.assertIsNone(await resolver.resolve(IP, MAC))

        resolver.timeout = 1.0
        self.assertEqual(await resolver.resolve(recovery_ip, MAC), "late.local")
        self.assertEqual(lookup.call_count, 2)
        lookup.assert_called_with(recovery_ip)

    async def test_concurrent_dns_shared(self) -> None:
        release = threading.Event()

        def lookup(ip: str) -> str:
            release.wait(2)
            return "shared.local"

        mock = Mock(side_effect=lookup)
        resolver = fp.HostnameResolver(resolver=mock)
        a = asyncio.create_task(resolver.resolve(IP, MAC))
        b = asyncio.create_task(resolver.resolve(IP, MAC))
        try:
            await asyncio.sleep(0.01)
            release.set()
            self.assertEqual(await asyncio.gather(a, b), ["shared.local", "shared.local"])
            mock.assert_called_once_with(IP)
        finally:
            release.set()

    async def test_reverse_dns_and_invalid_inputs(self) -> None:
        with patch.object(socket, "gethostbyaddr", return_value=("Router.Local.", [], [])) as mock:
            resolver = fp.HostnameResolver()
            self.assertEqual(await resolver.resolve(IP, MAC), "router.local")
            self.assertIsNone(await resolver.resolve(IP, "01:11:22:33:44:55"))
            with self.assertRaises(ValueError):
                await resolver.resolve("not an IP", MAC)
            mock.assert_called_once_with(IP)
        for timing in ({"timeout": 0}, {"ttl": 0}, {"negative_ttl": 0}):
            with self.assertRaises(ValueError):
                fp.HostnameResolver(**timing)
        with self.assertRaises(ValueError):
            fp.HostnameResolver(max_pending=0)
        with self.assertRaises(ValueError):
            fp.HostnameResolver(max_entries=0)

    async def test_enrichment(self) -> None:
        with TemporaryDirectory() as temp, patch.dict(os.environ, {"STATE_DIRECTORY": temp}):
            lookup = Mock(side_effect=["cam.local.", "@everyone", "<img src=x onerror=alert(1)>"])
            resolver = fp.HostnameResolver(resolver=lookup, max_pending=1)
            service = fp.Fingerprinter(FingerprintConfig(), resolver=resolver)
            hosts = (
                Host(IP, "00:40:8c:11:22:33", NOW),
                Host("192.168.1.1", MAC, NOW),
                Host("192.168.1.3", "02:11:22:33:44:55", NOW),
                Host("192.168.1.4", "01:11:22:33:44:55", NOW),
            )
            results = await service.enrich_hosts(
                hosts,
                gateway_ip="192.168.1.1",
                open_ports={hosts[0].mac: [554]},
            )
            self.assertEqual(len(results), 3)
            self.assertEqual(results[hosts[0].mac].hostname, "cam.local")
            self.assertEqual(results[hosts[0].mac].device_type_hint, "camera (guess)")
            self.assertEqual(results[MAC].device_type_hint, "router (guess)")
            self.assertIsNone(results[MAC].hostname)
            self.assertIsNone(results[hosts[2].mac].hostname)
            self.assertTrue(results[hosts[2].mac].is_randomized_mac)
            self.assertIsNone(results[hosts[2].mac].vendor)
            self.assertEqual(lookup.call_count, 3)
            partial = fp.Fingerprinter(
                FingerprintConfig(reverse_dns=False),
                resolver=fp.HostnameResolver(max_pending=3),
            )
            self.assertEqual(len(await partial.enrich_hosts(hosts)), 3)
            self.assertEqual(await partial.enrich_hosts(()), {})
            with self.assertWarns(UserWarning):
                disabled = fp.Fingerprinter(
                    FingerprintConfig(reverse_dns=False, mdns=True), resolver=resolver
                )
            device = await disabled.enrich(hosts[0])
            self.assertIsNotNone(device)
            assert device is not None
            self.assertIsNone(device.hostname)
            self.assertEqual(lookup.call_count, 3)
