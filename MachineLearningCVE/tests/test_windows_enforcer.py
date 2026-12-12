import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import windows_enforcer as we


class FakeNetshRunner:
    """In-memory mock for subprocess.run handling route print and netsh advfirewall."""

    def __init__(self, initial_rules=None, gateway_ip="192.168.1.1"):
        self.rules = set(initial_rules or ())
        self.calls = []
        self.gateway_ip = gateway_ip

    def __call__(self, cmd, capture_output=True, text=True, check=False):
        self.calls.append(list(cmd))
        if cmd[:3] == ["route", "print", "0.0.0.0"]:
            out = (
                "Active Routes:\n"
                "Network Destination        Netmask          Gateway       Interface  Metric\n"
                f"          0.0.0.0          0.0.0.0      {self.gateway_ip}   192.168.1.42     25\n"
            )
            return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")

        if cmd[:3] == ["netsh", "advfirewall", "firewall"]:
            sub = cmd[3:]
            if sub[:2] == ["show", "rule"]:
                lines = []
                for name in sorted(self.rules):
                    if name.endswith("_IN"):
                        lines.append(f"Rule Name:                            {name}")
                        lines.append("Enabled:                              Yes")
                return subprocess.CompletedProcess(cmd, 0, stdout="\n".join(lines), stderr="")
            if sub[:2] == ["add", "rule"]:
                name = [a.split("=", 1)[1] for a in sub if a.startswith("name=")][0]
                self.rules.add(name)
                return subprocess.CompletedProcess(cmd, 0, stdout="Ok.\n", stderr="")
            if sub[:2] == ["delete", "rule"]:
                name = [a.split("=", 1)[1] for a in sub if a.startswith("name=")][0]
                if name in self.rules:
                    self.rules.discard(name)
                    return subprocess.CompletedProcess(cmd, 0, stdout="Deleted 1 rule(s).\n", stderr="")
                return subprocess.CompletedProcess(cmd, 1, stdout="No rules match the specified criteria.\n", stderr="")
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="unexpected command")


class TestWindowsEnforcer(unittest.TestCase):
    def test_gateway_auto_detection(self):
        runner = FakeNetshRunner(gateway_ip="10.145.114.1")
        gws = we.get_windows_gateway_ips(runner=runner)
        self.assertEqual(gws, {"10.145.114.1"})

    def test_blocks_both_in_and_out_and_reconciles(self):
        runner = FakeNetshRunner(gateway_ip="192.168.1.1")
        backend = we.WindowsFirewallBackend(dry_run=False, runner=runner)
        acked = []

        def fetcher():
            return {
                "ips": ["203.0.113.55", "192.168.1.1", "127.0.0.1", "192.168.1.42"],
                "allowlist": ["198.51.100.10"],
                "pending_commands": [
                    {"id": 11, "ip": "203.0.113.55", "action": "block"},
                    {"id": 12, "ip": "192.168.1.1", "action": "block"},  # gateway -> must be skipped!
                ],
            }

        enforcer = we.create_windows_enforcer(
            platform_url="http://127.0.0.1:8088",
            sensor_key="sk_test",
            dry_run=False,
            local_ips={"192.168.1.42"},
            gateway_ips={"192.168.1.1"},
            backend=backend,
            fetcher=fetcher,
            acker=lambda ids: acked.extend(ids) or {"ok": True},
        )
        res = enforcer.sync_once()
        self.assertTrue(res["ok"])
        self.assertEqual(res["active"], ["203.0.113.55"])
        self.assertEqual(acked, [11, 12])
        self.assertIn("SentinelIQ_Block_203.0.113.55_IN", runner.rules)
        self.assertIn("SentinelIQ_Block_203.0.113.55_OUT", runner.rules)
        # Gateway and local IP must NEVER be blocked
        self.assertNotIn("SentinelIQ_Block_192.168.1.1_IN", runner.rules)
        self.assertNotIn("SentinelIQ_Block_192.168.1.42_IN", runner.rules)

    def test_unblock_and_cleanup(self):
        runner = FakeNetshRunner(
            initial_rules={
                "SentinelIQ_Block_203.0.113.55_IN",
                "SentinelIQ_Block_203.0.113.55_OUT",
                "SentinelIQ_Block_198.51.100.99_IN",
                "SentinelIQ_Block_198.51.100.99_OUT",
            }
        )
        backend = we.WindowsFirewallBackend(dry_run=False, runner=runner)
        self.assertEqual(backend.current_blocked_ips(), {"203.0.113.55", "198.51.100.99"})
        backend.remove_ip("203.0.113.55")
        self.assertEqual(backend.current_blocked_ips(), {"198.51.100.99"})
        backend.cleanup()
        self.assertEqual(backend.current_blocked_ips(), set())

    def test_rejects_invalid_ip(self):
        backend = we.WindowsFirewallBackend(dry_run=True)
        with self.assertRaises(ValueError):
            backend.add_ip("8.8.8.8; calc.exe")


if __name__ == "__main__":
    unittest.main()
