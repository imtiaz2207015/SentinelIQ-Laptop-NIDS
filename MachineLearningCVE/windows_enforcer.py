#!/usr/bin/env python3
"""
SentinelIQ Windows Laptop Host Firewall Enforcer (Windows Defender Firewall / netsh).

Runs natively on the Windows laptop HOST (requires Administrator privileges when DRY_RUN=0).
Polls GET {PLATFORM_URL}/api/alerts/sensor/blocked-ips with X-Sensor-Key,
applies pending block/unblock commands in strict creation order, ACKs them,
and reconciles Windows Defender Firewall rules named:
  - SentinelIQ_Block_<IP>_IN   (inbound block)
  - SentinelIQ_Block_<IP>_OUT  (outbound block)

Safety guarantees:
  - Never blocks loopback (127.0.0.1), unspecified (0.0.0.0), local host IPs,
    auto-detected default router/gateway IPs, PROTECTED_IPS, or platform allowlist.
  - Strict IPv4 validation before passing any argument to netsh (no shell=True).
  - DRY_RUN=1 by default; set DRY_RUN=0 to apply live Windows Firewall rules.
"""

import argparse
import ipaddress
import json
import logging
import os
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

log = logging.getLogger("windows_enforcer")

DEFAULT_PLATFORM_URL = "http://127.0.0.1:8088"
DEFAULT_POLL_INTERVAL = 10.0
MAX_BACKOFF_SEC = 300.0
NETSH_BIN = "netsh"
RULE_PREFIX = "SentinelIQ_Block_"
_RULE_NAME_RE = re.compile(
    r"^Rule Name:\s*" + re.escape(RULE_PREFIX) + r"([0-9.]+)(?:_(?:IN|OUT))?\s*$",
    re.IGNORECASE,
)
_GATEWAY_RE = re.compile(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+")


def _env_dry_run():
    raw = os.environ.get("DRY_RUN", "1").strip().lower()
    return raw not in ("0", "false", "no", "off")


def _env_poll_interval():
    try:
        return max(1.0, float(os.environ.get("POLL_INTERVAL", str(DEFAULT_POLL_INTERVAL))))
    except ValueError:
        return DEFAULT_POLL_INTERVAL


def validate_ipv4(raw_ip):
    """Validate and normalize an IPv4 address string. Returns canonical str or None."""
    if not isinstance(raw_ip, str):
        return None
    s = raw_ip.strip()
    if not s or "/" in s:
        return None
    try:
        addr = ipaddress.ip_address(s)
    except ValueError:
        return None
    if not isinstance(addr, ipaddress.IPv4Address):
        return None
    return str(addr)


def parse_ip_list_env(raw):
    """Parse a comma-separated list of IP addresses, ignoring invalid entries."""
    out = set()
    for item in (raw or "").split(","):
        ip = validate_ipv4(item)
        if ip:
            out.add(ip)
    return out


def get_local_ips():
    """Return local IPv4 addresses on this host (never blocked)."""
    ips = {"127.0.0.1"}
    ips |= parse_ip_list_env(os.environ.get("LOCAL_IPS", ""))
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None):
            ip = validate_ipv4(info[4][0].split("%")[0])
            if ip:
                ips.add(ip)
    except Exception:
        pass
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            ip = validate_ipv4(s.getsockname()[0])
            if ip:
                ips.add(ip)
    except Exception:
        pass
    ips.discard("0.0.0.0")
    return ips


def get_windows_gateway_ips(runner=None):
    """Auto-detect IPv4 default gateway(s) on Windows so the router is never blocked."""
    run_fn = runner or subprocess.run
    gateways = set()
    try:
        res = run_fn(
            ["route", "print", "0.0.0.0"],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode == 0 and res.stdout:
            for line in res.stdout.splitlines():
                m = _GATEWAY_RE.match(line)
                if m:
                    ip = validate_ipv4(m.group(1))
                    if ip and ip != "0.0.0.0":
                        gateways.add(ip)
    except Exception as e:
        log.debug("Could not auto-detect Windows gateway IP: %s", e)
    return gateways


def build_protected_ips(extra_protected=None, local_ips=None):
    """Build the set of IPs that must never be blocked."""
    protected = {"127.0.0.1"}
    protected |= (get_local_ips() if local_ips is None else set(local_ips))
    protected |= parse_ip_list_env(os.environ.get("PROTECTED_IPS", ""))
    if extra_protected:
        for raw in extra_protected:
            ip = validate_ipv4(str(raw))
            if ip:
                protected.add(ip)
    return protected


def build_windows_protected_ips(extra_protected=None, local_ips=None, gateway_ips=None):
    """Build protected IP set including loopback, local host IPs, Windows gateways, and PROTECTED_IPS."""
    gws = get_windows_gateway_ips() if gateway_ips is None else set(gateway_ips)
    extra = set(gws)
    if extra_protected:
        extra |= set(extra_protected)
    return build_protected_ips(extra_protected=extra, local_ips=local_ips)


def is_protected_ip(ip, protected_ips):
    """Return True if ip is loopback, unspecified, or in protected_ips."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    if addr.is_loopback or addr.is_unspecified:
        return True
    return str(addr) in protected_ips


def parse_blocks_response(data, now_ts=None):
    """Parse GET /api/alerts/sensor/blocked-ips response into (raw_ips, allowlist_ips)."""
    if not isinstance(data, dict):
        raise ValueError("Expected JSON object from sensor blocks endpoint")
    now = time.time() if now_ts is None else float(now_ts)

    entries = data.get("ips")
    if entries is None:
        entries = data.get("blocked")
    if not isinstance(entries, list):
        raise ValueError("Missing 'ips' list in sensor blocks response")

    raw_ips = []
    for item in entries:
        if isinstance(item, str):
            raw_ips.append(item)
        elif isinstance(item, dict):
            ip_val = item.get("ip")
            exp = item.get("expires_at")
            if exp is not None:
                try:
                    if float(exp) <= now:
                        continue
                except (TypeError, ValueError):
                    pass
            if ip_val is not None:
                raw_ips.append(str(ip_val))

    allowlist = []
    raw_allow = data.get("allowlist")
    if isinstance(raw_allow, list):
        allowlist = [str(x) for x in raw_allow if x is not None]

    return raw_ips, allowlist


def parse_pending_commands(data):
    """Extract ordered pending_apply commands from GET /api/alerts/sensor/blocked-ips response."""
    if not isinstance(data, dict):
        return []
    raw_cmds = data.get("pending_commands")
    if not isinstance(raw_cmds, list):
        return []
    cmds = []
    for item in raw_cmds:
        if not isinstance(item, dict):
            continue
        cid = item.get("id")
        ip_val = item.get("ip")
        action = str(item.get("action") or "").strip().lower()
        if cid is None or not ip_val or action not in ("block", "unblock"):
            continue
        try:
            cid_int = int(cid)
        except (TypeError, ValueError):
            continue
        cmds.append({
            "id": cid_int,
            "blocked_ip_id": item.get("blocked_ip_id"),
            "ip": str(ip_val),
            "action": action,
            "target_status": str(item.get("target_status") or ""),
            "created_at": str(item.get("created_at") or ""),
        })
    cmds.sort(key=lambda c: c["id"])
    return cmds


def rule_names_for_ip(ip):
    """Return (inbound_rule_name, outbound_rule_name) for a validated IPv4 string."""
    valid = validate_ipv4(ip)
    if not valid:
        raise ValueError(f"Invalid IPv4 address: {ip!r}")
    return f"{RULE_PREFIX}{valid}_IN", f"{RULE_PREFIX}{valid}_OUT"


class WindowsFirewallBackend:
    """Safe wrapper around Windows Defender Firewall (`netsh advfirewall firewall`)."""

    def __init__(self, dry_run=True, runner=None):
        self.dry_run = bool(dry_run)
        self._runner = runner or subprocess.run
        self._dry_state = set()

    def _run(self, args, *, mutating=False):
        cmd = [NETSH_BIN, "advfirewall", "firewall"] + list(args)
        if mutating and self.dry_run:
            log.info("[DRY_RUN] would run: %s", " ".join(cmd))
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        return self._runner(
            cmd,
            capture_output=True,
            text=True,
            check=False,
        )

    def ensure_ready(self):
        """No-op for Windows Firewall (rules live in standard Windows Firewall profiles)."""
        return

    def current_blocked_ips(self):
        if self.dry_run:
            return set(self._dry_state)
        res = self._run(["show", "rule", "name=all", "dir=in"], mutating=False)
        if res.returncode != 0:
            return set()
        ips = set()
        for line in (res.stdout or "").splitlines():
            m = _RULE_NAME_RE.match(line.strip())
            if not m:
                continue
            ip = validate_ipv4(m.group(1))
            if ip:
                ips.add(ip)
        return ips

    def add_ip(self, ip):
        in_name, out_name = rule_names_for_ip(ip)
        valid = validate_ipv4(ip)
        for name, direction in ((in_name, "in"), (out_name, "out")):
            res = self._run(
                [
                    "add",
                    "rule",
                    f"name={name}",
                    f"dir={direction}",
                    "action=block",
                    f"remoteip={valid}",
                    "enable=yes",
                ],
                mutating=True,
            )
            if res.returncode != 0:
                err = (res.stderr or res.stdout or "").strip()
                raise RuntimeError(f"Failed to add Windows Firewall rule {name}: {err}")
        if self.dry_run:
            self._dry_state.add(valid)
        else:
            log.info("Blocked IP %s in Windows Defender Firewall (%s / %s)", valid, in_name, out_name)

    def remove_ip(self, ip):
        in_name, out_name = rule_names_for_ip(ip)
        valid = validate_ipv4(ip)
        for name in (in_name, out_name):
            res = self._run(["delete", "rule", f"name={name}"], mutating=True)
            if res.returncode != 0:
                combined = ((res.stderr or "") + " " + (res.stdout or "")).lower()
                if "no rules match" not in combined:
                    raise RuntimeError(
                        f"Failed to remove Windows Firewall rule {name}: {combined.strip()}"
                    )
        if self.dry_run:
            self._dry_state.discard(valid)
        else:
            log.info("Removed Windows Defender Firewall block for IP %s", valid)

    def status_text(self):
        ips = sorted(self.current_blocked_ips())
        lines = [f"SentinelIQ Windows Firewall blocks ({len(ips)} active):"]
        if not ips:
            lines.append("  (none)")
        else:
            for ip in ips:
                lines.append(f"  - {ip}  ({RULE_PREFIX}{ip}_IN / _OUT)")
        return "\n".join(lines)

    def cleanup(self):
        if self.dry_run:
            for ip in sorted(self._dry_state):
                self.remove_ip(ip)
            self._dry_state.clear()
            log.info("[DRY_RUN] Cleaned up all SentinelIQ Windows Firewall rules")
            return

        ips = sorted(self.current_blocked_ips())
        if not ips:
            log.info("No SentinelIQ Windows Firewall rules found; nothing to clean up")
            return
        for ip in ips:
            self.remove_ip(ip)
        log.info("Removed %d SentinelIQ Windows Firewall block(s)", len(ips))


class WindowsEnforcer:
    """Polls SentinelIQ for active blocks and pending commands, applies them in order, and reconciles Windows Firewall."""

    def __init__(
        self,
        platform_url=None,
        sensor_key=None,
        *,
        poll_interval=None,
        dry_run=None,
        protected_ips=None,
        local_ips=None,
        gateway_ips=None,
        backend=None,
        fetcher=None,
        acker=None,
    ):
        base = (
            platform_url
            or os.environ.get("PLATFORM_URL")
            or os.environ.get("SERVER_URL")
            or DEFAULT_PLATFORM_URL
        ).strip().rstrip("/")
        self.blocks_url = os.environ.get("BLOCKS_URL", "").strip() or f"{base}/api/alerts/sensor/blocked-ips"
        self.ack_url = os.environ.get("BLOCKS_ACK_URL", "").strip() or f"{self.blocks_url}/ack"
        self.sensor_key = (
            sensor_key if sensor_key is not None else os.environ.get("SENSOR_KEY", "")
        ).strip()
        self.poll_interval = _env_poll_interval() if poll_interval is None else max(1.0, float(poll_interval))
        self.dry_run = _env_dry_run() if dry_run is None else bool(dry_run)
        self.protected_ips = build_windows_protected_ips(
            extra_protected=protected_ips,
            local_ips=local_ips,
            gateway_ips=gateway_ips,
        )
        self.backend = backend or WindowsFirewallBackend(dry_run=self.dry_run)
        self._fetcher = fetcher or self._http_fetch
        self._acker = acker or (self._http_ack if fetcher is None else self._noop_ack)
        self._backoff_sec = self.poll_interval

    def _noop_ack(self, command_ids):
        return {"ok": True, "applied": list(command_ids)}

    def _http_fetch(self):
        if not self.sensor_key:
            raise RuntimeError("SENSOR_KEY is not set")
        req = urllib.request.Request(
            self.blocks_url,
            headers={
                "Accept": "application/json",
                "X-Sensor-Key": self.sensor_key,
            },
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw)

    def _http_ack(self, command_ids):
        if not command_ids:
            return {"ok": True, "applied": []}
        if not self.sensor_key:
            raise RuntimeError("SENSOR_KEY is not set")
        payload = json.dumps({"command_ids": list(command_ids)}).encode("utf-8")
        req = urllib.request.Request(
            self.ack_url,
            data=payload,
            headers={
                "Accept": "application/json",
                "Content-Type": "application/json",
                "X-Sensor-Key": self.sensor_key,
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else {"ok": True, "applied": list(command_ids)}

    def _effective_protected_ips(self, api_allowlist=None):
        effective_protected = set(self.protected_ips)
        if api_allowlist:
            for item in api_allowlist:
                valid = validate_ipv4(str(item))
                if valid:
                    effective_protected.add(valid)
        return effective_protected

    def filter_desired_ips(self, raw_ips, api_allowlist=None):
        effective_protected = self._effective_protected_ips(api_allowlist)
        desired = set()
        for raw in raw_ips:
            ip = validate_ipv4(raw)
            if not ip:
                log.warning("Rejected invalid IP from platform: %r", raw)
                continue
            if is_protected_ip(ip, effective_protected):
                log.warning("Skipping protected IP %s (will not block)", ip)
                continue
            desired.add(ip)
        return desired

    def apply_pending_commands(self, pending_cmds, current_ips, api_allowlist=None):
        """Apply queued pending_apply commands in strict creation order."""
        if not pending_cmds:
            return [], [], [], set(current_ips)

        effective_protected = self._effective_protected_ips(api_allowlist)
        current = set(current_ips)
        applied_ids = []
        added = []
        removed = []

        for cmd in pending_cmds:
            cid = cmd["id"]
            raw_ip = cmd["ip"]
            action = cmd["action"]
            ip = validate_ipv4(raw_ip)
            if not ip:
                log.warning("Rejected invalid IP in pending command #%s: %r", cid, raw_ip)
                applied_ids.append(cid)
                continue

            if action == "block":
                if is_protected_ip(ip, effective_protected):
                    log.warning("Skipping protected IP %s in pending block command #%s", ip, cid)
                    applied_ids.append(cid)
                    continue
                if ip not in current:
                    self.backend.add_ip(ip)
                    current.add(ip)
                    added.append(ip)
                applied_ids.append(cid)
            elif action == "unblock":
                if ip in current:
                    self.backend.remove_ip(ip)
                    current.discard(ip)
                    removed.append(ip)
                applied_ids.append(cid)

        if applied_ids:
            try:
                self._acker(applied_ids)
            except Exception as e:
                log.warning(
                    "Failed to ACK %d applied commands (%s: %s); will retry ACK on next poll.",
                    len(applied_ids),
                    type(e).__name__,
                    e,
                )

        return applied_ids, added, removed, current

    def sync_once(self, now_ts=None):
        """Perform one poll, apply ordered pending_apply commands, and reconcile Windows Firewall."""
        try:
            data = self._fetcher()
            raw_ips, api_allowlist = parse_blocks_response(data, now_ts=now_ts)
            pending_cmds = parse_pending_commands(data)
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                log.error("Sensor key rejected (HTTP %d); check SENSOR_KEY. Keeping existing rules.", e.code)
            else:
                log.warning("Platform returned HTTP %d; keeping existing rules unchanged.", e.code)
            self._backoff_sec = min(MAX_BACKOFF_SEC, max(self.poll_interval, self._backoff_sec * 2.0))
            return {"ok": False, "added": [], "removed": [], "active": [], "acked": []}
        except Exception as e:
            log.warning("Platform unreachable (%s: %s); keeping existing rules unchanged.", type(e).__name__, e)
            self._backoff_sec = min(MAX_BACKOFF_SEC, max(self.poll_interval, self._backoff_sec * 2.0))
            return {"ok": False, "added": [], "removed": [], "active": [], "acked": []}

        self._backoff_sec = self.poll_interval
        desired = self.filter_desired_ips(raw_ips, api_allowlist=api_allowlist)

        self.backend.ensure_ready()
        current = self.backend.current_blocked_ips()

        acked_ids, cmd_added, cmd_removed, current = self.apply_pending_commands(
            pending_cmds, current, api_allowlist=api_allowlist
        )

        to_add = sorted(desired - current)
        to_remove = sorted(current - desired)

        for ip in to_add:
            self.backend.add_ip(ip)
        for ip in to_remove:
            self.backend.remove_ip(ip)

        all_added = cmd_added + [ip for ip in to_add if ip not in cmd_added]
        all_removed = cmd_removed + [ip for ip in to_remove if ip not in cmd_removed]

        if all_added or all_removed or acked_ids:
            log.info(
                "Reconciled Windows Firewall: +%d added, -%d removed, %d acked, %d active%s",
                len(all_added),
                len(all_removed),
                len(acked_ids),
                len(desired),
                " [DRY_RUN]" if self.dry_run else "",
            )
        return {
            "ok": True,
            "added": all_added,
            "removed": all_removed,
            "active": sorted(desired),
            "acked": acked_ids,
        }

    def run_forever(self):
        if not self.sensor_key:
            log.error("SENSOR_KEY is not set; exiting.")
            raise SystemExit(1)
        log.info(
            "Starting Windows Firewall enforcer: url=%s poll=%.1fs dry_run=%s protected=%d",
            self.blocks_url,
            self.poll_interval,
            self.dry_run,
            len(self.protected_ips),
        )
        try:
            while True:
                res = self.sync_once()
                wait = self.poll_interval if res["ok"] else self._backoff_sec
                if not res["ok"]:
                    log.info("Retrying in %.1fs", wait)
                time.sleep(wait)
        except KeyboardInterrupt:
            log.info("Windows Firewall enforcer stopped by user")


def create_windows_enforcer(
    platform_url=None,
    sensor_key=None,
    *,
    poll_interval=None,
    dry_run=None,
    protected_ips=None,
    local_ips=None,
    gateway_ips=None,
    backend=None,
    fetcher=None,
    acker=None,
):
    """Factory that returns a WindowsEnforcer configured with WindowsFirewallBackend & Windows safeguards."""
    return WindowsEnforcer(
        platform_url=platform_url,
        sensor_key=sensor_key,
        poll_interval=poll_interval,
        dry_run=dry_run,
        protected_ips=protected_ips,
        local_ips=local_ips,
        gateway_ips=gateway_ips,
        backend=backend,
        fetcher=fetcher,
        acker=acker,
    )


def build_arg_parser():
    p = argparse.ArgumentParser(
        description="SentinelIQ Windows Laptop Host Firewall Enforcer (Windows Defender Firewall)"
    )
    group = p.add_mutually_exclusive_group()
    group.add_argument("--status", action="store_true", help="Print active SentinelIQ firewall rules and exit")
    group.add_argument("--cleanup", action="store_true", help="Remove all SentinelIQ_Block_* firewall rules and exit")
    group.add_argument("--once", action="store_true", help="Run one poll/reconcile cycle and exit")
    return p


def main(argv=None):
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    args = build_arg_parser().parse_args(argv)
    dry_run = _env_dry_run()

    if args.status:
        backend = WindowsFirewallBackend(dry_run=False)
        print(backend.status_text())
        return 0

    if args.cleanup:
        backend = WindowsFirewallBackend(dry_run=dry_run)
        backend.cleanup()
        return 0

    enforcer = create_windows_enforcer(dry_run=dry_run)
    if args.once:
        res = enforcer.sync_once()
        return 0 if res["ok"] else 1

    enforcer.run_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
