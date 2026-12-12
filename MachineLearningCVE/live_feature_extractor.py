import warnings
warnings.filterwarnings('ignore')
import os
os.environ["PYTHONWARNINGS"] = "ignore"
from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP, DNS, DNSQR, get_if_list, get_if_addr
from collections import defaultdict
import math
import time
import numpy as np
import joblib
import csv
import json
import threading
import socket
import urllib.error
import urllib.request
from datetime import datetime, timezone

try:
    import psutil
except ImportError:
    psutil = None

# ---------------- Alert output ----------------
ALERT_FILE = "alerts.csv"
SERVER_URL = os.environ.get("SERVER_URL", "").strip().rstrip("/")
ALERT_API = (
    f"{SERVER_URL}/api/ingest/alerts"
    if SERVER_URL
    else os.environ.get("ALERT_API", "http://127.0.0.1:8088/api/ingest/alerts")
)
SENSOR_KEY = os.environ.get("SENSOR_KEY", "").strip()
HEARTBEAT_INTERVAL = max(5, int(os.environ.get("HEARTBEAT_INTERVAL", "30") or 30))
ALERT_QUEUE_FILE = os.environ.get("ALERT_QUEUE_FILE", "alert_queue.jsonl")
QUEUE_BATCH_SIZE = 50
QUEUE_MAX_ITEMS = 10000
SENSOR_VERBOSE = os.environ.get("SENSOR_VERBOSE", "").strip().lower() in ("1", "true", "yes")
SUMMARY_INTERVAL = 60
MAX_FLOWS = 10_000
MAX_PACKETS_PER_FLOW = 1_000
MAX_LAST_ALERT = 5_000
MAX_OUTBOUND_UDP = 10_000
MAX_TRACKER_KEYS = 5_000
MAX_TRACKER_EVENTS = 2_000
_queue_lock = threading.Lock()
_queue_wakeup = threading.Event()
last_alert = {}
seen_flows = set()
last_summary = time.time()
summary_benign = 0
summary_attack = 0


def _evict_oldest_if_full(mapping, max_size, new_key):
    """Evicts oldest-inserted keys until mapping has room for new_key."""
    if new_key in mapping:
        return []
    evicted = []
    while len(mapping) >= max_size:
        oldest = next(iter(mapping))
        del mapping[oldest]
        evicted.append(oldest)
    return evicted


def _maybe_log_summary(now):
    global last_summary, summary_benign, summary_attack
    if now - last_summary < SUMMARY_INTERVAL:
        return
    last_summary = now
    print(
        f"[SUMMARY] last {SUMMARY_INTERVAL}s: "
        f"benign_flows={summary_benign}, attacks={summary_attack}, "
        f"active_flows={len(flows)}, packets={packet_count}"
    )
    summary_benign = 0
    summary_attack = 0

# ---------------- Trusted / noise filtering ----------------
def local_ips():
    ips = {"127.0.0.1"}
    for i in get_if_list():
        try:
            ips.add(get_if_addr(i))
        except Exception:
            pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            ip = info[4][0].split("%")[0]
            if "." in ip:
                ips.add(ip)
    except Exception:
        pass
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            ips.add(s.getsockname()[0])
    except Exception:
        pass
    ips.discard("0.0.0.0")
    return ips


# optional extra trusted IPs: $env:TRUSTED_IPS = "192.168.0.1,192.168.0.50"
TRUSTED_IPS = {x.strip() for x in os.environ.get("TRUSTED_IPS", "").split(",") if x.strip()}
IGNORE_SRC = local_ips() | TRUSTED_IPS
START_TIME = time.time()
packet_count = 0
HEARTBEAT_API = (
    f"{SERVER_URL}/api/ingest/heartbeat"
    if SERVER_URL
    else ALERT_API.replace("/api/ingest/alerts", "/api/ingest/heartbeat").replace("/ingest", "/heartbeat")
)


def _sensor_headers():
    return {
        "Content-Type": "application/json",
        "X-Sensor-Key": SENSOR_KEY,
    }


def _read_queue_file(path=None):
    qpath = path or ALERT_QUEUE_FILE
    if not os.path.exists(qpath):
        return []
    items = []
    with open(qpath, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    items.append(obj)
            except json.JSONDecodeError:
                continue
    return items


def _write_queue_file(items, path=None):
    qpath = path or ALERT_QUEUE_FILE
    parent = os.path.dirname(os.path.abspath(qpath))
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = qpath + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        for obj in items[-QUEUE_MAX_ITEMS:]:
            f.write(json.dumps(obj, separators=(",", ":")) + "\n")
    os.replace(tmp, qpath)


def _append_queue_file(payload, path=None):
    qpath = path or ALERT_QUEUE_FILE
    parent = os.path.dirname(os.path.abspath(qpath))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(qpath, "a", encoding="utf-8") as f:
        f.write(json.dumps(payload, separators=(",", ":")) + "\n")


def _send_alert_batch(batch):
    body = {"alerts": batch} if ALERT_API.rstrip("/").endswith("/ingest/alerts") else batch[0]
    req = urllib.request.Request(
        ALERT_API,
        data=json.dumps(body).encode("utf-8"),
        headers=_sensor_headers(),
        method="POST",
    )
    resp = urllib.request.urlopen(req, timeout=5)
    try:
        if hasattr(resp, "read"):
            resp.read()
    finally:
        if hasattr(resp, "close"):
            resp.close()


def flush_alert_queue(path=None):
    """Flush queued alerts in FIFO order. Returns (sent_count, remaining_count, retry_backoff_hint)."""
    if not SENSOR_KEY:
        return 0, 0, None
    sent_total = 0
    while True:
        with _queue_lock:
            items = _read_queue_file(path)
            if not items:
                return sent_total, 0, None
            batch = items[:QUEUE_BATCH_SIZE]
            rest = items[QUEUE_BATCH_SIZE:]
        try:
            _send_alert_batch(batch)
        except urllib.error.HTTPError as e:
            if e.code in (400, 422):
                print(f"[WARN] Dropping invalid queued alert batch (HTTP {e.code})")
                with _queue_lock:
                    cur = _read_queue_file(path)
                    _write_queue_file(cur[len(batch):], path)
                continue
            if e.code in (401, 403):
                print(f"[ERROR] Sensor key rejected by server (HTTP {e.code}); check SENSOR_KEY")
                return sent_total, len(items), 30.0
            print(f"[WARN] Server error flushing alert queue (HTTP {e.code}); will retry")
            return sent_total, len(items), None
        except Exception as e:
            print(f"[WARN] Could not flush alert queue ({e}); will retry")
            return sent_total, len(items), None

        with _queue_lock:
            cur = _read_queue_file(path)
            remaining = cur[len(batch):]
            _write_queue_file(remaining, path)
            sent_total += len(batch)
            if not remaining:
                return sent_total, 0, None


def queue_flush_loop():
    backoff = 1.0
    while True:
        sent, remaining, hint = flush_alert_queue()
        if remaining == 0:
            backoff = 1.0
            _queue_wakeup.wait(timeout=5.0)
            _queue_wakeup.clear()
        else:
            if hint is not None:
                backoff = min(300.0, max(hint, backoff * 2.0))
            else:
                backoff = min(60.0, max(1.0, backoff * 2.0))
            _queue_wakeup.wait(timeout=backoff)
            _queue_wakeup.clear()


def collect_live_connections(limit=35):
    """Collect active external per-app network connections for the Live Apps dashboard."""
    if psutil is None:
        return []
    out = []
    seen = set()
    now = time.time()
    try:
        for conn in psutil.net_connections(kind="inet"):
            if not conn.raddr or not conn.raddr.ip:
                continue
            rip = conn.raddr.ip
            if rip in ("127.0.0.1", "::1", "0.0.0.0"):
                continue
            pid = conn.pid or 0
            rport = conn.raddr.port or 0
            lport = conn.laddr.port if conn.laddr else 0
            proto = "UDP" if conn.type == socket.SOCK_DGRAM else "TCP"
            dedup = (pid, rip, rport, proto)
            if dedup in seen:
                continue
            seen.add(dedup)
            pname = _get_proc_name(pid, now) if pid else "System"
            out.append({
                "process": pname or "System",
                "pid": int(pid),
                "proto": proto,
                "local_port": int(lport),
                "remote_ip": rip,
                "remote_port": int(rport),
                "status": str(conn.status or "ACTIVE"),
            })
            if len(out) >= limit:
                break
    except Exception:
        return []
    return out


def _primary_local_ip():
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except Exception:
        return ""


def heartbeat_loop():
    while True:
        try:
            payload = {
                "host": socket.gethostname(),
                "packets": packet_count,
                "uptime": int(time.time() - START_TIME),
                "sensor_ip": _primary_local_ip(),
                "connections": collect_live_connections(),
            }
            req = urllib.request.Request(
                HEARTBEAT_API,
                data=json.dumps(payload).encode("utf-8"),
                headers=_sensor_headers(),
                method="POST",
            )
            urllib.request.urlopen(req, timeout=5).close()
        except Exception:
            pass          # platform down: try again on next interval
        time.sleep(HEARTBEAT_INTERVAL)
UDP_NOISE_PORTS = {53, 123, 137, 138, 1900, 5353, 5355}   # DNS, NTP, NetBIOS, SSDP, mDNS, LLMNR
UDP_QUIC_WEBRTC_PORTS = {80, 443, 3478, 19302}              # HTTP/3 QUIC & STUN/WebRTC (UDP only)
ML_MIN_CONF = float(os.environ.get("ML_MIN_CONF", "0.80"))   # ignore ML alerts below 80% confidence
outbound_udp = {}        # (remote_ip, remote_port, local_port) -> last time we sent to it
RESPONSE_WINDOW = 30     # seconds a UDP reply still counts as "expected"


def is_noise_dst(ip):
    """Multicast (224-239.x.x.x) or broadcast (x.x.x.255) destinations are normal LAN chatter."""
    try:
        first = int(ip.split(".")[0])
    except ValueError:
        return False
    return 224 <= first <= 239 or ip.endswith(".255")


def post_alert(payload):
    """Send one alert to the server; queue locally on failure to preserve FIFO order."""
    if not SENSOR_KEY:
        return
    with _queue_lock:
        queued = _read_queue_file()
        if queued:
            _append_queue_file(payload)
            _queue_wakeup.set()
            return
    try:
        _send_alert_batch([payload])
    except urllib.error.HTTPError as e:
        if e.code in (400, 422):
            print(f"[WARN] Dropping invalid alert payload (HTTP {e.code})")
            return
        with _queue_lock:
            _append_queue_file(payload)
        _queue_wakeup.set()
        if e.code in (401, 403):
            print(f"[ERROR] Sensor key rejected (HTTP {e.code}); queued alert locally")
        else:
            print(f"[WARN] Server returned HTTP {e.code}; queued alert locally")
    except Exception as e:
        with _queue_lock:
            _append_queue_file(payload)
        _queue_wakeup.set()
        print(f"[WARN] Could not send alert to server ({e}); queued locally")


# ---------------- Process-aware socket mapping (Windows/Host) ----------------
_PROC_CACHE_TTL = 2.0
_proc_cache_lock = threading.Lock()
_proc_cache_ts = 0.0
_proc_cache_entries = []  # list of (laddr_ip, laddr_port, raddr_ip, raddr_port, pid)
_pid_name_cache = {}      # pid -> (name, ts)


def _refresh_proc_cache(now):
    global _proc_cache_ts, _proc_cache_entries
    if psutil is None:
        return
    if now - _proc_cache_ts < _PROC_CACHE_TTL:
        return
    entries = []
    try:
        for conn in psutil.net_connections(kind="inet"):
            pid = conn.pid
            if not pid:
                continue
            lip = conn.laddr.ip if conn.laddr else ""
            lport = conn.laddr.port if conn.laddr else 0
            rip = conn.raddr.ip if conn.raddr else ""
            rport = conn.raddr.port if conn.raddr else 0
            entries.append((lip, lport, rip, rport, pid))
    except Exception:
        return
    _proc_cache_entries = entries
    _proc_cache_ts = now


def _get_proc_name(pid, now):
    if psutil is None or not pid:
        return None
    cached = _pid_name_cache.get(pid)
    if cached and now - cached[1] < 15.0:
        return cached[0]
    try:
        name = psutil.Process(pid).name()
        _pid_name_cache[pid] = (name, now)
        if len(_pid_name_cache) > 512:
            _pid_name_cache.clear()
        return name
    except Exception:
        return None


def resolve_local_process(src_ip, dst_ip, dport):
    """Map an alert's (src_ip, dst_ip, dport) to the local Windows process name & PID if active."""
    if psutil is None:
        return None
    try:
        port = int(dport)
    except (TypeError, ValueError):
        return None
    if port <= 0:
        return None
    now = time.time()
    with _proc_cache_lock:
        _refresh_proc_cache(now)
        entries = list(_proc_cache_entries)

    matched_pid = None
    # Pass 1: exact remote+port or local listening port match
    for lip, lport, rip, rport, pid in entries:
        if (rip == dst_ip and rport == port) or (rip == src_ip and lport == port):
            matched_pid = pid
            break
    # Pass 2: local listening service on dport (e.g., inbound scan/bruteforce to local port)
    if matched_pid is None:
        for lip, lport, rip, rport, pid in entries:
            if lport == port and (lip in ("0.0.0.0", "::", dst_ip, src_ip)):
                matched_pid = pid
                break
    if matched_pid is None:
        return None
    name = _get_proc_name(matched_pid, now)
    if not name:
        return None
    return {"name": name, "pid": int(matched_pid)}


# ---------------- DNS Tunneling / Suspicious Domain Detection ----------------
DNS_TUNNEL_LABEL_LEN = 54       # single subdomain label >= 54 chars
DNS_TUNNEL_MIN_SUB_LEN = 36     # subdomain length threshold for entropy check
DNS_TUNNEL_ENTROPY = 4.35       # Shannon entropy threshold (bits/char) — catches base64/hex tunnels, avoids English hostnames
DNS_BURST_WINDOW = 30           # seconds
DNS_BURST_UNIQUE_SUBS = 45      # unique subdomains under one base domain in 30s
DNS_ALLOW_SUFFIXES = (
    ".arpa",
    ".local",
    ".lan",
    ".home",
    ".amazonaws.com",
    ".cloudfront.net",
    ".akamaiedge.net",
    ".akamaihd.net",
    ".googleusercontent.com",
    ".google.com",
    ".googleapis.com",
    ".gstatic.com",
    ".gvt1.com",
    ".1e100.net",
    ".run.app",
    ".youtube.com",
    ".ytimg.com",
    ".microsoft.com",
    ".windows.net",
    ".windowsupdate.com",
    ".sharepoint.com",
    ".office.com",
    ".office365.com",
    ".live.com",
    ".msedge.net",
    ".azureedge.net",
    ".github.com",
    ".githubusercontent.com",
    ".cloudflare.com",
    ".fbcdn.net",
    ".facebook.com",
    ".instagram.com",
    ".whatsapp.net",
    ".icloud.com",
    ".apple.com",
    ".discord.com",
    ".discordapp.com",
    ".spotify.com",
    ".anthropic.com",
    ".openai.com",
)
dns_sub_tracker = defaultdict(list)  # (src_ip, base_domain) -> [(sub, ts), ...]
dns_already_flagged = set()


def shannon_entropy(text):
    if not text:
        return 0.0
    counts = defaultdict(int)
    for ch in text:
        counts[ch] += 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def check_dns_tunneling(pkt):
    """Detect DNS tunneling / data exfiltration via high-entropy or oversized subdomains and query bursts."""
    if IP not in pkt or DNS not in pkt or DNSQR not in pkt:
        return False
    dns = pkt[DNS]
    if getattr(dns, "qr", 0) != 0:  # queries only
        return False
    raw_qname = getattr(pkt[DNSQR], "qname", b"")
    if isinstance(raw_qname, bytes):
        qname = raw_qname.decode("ascii", errors="ignore").strip().rstrip(".").lower()
    else:
        qname = str(raw_qname or "").strip().rstrip(".").lower()
    if not qname or "." not in qname:
        return False
    for suf in DNS_ALLOW_SUFFIXES:
        if qname.endswith(suf):
            return False

    parts = [p for p in qname.split(".") if p]
    if len(parts) < 3:
        return False

    src_ip = pkt[IP].src
    dst_ip = pkt[IP].dst
    base_domain = ".".join(parts[-2:])
    sub_parts = parts[:-2]
    subdomain = ".".join(sub_parts)
    longest_label = max(len(p) for p in sub_parts)
    ent = shannon_entropy(subdomain)

    reason = None
    if longest_label >= DNS_TUNNEL_LABEL_LEN:
        reason = f"oversized label ({longest_label} chars) in {qname[:80]}"
    elif len(subdomain) >= DNS_TUNNEL_MIN_SUB_LEN and ent >= DNS_TUNNEL_ENTROPY:
        reason = f"high-entropy subdomain ({ent:.2f} bits/char) in {qname[:80]}"
    else:
        now = time.time()
        bkey = (src_ip, base_domain)
        entries = [(s, t) for (s, t) in dns_sub_tracker[bkey] if now - t <= DNS_BURST_WINDOW]
        entries.append((subdomain, now))
        dns_sub_tracker[bkey] = entries
        uniq = len({s for s, _ in entries})
        if uniq >= DNS_BURST_UNIQUE_SUBS and bkey not in dns_already_flagged:
            reason = f"{uniq} unique subdomains of {base_domain} in {DNS_BURST_WINDOW}s"
            dns_already_flagged.add(bkey)
        elif uniq < DNS_BURST_UNIQUE_SUBS:
            dns_already_flagged.discard(bkey)

    if reason:
        log_alert(
            "DNS-Tunneling",
            src_ip,
            dst_ip,
            53,
            reason,
            source="rule",
            rule={
                "name": "DNS Tunneling / Exfiltration",
                "condition": "High-entropy, oversized, or high-rate unique DNS subdomains",
                "observed": reason,
            },
        )
        return True
    return False


# ---------------- ARP Spoofing / Wi-Fi MITM Detection ----------------
ARP_TABLE_MAX = 1024
arp_table = {}  # ip -> mac


def check_arp_spoof(pkt):
    """Detect Wi-Fi/LAN ARP spoofing (MITM) when an IP suddenly changes its hardware MAC address."""
    if ARP not in pkt:
        return False
    arp = pkt[ARP]
    # Only inspect ARP replies (op == 2, 'is-at')
    if getattr(arp, "op", None) != 2:
        return False
    src_ip = str(getattr(arp, "psrc", "") or "").strip()
    dst_ip = str(getattr(arp, "pdst", "") or "").strip() or "255.255.255.255"
    new_mac = str(getattr(arp, "hwsrc", "") or "").strip().lower()
    if not src_ip or src_ip == "0.0.0.0":
        return False
    if not new_mac or new_mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
        return False

    old_mac = arp_table.get(src_ip)
    if old_mac is None:
        if len(arp_table) >= ARP_TABLE_MAX:
            arp_table.pop(next(iter(arp_table)))
        arp_table[src_ip] = new_mac
        return False

    if old_mac != new_mac:
        arp_table[src_ip] = new_mac
        obs = f"{src_ip} changed MAC from {old_mac} to {new_mac}"
        log_alert(
            "ARP-Spoofing",
            src_ip,
            dst_ip,
            0,
            f"MAC changed {old_mac} -> {new_mac} (possible Wi-Fi MITM)",
            source="rule",
            rule={
                "name": "ARP Spoofing / Wi-Fi MITM",
                "condition": "An IP on your Wi-Fi/LAN suddenly changed its hardware MAC address",
                "observed": obs,
            },
        )
        return True
    return False


def log_alert(attack_type, src, dst, dport, detail="", *, source=None, features=None, predicted_class=None, rule=None):
    global summary_attack
    key = (attack_type, src, dport)
    now = time.time()
    if now - last_alert.get(key, 0) < 10:   # same alert at most once per 10s
        return
    _evict_oldest_if_full(last_alert, MAX_LAST_ALERT, key)
    last_alert[key] = now
    summary_attack += 1
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # Enrich with local process name (.exe) & PID when available
    proc = resolve_local_process(src, dst, dport) if attack_type != "ARP-Spoofing" else None
    if proc and "process=" not in (detail or ""):
        proc_tag = f"process={proc['name']} (PID {proc['pid']})"
        detail = f"{detail}, {proc_tag}" if detail else proc_tag

    # 1) local CSV (old dashboard + backup)
    new_file = not os.path.exists(ALERT_FILE)
    with open(ALERT_FILE, "a", newline="") as f:
        w = csv.writer(f)
        if new_file:
            w.writerow(["time", "type", "src", "dst", "dport", "detail"])
        w.writerow([ts, attack_type, src, dst, dport, detail])

    # 2) platform Alert service (non-blocking; optional SHAP/rule metadata)
    payload = {
        "time": ts,
        "type": attack_type,
        "src": src,
        "dst": dst,
        "dport": str(dport),
        "detail": detail,
    }
    if source:
        payload["source"] = source
    if isinstance(features, dict):
        payload["features"] = features
    if predicted_class is not None:
        payload["predicted_class"] = predicted_class
    if isinstance(rule, dict):
        payload["rule"] = rule

    threading.Thread(
        target=post_alert,
        args=(payload,),
        daemon=True).start()

    print(f"[ATTACK - {attack_type}] {src} -> {dst}:{dport} {detail}")


# ---------------- Load model ----------------
print("Loading model...")
MODEL_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "selected_features_model.pkl")
if os.path.exists(MODEL_PATH):
    saved = joblib.load(MODEL_PATH)
    model = saved['model']
    features = saved['features']
    print("Model loaded. Features expected:", len(features))
else:
    model = None
    features = []
    print("[WARN] Model file not found; running in rule-based detection mode only.")
print("Platform alerts:", "ON -> " + ALERT_API if SENSOR_KEY else "OFF (SENSOR_KEY not set)")
print("Ignoring sources:", ", ".join(sorted(IGNORE_SRC)) or "none")

# Store ongoing flows
flows = defaultdict(lambda: {
    'fwd_packets': [], 'bwd_packets': [],
    'start_time': None, 'last_time': None,
    'init_win_fwd': None, 'init_win_bwd': None
})

# ---------------- PortScan detection ----------------
# key = source_ip, value = list of (dest_port, timestamp)
port_scan_tracker = defaultdict(list)
SCAN_WINDOW = 5           # seconds
SCAN_PORT_THRESHOLD = 10  # distinct ports within window to flag as scan
already_flagged = set()


def check_port_scan(src_ip, dst_port):
    now = time.time()
    for evicted in _evict_oldest_if_full(port_scan_tracker, MAX_TRACKER_KEYS, src_ip):
        already_flagged.discard(evicted)
    port_scan_tracker[src_ip].append((dst_port, now))
    port_scan_tracker[src_ip] = [
        (p, t) for (p, t) in port_scan_tracker[src_ip] if now - t <= SCAN_WINDOW
    ][-MAX_TRACKER_EVENTS:]
    distinct_ports = set(p for p, t in port_scan_tracker[src_ip])
    if len(distinct_ports) >= SCAN_PORT_THRESHOLD:
        if src_ip not in already_flagged:
            obs = f"{len(distinct_ports)} ports in {SCAN_WINDOW}s"
            log_alert(
                "PortScan", src_ip, "-", "-", obs,
                source="rule",
                rule={
                    "name": "PortScan",
                    "condition": f">= {SCAN_PORT_THRESHOLD} distinct destination ports within {SCAN_WINDOW}s",
                    "observed": obs,
                },
            )
            already_flagged.add(src_ip)
        return True
    else:
        already_flagged.discard(src_ip)
        return False


# ---------------- DoS / SYN Flood detection ----------------
dos_syn_tracker = defaultdict(list)
DOS_WINDOW = 5               # seconds
DOS_SYN_THRESHOLD = 100      # >=100 SYNs from one source in 5s = SYN flood
dos_already_flagged = set()

# ---------------- BruteForce detection ----------------
brute_force_tracker = defaultdict(list)
BRUTE_WINDOW = 10            # seconds
BRUTE_SYN_THRESHOLD = 8      # >=8 SYNs to a service port in 10s = brute force
BRUTE_FORCE_PORTS = {21, 22, 23, 3389, 9999}
brute_already_flagged = set()


def _is_port_scan_flagged(src_ip, now):
    """True while src_ip is actively flagged as a PortScan within SCAN_WINDOW."""
    if src_ip not in already_flagged:
        return False
    if src_ip in port_scan_tracker:
        port_scan_tracker[src_ip] = [
            (p, t) for (p, t) in port_scan_tracker[src_ip] if now - t <= SCAN_WINDOW
        ]
        if len({p for p, _ in port_scan_tracker[src_ip]}) >= SCAN_PORT_THRESHOLD:
            return True
    already_flagged.discard(src_ip)
    return False


def check_dos_syn_flood(src_ip, dst_ip):
    """>=100 SYNs from a single source IP within 5s, any destination port."""
    now = time.time()
    if _is_port_scan_flagged(src_ip, now):
        dos_already_flagged.discard(src_ip)
        return False
    for evicted in _evict_oldest_if_full(dos_syn_tracker, MAX_TRACKER_KEYS, src_ip):
        dos_already_flagged.discard(evicted)
    dos_syn_tracker[src_ip].append(now)
    dos_syn_tracker[src_ip] = [t for t in dos_syn_tracker[src_ip] if now - t <= DOS_WINDOW][-MAX_TRACKER_EVENTS:]
    count = len(dos_syn_tracker[src_ip])
    if count >= DOS_SYN_THRESHOLD:
        if src_ip not in dos_already_flagged:
            obs = f"{count} SYNs in {DOS_WINDOW}s"
            log_alert(
                "DoS/SYN Flood", src_ip, dst_ip, "any", obs,
                source="rule",
                rule={
                    "name": "DoS/SYN Flood",
                    "condition": f">= {DOS_SYN_THRESHOLD} pure TCP SYN packets from one source within {DOS_WINDOW}s",
                    "observed": obs,
                },
            )
            dos_already_flagged.add(src_ip)
        return True
    else:
        dos_already_flagged.discard(src_ip)
        return False


def check_brute_force(src_ip, dst_ip, dst_port):
    """>=8 SYNs to a specific service port within 10s."""
    if dst_port not in BRUTE_FORCE_PORTS:
        return False
    now = time.time()
    key = (src_ip, dst_ip, dst_port)
    for evicted in _evict_oldest_if_full(brute_force_tracker, MAX_TRACKER_KEYS, key):
        brute_already_flagged.discard(evicted)
    brute_force_tracker[key].append(now)
    brute_force_tracker[key] = [t for t in brute_force_tracker[key] if now - t <= BRUTE_WINDOW][-MAX_TRACKER_EVENTS:]
    attempts = len(brute_force_tracker[key])
    if attempts >= BRUTE_SYN_THRESHOLD:
        if key not in brute_already_flagged:
            obs = f"{attempts} SYNs in {BRUTE_WINDOW}s"
            log_alert(
                "BruteForce", src_ip, dst_ip, dst_port, obs,
                source="rule",
                rule={
                    "name": "BruteForce",
                    "condition": f">= {BRUTE_SYN_THRESHOLD} pure TCP SYN packets to login service port {dst_port} within {BRUTE_WINDOW}s",
                    "observed": obs,
                },
            )
            brute_already_flagged.add(key)
        return True
    else:
        brute_already_flagged.discard(key)
        return False


# ---------------- ICMP Flood detection ----------------
icmp_tracker = defaultdict(list)
ICMP_THRESHOLD = 100
ICMP_WINDOW = 5
icmp_already_flagged = set()

# ---------------- UDP Flood detection ----------------
udp_tracker = defaultdict(list)
UDP_THRESHOLD = 100
UDP_WINDOW = 5
udp_already_flagged = set()


def check_icmp_flood(src_ip, dst_ip):
    """>=100 ICMP packets from one source in 5s."""
    now = time.time()
    for evicted in _evict_oldest_if_full(icmp_tracker, MAX_TRACKER_KEYS, src_ip):
        icmp_already_flagged.discard(evicted)
    icmp_tracker[src_ip].append(now)
    icmp_tracker[src_ip] = [t for t in icmp_tracker[src_ip] if now - t <= ICMP_WINDOW][-MAX_TRACKER_EVENTS:]
    count = len(icmp_tracker[src_ip])
    if count >= ICMP_THRESHOLD:
        if src_ip not in icmp_already_flagged:
            obs = f"{count} ICMP packets in {ICMP_WINDOW}s"
            log_alert(
                "ICMP Flood", src_ip, dst_ip, "-", obs,
                source="rule",
                rule={
                    "name": "ICMP Flood",
                    "condition": f">= {ICMP_THRESHOLD} ICMP packets from one source within {ICMP_WINDOW}s",
                    "observed": obs,
                },
            )
            icmp_already_flagged.add(src_ip)
        return True
    else:
        icmp_already_flagged.discard(src_ip)
        return False


def check_udp_flood(src_ip, dst_ip, dst_port):
    """>=100 UDP packets from one source in 5s."""
    now = time.time()
    for evicted in _evict_oldest_if_full(udp_tracker, MAX_TRACKER_KEYS, src_ip):
        udp_already_flagged.discard(evicted)
    udp_tracker[src_ip].append(now)
    udp_tracker[src_ip] = [t for t in udp_tracker[src_ip] if now - t <= UDP_WINDOW][-MAX_TRACKER_EVENTS:]
    count = len(udp_tracker[src_ip])
    if count >= UDP_THRESHOLD:
        if src_ip not in udp_already_flagged:
            obs = f"{count} UDP packets in {UDP_WINDOW}s"
            log_alert(
                "UDP Flood", src_ip, dst_ip, dst_port, obs,
                source="rule",
                rule={
                    "name": "UDP Flood",
                    "condition": f">= {UDP_THRESHOLD} unsolicited UDP packets from one source within {UDP_WINDOW}s",
                    "observed": obs,
                },
            )
            udp_already_flagged.add(src_ip)
        return True
    else:
        udp_already_flagged.discard(src_ip)
        return False


# ---------------- Memory cleanup ----------------

FLOW_TIMEOUT = 60       # drop flows idle for 60s
CLEANUP_EVERY = 30      # run cleanup every 30s
last_cleanup = time.time()


def cleanup(now):
    global last_cleanup, IGNORE_SRC
    if now - last_cleanup < CLEANUP_EVERY:
        return
    last_cleanup = now
    # Refresh local host IPs periodically so DHCP / Wi-Fi network changes never self-flag
    try:
        IGNORE_SRC = local_ips() | TRUSTED_IPS
    except Exception:
        pass
    for k in [k for k, t in outbound_udp.items() if now - t > RESPONSE_WINDOW]:
        del outbound_udp[k]

    old = [k for k, f in flows.items() if f['last_time'] and now - f['last_time'] > FLOW_TIMEOUT]
    for k in old:
        del flows[k]
    seen_flows.intersection_update(flows.keys())

    for k in [k for k, t in last_alert.items() if now - t > 60]:
        del last_alert[k]

    for tracker, flagged, window in (
        (dos_syn_tracker, dos_already_flagged, DOS_WINDOW),
        (brute_force_tracker, brute_already_flagged, BRUTE_WINDOW),
        (icmp_tracker, icmp_already_flagged, ICMP_WINDOW),
        (udp_tracker, udp_already_flagged, UDP_WINDOW),
    ):
        for k in list(tracker):
            tracker[k] = [t for t in tracker[k] if now - t <= window]
            if not tracker[k]:
                del tracker[k]
                flagged.discard(k)
    for k in list(port_scan_tracker):
        port_scan_tracker[k] = [(p, t) for (p, t) in port_scan_tracker[k] if now - t <= SCAN_WINDOW]
        if not port_scan_tracker[k]:
            del port_scan_tracker[k]
            already_flagged.discard(k)


# ---------------- Flow features ----------------
def get_flow_key(pkt):
    if IP not in pkt:
        return None
    ip = pkt[IP]
    if TCP in pkt:
        proto = 'TCP'
        sport, dport = pkt[TCP].sport, pkt[TCP].dport
    elif UDP in pkt:
        proto = 'UDP'
        sport, dport = pkt[UDP].sport, pkt[UDP].dport
    else:
        return None
    a = (ip.src, sport)
    b = (ip.dst, dport)
    if a < b:
        return (a[0], b[0], a[1], b[1], proto), 'fwd'
    else:
        return (b[0], a[0], b[1], a[1], proto), 'bwd'


def extract_features(flow):
    fwd = flow['fwd_packets']
    bwd = flow['bwd_packets']
    all_pkts = fwd + bwd

    duration = (flow['last_time'] - flow['start_time']) * 1_000_000
    duration = max(duration, 1)

    total_fwd_bytes = sum(fwd) if fwd else 0
    total_bwd_bytes = sum(bwd) if bwd else 0

    all_lengths = all_pkts if all_pkts else [0]

    flow_bytes_per_s = (total_fwd_bytes + total_bwd_bytes) / (duration / 1_000_000)
    flow_packets_per_s = len(all_pkts) / (duration / 1_000_000)

    down_up_ratio = (len(bwd) / len(fwd)) if len(fwd) > 0 else 0

    feat = {
        'Destination Port': flow.get('dport', 0),
        'Flow Duration': duration,
        'Total Fwd Packets': len(fwd),
        'Total Backward Packets': len(bwd),
        'Total Length of Fwd Packets': total_fwd_bytes,
        'Total Length of Bwd Packets': total_bwd_bytes,
        'Fwd Packet Length Max': max(fwd) if fwd else 0,
        'Fwd Packet Length Min': min(fwd) if fwd else 0,
        'Fwd Packet Length Mean': np.mean(fwd) if fwd else 0,
        'Bwd Packet Length Max': max(bwd) if bwd else 0,
        'Bwd Packet Length Min': min(bwd) if bwd else 0,
        'Bwd Packet Length Mean': np.mean(bwd) if bwd else 0,
        'Flow Bytes/s': flow_bytes_per_s,
        'Flow Packets/s': flow_packets_per_s,
        'Min Packet Length': min(all_lengths),
        'Max Packet Length': max(all_lengths),
        'Packet Length Mean': np.mean(all_lengths),
        'Packet Length Std': np.std(all_lengths),
        'Packet Length Variance': np.var(all_lengths),
        'Average Packet Size': np.mean(all_lengths),
        'Init_Win_bytes_forward': flow.get('init_win_fwd') or 0,
        'Init_Win_bytes_backward': flow.get('init_win_bwd') or 0,
        'Down/Up Ratio': down_up_ratio,
    }
    return feat


# ---------------- Packet handler ----------------
def process_packet(pkt):
    global packet_count, summary_benign
    packet_count += 1
    now_pkt = time.time()
    cleanup(now_pkt)
    _maybe_log_summary(now_pkt)

    # ARP spoofing / Wi-Fi MITM check (Layer 2, no IP header)
    if ARP in pkt:
        check_arp_spoof(pkt)
        return

    # DNS tunneling / exfiltration check
    if IP in pkt and DNS in pkt and DNSQR in pkt:
        check_dns_tunneling(pkt)

    # ICMP has no TCP/UDP flow key, so check it BEFORE the flow-key early return
    if IP in pkt and ICMP in pkt and pkt[IP].src not in IGNORE_SRC:
        check_icmp_flood(pkt[IP].src, pkt[IP].dst)

    result = get_flow_key(pkt)
    if result is None:
        return
    key, direction = result
    for evicted in _evict_oldest_if_full(flows, MAX_FLOWS, key):
        seen_flows.discard(evicted)
    flow = flows[key]

    now = time.time()
    if flow['start_time'] is None:
        flow['start_time'] = now
    flow['last_time'] = now

    pkt_len = len(pkt)
    if direction == 'fwd':
        flow['fwd_packets'].append(pkt_len)
        if len(flow['fwd_packets']) > MAX_PACKETS_PER_FLOW:
            flow['fwd_packets'] = flow['fwd_packets'][-MAX_PACKETS_PER_FLOW:]
    else:
        flow['bwd_packets'].append(pkt_len)
        if len(flow['bwd_packets']) > MAX_PACKETS_PER_FLOW:
            flow['bwd_packets'] = flow['bwd_packets'][-MAX_PACKETS_PER_FLOW:]

    flow['dport'] = key[3]

    if TCP in pkt:
        win = pkt[TCP].window
        if direction == 'fwd' and flow['init_win_fwd'] is None:
            flow['init_win_fwd'] = win
        elif direction == 'bwd' and flow['init_win_bwd'] is None:
            flow['init_win_bwd'] = win

    # --- Rule-based checks (independent of the ML model) ---
    src_ip = pkt[IP].src
    dst_ip = pkt[IP].dst
    dport = pkt[TCP].dport if TCP in pkt else pkt[UDP].dport
    trusted = src_ip in IGNORE_SRC

    response = False
    if UDP in pkt:
        sport = pkt[UDP].sport
        if trusted:
            udp_key = (dst_ip, dport, sport)
            _evict_oldest_if_full(outbound_udp, MAX_OUTBOUND_UDP, udp_key)
            outbound_udp[udp_key] = now      # remember what we sent
        else:
            response = (src_ip, sport, dport) in outbound_udp   # reply to something we sent

    if TCP in pkt and not trusted:
        flags_int = int(pkt[TCP].flags)
        syn = bool(flags_int & 0x02) and not bool(flags_int & 0x10)  # pure SYN only
        if syn:
            check_port_scan(src_ip, dport)
            check_dos_syn_flood(src_ip, dst_ip)
            check_brute_force(src_ip, dst_ip, dport)

    udp_ignore = UDP_NOISE_PORTS | UDP_QUIC_WEBRTC_PORTS
    if UDP in pkt and not trusted and not response and sport not in udp_ignore and dport not in udp_ignore and not is_noise_dst(dst_ip):
        check_port_scan(src_ip, dport)
        check_udp_flood(src_ip, dst_ip, dport)

    # --- ML-based prediction on flow (packets 2-5, then every 10th) ---
    total_pkts = len(flow['fwd_packets']) + len(flow['bwd_packets'])
    if model is not None and features and total_pkts >= 2 and (total_pkts <= 5 or total_pkts % 10 == 0):
        feat = extract_features(flow)
        X = np.array([[feat[f] for f in features]])
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            pred = model.predict(X)[0]
            try:
                conf = float(model.predict_proba(X)[0][list(model.classes_).index(pred)])
            except Exception:
                conf = 1.0
        label = "ATTACK" if pred == 1 else "BENIGN"
        src, dst = key[0], key[1]
        noise = (key[2] in UDP_NOISE_PORTS or key[3] in UDP_NOISE_PORTS
                 or key[2] in (67, 68) or key[3] in (67, 68)
                 or "0.0.0.0" in (key[0], key[1])
                 or is_noise_dst(key[0]) or is_noise_dst(key[1]))
        if label == "ATTACK":
            if not noise and conf >= ML_MIN_CONF:
                clean_feat = {f: float(feat[f]) for f in features}
                pred_val = int(pred) if isinstance(pred, (int, np.integer)) else str(pred)
                log_alert(
                    "ML-Detected", src, dst, key[3],
                    f"pkts={total_pkts}, confidence={conf:.0%}",
                    source="ml",
                    features=clean_feat,
                    predicted_class=pred_val,
                )
        elif key not in seen_flows:
            seen_flows.add(key)
            summary_benign += 1
            if SENSOR_VERBOSE:
                print(f"[BENIGN] {src} <-> {dst}:{key[3]} ({key[4]})")


if __name__ == "__main__":
    if SENSOR_KEY:
        threading.Thread(target=heartbeat_loop, daemon=True).start()
        threading.Thread(target=queue_flush_loop, daemon=True).start()
    print("Starting live capture... (Ctrl+C to stop)")
    sniff(iface=os.environ.get("SNIFF_IFACE") or None, prn=process_packet, store=False)