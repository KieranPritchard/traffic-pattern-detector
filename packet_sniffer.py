from scapy.all import ARP, IP, IPv6, DNS, DNSQR, TCP, Raw, packet
from collections import deque
from statistics import mean, pstdev
import ipaddress
import re

from config import DetectorConfig

HTTP_PORTS = (80, 8080)

# Credential patterns for the check credential method
CRED_PATTERNS = [
    ("FTP username", (21,), re.compile(rb"^USER\s+(\S+)", re.I)),
    ("FTP password", (21,), re.compile(rb"^PASS\s+(\S+)", re.I)),
    ("HTTP Basic auth", HTTP_PORTS, re.compile(rb"Authorization:\s*Basic\s+([A-Za-z0-9+/=]+)", re.I)),
    ("HTTP form password", HTTP_PORTS, re.compile(rb"(?:password|passwd|pwd)=([^&\s]+)", re.I)),
]

RETRY_WINDOW = 5        # Same DNS ID within this many seconds is a retry
HISTORY_TTL = 4 * 3600  # Forget DNS keys that have been quiet this long
PRUNE_EVERY = 300       # How often to look for quiet keys


def ip_layer(pkt):
    """Returns the IPv4 or IPv6 layer, or None."""
    if pkt.haslayer(IP):
        return pkt[IP]
    if pkt.haslayer(IPv6):
        return pkt[IPv6]
    return None


class PacketSniffer:
    def __init__(self, interface: str, logs, config: DetectorConfig | None = None):
        self.interface = interface
        self.logs = logs
        self.config = config or DetectorConfig.from_env()

        self.history: dict[tuple, deque] = {}   # (src, name, qtype) -> timestamps
        self.last_query: dict[tuple, tuple] = {}  # same key -> (dns id, time)
        self.ip_to_mac: dict[str, str] = {}
        self.last_alert: dict[tuple, float] = {}
        self.last_prune = 0.0

    def alert(self, key: tuple, now: float, kind: str, severity: str, source: str, details: str, context: dict):
        """Records an alert unless the same one was raised recently."""

        # Gets the last alert stored in the class
        previous = self.last_alert.get(key)
        if previous is not None and now - previous < self.config.alert_cooldown:
            return

        # Sets the current alert to the last alert
        self.last_alert[key] = now

        # Stores the entry for the new alert
        entry = {
            "time": now, "kind": kind, "severity": severity,
            "source": source, "details": details, "context": context,
        }

        # Adds the new entry to the log
        self.logs.append(entry)
        print(
            f"Kind: {kind}, Severity: {severity}, Source: {source}, "
            f"Details: {details}, Context: {context}"
        )

    def is_ignored_ip(self, ip_str: str) -> bool:
        """Returns True if an IP matches known noisy infrastructure."""

        # Checks if the ip string is one which is not ignored
        if ip_str in self.config.ignore_ips:
            return True

        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return False
        return any(addr in net for net in self.config.ignore_cidrs)

    def check_plaintext(self, pkt: packet):
        """Method to check for plain text credentials.

        Inspects single packets only, so credentials split across TCP
        segments can be missed.
        """

        # Checks if the packet has an ip layer
        ip = ip_layer(pkt)
        if ip is None or not pkt.haslayer(TCP) or not pkt.haslayer(Raw):
            return

        # Extracts the destination port and the payload
        dport = pkt[TCP].dport
        payload = bytes(pkt[Raw].load)

        # Loops over the destination port
        for label, ports, rx in CRED_PATTERNS:
            if dport not in ports:
                continue

            m = rx.search(payload)
            if m:
                secret = m.group(1)
                # redact: log just enough to prove it, not the secret itself
                context = {
                    "dst": ip.dst,
                    "port": dport,
                    "hint": f"{secret[:1].decode(errors='ignore')}*** ({len(secret)} chars)",
                }
                self.alert(
                    ("cred", ip.src, ip.dst, dport, label), float(pkt.time),
                    "plaintext_credentials", "high", ip.src,
                    f"{label} sent unencrypted", context,
                )

    def prune_history(self, now: float):
        """Drops DNS keys that have gone quiet so memory stays bounded."""
        if now - self.last_prune < PRUNE_EVERY:
            return
        self.last_prune = now
        for key in [k for k, ts in self.history.items() if now - ts[-1] > HISTORY_TTL]:
            del self.history[key]
            self.last_query.pop(key, None)

    def track_dns_query(self, pkt: packet):
        ip = ip_layer(pkt)
        if ip is None or not pkt.haslayer(DNSQR) or self.is_ignored_ip(ip.src):
            return

        query_name = pkt[DNSQR].qname.decode(errors="ignore").rstrip(".").lower()
        if not query_name or query_name.rsplit(".", 1)[-1] in self.config.ignore_domains:
            return

        now = float(pkt.time)
        self.prune_history(now)

        # A and AAAA are tracked separately so paired lookups don't skew the gaps
        key = (ip.src, query_name, pkt[DNSQR].qtype)

        # Skips retransmissions of the same query
        dns_id = pkt[DNS].id
        previous = self.last_query.get(key)
        self.last_query[key] = (dns_id, now)
        if previous and previous[0] == dns_id and now - previous[1] < RETRY_WINDOW:
            return

        ts = self.history.setdefault(key, deque(maxlen=max(25, self.config.min_samples)))
        ts.append(now)

        if len(ts) < self.config.min_samples:
            return

        gaps = [b - a for a, b in zip(ts, list(ts)[1:])]
        avg = mean(gaps)
        if not (5 <= avg <= 3600):  # skip bursts and very slow polling
            return

        cv = pstdev(gaps) / avg
        if cv < self.config.cv_threshold:
            self.alert(
                # qtype left out so A and AAAA don't alert twice
                ("beacon", ip.src, query_name), now,
                "dns_beaconing", "medium", ip.src,
                f"{query_name} queried every ~{avg:.1f}s",
                {"samples": len(ts), "interval_avg": round(avg, 2), "cv": round(cv, 2)},
            )

    def check_arp(self, pkt: packet):
        """Method to check for arp inconsistencies"""
        if not pkt.haslayer(ARP):
            return

        arp = pkt[ARP]
        if arp.psrc == "0.0.0.0":  # ARP probe, not a claim
            return

        ip, mac = arp.psrc, arp.hwsrc.lower()
        known = self.ip_to_mac.get(ip)

        # Keeps the latest MAC so a genuine change is only reported once
        self.ip_to_mac[ip] = mac
        if known is None or known == mac:
            return

        gateway = self.config.gateway_ip
        severity = "high" if gateway and ip == gateway else "medium"
        self.alert(
            # Same pair of MACs flapping back and forth counts as one alert
            ("arp", ip, frozenset((known, mac))), float(pkt.time),
            "arp_inconsistency", severity, mac,
            f"{ip} changed from {known} to {mac}",
            {"op": "reply" if arp.op == 2 else "request"},
        )