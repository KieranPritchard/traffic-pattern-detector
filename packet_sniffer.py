from scapy.all import ARP, IP, DNSQR, TCP, Raw, packet
from scapy.config import conf
from collections import defaultdict, deque
from statistics import mean, pstdev
import ipaddress
import os
import re

# Credential patterns for the check credential method
CRED_PATTERNS = [
    ("FTP username", 21, re.compile(rb"^USER\s+(\S+)", re.I)),
    ("FTP password", 21, re.compile(rb"^PASS\s+(\S+)", re.I)),
    ("HTTP Basic auth", 80, re.compile(rb"Authorization:\s*Basic\s+([A-Za-z0-9+/=]+)", re.I)),
    ("HTTP form password", 80, re.compile(rb"(?:password|passwd|pwd)=([^&\s]+)", re.I)),
]

# Stores the dns query history
history: dict[tuple, deque] = defaultdict(lambda: deque(maxlen=25))

# Conservative sample floor and CV ceiling for beaconing detection
MIN_SAMPLES = int(os.getenv("MIN_SAMPLES", "15"))
CV_THRESHOLD = float(os.getenv("CV_THRESHOLD", "0.15"))  # lower = more regular

# Scope ignore lists to known noisy infrastructure without masking internal beaconing targets
IGNORE_DOMAINS = {"local", "arpa"}  # tune this: add your own noisy domains
IGNORE_IPS: set[str] = {
    ip.strip()
    for ip in os.getenv("IGNORE_IPS", "127.0.0.1,::1").split(",")
    if ip.strip()
}
IGNORE_CIDRS = (
    ipaddress.ip_network("224.0.0.0/4"),     # Multicast (e.g., mDNS/SSDP if seen)
    ipaddress.ip_network("169.254.0.0/16"),  # Link-local
)


def detect_default_gateway() -> str | None:
    """Best-effort default IPv4 gateway from Scapy's routing table."""
    try:
        # Resolves the default route gateway instead of hardcoding a subnet IP
        _, _, gw = conf.route.route("0.0.0.0")
        return None if gw in ("0.0.0.0", None) else gw
    except Exception:
        return None


def is_ignored_ip(ip_str: str) -> bool:
    """Returns True if an IP matches known noisy infrastructure."""
    # Checks exact host allowlist first
    if ip_str in IGNORE_IPS:
        return True
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    # Checks small non-routable/multicast CIDRs without masking RFC1918 beaconing targets
    if isinstance(addr, ipaddress.IPv4Address):
        return any(addr in net for net in IGNORE_CIDRS)
    return False


# Tracks the arp inconsistencys
ip_to_mac: dict[str, str] = {}
GATEWAY_IP = os.getenv("GATEWAY_IP") or detect_default_gateway()  # parameterized, falls back to routing table


class PacketSniffer:
    interface: str

    def __init__(self, interface: str):
        self.interface = interface

    @staticmethod
    def check_plaintext(pkt: packet):
        """Method to check for plain text credentials.

        Note on TCP reassembly limits: single-packet inspection checks Raw
        frames without tracking sequence numbers, retransmissions, or
        out-of-order segments. It can miss credentials split across TCP
        segments, pipelined HTTP requests, or fragmented FTP banners. Full
        stream reassembly is out of scope for a lightweight sniffer due to
        per-flow reorder buffer, overlap/evasion policy, and memory overhead.
        """

        # Guards against missing layers
        if not pkt.haslayer(IP) or not pkt.haslayer(TCP) or not pkt.haslayer(Raw):
            return

        # Extracts the destination port
        dport = pkt[TCP].dport

        # Extracts the payload
        payload = bytes(pkt[Raw].load)

        # Loops over the crediential patterns to find possible matches
        for label, port, rx in CRED_PATTERNS:
            # Checks if the port is not present
            if dport != port:
                continue

            # Finds the message
            m = rx.search(payload)

            # Checks if there is a message
            if m:
                secret = m.group(1)
                # redact: log just enough to prove it, not the secret itself
                context = {
                    "dst": pkt["IP"].dst,
                    "port": dport,
                    "hint": f"{secret[:1].decode(errors='ignore')}*** ({len(secret)} chars)",
                }
                print(
                    f"Kind: plaintext_credentials, Severity: high, Source: {pkt['IP'].src}, "
                    f"Details: {label} sent unencrypted, Context: {context}"
                )

    @staticmethod
    def track_dns_query(pkt):
        # Guards against missing layers
        if not pkt.haslayer(IP) or not pkt.haslayer(DNSQR):
            return

        # Extracts the source ip and skips known noisy infrastructure IPs
        src = pkt["IP"].src
        if is_ignored_ip(src):
            return

        # Stores the query name
        query_name = pkt[DNSQR].qname.decode(errors="ignore").rstrip(".").lower()
        if not query_name or query_name.rsplit(".", 1)[-1] in IGNORE_DOMAINS:
            return

        # Adds the query timestamp to the history
        key = (src, query_name)
        history[key].append(pkt.time)

        # Stores the total samples for that key
        ts = history[key]

        # Stops any samples less than expected from getting through
        if len(ts) < MIN_SAMPLES:
            return

        # Extracts the gaps in the workflow
        gaps = [b - a for a, b in zip(ts, list(ts)[1:])]
        avg = mean(gaps)
        if not (5 <= avg <= 3600):  # skip bursts and very slow polling
            return

        # Calculates the gaps vs the average (jitter from NAT, load balancers, and OS retries can raise CV)
        cv = pstdev(gaps) / avg
        if cv < CV_THRESHOLD:
            print(
                f"Kind: dns beaconing, Severity: Medium, Source: {src}, "
                f"Details {query_name} queried every ~{avg:.1f}s (cv={cv:.2f}, "
                f"Context: samples: {len(ts)}, interval_avg: {round(avg, 2)}"
            )

    @staticmethod
    def check_arp(pkt):
        """Method to check for arp checks"""

        # Guards against missing layers (ARP packets do not always include an IP layer)
        if not pkt.haslayer(ARP):
            return

        # Stores the current arp packet
        arp = pkt[ARP]

        # Checks for if there is a actual arp probe
        if arp.psrc == "0.0.0.0":  # ARP probe, not a claim
            return

        # Stores the ip and the mac address
        ip, mac = arp.psrc, arp.hwsrc.lower()

        # Stores the ip to mac
        known = ip_to_mac.get(ip)

        # Checks if it is not known
        if known is None:
            ip_to_mac[ip] = mac  # trust-on-first-use baseline
            return

        # Checks if the mac address does not match
        if known != mac:
            # Elevates severity when the configured/detected default gateway changes MAC
            sev = "high" if (GATEWAY_IP and ip == GATEWAY_IP) else "medium"
            op = "reply" if arp.op == 2 else "request"
            print(
                f"Kind: arp_inconsistency, Severity: {sev}, Source: {mac}, "
                f"Details: {ip} changed from {known} to {mac}, Context: op={op}"
            )
