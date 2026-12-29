from scapy.all import ARP, IP, DNSQR, TCP, Raw, packet
from collections import defaultdict, deque
from statistics import mean, pstdev
import re

# Credential patterns for the check credential method
CRED_PATTERNS = [
    ("FTP username",  21, re.compile(rb"^USER\s+(\S+)", re.I)),
    ("FTP password",  21, re.compile(rb"^PASS\s+(\S+)", re.I)),
    ("HTTP Basic auth", 80, re.compile(rb"Authorization:\s*Basic\s+([A-Za-z0-9+/=]+)", re.I)),
    ("HTTP form password", 80, re.compile(rb"(?:password|passwd|pwd)=([^&\s]+)", re.I)),
]

# Stores the dns query history
history: dict[tuple, deque] = defaultdict(lambda: deque(maxlen=20))
MIN_SAMPLES = 8
CV_THRESHOLD = 0.15   # lower = more regular
IGNORE = {"local", "arpa"}  # tune this: add your own noisy domains

# Tracks the arp inconsistencys
ip_to_mac: dict[str, str] = {}
GATEWAY_IP = "192.168.1.1"  # set to yours


class PacketSniffer:
    interface: str

    def __init__(self, interface: str):
        self.interface = interface
        pass

    @staticmethod
    def check_plaintext(pkt: packet):
        """Method to check for plain text credentials"""

        # Guards against missing layers
        if not pkt.haslayer(IP):
            return

        if not pkt.haslayer(TCP):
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
        if not pkt.haslayer(IP):
            return

        if not pkt.haslayer(DNSQR):
            return

        # Stores the query name
        query_name = pkt[DNSQR].qname.decode().rstrip(".").lower()
        if query_name.rsplit(".", 1)[-1] in IGNORE:
            return

        # Extracts the source ip and the key and adds it to the history
        src = pkt["IP"].src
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
        if not (5 <= avg <= 3600):    # skip bursts and very slow polling
            return

        # Calculates the gaps vs the average
        cv = pstdev(gaps) / avg
        if cv < CV_THRESHOLD:
            print(f"Kind: dns beaconing, Severity: Medium, Source: {src}, Details {query_name} queried every ~{avg:.1f}s (cv={cv:.2f}, Context: samples: {len(ts)}, interval_avg: {round(avg, 2)}")

    @staticmethod
    def check_arp(pkt):
        """Method to check for arp checks"""

        # Guards against missing layers
        if not pkt.haslayer(IP):
            return

        if not pkt.haslayer(ARP):
            return

        # Stores the current arp packet
        arp = pkt[ARP]

        # Checks for if there is a actual arp probe
        if arp.psrc == "0.0.0.0":      # ARP probe, not a claim
            return

        # Stores the ip and the mac address
        ip, mac = arp.psrc, arp.hwsrc.lower()

        # Stores the ip to mac
        known = ip_to_mac.get(ip)

        # Checks if it is not known
        if known is None:
            ip_to_mac[ip] = mac        # trust-on-first-use baseline
            return

        # Checks if the mac address does not match
        if known != mac:
            sev = "high" if ip == GATEWAY_IP else "medium"
            op = "reply" if arp.op == 2 else "request"
            print(
                f"Kind: arp_inconsistency, Severity: {sev}, Source: {mac}, "
                f"Details: {ip} changed from {known} to {mac}, Context: op={op}"
            )
