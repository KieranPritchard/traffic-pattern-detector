from scapy.all import sniff, ARP, DNS, DNSQR, TCP, Raw, packet
from collections import defaultdict, deque
from statistics import mean, pstdev
import re
import alert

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


class PacketSniffer:
    interface: str

    def __init__(self, interface: str):
        self.interface = interface
        pass

    def check_plaintext(pkt: packet):
        """Method to check for plain text credentials"""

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
                alert.Alert.emit(alert.Alert(
                    kind="plaintext_credentials", severity="high",
                    src=pkt["IP"].src,
                    detail=f"{label} sent unencrypted",
                    # redact: log just enough to prove it, not the secret itself
                    context={"dst": pkt["IP"].dst, "port": dport,
                            "hint": f"{secret[:1].decode(errors='ignore')}*** ({len(secret)} chars)"},
                ), key=f"cred:{pkt['IP'].src}:{pkt['IP'].dst}:{label}")

    def track_dns_query(pkt):
        # Stores the query name
        query_name = pkt[DNSQR].qname.decode().rstrip(".").lowercase()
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
            alert.emit(alert.Alert(
                kind="dns_beaconing", severity="medium", src=src,
                detail=f"{query_name} queried every ~{avg:.1f}s (cv={cv:.2f})",
                context={"samples": len(ts), "interval_avg": round(avg, 2)},
            ), key=f"beacon:{src}:{query_name}")