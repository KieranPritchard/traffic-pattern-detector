from scapy.all import sniff, ARP, DNS, DNSQR, TCP, Raw, packet
import re
import alert

# Credential patterns for the check credential method
CRED_PATTERNS = [
    ("FTP username",  21, re.compile(rb"^USER\s+(\S+)", re.I)),
    ("FTP password",  21, re.compile(rb"^PASS\s+(\S+)", re.I)),
    ("HTTP Basic auth", 80, re.compile(rb"Authorization:\s*Basic\s+([A-Za-z0-9+/=]+)", re.I)),
    ("HTTP form password", 80, re.compile(rb"(?:password|passwd|pwd)=([^&\s]+)", re.I)),
]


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