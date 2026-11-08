from scapy.all import sniff, ARP, DNS, DNSQR, TCP, Raw

class PacketSniffer:
    interface: str

    def __init__(self, interface: str):
        self.interface = interface
        pass