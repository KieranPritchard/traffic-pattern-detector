from scapy.all import sniff, ARP, DNS, DNSQR, TCP, IP, Raw, packet, IPv6
from packet_sniffer import PacketSniffer

# Creates a global packet sniffer instance
sniffer = PacketSniffer

def handle(pkt:packet):
    # Checks if the packet has an ip layer and not ip version 6
    if not pkt.haslayer(IP) and not pkt.haslayer(IPv6):
        return

    # Dispatches the packets to the correct error
    if pkt.haslayer(ARP):
        sniffer.check_arp(pkt)
    if pkt.haslayer(DNS) and pkt.haslayer(DNSQR) and pkt[DNS].qr == 0:
        sniffer.track_dns_query(pkt)
    if pkt.haslayer(TCP) and pkt.haslayer(Raw):
        sniffer.check_plaintext(pkt)

sniff(iface="lo0", prn=handle, store=False)  # store=False keeps memory flat