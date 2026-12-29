from scapy.all import sniff, ARP, DNS, DNSQR, TCP, Raw
from packet_sniffer import PacketSniffer

# Creates a global packet sniffer instance
sniffer = PacketSniffer

def handle(pkt):
    if pkt.haslayer(ARP):
        sniffer.check_arp(pkt)
    if pkt.haslayer(DNS) and pkt.haslayer(DNSQR) and pkt[DNS].qr == 0:
        sniffer.track_dns_query(pkt)
    if pkt.haslayer(TCP) and pkt.haslayer(Raw):
        sniffer.check_plaintext(pkt)

sniff(iface="lo0", prn=handle, store=False)  # store=False keeps memory flat