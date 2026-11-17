from scapy.all import sniff, ARP, DNS, DNSQR, TCP, Raw
import packet_sniffer

def handle(pkt):
    if pkt.haslayer(ARP):
        packet_sniffer.check_arp(pkt)
    if pkt.haslayer(DNS) and pkt.haslayer(DNSQR) and pkt[DNS].qr == 0:
        packet_sniffer.track_dns_query(pkt)
    if pkt.haslayer(TCP) and pkt.haslayer(Raw):
        packet_sniffer.check_plaintext(pkt)

sniff(iface="lo0", prn=handle, store=False)  # store=False keeps memory flat