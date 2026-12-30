from scapy.all import ARP, DNS, DNSQR, Ether, IP, IPv6, Raw, TCP, UDP

from app import handle
from config import DetectorConfig
from packet_sniffer import PacketSniffer


def make_sniffer():
    return PacketSniffer("test", [], DetectorConfig(gateway_ip="192.168.1.1"))


def query(t, qtype="A", dns_id=None):
    pkt = IP(src="10.0.0.5") / UDP(dport=53) / DNS(
        id=int(t) % 65536 if dns_id is None else dns_id,
        qd=DNSQR(qname="evil.example", qtype=qtype))
    pkt.time = t
    return pkt


def arp(t, mac):
    pkt = Ether() / ARP(op=2, psrc="192.168.1.1", hwsrc=mac)
    pkt.time = t
    return pkt


def test_arp_change_alerts_once():
    s = make_sniffer()
    for t, mac in enumerate(["aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb"] * 5):
        handle(s, arp(t, mac))
    assert [a["severity"] for a in s.logs] == ["high"]


def test_beacon_with_a_and_aaaa_alerts_once():
    s = make_sniffer()
    for i in range(30):
        handle(s, query(1000 + 60 * i, "A"))
        handle(s, query(1000.01 + 60 * i, "AAAA"))
    assert [a["kind"] for a in s.logs] == ["dns_beaconing"]


def test_retries_do_not_hide_beacon():
    s = make_sniffer()
    for i in range(20):
        handle(s, query(1000 + 60 * i, dns_id=i))
        handle(s, query(1001 + 60 * i, dns_id=i))
    assert len(s.logs) == 1


def test_irregular_queries_are_quiet():
    s = make_sniffer()
    t = 1000
    for gap in [5, 200, 17, 900, 40] * 5:
        t += gap
        handle(s, query(t))
    assert not s.logs


def test_credentials_on_8080_and_ipv6():
    s = make_sniffer()
    for net in (IP(), IPv6()):
        handle(s, net / TCP(dport=8080) / Raw(b"password=hunter2"))
    assert len(s.logs) == 2
    assert "hunter2" not in str(list(s.logs))


def test_quiet_history_is_pruned():
    s = make_sniffer()
    handle(s, query(1000))
    handle(s, query(100000, "AAAA"))
    assert len(s.history) == 1