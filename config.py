from scapy.config import conf

def detect_default_gateway() -> str | None:
    """Best-effort default IPv4 gateway from Scapy's routing table."""
    try:
        # conf.route.route("0.0.0.0") returns (iface, local_ip, gateway_ip)
        _, _, gw = conf.route.route("0.0.0.0")
        return None if gw in ("0.0.0.0", None) else gw
    except Exception:
        return None