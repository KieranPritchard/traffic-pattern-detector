from scapy.config import conf
import os
import ipaddress
from dataclasses import dataclass, field

def detect_default_gateway() -> str | None:
    """Best-effort default IPv4 gateway from Scapy's routing table."""
    try:
        # conf.route.route("0.0.0.0") returns (iface, local_ip, gateway_ip)
        _, _, gw = conf.route.route("0.0.0.0")
        return None if gw in ("0.0.0.0", None) else gw
    except Exception:
        return None

@dataclass(frozen=True)
class DetectorConfig:
    # Parameterize gateway; fall back to routing table rather than a hardcoded IP
    gateway_ip: str | None = field(default_factory=detect_default_gateway)

    # Exact IPs/CIDRs for known noisy infrastructure only (never broad RFC1918 subnets)
    ignore_ips: frozenset[str] = frozenset({
        "127.0.0.1",
        "::1",
    })
    ignore_cidrs: tuple[ipaddress.IPv4Network, ...] = (
        ipaddress.ip_network("224.0.0.0/4"),     # Multicast (e.g., mDNS/SSDP if seen)
        ipaddress.ip_network("169.254.0.0/16"),  # Link-local
    )

    # Beaconing / periodicity tuning
    min_samples: int = 20          # Conservative floor to ignore short-lived bursts
    cv_threshold: float = 0.15     # Coefficient of variation (std / mean) ceiling for periodicity

    @classmethod
    def from_env(cls) -> "DetectorConfig":
        gw = os.getenv("GATEWAY_IP") or detect_default_gateway()
        extra_ignore = {
            ip.strip()
            for ip in os.getenv("IGNORE_IPS", "").split(",")
            if ip.strip()
        }
        base = cls(gateway_ip=gw)
        return cls(
            gateway_ip=gw,
            ignore_ips=base.ignore_ips | extra_ignore,
            ignore_cidrs=base.ignore_cidrs,
            min_samples=int(os.getenv("MIN_SAMPLES", base.min_samples)),
            cv_threshold=float(os.getenv("CV_THRESHOLD", base.cv_threshold)),
        )