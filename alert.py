import time, json
from dataclasses import dataclass, field, asdict

# Data structure for an alert
@dataclass
class Alert:
    kind: str
    severity: str
    src: str
    detail: str
    context: dict = field(default_factory=dict)
    ts: float = field(default_factory=time.time)

# Stores when the alert was last fired and the cooldown
_last_fired: dict[str, float] = {}
COOLDOWN = 60 

def emit(alert: Alert, key: str):
    """Creates a new alert"""

    # Stores the current time
    now = time.time()

    # Checks if the alert was still made during the last cooldown
    if now - _last_fired.get(key, 0) < COOLDOWN:
        return

    # Store the last fired command
    _last_fired[key] = now

    # Outputs the alert as json
    print(json.dumps(asdict(alert)))