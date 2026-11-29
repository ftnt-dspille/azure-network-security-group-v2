"""Which NSG mocks were not captured live, and why.

Every operation's success and error mocks are live captures (tools/capture_nsg.py). Azure throttling
cannot be provoked on demand, so the 429 status mock is synthetic.
"""
from __future__ import annotations

#: operation -> why its success mock is synthetic (none: every operation is captured live)
SYNTHETIC_OPS: dict[str, str] = {}

#: HTTP status -> why its error mock is synthetic (absent entries were captured live)
SYNTHETIC_STATUS: dict[str, str] = {
    "429": "Azure Resource Manager throttling cannot be provoked on demand; the body follows the documented TooManyRequests shape.",
}
