"""Admission policies P1 to P8.

Parts 1 and 2 provide the interface and P1 to P6 plus P8. Part 3 adds P7.
"""

from .base import Context, Decision, Policy, build_context
from .p1_reject_all import P1RejectAll
from .p2_expiry import P2Expiry
from .p3_grace import P3Grace
from .p4_global_quota import P4GlobalQuota
from .p5_client_quota import P5ClientQuota
from .p6_current_difficulty import P6CurrentDifficulty
from .p7_adaptive import P7Adaptive
from .p8_static_caps import P8StaticCaps

__all__ = [
    "Context",
    "Decision",
    "Policy",
    "build_context",
    "P1RejectAll",
    "P2Expiry",
    "P3Grace",
    "P4GlobalQuota",
    "P5ClientQuota",
    "P6CurrentDifficulty",
    "P7Adaptive",
    "P8StaticCaps",
]
