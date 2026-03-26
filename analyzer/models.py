"""Shared data structures for DOCX analysis."""

from dataclasses import dataclass
from enum import Enum


class Severity(Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class Vector(Enum):
    VBA_MACRO = "VBA_MACRO"
    AUTO_OPEN = "AUTO_OPEN"
    SHELL_CALL = "SHELL_CALL"
    EXTERNAL_URL = "EXTERNAL_URL"
    TEMPLATE_INJECTION = "TEMPLATE_INJECTION"
    DDE_FIELD = "DDE_FIELD"
    SUSPICIOUS_FIELD = "SUSPICIOUS_FIELD"
    EMBEDDED_PE = "EMBEDDED_PE"
    EMBEDDED_SCRIPT = "EMBEDDED_SCRIPT"
    METADATA_ANOMALY = "METADATA_ANOMALY"
    YARA_MATCH = "YARA_MATCH"


@dataclass
class Finding:
    vector: str
    severity: str
    description: str
    location: str
    score: int
