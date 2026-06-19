"""SQL injection detection middleware and reverse proxy."""

from .config import GuardConfig
from .detector import SQLiDetector
from .middleware import SQLiMiddleware
from .models import DetectionEvidence, DetectionResult, InputField

__all__ = [
    "DetectionEvidence",
    "DetectionResult",
    "GuardConfig",
    "InputField",
    "SQLiDetector",
    "SQLiMiddleware",
]

__version__ = "0.1.0"

