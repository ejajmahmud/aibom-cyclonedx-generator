"""AIBOM CycloneDX Generator: CycloneDX 1.6 AI Bill of Materials builder."""
from .core import (
    AIBOMDocument,
    AIBOMScanner,
    AIBOMValidationError,
    ComponentRecord,
    ComponentType,
    DependencyEdge,
    LicenseInventory,
    LicenseRisk,
    scan_artifacts_dict,
)

__version__ = "0.1.0"
__all__ = [
    "AIBOMDocument",
    "AIBOMScanner",
    "AIBOMValidationError",
    "ComponentRecord",
    "ComponentType",
    "DependencyEdge",
    "LicenseInventory",
    "LicenseRisk",
    "scan_artifacts_dict",
]
