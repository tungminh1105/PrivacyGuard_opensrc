"""Models module for PrivacyGuard Phase D."""

from models.base import BaseAnomalyDetector
from models.rules import RuleBasedDetector

# The offline baselines need optional heavy dependencies (scikit-learn / PyTorch).
# The live detector is rule-based, so the dashboard must still start when those
# optional packages are not installed (for example on a lightweight demo laptop).
try:
    from models.iforest import IsolationForestDetector
except Exception:  # pragma: no cover - optional offline baseline
    IsolationForestDetector = None

try:
    from models.autoencoder import AutoencoderDetector, MLPAutoencoder
except Exception:  # pragma: no cover - optional offline baseline
    AutoencoderDetector = None
    MLPAutoencoder = None

__all__ = [
    "BaseAnomalyDetector",
    "RuleBasedDetector",
    "IsolationForestDetector",
    "AutoencoderDetector",
    "MLPAutoencoder",
]
