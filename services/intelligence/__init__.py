"""Behavioural feature engineering for canonical authentication observations."""

from .feature_extractor import extract_features
from .feature_schema import FEATURE_ORDER, SCHEMA_VERSION, FeatureConfig, FeatureResult
from .history_context import AuthenticationEvent, HistoryContext

__all__ = [
    "AuthenticationEvent", "FEATURE_ORDER", "FeatureConfig", "FeatureResult",
    "HistoryContext", "SCHEMA_VERSION", "extract_features",
]
