"""Behavioural feature engineering for canonical authentication observations."""

from .feature_extractor import extract_features
from .feature_schema import FEATURE_ORDER, SCHEMA_VERSION, FeatureConfig, FeatureResult
from .history_context import AuthenticationEvent, HistoryContext
from .profile_builder import ProfileHistory, build_profile
from .profile_eligibility import AccountContext, EligibilityDecision, EligibilityPolicy
from .profile_schema import PROFILE_SCHEMA_VERSION, BehaviouralProfile, ProfileConfig
from .statistical_detector import evaluate_statistical_anomalies
from .statistical_schema import STATISTICAL_SCHEMA_VERSION, StatisticalConfig, StatisticalEvaluation

__all__ = [
    "AuthenticationEvent", "FEATURE_ORDER", "FeatureConfig", "FeatureResult",
    "HistoryContext", "SCHEMA_VERSION", "extract_features",
    "AccountContext", "BehaviouralProfile", "EligibilityDecision", "EligibilityPolicy",
    "PROFILE_SCHEMA_VERSION", "ProfileConfig", "ProfileHistory", "build_profile",
    "STATISTICAL_SCHEMA_VERSION", "StatisticalConfig", "StatisticalEvaluation",
    "evaluate_statistical_anomalies",
]
