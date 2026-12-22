"""Internal statistical evaluation from one coherent target/history read."""

from datetime import datetime
from typing import Iterable

from sqlalchemy import and_, select
from sqlalchemy.orm import Session

from backend.models.event import LoginEvent
from backend.models.identity import AuthenticationNamespace, MonitoredAccount
from backend.services.feature_history import AUTHENTICATION_PROJECTION, project_authentication_event
from services.intelligence.history_context import AuthenticationEvent, HistoryContext, utc
from services.intelligence.profile_eligibility import AccountContext, EligibilityDecision, EligibilityPolicy
from services.intelligence.profile_schema import ProfileConfig
from services.intelligence.statistical_detector import DEFAULT_STATISTICAL_CONFIG, evaluate_statistical_anomalies
from services.intelligence.statistical_schema import StatisticalConfig, StatisticalEvaluation


def load_statistical_history(
    db: Session,
    *,
    event_id: str,
    account: AccountContext,
    history_start: datetime | None = None,
    receipt_cutoff: datetime | None = None,
) -> tuple[AuthenticationEvent, HistoryContext] | None:
    """Project the target and strictly prior rows using one statement snapshot."""
    start = utc(history_start) if history_start is not None else None
    cutoff = utc(receipt_cutoff) if receipt_cutoff is not None else None
    events = LoginEvent.__table__.c
    target_table = LoginEvent.__table__.alias("statistical_target")
    target = target_table.c
    conditions = [
        events.account_id == target.account_id,
        events.timestamp < target.timestamp,
        events.event_type.in_(("LOGIN_SUCCESS", "LOGIN_FAILURE")),
    ]
    if start is not None:
        conditions.append(events.timestamp >= start)
    if cutoff is not None:
        conditions.append(events.created_at <= cutoff)
    query = (
        select(*AUTHENTICATION_PROJECTION, *(
            target[column.key].label("target_" + column.key) for column in AUTHENTICATION_PROJECTION
        ))
        .select_from(target_table)
        .join(MonitoredAccount, target.account_id == MonitoredAccount.id)
        .join(AuthenticationNamespace, AuthenticationNamespace.id == MonitoredAccount.namespace_id)
        .outerjoin(LoginEvent.__table__, and_(*conditions))
        .where(target.event_id == event_id, target.account_id == account.account_id,
               MonitoredAccount.namespace_id == account.namespace_id, AuthenticationNamespace.kind != "legacy")
    )
    with db.no_autoflush:
        rows = db.execute(query).mappings().all()
    if not rows:
        return None
    first = project_authentication_event(
        {column.key: rows[0]["target_" + column.key] for column in AUTHENTICATION_PROJECTION},
        account.namespace_id, account.account_id,
    )
    if start is not None and start > first.timestamp:
        raise ValueError("History coverage starts after target")
    history = tuple(
        project_authentication_event(row, account.namespace_id, account.account_id)
        for row in rows if row["event_id"] is not None
    )
    return first, HistoryContext(history, start is None, start, cutoff)


def evaluate_stored_authentication(
    db: Session,
    *,
    event_id: str,
    account: AccountContext,
    history_start: datetime | None = None,
    receipt_cutoff: datetime | None = None,
    config: StatisticalConfig = DEFAULT_STATISTICAL_CONFIG,
    profile_config: ProfileConfig = ProfileConfig(),
    eligibility_policy: EligibilityPolicy = EligibilityPolicy(),
    decisions: Iterable[EligibilityDecision] = (),
    eligibility_cutoff: datetime | None = None,
) -> StatisticalEvaluation | None:
    """Resolve an authorized scoped event and evaluate without writing or scoring live."""
    loaded = load_statistical_history(
        db, event_id=event_id, account=account, history_start=history_start, receipt_cutoff=receipt_cutoff,
    )
    if loaded is None:
        return None
    return evaluate_statistical_anomalies(
        *loaded, config=config, profile_config=profile_config, eligibility_policy=eligibility_policy,
        decisions=decisions, eligibility_cutoff=eligibility_cutoff,
    )
