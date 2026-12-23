"""Read-only dataset verification with the disposable fictional employee portal."""

from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from backend.models.event import LoginEvent
from backend.models.identity import MonitoredAccount
from backend.services.feature_history import AUTHENTICATION_PROJECTION, project_authentication_event
from demo_apps.employee_portal.verify_telemetry import Lab, read

from ..feature_extractor import extract_features
from ..history_context import HistoryContext
from .artifacts import validate_dataset
from .builder import build
from .contract import Corpus, DatasetConfig, Observation, Target, columns
from .demonstrations import row


def _evidence(lab: Lab) -> tuple:
    return tuple(read(lab.sentinel_db, query) for query in (
        "SELECT event_id,detection_status,detection_result FROM login_events ORDER BY event_id",
        "SELECT * FROM incidents ORDER BY incident_id",
        "SELECT * FROM alerts ORDER BY alert_id",
        "SELECT * FROM incident_events ORDER BY incident_id,event_id",
    ))


def verify_portal() -> dict:
    lab = Lab("011a-dataset")
    try:
        lab.setup()
        ids = []
        with lab.client() as familiar, lab.client() as fresh, lab.client() as other:
            for client, person, success in (
                (familiar, "riley.demo", True), (familiar, "riley.demo", True),
                (familiar, "riley.demo", False), (fresh, "riley.demo", True),
                (other, "delay.demo", True),
            ):
                lab.http_login(client, person, success=success)
                payload = lab.payload()  # Existing canonical v1 wire validation.
                lab.delivery(payload)
                ids.append(payload["event_id"])
        lab.stop("worker")
        lab.stop("portal")
        lab.stop("sentinel")
        before = _evidence(lab)
        engine = create_engine(lab.backend_env["DATABASE_URL"])
        try:
            with Session(engine) as db:
                projection = select(*AUTHENTICATION_PROJECTION, LoginEvent.account_id,
                                    MonitoredAccount.namespace_id).join(
                    MonitoredAccount, LoginEvent.account_id == MonitoredAccount.id,
                ).where(LoginEvent.event_id.in_(ids))
                events = {record["event_id"]: project_authentication_event(
                    record, record["namespace_id"], record["account_id"],
                ) for record in db.execute(projection).mappings()}
        finally:
            engine.dispose()

        # Owned lab confirms continuous observation from this controlled session's start.
        # Historical committed visibility was not captured.
        start = min(event.timestamp for event in events.values())
        corpus = Corpus("fictional-portal-lab", {"seed": None, "source": "employee_portal_lab"},
                        tuple(Observation(event, None) for event in events.values()),
                        tuple(Target(key, start) for key in ids), (), provenance="corrected_lab")
        config = DatasetConfig(events[ids[2]].timestamp, events[ids[3]].timestamp,
                               availability="corrected_event_time", cohort="all_training")
        dataset = build(corpus, config)
        validate_dataset(dataset, corpus=corpus)
        positions = {column.name: index for index, column in enumerate(columns(True))}
        bounded = HistoryContext(tuple(events.values()), coverage_start=start)
        complete_lab = HistoryContext(tuple(events.values()), complete_available_history=True)
        actual = {
            "failure_flags": [row(dataset, key)[positions["current_event_is_failure"]] for key in ids],
            "prior_observations": [dataset["lineage"][key]["prior_observations"] for key in ids],
            "browser_present": [row(dataset, key)[positions["device_id_available"]] for key in ids],
            "observed_browser_match": extract_features(events[ids[1]], bounded).features["device_seen_before"],
            "fresh_browser_in_lab": extract_features(events[ids[3]], complete_lab).features["device_seen_before"],
            "bounded_coverage": all(dataset["lineage"][key]["coverage"] == "bounded" for key in ids),
            "missing_long_window": all(row(dataset, key)[positions["device_success_frequency_prev_30d"]] is None
                                       for key in ids),
            "scoped_accounts": dataset["quality"]["accounts"],
            "persistence_unchanged": before == _evidence(lab),
        }
        expected = {"failure_flags": [0, 0, 1, 0, 0], "prior_observations": [0, 1, 2, 3, 0],
                    "browser_present": [1] * 5, "observed_browser_match": 1, "fresh_browser_in_lab": 0,
                    "bounded_coverage": True, "missing_long_window": True, "scoped_accounts": 2,
                    "persistence_unchanged": True}
        return {"availability": config.availability, "expected": expected, "actual": actual,
                "passed": expected == actual}
    finally:
        lab.close()
