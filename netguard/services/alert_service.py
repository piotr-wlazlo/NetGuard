import logging
from typing import Optional, Sequence

from sqlmodel import Session, select

from netguard.alert_engine import (
    ALERT_STATUSES, OPEN_STATUSES, build_alerts, describe, group_key_for, group_pairs, strongest,
)
from netguard.model.alert import Alert
from netguard.model.detection import Detection
from netguard.model.network_flow import NetworkFlow
from netguard.services.errors import InvalidConfigError


log = logging.getLogger(__name__)


def _check_status(status: str) -> None:
    if status not in ALERT_STATUSES:
        raise InvalidConfigError(f"Unknown alert status: {status}. Allowed: {list(ALERT_STATUSES)}.")


class AlertService:
    def generate(
        self, session: Session, detections: Sequence[Detection], running: Optional[dict] = None
    ) -> list[Alert]:
        """Turns detections returned by the detection engine into alerts.

        `running` łączy kolejne partie jednego importu: pamięta alerty założone wcześniej i zamiast
        je pomijać, dopisuje im flow z nowej partii. Zwracane są tylko alerty nowo utworzone.
        """
        ids = {d.id for d in detections if d.id is not None}
        if not ids:
            return []

        rows = session.exec(
            select(Detection, NetworkFlow)
            .join(NetworkFlow, Detection.flow_id == NetworkFlow.id)
            .where(Detection.id.between(min(ids), max(ids)))
        ).all()
        pairs = [(d, f) for d, f in rows if d.id in ids]

        groups = group_pairs(pairs)
        running = {} if running is None else running
        for key in groups.keys() & running.keys():
            alert, flow_count, best = running[key]
            flow_count += len(groups[key])
            top, _ = strongest(groups[key])
            if (top.confidence or 0.0) > (best.confidence or 0.0):
                best = top
                alert.priority, alert.detection_id = top.severity, top.id
            alert.description = describe(flow_count, best)
            session.add(alert)
            running[key] = (alert, flow_count, best)
        pairs = [pair for key, members in groups.items() if key not in running for pair in members]

        # Tylko klucze grup z bieżących detekcji, a nie wszystkie otwarte alerty w bazie
        candidate_keys = {group_key_for(d, f) for d, f in pairs}
        open_group_keys = set(session.exec(
            select(Alert.group_key).where(
                Alert.status.in_(OPEN_STATUSES), Alert.group_key.in_(candidate_keys)
            )
        ).all()) if candidate_keys else set()

        alerts = build_alerts(pairs, open_group_keys)
        session.add_all(alerts)
        session.commit()
        for alert in alerts:
            members = groups[alert.group_key]
            running[alert.group_key] = (alert, len(members), strongest(members)[0])
        log.info("alerts: detections=%d new=%d groups_already_open=%d ids=%s", len(pairs), len(alerts),
                 len(open_group_keys), [alert.id for alert in alerts][:20])
        return alerts

    def list(self, session: Session, status: Optional[str] = None) -> list[Alert]:
        statement = select(Alert)
        if status is not None:
            _check_status(status)
            statement = statement.where(Alert.status == status)
        return list(session.exec(statement.order_by(Alert.id.desc())).all())

    def get(self, session: Session, alert_id: int) -> Alert:
        alert = session.get(Alert, alert_id)
        if alert is None:
            raise LookupError(f"Alert {alert_id} not found.")
        return alert

    def set_status(self, session: Session, alert_id: int, status: str) -> Alert:
        _check_status(status)
        alert = self.get(session, alert_id)
        previous, alert.status = alert.status, status
        session.commit()
        log.info("alert %d status: %s -> %s", alert_id, previous, status)
        session.refresh(alert)
        return alert

    def delete(self, session: Session, alert_id: int) -> None:
        session.delete(self.get(session, alert_id))
        session.commit()
        log.info("alert %d deleted", alert_id)
