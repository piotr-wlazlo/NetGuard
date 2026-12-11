"""Masowy zapis flow."""
from typing import Sequence

from sqlalchemy import text
from sqlmodel import Session

from netguard.model.network_flow import NetworkFlow

COPY_MIN_ROWS = 100


def save_flows(session: Session, flows: Sequence[NetworkFlow]) -> None:
    """Zapisuje flow w bieżącej transakcji i nadaje im id.

    W PostgreSQL większe partie idą przez COPY (ok. 5 µs na wiersz zamiast ok. 60 µs przez ORM),
    z identyfikatorami pobranymi z góry z sekwencji. Inne bazy i małe partie: zwykły zapis ORM.
    """
    connection = session.connection()
    if connection.dialect.name != "postgresql" or len(flows) < COPY_MIN_ROWS:
        session.add_all(flows)
        session.flush()
        return

    ids = connection.execute(
        text("SELECT nextval(pg_get_serial_sequence('network_flows', 'id')) FROM generate_series(1, :count)"),
        {"count": len(flows)},
    ).scalars().all()
    columns = [column.name for column in NetworkFlow.__table__.columns]
    with connection.connection.driver_connection.cursor() as cursor:
        with cursor.copy(f"COPY network_flows ({', '.join(columns)}) FROM STDIN") as copy:
            for flow, flow_id in zip(flows, ids):
                flow.id = flow_id
                copy.write_row([getattr(flow, name) for name in columns])
