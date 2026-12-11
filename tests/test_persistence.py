"""Zapis flow przez COPY (PostgreSQL) musi dawać to samo co zapis przez ORM."""
import os

import pytest
from sqlalchemy.exc import OperationalError
from sqlmodel import Session, SQLModel, create_engine, select

from netguard.model.network_flow import NetworkFlow
from netguard.persistence import COPY_MIN_ROWS, save_flows
from tests.conftest import make_flow

PG_URL = os.getenv("NETGUARD_TEST_PG_URL", "postgresql+psycopg://netguard:netguard@localhost:5433/netguard")
SCHEMA = "netguard_test"


def stored(session, flows):
    ids = [f.id for f in flows]
    session.expire_all()
    rows = session.exec(select(NetworkFlow).where(NetworkFlow.id.in_(ids)).order_by(NetworkFlow.id)).all()
    return [row.model_dump(exclude={"id"}) for row in rows]


@pytest.fixture
def pg_session():
    # osobny schemat, usuwany po teście: nie dotykamy tabel aplikacji
    engine = create_engine(PG_URL, connect_args={"connect_timeout": 2, "options": f"-csearch_path={SCHEMA}"})
    try:
        with engine.begin() as connection:
            connection.exec_driver_sql(f"DROP SCHEMA IF EXISTS {SCHEMA} CASCADE")
            connection.exec_driver_sql(f"CREATE SCHEMA {SCHEMA}")
            SQLModel.metadata.create_all(connection)
    except OperationalError:
        pytest.skip("PostgreSQL not available (docker compose up -d postgres)")
    with Session(engine) as session:
        yield session
    with engine.begin() as connection:
        connection.exec_driver_sql(f"DROP SCHEMA {SCHEMA} CASCADE")
    engine.dispose()


def flows():
    return [make_flow(sport=i, offset=i * 0.5, bytes_=100 + i, duration=1.25) for i in range(COPY_MIN_ROWS + 5)]


def test_copy_stores_the_same_rows_as_orm(pg_session):
    through_copy = flows()
    save_flows(pg_session, through_copy)
    pg_session.commit()

    through_orm = flows()
    pg_session.add_all(through_orm)
    pg_session.commit()

    assert len({f.id for f in through_copy}) == len(through_copy)
    assert stored(pg_session, through_copy) == stored(pg_session, through_orm)


def test_ids_continue_after_copy(pg_session):
    batch = flows()
    save_flows(pg_session, batch)
    single = [make_flow()]
    save_flows(pg_session, single)  # mała partia: ścieżka ORM
    pg_session.commit()

    assert single[0].id > max(f.id for f in batch)
