import os

import pytest
from sqlalchemy import text

from app.core.config import Settings
from app.db.session import build_engine


@pytest.mark.skipif(
    not os.environ.get("CS_TEST_DATABASE_URL"),
    reason="Dedicated migrated PostgreSQL test database not configured",
)
def test_postgres_migrated_database():
    settings = Settings(
        _env_file=None, environment="test", database_url=os.environ["CS_TEST_DATABASE_URL"]
    )
    engine = build_engine(settings)
    assert engine is not None
    try:
        with engine.connect() as connection:
            assert connection.execute(text("SELECT 1")).scalar_one() == 1
            assert (
                connection.execute(text("SELECT to_regclass('platform_metadata')")).scalar_one()
                is not None
            )
    finally:
        engine.dispose()
