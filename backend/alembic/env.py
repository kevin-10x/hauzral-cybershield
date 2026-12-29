import app.models  # noqa: F401 -- register all metadata
from alembic import context
from app.core.config import Settings
from app.db.base import Base
from app.db.session import build_engine

settings = Settings()
if settings.migration_database_url:
    settings = settings.model_copy(update={"database_url": settings.migration_database_url})
target_metadata = Base.metadata

if settings.database_url is None:
    raise RuntimeError("Set CS_DATABASE_URL before running Alembic")

if context.is_offline_mode():
    context.configure(
        url=settings.database_url.get_secret_value(),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()
else:
    engine = build_engine(settings)
    assert engine is not None
    try:
        with engine.connect() as connection:
            context.configure(connection=connection, target_metadata=target_metadata)
            with context.begin_transaction():
                context.run_migrations()
    finally:
        engine.dispose()
