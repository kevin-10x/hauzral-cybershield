"""Bind Google identities by subject, never by email alone."""

from alembic import op

revision = "0013_google"
down_revision = "0012_hardening"


def upgrade():
    op.execute("ALTER TABLE users ADD COLUMN google_subject varchar(255) UNIQUE")


def downgrade():
    op.drop_column("users", "google_subject")
