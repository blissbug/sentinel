"""Create distinct runtime and migration roles.

Revision ID: 0001
Revises:
"""
from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None

def upgrade():
    for role in ("sentinel_migrator", "sentinel_app", "sentinel_worker"):
        op.execute(f"CREATE ROLE {role} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS")

def downgrade():
    for role in ("sentinel_worker", "sentinel_app", "sentinel_migrator"):
        op.execute(f"DROP ROLE {role}")
