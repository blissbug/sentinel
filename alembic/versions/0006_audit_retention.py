"""Allow the separate worker role to remove audit events older than 90 days.

Revision ID: 0006
Revises: 0005
"""

from alembic import op

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Limit worker reads and deletes to expired events under forced RLS."""
    op.execute("GRANT SELECT, DELETE ON audit_events TO sentinel_worker")
    op.execute(
        "CREATE POLICY audit_retention_read ON audit_events FOR SELECT TO sentinel_worker "
        "USING (created_at < now() - interval '90 days')"
    )
    op.execute(
        "CREATE POLICY audit_retention_delete ON audit_events FOR DELETE TO sentinel_worker "
        "USING (created_at < now() - interval '90 days')"
    )


def downgrade() -> None:
    """Remove worker retention permissions without changing existing records."""
    op.execute("DROP POLICY audit_retention_delete ON audit_events")
    op.execute("DROP POLICY audit_retention_read ON audit_events")
    op.execute("REVOKE SELECT, DELETE ON audit_events FROM sentinel_worker")
