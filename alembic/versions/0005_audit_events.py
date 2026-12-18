"""Add tenant-isolated, append-only audit events.

Revision ID: 0005
Revises: 0004
"""

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

from alembic import op

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Create audit_events, tenant RLS, restricted grants, and its owner."""
    op.create_table(
        "audit_events",
        sa.Column("id",sa.UUID,primary_key=True),
        sa.Column("tenant_id",sa.UUID,nullable=False),
        sa.Column('event_type',sa.Enum('policy_decision','tool_call', name='event_type_enum'),nullable=False),
        sa.Column('argument_hash',sa.String,nullable=True),
        sa.Column('payload',JSONB,nullable=False),
        sa.Column('created_at',sa.DateTime(timezone=True),server_default=sa.text("now()"),nullable=False),
        sa.ForeignKeyConstraint(['tenant_id'],['organizations.id'])
    )
    op.create_index("ix_audit_events_tenant_created_id", "audit_events", ["tenant_id", "created_at", "id"])

    op.execute('ALTER TABLE "audit_events" ENABLE ROW LEVEL SECURITY;')
    op.execute('ALTER TABLE "audit_events" FORCE ROW LEVEL SECURITY;')

    op.execute("""CREATE POLICY tenant_isolation ON audit_events
            TO sentinel_app
            USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
            WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
        """)

    op.execute("GRANT SELECT,INSERT ON audit_events TO sentinel_app")
    op.execute("ALTER TABLE audit_events OWNER TO sentinel_migrator")



def downgrade() -> None:
    """Drop the audit_events table when rolling back this migration."""
    op.drop_table('audit_events')
    sa.Enum("policy_decision", "tool_call", name="event_type_enum").drop(op.get_bind(), checkfirst=True)
