"""Create organizations and tenant-isolated human users.

Revision ID: 0002
Revises: 0001
"""
import sqlalchemy as sa

from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Create the two tables, their constraints, grants and user RLS policy."""
    op.create_table(
        'organizations',
        sa.Column('id',sa.UUID,primary_key=True),
        sa.Column('name',sa.String,nullable=False),
        sa.Column('status',sa.String)
    )
    op.create_table(
        'human_users',
        sa.Column('id',sa.UUID,primary_key=True),
        sa.Column('tenant_id',sa.UUID,nullable=False),
        sa.Column('subject',sa.String,nullable=False),
        sa.Column('display_name',sa.String),
        sa.Column('status',sa.String),
        sa.UniqueConstraint('tenant_id','subject'),
        sa.UniqueConstraint('tenant_id','id'),
        sa.ForeignKeyConstraint(['tenant_id'],['organizations.id'])
    )

    op.execute('ALTER TABLE "human_users" ENABLE ROW LEVEL SECURITY;')
    op.execute('ALTER TABLE "human_users" FORCE ROW LEVEL SECURITY;')

    op.execute("""CREATE POLICY tenant_isolation ON human_users
        TO sentinel_app
        USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
        WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    """)

    op.execute("GRANT SELECT,INSERT ON human_users TO sentinel_app")

def downgrade() -> None:
    """Remove objects created by this migration in dependency order."""
    op.drop_table('human_users')
    op.drop_table('organizations')