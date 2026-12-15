"""Add tenant-isolated policy sets and immutable policy versions.

Revision ID: 0004
Revises: 0003
"""

from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE policy_sets (
            id uuid PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES organizations(id),
            name text NOT NULL,
            active_version_id uuid,
            UNIQUE (tenant_id, id),
            UNIQUE (tenant_id, name)
        )
    """)
    op.execute("""
        CREATE TABLE policy_versions (
            id uuid PRIMARY KEY,
            tenant_id uuid NOT NULL,
            policy_set_id uuid NOT NULL,
            version integer NOT NULL CHECK (version > 0),
            document jsonb NOT NULL,
            created_by uuid NOT NULL,
            created_at timestamptz NOT NULL DEFAULT now(),
            revoked_at timestamptz,
            UNIQUE (tenant_id, policy_set_id, id),
            UNIQUE (tenant_id, policy_set_id, version),
            FOREIGN KEY (tenant_id, policy_set_id) REFERENCES policy_sets(tenant_id, id),
            FOREIGN KEY (tenant_id, created_by) REFERENCES human_users(tenant_id, id)
        )
    """)
    op.execute("""
        ALTER TABLE policy_sets ADD CONSTRAINT active_policy_version_fk
        FOREIGN KEY (tenant_id, id, active_version_id)
        REFERENCES policy_versions(tenant_id, policy_set_id, id)
    """)
    op.execute("""
        CREATE TABLE policy_events (
            id uuid PRIMARY KEY,
            tenant_id uuid NOT NULL,
            policy_set_id uuid NOT NULL,
            version_id uuid NOT NULL,
            action text NOT NULL CHECK (action IN ('upload', 'activate', 'rollback')),
            actor_id uuid NOT NULL,
            document_hash text NOT NULL,
            diff_hash text NOT NULL,
            created_at timestamptz NOT NULL DEFAULT now(),
            FOREIGN KEY (tenant_id, policy_set_id, version_id)
                REFERENCES policy_versions(tenant_id, policy_set_id, id),
            FOREIGN KEY (tenant_id, actor_id) REFERENCES human_users(tenant_id, id)
        )
    """)
    op.execute("""
        CREATE TABLE policy_incidents (
            id uuid PRIMARY KEY,
            tenant_id uuid NOT NULL,
            policy_set_id uuid NOT NULL,
            version_id uuid NOT NULL,
            user_id uuid,
            agent_id uuid,
            code text NOT NULL CHECK (code = 'COND_ERROR'),
            created_at timestamptz NOT NULL DEFAULT now(),
            CHECK ((user_id IS NOT NULL)::integer + (agent_id IS NOT NULL)::integer = 1),
            FOREIGN KEY (tenant_id, policy_set_id, version_id)
                REFERENCES policy_versions(tenant_id, policy_set_id, id),
            FOREIGN KEY (tenant_id, user_id) REFERENCES human_users(tenant_id, id),
            FOREIGN KEY (tenant_id, agent_id) REFERENCES agents(tenant_id, id)
        )
    """)
    for table in ("policy_sets", "policy_versions", "policy_events", "policy_incidents"):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(f"""
            CREATE POLICY tenant_isolation ON {table} TO sentinel_app
            USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
            WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
        """)
    op.execute("GRANT SELECT, INSERT, UPDATE ON policy_sets TO sentinel_app")
    op.execute("GRANT SELECT, INSERT ON policy_versions TO sentinel_app")
    op.execute("GRANT UPDATE (revoked_at) ON policy_versions TO sentinel_app")
    op.execute("GRANT SELECT, INSERT ON policy_events TO sentinel_app")
    op.execute("GRANT SELECT, INSERT ON policy_incidents TO sentinel_app")
    op.execute("""
        CREATE FUNCTION prevent_policy_version_change() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF (NEW.id, NEW.tenant_id, NEW.policy_set_id, NEW.version, NEW.document, NEW.created_by, NEW.created_at)
                IS DISTINCT FROM
               (OLD.id, OLD.tenant_id, OLD.policy_set_id, OLD.version, OLD.document, OLD.created_by, OLD.created_at)
               OR (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at) THEN
                RAISE EXCEPTION 'policy versions are immutable';
            END IF;
            RETURN NEW;
        END $$
    """)
    op.execute("""
        CREATE TRIGGER policy_version_immutable BEFORE UPDATE ON policy_versions
        FOR EACH ROW EXECUTE FUNCTION prevent_policy_version_change()
    """)
    op.execute("ALTER TABLE policy_sets OWNER TO sentinel_migrator")
    op.execute("ALTER TABLE policy_versions OWNER TO sentinel_migrator")
    op.execute("ALTER TABLE policy_events OWNER TO sentinel_migrator")
    op.execute("ALTER TABLE policy_incidents OWNER TO sentinel_migrator")


def downgrade() -> None:
    op.execute("DROP TABLE policy_incidents")
    op.execute("DROP TABLE policy_events")
    op.execute("ALTER TABLE policy_sets DROP CONSTRAINT active_policy_version_fk")
    op.execute("DROP TABLE policy_versions")
    op.execute("DROP FUNCTION prevent_policy_version_change()")
    op.execute("DROP TABLE policy_sets")
