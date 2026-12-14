"""Add tenant identities, credentials and restricted pre-authentication lookup."""

from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE human_roles (
            tenant_id uuid NOT NULL REFERENCES organizations(id),
            user_id uuid NOT NULL,
            role text NOT NULL CHECK (role IN ('admin', 'approver', 'auditor')),
            granted_by uuid,
            granted_at timestamptz NOT NULL DEFAULT now(),
            PRIMARY KEY (tenant_id, user_id, role),
            FOREIGN KEY (tenant_id, user_id) REFERENCES human_users(tenant_id, id),
            FOREIGN KEY (tenant_id, granted_by) REFERENCES human_users(tenant_id, id)
        )
    """)
    op.execute("""
        CREATE TABLE agents (
            id uuid PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES organizations(id),
            name text NOT NULL,
            roles text[] NOT NULL DEFAULT '{}',
            owner_user_id uuid NOT NULL,
            status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
            UNIQUE (tenant_id, id), UNIQUE (tenant_id, name),
            FOREIGN KEY (tenant_id, owner_user_id) REFERENCES human_users(tenant_id, id)
        )
    """)
    op.execute("""
        CREATE TABLE api_keys (
            id uuid PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES organizations(id),
            kind text NOT NULL,
            agent_id uuid,
            user_id uuid,
            prefix text NOT NULL UNIQUE,
            digest bytea NOT NULL,
            expires_at timestamptz,
            revoked_at timestamptz,
            created_by uuid NOT NULL,
            UNIQUE (tenant_id, id),
            CHECK ((kind = 'exec' AND agent_id IS NOT NULL AND user_id IS NULL)
                OR (kind = 'admin' AND user_id IS NOT NULL AND agent_id IS NULL)),
            FOREIGN KEY (tenant_id, agent_id) REFERENCES agents(tenant_id, id),
            FOREIGN KEY (tenant_id, user_id) REFERENCES human_users(tenant_id, id),
            FOREIGN KEY (tenant_id, created_by) REFERENCES human_users(tenant_id, id)
        )
    """)
    for table in ("human_roles", "agents", "api_keys"):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(f"""
            CREATE POLICY tenant_isolation ON {table} TO sentinel_app
            USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
            WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
        """)
    op.execute("ALTER TABLE organizations ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE organizations FORCE ROW LEVEL SECURITY")
    op.execute("""
        CREATE POLICY tenant_isolation ON organizations TO sentinel_app
        USING (id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
        WITH CHECK (id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    """)
    op.execute("GRANT SELECT ON organizations TO sentinel_app")
    op.execute("GRANT SELECT, INSERT, UPDATE ON human_users, human_roles, agents, api_keys TO sentinel_app")
    op.execute("CREATE ROLE sentinel_auth_owner NOLOGIN NOSUPERUSER NOBYPASSRLS")
    op.execute("CREATE SCHEMA auth")
    op.execute("GRANT USAGE ON SCHEMA auth TO sentinel_app")
    op.execute("GRANT USAGE ON SCHEMA public TO sentinel_auth_owner")
    op.execute("""
        GRANT SELECT (id, tenant_id, kind, agent_id, user_id, prefix, digest, expires_at, revoked_at)
        ON api_keys TO sentinel_auth_owner
    """)
    op.execute("CREATE POLICY auth_lookup ON api_keys FOR SELECT TO sentinel_auth_owner USING (true)")
    op.execute("""
        CREATE FUNCTION auth.lookup_key(p_prefix text)
        RETURNS TABLE (key_id uuid, tenant_id uuid, kind text, agent_id uuid, user_id uuid,
                       digest bytea, expires_at timestamptz, revoked_at timestamptz)
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
            SELECT id, tenant_id, kind, agent_id, user_id, digest, expires_at, revoked_at
            FROM public.api_keys WHERE prefix = p_prefix
        $$
    """)
    op.execute("ALTER FUNCTION auth.lookup_key(text) OWNER TO sentinel_auth_owner")
    op.execute("REVOKE ALL ON FUNCTION auth.lookup_key(text) FROM PUBLIC")
    op.execute("GRANT EXECUTE ON FUNCTION auth.lookup_key(text) TO sentinel_app")
    op.execute("GRANT USAGE, CREATE ON SCHEMA public, auth TO sentinel_migrator")
    for table in ("organizations", "human_users", "human_roles", "agents", "api_keys", "alembic_version"):
        op.execute(f"ALTER TABLE {table} OWNER TO sentinel_migrator")


def downgrade() -> None:
    op.execute("DROP SCHEMA auth CASCADE")
    op.execute("DROP POLICY auth_lookup ON api_keys")
    op.execute("REVOKE ALL ON api_keys FROM sentinel_auth_owner")
    op.execute("REVOKE USAGE ON SCHEMA public FROM sentinel_auth_owner")
    op.execute("DROP ROLE sentinel_auth_owner")
    for table in ("api_keys", "agents", "human_roles"):
        op.drop_table(table)
    op.execute("REVOKE UPDATE ON human_users FROM sentinel_app")
    op.execute("REVOKE SELECT ON organizations FROM sentinel_app")
    op.execute("DROP POLICY tenant_isolation ON organizations")
    op.execute("ALTER TABLE organizations DISABLE ROW LEVEL SECURITY")
