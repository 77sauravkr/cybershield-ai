"""platform hardening: key limits, signed requests, MFA time, key rotation

Revision ID: 011
"""

from migration_helpers import run

from alembic import op

revision = "011"
down_revision = "010"
branch_labels = None
depends_on = None

UP = r"""
ALTER TABLE integrations ADD COLUMN allowed_cidrs JSONB DEFAULT '[]'::jsonb NOT NULL;
ALTER TABLE integrations ADD COLUMN expires_at TIMESTAMP WITH TIME ZONE;
ALTER TABLE integrations ADD COLUMN cert_fingerprint_sha256 CHAR(64);
ALTER TABLE integrations ADD COLUMN require_signature BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE user_sessions ADD COLUMN last_mfa_at TIMESTAMP WITH TIME ZONE;
ALTER TABLE scan_agents ADD COLUMN encrypted_signing_secret BYTEA;
"""

# Key rotation must reach every encrypted value, also of people without an organisation. Only the owner login gets this; it
# owns the tables and could switch row security off anyway. The running application sees no more than before.
ROTATED = ["users", "integrations", "sso_connections", "scan_agents"]

DOWN = r"""
ALTER TABLE scan_agents DROP COLUMN encrypted_signing_secret;
ALTER TABLE user_sessions DROP COLUMN last_mfa_at;
ALTER TABLE integrations DROP COLUMN require_signature, DROP COLUMN cert_fingerprint_sha256, DROP COLUMN expires_at, DROP COLUMN allowed_cidrs;
"""


def upgrade() -> None:
    run(UP)
    for table in ROTATED:
        op.execute(f"CREATE POLICY migrator_rotate_read ON {table} FOR SELECT TO cybershield_migrator USING (true)")
        op.execute(f"CREATE POLICY migrator_rotate_write ON {table} FOR UPDATE TO cybershield_migrator USING (true) WITH CHECK (true)")  # fmt: skip


def downgrade() -> None:
    for table in ROTATED:
        op.execute(f"DROP POLICY migrator_rotate_write ON {table}")
        op.execute(f"DROP POLICY migrator_rotate_read ON {table}")
    run(DOWN)
