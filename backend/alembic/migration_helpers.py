"""Helpers shared by migrations."""

import re

import sqlalchemy as sa

from alembic import op


def split_sql(script: str) -> list[str]:
    """Split on semicolons that are outside $$ bodies; drop comment-only pieces."""
    pieces, inside = [""], False
    for index, chunk in enumerate(script.split("$$")):
        if index:
            pieces[-1] += "$$"
        inside = index % 2 == 1
        if inside:
            pieces[-1] += chunk
        else:
            first, *rest = chunk.split(";")
            pieces[-1] += first
            pieces += rest
    return [p.strip() for p in pieces if re.sub(r"--[^\n]*", "", p).strip()]


def run(script: str) -> None:
    for statement in split_sql(script):
        op.get_bind().exec_driver_sql(statement)  # raw: PL/pgSQL bodies contain ":=" and "::"


def enable_tenant_rls(tables: list[str]) -> None:
    for table in tables:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY tenant_isolation_{table} ON {table} "
            "USING (organization_id = app_current_org_id()) WITH CHECK (organization_id = app_current_org_id())"
        )


def seed_rbac(permissions: dict[str, str], roles: dict[str, tuple[str, str, list[str]]]) -> None:
    bind = op.get_bind()
    for code, description in permissions.items():
        bind.execute(
            sa.text("INSERT INTO permissions (code, module, description) VALUES (:c, :m, :d)"),
            {"c": code, "m": code.split(":")[0], "d": description},
        )
    for name, (display, description, codes) in roles.items():
        bind.execute(
            sa.text("INSERT INTO roles (name, display_name, description, is_system_role) VALUES (:n, :d, :t, true)"),
            {"n": name, "d": display, "t": description},
        )
        bind.execute(
            sa.text(
                "INSERT INTO role_permissions SELECT r.id, p.id FROM roles r, permissions p "
                "WHERE r.name = :n AND r.organization_id IS NULL AND p.code = ANY(:c)"
            ),
            {"n": name, "c": codes},
        )
