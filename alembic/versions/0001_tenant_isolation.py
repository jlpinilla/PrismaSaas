"""Migración inicial de datos operativos segregados por tenant."""

from sqlalchemy import Column, String

from alembic import op

revision = "0001_tenant_isolation"
down_revision: str | None = None
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None


def upgrade() -> None:
    """Crea tablas operativas con tenant obligatorio y restricciones básicas."""
    op.create_table(
        "assets",
        Column("id", String(length=128), primary_key=True),
        Column("tenant_id", String(length=128), nullable=False),
        Column("name", String(length=255), nullable=False),
    )
    op.create_index("ix_assets_tenant_id", "assets", ["tenant_id"])


def downgrade() -> None:
    """Revierte la migración sin borrar el plano de control."""
    op.drop_index("ix_assets_tenant_id", table_name="assets")
    op.drop_table("assets")
