"""Add PostgreSQL native sequence for lock-free multi-pod incident_number allocation.

Revision ID: 0005_incident_sequence
Revises: 0004_phase07_recovery
Create Date: 2026-12-14 04:00:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005_incident_sequence"
down_revision: str | None = "0004_phase07_recovery"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute(sa.text("CREATE SEQUENCE IF NOT EXISTS incident_number_seq START WITH 1 INCREMENT BY 1"))
        op.execute(
            sa.text(
                """
                SELECT setval(
                    'incident_number_seq',
                    GREATEST(
                        1,
                        COALESCE(
                            (
                                SELECT MAX(NULLIF(regexp_replace(incident_number, '^INC-0*', ''), '')::bigint)
                                FROM incidents
                                WHERE incident_number ~ '^INC-[0-9]+$'
                            ),
                            0
                        ) + 1
                    ),
                    false
                )
                """
            )
        )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute(sa.text("DROP SEQUENCE IF EXISTS incident_number_seq"))
