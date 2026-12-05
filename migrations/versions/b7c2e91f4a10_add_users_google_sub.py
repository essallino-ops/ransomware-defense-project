"""add users.google_sub for "Masuk dengan Google" (additive, non-destructive)

Revision ID: b7c2e91f4a10
Revises: 455e794dea6a
Create Date: 2026-12-06

"""
from alembic import op
import sqlalchemy as sa

revision = "b7c2e91f4a10"
down_revision = "455e794dea6a"
branch_labels = None
depends_on = None


def upgrade():
    # nullable column + unique constraint: existing rows are untouched
    with op.batch_alter_table("users") as batch_op:
        batch_op.add_column(sa.Column("google_sub", sa.String(length=255), nullable=True))
        batch_op.create_unique_constraint("uq_users_google_sub", ["google_sub"])


def downgrade():
    # only removes the Google link; users keep their accounts and passwords
    with op.batch_alter_table("users") as batch_op:
        batch_op.drop_constraint("uq_users_google_sub", type_="unique")
        batch_op.drop_column("google_sub")
