"""Run Alembic migrations to bring the database schema up to date."""
import os
import sys
import asyncio

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from alembic.config import Config
from alembic.command import upgrade

PG_DSN = os.environ.get(
    "PG_DSN_ASYNC",
    f"postgresql+asyncpg://{os.environ.get('POSTGRES_USER', 'cruxtrap')}:{os.environ.get('POSTGRES_PASSWORD', 'changeme_pr0ducti0n')}@"
    f"{os.environ.get('POSTGRES_HOST', 'postgres')}:{os.environ.get('POSTGRES_PORT', '5432')}/"
    f"{os.environ.get('POSTGRES_DB', 'cruxtrap')}",
)

ALEMBIC_CFG = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "alembic.ini")


def main():
    config = Config(ALEMBIC_CFG)
    config.set_main_option("sqlalchemy.url", PG_DSN)
    upgrade(config, "head")
    print("Migrations complete")


if __name__ == "__main__":
    main()
