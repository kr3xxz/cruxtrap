"""Generate an Alembic initial migration from SQLAlchemy models."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from alembic.config import Config
from alembic.script import ScriptDirectory
from alembic.command import revision

from pipeline.models import Base

ALEMBIC_CFG = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "alembic.ini")

config = Config(ALEMBIC_CFG)
config.set_main_option("sqlalchemy.url", "postgresql+asyncpg://x:x@localhost/x")

script = ScriptDirectory.from_config(config)

revision(config, message="initial_schema", autogenerate=True)
