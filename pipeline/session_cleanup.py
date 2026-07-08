"""Session cleanup — TTL configuration and cleanup runner for session storage."""

from datetime import timedelta

SESSION_STREAM_TTL = timedelta(hours=24)
SESSION_DB_TTL = timedelta(hours=48)
CLEANUP_INTERVAL = 3600


class SessionCleanup:
    def __init__(self) -> None:
        pass

    def run_forever(self) -> None:
        pass

    def connect(self) -> None:
        pass

    def close(self) -> None:
        pass