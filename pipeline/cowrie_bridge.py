"""Cowrie event bridge — maps Cowrie events to internal format and bridges sessions."""

COWRIE_EVENT_MAP: dict[str, str] = {
    "cowrie.session.connect": "connection",
    "cowrie.session.closed": "disconnection",
    "cowrie.login.success": "login_success",
    "cowrie.login.failed": "login_failure",
    "cowrie.command.input": "command",
    "cowrie.session.file_download": "file_download",
    "cowrie.session.file_upload": "file_upload",
    "cowrie.client.fingerprint": "fingerprint",
    "cowrie.client.version": "client_version",
}


class CowrieSessionBridge:
    def __init__(self) -> None:
        pass

    def process_stream(self) -> None:
        pass

    def connect(self) -> None:
        pass

    def close(self) -> None:
        pass