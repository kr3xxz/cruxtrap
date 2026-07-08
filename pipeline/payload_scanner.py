"""Payload scanning — YARA rules and storage."""

YARA_RULES = """
rule SuspiciousPowerShell {
    strings:
        $enc = "-enc" nocase
        $download = "downloadstring" nocase
    condition:
        $enc or $download
}

rule Base64Payload {
    strings:
        $b64 = "base64_decode" nocase
    condition:
        $b64
}

rule WebShell {
    strings:
        $php = "<?php" nocase
        $eval = "eval(" nocase
    condition:
        $php or $eval
}

rule MaliciousScript {
    strings:
        $wget = "wget" nocase
        $curl = "curl" nocase
    condition:
        $wget or $curl
}
"""

PAYLOAD_STORAGE = "/data/payloads"