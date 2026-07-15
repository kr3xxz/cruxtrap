"""FTP command definitions and metadata."""

from dataclasses import dataclass


@dataclass
class FTPCommand:
    name: str
    min_args: int = 0
    auth_required: bool = True
    description: str = ""


FTP_COMMANDS: dict[str, FTPCommand] = {
    "USER": FTPCommand("USER", 1, False, "Authentication username"),
    "PASS": FTPCommand("PASS", 1, False, "Authentication password"),
    "ACCT": FTPCommand("ACCT", 1, True, "Account information"),
    "CWD": FTPCommand("CWD", 1, True, "Change working directory"),
    "CDUP": FTPCommand("CDUP", 0, True, "Change to parent directory"),
    "SMNT": FTPCommand("SMNT", 1, True, "Structure mount"),
    "QUIT": FTPCommand("QUIT", 0, False, "Logout"),
    "REIN": FTPCommand("REIN", 0, True, "Reinitialize"),
    "PORT": FTPCommand("PORT", 1, True, "Data port (active mode)"),
    "PASV": FTPCommand("PASV", 0, True, "Enter passive mode"),
    "TYPE": FTPCommand("TYPE", 1, True, "Representation type"),
    "STRU": FTPCommand("STRU", 1, True, "File structure"),
    "MODE": FTPCommand("MODE", 1, True, "Transfer mode"),
    "RETR": FTPCommand("RETR", 1, True, "Retrieve file (download)"),
    "STOR": FTPCommand("STOR", 1, True, "Store file (upload)"),
    "STOU": FTPCommand("STOU", 0, True, "Store file uniquely"),
    "APPE": FTPCommand("APPE", 1, True, "Append file"),
    "ALLO": FTPCommand("ALLO", 1, True, "Allocate space"),
    "REST": FTPCommand("REST", 1, True, "Restart transfer from offset"),
    "RNFR": FTPCommand("RNFR", 1, True, "Rename from"),
    "RNTO": FTPCommand("RNTO", 1, True, "Rename to"),
    "ABOR": FTPCommand("ABOR", 0, True, "Abort active transfer"),
    "DELE": FTPCommand("DELE", 1, True, "Delete file"),
    "RMD": FTPCommand("RMD", 1, True, "Remove directory"),
    "MKD": FTPCommand("MKD", 1, True, "Make directory"),
    "PWD": FTPCommand("PWD", 0, True, "Print working directory"),
    "LIST": FTPCommand("LIST", 0, True, "List files"),
    "NLST": FTPCommand("NLST", 0, True, "Name list of files"),
    "SITE": FTPCommand("SITE", 1, True, "Site-specific commands"),
    "SYST": FTPCommand("SYST", 0, False, "System type"),
    "STAT": FTPCommand("STAT", 0, True, "Status"),
    "HELP": FTPCommand("HELP", 0, False, "Help"),
    "NOOP": FTPCommand("NOOP", 0, False, "No operation"),
    "MLSD": FTPCommand("MLSD", 0, True, "Machine listing directory"),
    "MLST": FTPCommand("MLST", 0, True, "Machine listing single"),
    "EPSV": FTPCommand("EPSV", 0, True, "Extended passive mode"),
    "EPRT": FTPCommand("EPRT", 1, True, "Extended data port"),
    "SIZE": FTPCommand("SIZE", 1, True, "File size"),
    "MDTM": FTPCommand("MDTM", 1, True, "Modification time"),
    "XCUP": FTPCommand("XCUP", 0, True, "Change to parent (X variant)"),
    "XMKD": FTPCommand("XMKD", 1, True, "Make directory (X variant)"),
    "XPWD": FTPCommand("XPWD", 0, True, "Print working dir (X variant)"),
    "XRMD": FTPCommand("XRMD", 1, True, "Remove directory (X variant)"),
    "XCRC": FTPCommand("XCRC", 1, True, "CRC check"),
    "XSHA1": FTPCommand("XSHA1", 1, True, "SHA-1 hash"),
    "XSHA256": FTPCommand("XSHA256", 1, True, "SHA-256 hash"),
    "HASH": FTPCommand("HASH", 1, True, "Hash file"),
    "OPTS": FTPCommand("OPTS", 1, True, "Options"),
    "AUTH": FTPCommand("AUTH", 1, False, "Authentication/security"),
    "ADAT": FTPCommand("ADAT", 1, True, "Auth data"),
    "PBSZ": FTPCommand("PBSZ", 1, True, "Protection buffer size"),
    "PROT": FTPCommand("PROT", 1, True, "Data channel protection"),
    "CCC": FTPCommand("CCC", 0, True, "Clear command channel"),
    "MIC": FTPCommand("MIC", 1, True, "Integrity protected command"),
    "CONF": FTPCommand("CONF", 1, True, "Confidentiality command"),
    "ENC": FTPCommand("ENC", 1, True, "Privacy protected command"),
    "LANG": FTPCommand("LANG", 1, False, "Language negotiation"),
    "AVBL": FTPCommand("AVBL", 1, True, "Available space"),
    "DSIZ": FTPCommand("DSIZ", 1, True, "Directory size"),
    "CSID": FTPCommand("CSID", 0, True, "Client/server ID"),
    "SSCN": FTPCommand("SSCN", 0, True, "Set secure control"),
    "THMB": FTPCommand("THMB", 1, True, "Thumbnail"),
    "RMDA": FTPCommand("RMDA", 1, True, "Remove directory tree"),
    "MFMT": FTPCommand("MFMT", 2, True, "Modify file modification time"),
    "MFCT": FTPCommand("MFCT", 2, True, "Modify file creation time"),
}

SITE_COMMANDS = {
    "CHMOD": "Change file permissions",
    "UMASK": "Set umask",
    "HELP": "Site command help",
    "EXEC": "Execute command",
    "ZONE": "Zone information",
}


def is_path_traversal(path: str) -> bool:
    return ".." in path.split("/") or path.startswith("~") or "//" in path


def is_sensitive_path(path: str) -> bool:
    sensitive = ["/etc/", "/proc/", "/sys/", "/boot/", "/dev/",
                 "/var/log/auth.log", "/etc/shadow", "/etc/passwd"]
    return any(path.startswith(s) for s in sensitive)
