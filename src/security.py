import fnmatch
import re
from pathlib import Path


PRIVATE_NAMES = {
    ".git", ".svn", ".hg", ".ssh", ".aws", ".azure", ".gnupg", ".kube",
    ".venv", "venv", ".codex", ".npmrc", ".pypirc", ".netrc", ".git-credentials",
}
PRIVATE_PATTERNS = (
    ".env*", "*.pem", "*.key", "*.p12", "*.pfx", "*.dpapi", "id_rsa*", "id_ed25519*",
    "credentials*", "secrets*", "service-account*.json", "mcp-audit-*.jsonl", ".gemini-bridge-*",
)
DATABASE_SUFFIXES = {
    ".db", ".db-wal", ".db-shm", ".db-journal", ".sqlite", ".sqlite-wal", ".sqlite-shm",
    ".sqlite-journal", ".sqlite3", ".sqlite3-wal", ".sqlite3-shm", ".sqlite3-journal",
}
ASSIGNMENT = re.compile(
    r"""(?i)(?<![\w-])(["']?[\w-]{1,128}["']?)([ \t]*[:=][ \t]*)("[^"\r\n]*"|'[^'\r\n]*'|[^\s,}\];]+)"""
)
SECRET_FIELD = re.compile(
    r"(?i)api[-_]?key|access[-_]?key|private[-_]?key|provider[-_]?key|"
    r"password|passwd|secret|credential|"
    r"(?:auth|access|refresh|bearer|id|session|csrf|oauth|bot|github|api)[-_]?token\b|\btoken\b"
)
BEARER = re.compile(r"(?i)(\bBearer[ \t]+)[A-Za-z0-9._~+/-]+={0,2}")
KEY = re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})")
PEM = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)",
                 re.DOTALL)
REDACTED = "[REDACTED]"


def private_name(name):
    name = name.casefold()
    return name in PRIVATE_NAMES or any(fnmatch.fnmatchcase(name, pattern) for pattern in PRIVATE_PATTERNS)


def database_file(path):
    return Path(path).suffix.casefold() in DATABASE_SUFFIXES


def redact(text):
    def hide_assignment(match):
        key, separator, value = match.groups()
        if not SECRET_FIELD.search(key):
            return match[0]
        if value.casefold() in {"none", "null", "true", "false", "''", '""', REDACTED.casefold()}:
            return match[0]
        if value.startswith(("os.getenv(", "os.environ", "$", "getenv(")):
            return match[0]
        return key + separator + REDACTED

    text = PEM.sub(lambda match: REDACTED + "\n" * match[0].count("\n"), text)
    text = ASSIGNMENT.sub(hide_assignment, text)
    text = BEARER.sub(lambda match: match[1] + REDACTED, text)
    return KEY.sub(REDACTED, text)


def redact_result(value):
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, list):
        return [redact_result(item) for item in value]
    if isinstance(value, dict):
        return {key: redact_result(item) for key, item in value.items()}
    return value
