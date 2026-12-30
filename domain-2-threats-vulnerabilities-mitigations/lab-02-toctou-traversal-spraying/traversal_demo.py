import os
from pathlib import Path
from urllib.parse import unquote

BASE_DIR = Path("web_root/public").resolve()
ALLOWED_FILES = {"welcome.txt"}
ALLOWED_EXTS = {".txt"}


def vulnerable_read(user_input):
    # Flaw 1: single-pass strip collapses nested sequences
    cleaned = user_input.replace("../", "")
    # Flaw 2: decoding happens AFTER validation
    decoded = unquote(cleaned)
    target = os.path.normpath(os.path.join(str(BASE_DIR), decoded))
    # Flaw 3: naive extension check ("contains" instead of final suffix)
    ext_ok = ".txt" in os.path.basename(decoded)
    try:
        content = Path(target).read_text().strip()
        return f"READ OK | ext_check={ext_ok} | {target} :: {content}"
    except OSError:
        return f"NOT FOUND | ext_check={ext_ok} | {target}"


def safe_read(user_input):
    # Reject raw percent-encoding, backslashes, or null bytes early
    if "%" in user_input or "\\" in user_input or "\x00" in user_input:
        return "BLOCKED (encoded/invalid characters rejected)"
    target = (BASE_DIR / user_input).resolve()
    # Canonical containment check (prevents /public matching /public_backup)
    if not target.is_relative_to(BASE_DIR):
        prefix_bug = str(target).startswith(str(BASE_DIR))
        return f"BLOCKED (escaped base dir; naive startswith={prefix_bug})"
    if target.suffix.lower() not in ALLOWED_EXTS:
        return f"BLOCKED (disallowed final extension: {target.suffix!r})"
    if target.name not in ALLOWED_FILES:
        return "BLOCKED (filename not on strict allowlist)"
    if not target.is_file():
        return "BLOCKED (file missing)"
    return f"ALLOWED | {target.name} :: {target.read_text().strip()}"


test_inputs = [
    ("Normal file", "welcome.txt"),
    ("Nested relative sequence", "....//....//secret/dummy_backup.bak"),
    ("URL-encoded sequence", "%2e%2e%2f%2e%2e%2fsecret%2fdummy_backup.bak"),
    ("Sibling folder prefix trap", "../public_backup/notes.txt"),
    ("Double-extension trick", "report.txt.php"),
]

print(f"BASE_DIR: {BASE_DIR}\n")
for label, inp in test_inputs:
    print(f"=== Test: {label} ({inp}) ===")
    print(f"  [VULN] {vulnerable_read(inp)}")
    print(f"  [SAFE] {safe_read(inp)}\n")
