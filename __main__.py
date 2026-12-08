import sys

from .log import verify_log

USAGE = "usage: python -m sigact verify-log <audit.jsonl> [gateway-key-id]"

if len(sys.argv) in (3, 4) and sys.argv[1] == "verify-log":
    key = sys.argv[3] if len(sys.argv) == 4 else None
    ok, message = verify_log(sys.argv[2], key)
    print(("OK: " if ok else "FAILED: ") + message)
    sys.exit(0 if ok else 1)
print(USAGE)
sys.exit(2)
