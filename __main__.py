import sys

from .log import verify_log

USAGE = "usage: python -m sigact verify-log <audit.jsonl>"

if len(sys.argv) == 3 and sys.argv[1] == "verify-log":
    ok, message = verify_log(sys.argv[2])
    print(("OK: " if ok else "FAILED: ") + message)
    sys.exit(0 if ok else 1)
print(USAGE)
sys.exit(2)
