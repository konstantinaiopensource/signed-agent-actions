import sys

from .log import verify_log

USAGE = "usage: python -m sigact verify-log <audit.jsonl> <gateway-key-id>"

# The key id is required on purpose. Without it only the hash chain is checked,
# and a chain alone can be rewritten and re-chained by anyone with file access.
if len(sys.argv) == 4 and sys.argv[1] == "verify-log":
    ok, message = verify_log(sys.argv[2], sys.argv[3])
    print(("OK: " if ok else "FAILED: ") + message)
    sys.exit(0 if ok else 1)
print(USAGE)
sys.exit(2)
