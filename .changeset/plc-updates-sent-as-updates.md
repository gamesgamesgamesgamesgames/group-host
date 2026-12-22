---
default: patch
---

# PLC updates are sent as updates

Every PLC operation after a group's first (adding or removing a recovery key, changing its handle, moving it, or ending it) now goes to the PLC directory with `If-Match: *`. The directory rate-limits these as updates to an existing DID, which has looser per-IP limits than creating a new one. A group's first operation is sent as before.
