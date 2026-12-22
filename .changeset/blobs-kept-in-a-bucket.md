---
default: minor
---

# Blobs can be stored in an S3-compatible bucket

Set `BLOB_STORE=s3` to keep blob bytes in Amazon S3, Cloudflare R2, MinIO, or another S3-compatible store instead of under `DATA_DIR/blobs`. `S3_ENDPOINT`, `S3_BUCKET`, `S3_REGION`, `S3_PREFIX`, `S3_ACCESS_KEY_ID`, and `S3_SECRET_ACCESS_KEY` set up the bucket. Objects use the same names as the files on disk, so you can move an existing host's blobs by copying that directory into the bucket. `disk` is still the default.

Blob bytes are now deleted from a queue in the database, on disk and in a bucket alike. A delete that fails, or gets cut short by a restart, is retried, and a blob uploaded again before its delete runs keeps its bytes.
