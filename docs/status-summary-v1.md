# Guardian status summary file — schema `guardian-status/1`

Optional (Settings → Stackbrief, **off by default**). When on, Guardian rewrites one JSON file every 5 minutes,
atomically (temp file + rename, never through a symlink), at the configured path under `/mnt/…`. When switched off it
deletes that file — only if it is a regular file carrying this `kind`. Neither app depends on the other.

```json
{
 "kind": "guardian-status/1",
 "source": "Guardian",
 "server": "primary",
 "generated_at": "2026-11-25T12:00:00Z",
 "state": "warning",
 "headline": "1 item(s) need attention",
 "lines": [
  "primary: Healthy (190 W)",
  "standby: Guardian on standby not reachable; ...",
  "Replication primary → standby: Replication healthy"
 ]
}
```

| Field | Meaning |
|---|---|
| `kind` | Always `guardian-status/1`. A reader must ignore files with another kind (newer format) and say so in one line. |
| `generated_at` | UTC. A reader should treat a file older than ~30 min as stale and say so (one line), never as current. |
| `state` | Worst of: `ok`, `unknown`, `warning`, `stale`, `unreachable`, `critical`. |
| `headline` | One sentence for a subject line or section title. |
| `lines` | Short plain-text lines, one per server, the replication pair and any unreachable Guardian instance. |

Unknown fields may be added in later versions of schema 1; readers ignore them. Values are plain text (no HTML).
The file never contains credentials, addresses of BMCs, or anything from the `.cred` files.
