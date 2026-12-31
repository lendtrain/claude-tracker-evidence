# Observed Claude/Sift tracking requests: redacted forensic evidence

**Private review copy — not yet approved for public release.** This is a device-side forensic analysis of one individual's preserved browser cache and iPhone network activity on December 31, 2026. The raw files remain offline and private. No account credentials, conversation content or titles, complete conversation URLs, device-fingerprint values, IP addresses, raw cookies, or identifying contact information are included here.

## Findings at a glance

| Finding | Count |
|---|---:|
| Original Chrome cache entries whose SHA-256 matched the preservation manifest | 52 |
| GIF beacon entries at `s-cdn.anthropic.com` with cached HTTP 200, GIF signature, and embedded Sift Science literal | 49 |
| Separate cached JavaScript resources at the same host (not counted as beacons) | 3 |
| Beacon entries with specific `claude.ai/chat/` URLs **and** non-generic title fields | 9 |
| Beacon entries with non-generic title field | 37 |
| Beacon entries with UUID-shaped `uu` field | 49 |
| Beacon entries with UUID-shaped `ui` field | 40 |
| Beacon entries with populated browser user-agent and screen dimension/color-depth fields | 49 |
| Beacon entries dated after consumer account-deletion confirmation on September 28 | 5 |
| Later entries containing a specific Claude chat URL | **0** |

These are the **49 matching cached beacon records found**, not an estimate of every request the device ever made. The preserved selection additionally contains three JavaScript resources; they are not counted again. The cached Date headers span May 13 through December 19, 2026. The 49 beacon records include two in May, 42 in September, one on November 4 and four on December 19.

## What the request evidence shows

On the original cache bytes, the extraction independently checked the exact request host, GIF endpoint suffix, cached HTTP response status, GIF signature, cached HTTP Date header, and embedded ASCII string `Sift Science`. Parsing the preserved request URL identified 77–79 unique query parameter names per GIF record. No query *values* are published.

| Observed field | What was observed |
|---|---|
| `u` | In nine records, a value matching a specific Claude chat URL |
| `t` | Non-generic title values in 37 records, including the nine chat URL records |
| `ui`, `uu` | UUID-shaped identifier-like values; exact semantics and backend account linkage are not established here |
| `ua` | Populated browser user-agent field |
| `sw`, `sh`, `cd` | Populated screen-related fields |
| Other keys | Their exact names are in each redacted row; meanings are not asserted without documentation |

For illustration only, a redaction of the **structure** of an actual chat-linked record looks like:

```text
Host: s-cdn.anthropic.com
Resource: /images/[REDACTED].gif
Query: u=[SPECIFIC_CLAUDE_CHAT_URL_REDACTED]&t=[TITLE_REDACTED]&uu=[UUID_REDACTED]&...
Cached response status: HTTP/1.1 200
Body signature: GIF (present)
Cached data contains: Sift Science
```

This is a structural illustration, not a verbatim raw packet or a request to visit the tracking host. The exact original bytes are held privately for review.

Anthropic's [Trust Center subprocessor list](https://trust.anthropic.com/subprocessors/) identifies Sift as a fraud and abuse detection provider. Sift's [device fingerprinting integration documentation](https://developers.sift.com/tutorials/device-fingerprinting-api) describes identifying devices across sessions. These sources provide context but do not prove how this particular payload was handled by the recipient. The cached Sift Science literal does not independently certify the entire TLS chain or the backend operator.

## After the deletion request

The individual requested deletion of the Claude consumer account and data on September 12, 2026, and received account-deletion confirmation on September 28 with personal-data deletion subject to the provider's retention periods. These are direct redacted copies of the original email text, with recorded UTC timestamps:

- [September 12 deletion request](evidence/2026-09-12-consumer-deletion-request.txt) (10:57:53 UTC). The historical request expressly excluded the separate Console/API account; it was not a request to erase all API use.
- [September 28 account-deletion confirmation](evidence/2026-09-28-account-deletion-confirmation.txt) (20:13:01 UTC). The company confirmed the consumer account had been deleted; it did not state that all personal data was already erased.

The original messages, full MIME headers and identifying details remain private. These text copies reproduce the relevant original message bodies, with identifying fields removed, not screenshots or a cryptographically signed email export.

[Redacted Mac status and retained history record](evidence/mac-local-status.json): a read-only check on December 31 found the desktop app absent in the usual application locations and no Claude CLI on PATH or at the three checked executable locations. The retained local Claude Code history contains 4,032 timestamped entries, terminating August 1 UTC; residual local files still exist. A September-specific macOS unified-log removal search returned no matching rows. A contemporaneous September 9 archived work note documented preparation for deletion of hosted consumer data while explicitly preserving local files; it is not a record of an uninstall. The individual reports uninstalling Claude in September, but **the exact local application uninstall date is not independently established**. App absence now and a last retained history date are not proof of when or how it was removed. The historical consumer account deletion and the local software removal are separate events.

The five subsequent cache records show a successful cached HTTP response, GIF signature and UUID-shaped `uu` value. **None of those five contains a specific Claude chat URL or a UUID-shaped `ui` value.** The records establish that tracking-related HTTP cache entries exist after the account-deletion confirmation, not that the old account remained active, that the identifiers still linked to it, or that old personal data had been retained beyond a particular retention period. A separate Anthropic [December fraud-prevention test notice](https://support.claude.com/en/articles/19289096-removing-a-fraud-prevention-test-from-claude) is not proof of this individual's inclusion in that separate test.

## Independent iPhone corroboration — a separate observation

A December 31 iOS App Privacy Report exported at two points identified `s-cdn.anthropic.com` in network activity attributed to the X app (`com.atebits.Tweetie2`), context `anthropic.com`, initiation type `AppInitiated`: six hits in the earlier report, seven in the later report. These are overlapping aggregate snapshots, **not 13 hits**. The later record's last observed timestamp is approximately 19:25:02 UTC.

Three separate Pi-hole DNS records at 19:24:59 UTC for the exact host, corresponding to the same phone, recorded status 5 (blocked by exact denylist; query type codes 1, 2 and 16). The [Pi-hole query database documentation](https://docs.pi-hole.net/database/query-database/) explains these codes. The phone's network address, internal row IDs and rule/list IDs were removed. [Apple's App Privacy Report guide](https://support.apple.com/en-us/102188) describes app and website network activity. The source reports and DNS export are held privately.

This demonstrates domain lookup/contact attribution and an effective DNS block for that burst. It **does not** show a successful payload upload, explain which action triggered these lookups, or establish that X or Anthropic transmitted specific data. A background resource or prefetch is a possibility, not a demonstrated trigger.

## Evidence, methods and verification

- [Redacted, per-record cache facts](data/mac_cache_redacted.jsonl): each row shows the actual SHA-256 commitment to one original cache file, coarse response date, endpoint kind, field names/presence and response indicators. No complete URLs or parameter values.
- [Machine-readable aggregate](data/mac_summary.json): recomputed from the original cache bytes and checked against the preservation manifest.
- [Redacted iPhone side evidence](data/iphone_redacted.json): selected app report fields and three blocked DNS rows, at whole-second precision. The later report was verified from the original export via a read-only search; the earlier report and blocked DNS records were extracted again from the locally preserved originals.
- [Local-only Mac extraction script](scripts/extract_mac.py) and [local-only iPhone extractor](scripts/extract_iphone.py): no network access, read inputs only, never print raw data. Use directly against originals only on an authorized device.
- [PACKAGE_SHA256SUMS.txt](PACKAGE_SHA256SUMS.txt): integrity hashes for every listed release artifact, not underlying proof of the contents of withheld originals.

Reviewers can run `python3 scripts/verify_release.py` from the repository to recompute the reported summary from redacted records, verify the package hashes and check the allowlisted output schema. An authorized independent reviewer with originals can run `python3 scripts/extract_mac.py /path/to/preserved/evidence --out /tmp/redacted-review` and compare the results byte-for-byte with the two committed Mac files. The source file hashes are commitments to the original bytes, **not a digital signature by Anthropic, a trusted external timestamp, or proof of data delivery**. Original-file authenticity cannot be established by hashes alone without authorized access to the original evidence and acquisition context.

The iPhone extraction command is `python3 scripts/extract_iphone.py /path/to/original-app-privacy-report.ndjson /path/to/blocked-dns-export.json`. Its output can be compared to either report snapshot and the blocked rows.

## Limitations and open questions

The original browser cache was a historical snapshot, not a live decrypted traffic capture. Cached HTTP 200 responses are stronger evidence than a DNS lookup alone, but do not show whether the third party stored, used, retained or derived profiles from the submitted values. Specific conversation titles and chat URLs existed in earlier requests; no full conversation body has been established as part of this tracking payload. This does not establish installation of an operating-system spyware process, or that tracking continued when no related page or app was active. The five later records do not establish identity linkage to the deleted account. This is one device/account investigation, not a prevalence estimate or a legal conclusion.

An independent forensic reviewer, and responses from Anthropic and Sift, are needed to answer what was received, associated with an account, retained or derived from those records. No raw evidence is published because it would expose the very personal data at issue.
