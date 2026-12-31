#!/usr/bin/env python3
"""Check release file integrity and internal consistency of redacted observations.
This is not independent validation of the withheld original source bytes."""
import collections, hashlib, json, pathlib, re
from extract_mac import APPROVED_BEACON_KEYS

root=pathlib.Path(__file__).resolve().parent.parent
files={"README.md",".gitignore","data/mac_cache_redacted.jsonl","data/mac_summary.json","data/iphone_redacted.json","scripts/extract_mac.py","scripts/extract_iphone.py","scripts/verify_release.py","evidence/2026-09-12-consumer-deletion-request.txt","evidence/2026-09-28-account-deletion-confirmation.txt","evidence/mac-local-status.json"}
hex64=re.compile(r"[0-9a-f]{64}")
hash_rows=(root/"PACKAGE_SHA256SUMS.txt").read_text().splitlines()
seen=set()
for line in hash_rows:
    sha,name=line.split("  ",1)
    assert name in files and name not in seen and hex64.fullmatch(sha)
    assert hashlib.sha256((root/name).read_bytes()).hexdigest()==sha
    seen.add(name)
assert seen==files
rows=[json.loads(l) for l in (root/"data/mac_cache_redacted.jsonl").read_text().splitlines()]
summary=json.loads((root/"data/mac_summary.json").read_text())
fields={"source_sha256","response_period_utc","after_account_deletion_confirmation_date","host","endpoint_kind","cached_http_status","gif_signature_present","sift_science_literal_present","query_key_count","query_keys","specific_claude_chat_url_present","non_generic_title_present","ui_uuid_shaped","uu_uuid_shaped","browser_user_agent_nonempty","screen_width_height_color_depth_nonempty"}
bools=fields-{"source_sha256","response_period_utc","host","endpoint_kind","cached_http_status","query_key_count","query_keys"}
for row in rows:
    assert set(row)==fields
    assert hex64.fullmatch(row["source_sha256"])
    assert re.fullmatch(r"2026-(?:05|09|11|12)(?:-\d{2})?",row["response_period_utc"])
    assert all(type(row[k]) is bool for k in bools)
    assert row["host"]=="s-cdn.anthropic.com" and row["endpoint_kind"] in ("gif_beacon","javascript")
    assert row["cached_http_status"]==200
    assert sorted(set(row["query_keys"]))==row["query_keys"]
    assert set(row["query_keys"])<=APPROVED_BEACON_KEYS
    assert row["query_key_count"]==len(row["query_keys"])
    assert row["after_account_deletion_confirmation_date"]==(row["response_period_utc"]> "2026-09-28")
assert len(rows)==len({r["source_sha256"] for r in rows})==52
assert hex64.fullmatch(summary["original_manifest_sha256"])
b=[r for r in rows if r["endpoint_kind"]=="gif_beacon"]
p=[r for r in b if r["after_account_deletion_confirmation_date"]]
checks={
 "manifest_entries":len(rows),"verified_source_digests":len(rows),
 "cached_gif_beacons":len(b),"cached_javascript_resources":len(rows)-len(b),
 "beacons_http_200_and_gif_and_sift_literal":sum(r["cached_http_status"]==200 and r["gif_signature_present"] and r["sift_science_literal_present"] for r in b),
 "beacons_specific_chat_url":sum(r["specific_claude_chat_url_present"] for r in b),
 "beacons_non_generic_title":sum(r["non_generic_title_present"] for r in b),
 "beacons_with_both_chat_url_and_non_generic_title":sum(r["specific_claude_chat_url_present"] and r["non_generic_title_present"] for r in b),
 "beacons_ui_uuid_shaped":sum(r["ui_uuid_shaped"] for r in b),
 "beacons_uu_uuid_shaped":sum(r["uu_uuid_shaped"] for r in b),
 "beacons_with_browser_user_agent":sum(r["browser_user_agent_nonempty"] for r in b),
 "beacons_with_screen_fields":sum(r["screen_width_height_color_depth_nonempty"] for r in b),
 "beacon_query_key_count_distribution":dict(collections.Counter(str(r["query_key_count"]) for r in b)),
 "beacons_by_response_month_utc":dict(collections.Counter(r["response_period_utc"][:7] for r in b)),
 "post_confirmation_beacons":len(p),
 "post_confirmation_beacons_by_date_utc":dict(collections.Counter(r["response_period_utc"] for r in p)),
 "post_confirmation_specific_chat_urls":sum(r["specific_claude_chat_url_present"] for r in p),
 "post_confirmation_ui_uuid_shaped":sum(r["ui_uuid_shaped"] for r in p),
 "post_confirmation_uu_uuid_shaped":sum(r["uu_uuid_shaped"] for r in p),
}
assert set(summary)==set(checks)|{"original_manifest_sha256"}
for k,v in checks.items(): assert summary[k]==v,k
assert len(b)==49 and checks["beacons_with_both_chat_url_and_non_generic_title"]==9
assert len(p)==5 and checks["post_confirmation_specific_chat_urls"]==0
i=json.loads((root/"data/iphone_redacted.json").read_text())
assert set(i)=={"early_report","later_report","blocked_dns_rows","note","original_sha256_commitments"}
fields={"domain","bundle_id","type","initiated_type","context","hits","first_observed_utc","last_observed_utc"}
for k,h in [("early_report",6),("later_report",7)]:
    r=i[k]
    assert set(r)==fields and r["domain"]=="s-cdn.anthropic.com" and r["bundle_id"]=="com.atebits.Tweetie2"
    assert r["context"]=="anthropic.com" and r["type"]=="networkActivity" and r["initiated_type"]=="AppInitiated" and r["hits"]==h
    for f in ("first_observed_utc","last_observed_utc"):
        assert re.fullmatch(r"2026-12-31T\d\d:\d\d:\d\d\+00:00",r[f])
assert len(i["blocked_dns_rows"])==3
for row in i["blocked_dns_rows"]:
    assert set(row)=={"domain","observed_utc","status","query_type_code"}
    assert row["domain"]=="s-cdn.anthropic.com" and row["status"]==5
    assert row["observed_utc"]=="2026-12-31T19:24:59+00:00"
assert {r["query_type_code"] for r in i["blocked_dns_rows"]}=={1,2,16}
assert all(hex64.fullmatch(v) for v in i["original_sha256_commitments"].values())
# Verify the redacted deletion chronology and bounded local state.
request=(root/"evidence/2026-09-12-consumer-deletion-request.txt").read_text()
confirmation=(root/"evidence/2026-09-28-account-deletion-confirmation.txt").read_text()
assert "2026-09-12T10:57:53.000Z" in request and "[EMAIL_REDACTED]" in request
assert "This request applies exclusively to my deleted" in request and "API billing, or API access" in request
assert "2026-09-28T20:13:01.000Z" in confirmation and "your personal data will be deleted in accordance with our retention periods" in confirmation
local=json.loads((root/"evidence/mac-local-status.json").read_text())
assert local["historical_uninstall_date_verified"] is False
assert all(v=="absent" for v in local["desktop_and_cli_path_checks"].values())
assert local["cli_on_path"] is False and local["local_claude_residual_directory_exists"] is True
assert local["retained_history"]["timestamped_records"]==4032 and local["retained_history"]["last_record_utc"]=="2026-08-01"
assert hex64.fullmatch(local["retained_history"]["source_sha256"])
assert local["september_unified_log_search"]["matching_rows"]==0
# Scan release surfaces for accidental values rather than generic key names.
for name in files:
    if name.startswith("scripts/"):continue
    txt=(root/name).read_text()
    assert not re.search(r"[\w.%-]+@[\w.-]+\.[A-Za-z]{2,}",txt),name
    assert not re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b",txt),name
    assert not re.search(r"\b[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\b",txt),name
    assert "/Users/" not in txt and "/home/" not in txt,name
print("PASS: release hashes, strict redacted schemas, 52 original commitments, 49 beacons, 9 chat-linked records, 5 after confirmation, and iPhone aggregate/blocked DNS consistency.")
