#!/usr/bin/env python3
"""Local-only extraction from the preserved manifest and cache files.
Never run a network request; never emit URLs, values, file paths or raw bytes.
Pass a folder containing manifest.json and its raw/ directory.
"""
import argparse, collections, datetime, email.utils, hashlib, json, pathlib, re, urllib.parse

HOST = "s-cdn.anthropic.com"
CONFIRMATION_DAY = "2026-09-28"
URL = re.compile(rb'https?://[^\x00-\x20\x7f-\xff<>"\']+')
DATE = re.compile(rb'(?i)date:\s*([A-Z][a-z]{2}, \d{1,2} [A-Z][a-z]{2} \d{4} \d\d:\d\d:\d\d GMT)')
UUID_SHAPE = re.compile(r'[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}')
KEY = re.compile(r'[A-Za-z][A-Za-z0-9_]{0,12}')
APPROVED_BEACON_KEYS = frozenset("S ab bk bn cd ce cf cs d db fa fad fc fcd fce fcg fdm ffc fhc fhdr fin fl fls fm fmf fp fpdf fph frm fsh fss fsw ft fte ftp fts fvch fvf h hc in inc je l ls mh nm np npe oh ol ow p pf pfe ph pr ps r rf sh sri ss sw t tb tl to tp tr ts u ua ui uu v vd wd z".split())
GENERIC_TITLES = {"", "claude", "claude.ai", "anthropic"}

def digest(data):
    return hashlib.sha256(data).hexdigest()

def extract(root):
    root = root.resolve()
    original_manifest = (root / "manifest.json").read_bytes()
    manifest = json.loads(original_manifest)
    entries = manifest["entries"]
    rows = []
    for e in entries:
        # Manifest's original absolute path is intentionally ignored; only the
        # basename and the explicitly supplied evidence directory are used.
        name = pathlib.Path(e["preserved"]).name
        path = root / "raw" / name
        if not re.fullmatch(r"[a-f0-9]{64}_[a-f0-9]{16}_0", name):
            raise ValueError("Unexpected preserved-cache filename")
        if path.resolve().parent != (root / "raw").resolve():
            raise ValueError("Cache path escaped source directory")
        data = path.read_bytes()
        sha = digest(data)
        assert sha == e["sha256"] and len(data) == e["bytes"], "Original integrity mismatch"
        candidates = []
        for value in URL.findall(data):
            try:
                parsed = urllib.parse.urlsplit(value.decode("ascii"))
                if parsed.hostname == HOST:
                    candidates.append(parsed)
            except (UnicodeError, ValueError):
                pass
        assert candidates, "No exact tracker host found"
        u = max(candidates, key=lambda obj: len(obj.query))
        kind = "gif_beacon" if u.path.endswith(".gif") else "javascript" if u.path.endswith(".js") else "other"
        assert kind != "other", "Unexpected endpoint kind"
        pairs = urllib.parse.parse_qsl(u.query, keep_blank_values=True)
        q = dict(pairs)
        assert all(KEY.fullmatch(k) for k in q), "Unapproved query key shape"
        if kind == "gif_beacon":
            assert set(q) <= APPROVED_BEACON_KEYS, "Unknown query key; review locally before exporting"
        dates = DATE.findall(data)
        assert len(dates) == 1, "Expected one cached HTTP Date header"
        date = email.utils.parsedate_to_datetime(dates[0].decode()).astimezone(datetime.timezone.utc)
        assert date.isoformat() in e["response_date_utc"], "HTTP Date mismatch"
        day = date.date().isoformat()
        # Only the already disclosed November/December days are retained.
        after = day > CONFIRMATION_DAY
        status200 = b"HTTP/1.1 200" in data
        gif = b"GIF89a" in data or b"GIF87a" in data
        sift = b"sift science" in data.lower()
        chat = bool(re.search(r"https?://(?:www\.)?claude\.ai/chat/", q.get("u", ""), re.I))
        nongeneric = q.get("t", "").strip().lower() not in GENERIC_TITLES
        # Presence and syntactic shape, NOT semantic proof of identity.
        ui = bool(UUID_SHAPE.fullmatch(q.get("ui", "")))
        uu = bool(UUID_SHAPE.fullmatch(q.get("uu", "")))
        assert status200 == bool(e["http_200"]) and gif == bool(e["gif_signature"])
        assert (kind == "gif_beacon") == bool(e["beacon"])
        if kind == "gif_beacon":
            assert chat == bool(e["chat_url"])
            assert nongeneric == bool(e["non_generic_title"])
            assert (ui or uu) == bool(e["account_field"])
        row = {
            "source_sha256": sha, "response_period_utc": day if after else day[:7],
            "after_account_deletion_confirmation_date": after, "host": HOST,
            "endpoint_kind": kind, "cached_http_status": 200 if status200 else None,
            "gif_signature_present": gif, "sift_science_literal_present": sift,
            "query_key_count": len(q) if kind == "gif_beacon" else 0,
            "query_keys": sorted(q) if kind == "gif_beacon" else [],
            "specific_claude_chat_url_present": chat if kind == "gif_beacon" else False,
            "non_generic_title_present": nongeneric if kind == "gif_beacon" else False,
            "ui_uuid_shaped": ui if kind == "gif_beacon" else False,
            "uu_uuid_shaped": uu if kind == "gif_beacon" else False,
            "browser_user_agent_nonempty": bool(q.get("ua")) if kind == "gif_beacon" else False,
            "screen_width_height_color_depth_nonempty": bool(q.get("sw") and q.get("sh") and q.get("cd")) if kind == "gif_beacon" else False
        }
        rows.append(row)
    rows.sort(key=lambda e: (e["response_period_utc"], e["source_sha256"]))
    assert len(rows) == len({r["source_sha256"] for r in rows}), "Duplicate digest"
    beacons = [r for r in rows if r["endpoint_kind"] == "gif_beacon"]
    post = [r for r in beacons if r["after_account_deletion_confirmation_date"]]
    summary = {
        "original_manifest_sha256": digest(original_manifest),
        "manifest_entries": len(rows), "verified_source_digests": len(rows),
        "cached_gif_beacons": len(beacons),
        "cached_javascript_resources": sum(r["endpoint_kind"] == "javascript" for r in rows),
        "beacons_http_200_and_gif_and_sift_literal":sum(r["cached_http_status"]==200 and r["gif_signature_present"] and r["sift_science_literal_present"] for r in beacons),
        "beacons_specific_chat_url": sum(r["specific_claude_chat_url_present"] for r in beacons),
        "beacons_non_generic_title":sum(r["non_generic_title_present"] for r in beacons),
        "beacons_with_both_chat_url_and_non_generic_title":sum(r["specific_claude_chat_url_present"] and r["non_generic_title_present"] for r in beacons),
        "beacons_ui_uuid_shaped":sum(r["ui_uuid_shaped"] for r in beacons),
        "beacons_uu_uuid_shaped":sum(r["uu_uuid_shaped"] for r in beacons),
        "beacons_with_browser_user_agent":sum(r["browser_user_agent_nonempty"] for r in beacons),
        "beacons_with_screen_fields":sum(r["screen_width_height_color_depth_nonempty"] for r in beacons),
        "beacon_query_key_count_distribution":dict(sorted(collections.Counter(r["query_key_count"] for r in beacons).items())),
        "beacons_by_response_month_utc":dict(sorted(collections.Counter(r["response_period_utc"][:7] for r in beacons).items())),
        "post_confirmation_beacons":len(post),
        "post_confirmation_beacons_by_date_utc":dict(sorted(collections.Counter(r["response_period_utc"] for r in post).items())),
        "post_confirmation_specific_chat_urls":sum(r["specific_claude_chat_url_present"] for r in post),
        "post_confirmation_ui_uuid_shaped":sum(r["ui_uuid_shaped"] for r in post),
        "post_confirmation_uu_uuid_shaped":sum(r["uu_uuid_shaped"] for r in post),
    }
    return rows, summary

def main():
    p=argparse.ArgumentParser()
    p.add_argument("evidence_directory", type=pathlib.Path)
    p.add_argument("--out", type=pathlib.Path, required=True)
    args=p.parse_args()
    rows, summary = extract(args.evidence_directory)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out/"mac_cache_redacted.jsonl").write_text("".join(json.dumps(row,sort_keys=True,separators=(",",":"))+"\n" for row in rows))
    (args.out/"mac_summary.json").write_text(json.dumps(summary,indent=2,sort_keys=True)+"\n")
    print(json.dumps(summary,sort_keys=True))
if __name__=="__main__":
    main()
