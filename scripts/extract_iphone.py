#!/usr/bin/env python3
"""Local-only, allowlisted extraction of one iOS report row and the blocked DNS burst.
No device address, log ID, list ID, unrelated domain, filename or raw payload emitted.
"""
import argparse, datetime, json, pathlib
HOST = "s-cdn.anthropic.com"
APP = "com.atebits.Tweetie2"
def round_second(d):
    return d.replace(microsecond=0).isoformat()
def report(path):
    rows=[]
    for line in path.open():
        obj=json.loads(line)
        if obj.get("domain")==HOST and obj.get("bundleID")==APP and obj.get("type")=="networkActivity":
            rows.append({
                "domain": HOST, "bundle_id": APP, "type": "networkActivity",
                "initiated_type": "AppInitiated" if obj.get("initiatedType")=="AppInitiated" else "other",
                "context": "anthropic.com" if obj.get("context")=="anthropic.com" else "other",
                "hits": int(obj["hits"]),
                "first_observed_utc": round_second(datetime.datetime.fromisoformat(obj["firstTimeStamp"]).astimezone(datetime.timezone.utc)),
                "last_observed_utc": round_second(datetime.datetime.fromisoformat(obj["timeStamp"]).astimezone(datetime.timezone.utc)),
            })
    assert len(rows)==1, "Expected one matching aggregate record"
    return rows[0]
def dns(path):
    data=json.loads(path.read_text())
    rows=[]
    for row in data["rows"]:
        if row.get("domain")!=HOST or row.get("status")!=5: continue
        rows.append({"domain":HOST,"status":5,"query_type_code":int(row["type"]),
                     "observed_utc":round_second(datetime.datetime.fromtimestamp(row["timestamp"],datetime.timezone.utc))})
    assert len(rows)==3, "Expected three exact-denylist lookups"
    return sorted(rows,key=lambda x:(x["observed_utc"],x["query_type_code"]))
def main():
    p=argparse.ArgumentParser()
    p.add_argument("app_privacy_report",type=pathlib.Path)
    p.add_argument("blocked_dns_json",type=pathlib.Path)
    args=p.parse_args()
    print(json.dumps({"app_privacy_report":report(args.app_privacy_report),
                      "blocked_dns_rows":dns(args.blocked_dns_json)},indent=2,sort_keys=True))
if __name__=="__main__": main()
