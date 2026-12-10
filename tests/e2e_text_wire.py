"""WIRE-002: the SDKs send every value as stringValue. The server must store exactly the same row
as for the old typed upload (intValue / doubleValue) — revenue, USD, item revenue, sessions.

  python3 tests/e2e_text_wire.py      (server from tests/e2e.env with DM_USD_RATES=INR:0.012)
"""
import copy, os, sys, time, uuid
import requests
from pymongo import MongoClient

BASE = os.environ.get("DM_BASE", "http://127.0.0.1:8090")
APP = "dmart-ready-ios"
H = {"x-api-key": "test-key", "x-dm-app-id": APP, "content-type": "application/json"}
DB = MongoClient(os.environ.get("MONGODB_URI", "mongodb://127.0.0.1:27017/?directConnection=true"))[os.environ.get("MONGODB_DB_NAME", "dm_e2e")]
results = []


def check(name, ok, detail=""):
    results.append(ok)
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  -> {detail}"))


def s(v): return {"stringValue": v}
def i(v): return {"intValue": str(v)}
def d(v): return {"doubleValue": v}


now = int(time.time() * 1_000_000)
session = now // 1_000_000 - 60


def request(run, typed):
    """The user's add_to_cart batch (plus a purchase), typed or all-text."""
    # text form = what the SDKs send (DMStoredText): whole numbers without ".0", 15 significant digits
    text = lambda v: str(int(v)) if float(v).is_integer() else f"{float(v):.15g}"
    T = (lambda kind, v: {"i": i, "d": d}[kind](v)) if typed else (lambda kind, v: s(text(v)))
    item = [("discount_percent", T("i", 18)), ("index", T("i", 0)), ("item_category", s("Diya Set")), ("item_id", s("p1")),
            ("item_list_id", s("diwali_specials")), ("item_list_name", s("Diwali Specials")), ("item_name", s("Golden Diya Gift Set")),
            ("price", T("d", 649.0)), ("quantity", T("i", 2))]
    base = [("DM_event_origin", s("app")), ("DM_screen", s("HomePage")), ("DM_screen_class", s("ViewController")),
            ("DM_screen_id", T("i", 2685380082376540)), ("ga_session_id", T("i", session)), ("ga_session_number", T("i", 7)),
            ("session_engaged", T("i", 1)), ("engagement_time_msec", T("i", 1500))]
    P = lambda pairs: [{"key": k, "value": v} for k, v in pairs]
    return {
        "context": {"appId": APP, "installationId": f"inst-{run}", "platform": "ios", "appVersion": "1.0.0", "networkType": "wifi"},
        "batchId": f"tw-{run}", "bundleSequenceId": "21", "userId": f"user-{run}", "userPseudoId": f"pseudo-{run}",
        "uploadTimestampMicros": str(now + 1000),
        "userProperties": [{"key": "city", "value": s("Ahmedabad"), "setTimestampMicros": str(now)}],
        "device": {"category": "mobile", "mobileBrandName": "Apple", "mobileOsHardwareModel": "iPhone19,2", "operatingSystem": "iOS",
                   "operatingSystemVersion": "27.2", "language": "en-in", "timeZoneOffsetSeconds": "19800"},
        "appInfo": {"id": "in.rohit.ProductCardAnimation", "version": "1.0.0"},
        "events": [
            {"name": "add_to_cart", "timestampMicros": str(now), "params": P(base + [("currency", s("INR")), ("value", T("d", 1298.0))]), "items": [{"params": P(item)}]},
            {"name": "purchase", "timestampMicros": str(now + 10), "params": P(base + [("currency", s("INR")), ("value", T("d", 14.850000000000001)),
                                                                                     ("tax", T("d", 1.5)), ("transaction_id", s(f"T-{run}"))]),
             "items": [{"params": P(item)}]},
        ],
    }


run = uuid.uuid4().hex[:8]
rows = {}
for typed in (True, False):
    key = f"{run}-{'typed' if typed else 'text'}"
    body = request(key, typed)
    if not typed:
        values = [p["value"] for e in body["events"] for p in e["params"]] + [p["value"] for e in body["events"] for it in e["items"] for p in it["params"]]
        check("[WIRE-002] the text request carries only stringValue", all(list(v) == ["stringValue"] for v in values))
    r = requests.post(f"{BASE}/v1/rpc/dm.sdk.v1.AnalyticsService/UploadEvents", json=body, headers=H, timeout=30)
    j = r.json() if r.ok else {}
    check(f"[WIRE-002] {'typed' if typed else 'text'} upload accepted, 2 stored, nothing rejected",
          r.ok and j.get("accepted") and j.get("storedEvents") == 2 and not j.get("rejectedEvents"), r.text)
    found = []
    for c in DB.list_collection_names():
        if c.startswith(f"analytics_{APP}.events_"):
            found += list(DB[c].find({"user_pseudo_id": f"pseudo-{key}"}))
    rows[typed] = {x["event_name"]: x for x in found}

IGNORE = {"_id", "user_id", "user_pseudo_id", "event_server_timestamp_offset", "user_first_touch_timestamp"}


def clean(row):
    out = {k: v for k, v in row.items() if k not in IGNORE}
    out["ecommerce"] = {k: v for k, v in (row.get("ecommerce") or {}).items() if k != "transaction_id"}
    out["event_params"] = [{k: v for k, v in row["event_params"][0].items() if k != "transaction_id"}]
    return out


for name in ("add_to_cart", "purchase"):
    a, b = rows[True].get(name), rows[False].get(name)
    diff = [k for k in set(clean(a or {})) | set(clean(b or {})) if clean(a or {}).get(k) != clean(b or {}).get(k)] if a and b else "missing"
    check(f"[WIRE-002] {name}: text upload stores the same row as the typed upload", a and b and not diff, diff)

p = rows[False].get("purchase", {})
check("[WIRE-002] numbers computed from text: revenue, USD, item revenue",
      p.get("ecommerce", {}).get("purchase_revenue") == "14.85" and p.get("ecommerce", {}).get("purchase_revenue_in_usd") == "0.1782"
      and p["items"][0]["item_revenue"] == "1298" and p["items"][0]["quantity"] == "2" and p["event_params"][0]["value"] == "14.85",
      (p.get("ecommerce"), p.get("items", [{}])[0].get("item_revenue")))
check("[WIRE-002] session params from text", p.get("event_params", [{}])[0].get("ga_session_id") == str(session)
      and p["event_params"][0].get("session_engaged") == "1")

print(f"\n{sum(results)}/{len(results)} passed")
sys.exit(0 if all(results) else 1)
