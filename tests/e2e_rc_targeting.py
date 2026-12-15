# Remote Config condition builder: per-install targeting snapshot, /targets and /estimate, and the
# first_open rule. Run against a server started with tests/e2e.env:  python3 tests/e2e_rc_targeting.py
import requests, time, uuid
B="http://127.0.0.1:8090"; A={"x-admin-key":"test-admin"}; H={"x-api-key":"test-key"}
APP="dmart-ready-ios"; RUN=uuid.uuid4().hex[:6]
results=[]
def check(name, ok, detail=""):
    results.append(ok); print(("PASS " if ok else "FAIL ")+name+("" if ok else f" → {detail}"))
now=int(time.time()*1000)
DEVICES=[  # platform, bundle, version, build, language, country, first_open days ago
    ("ios","in.dmart","3.4.0","340","en","IN",1), ("ios","in.dmart","3.3.0","330","hi","IN",40),
    ("android","in.dmart","3.4.1","3401","en","IN",2), ("android","in.dmart.stg","3.5.0","3500","mr","IN",None),
    ("ios","in.dmart","3.4.0","340","en","AE",10),
]
requests.put(f"{B}/admin/remote-config/{APP}",json={"parameters":{"x":{"default_value":"1"}},"conditions":[],"experiments":[]},headers=A)
for i,(p,b,v,bn,lang,c,fo) in enumerate(DEVICES):
    props={"tier":"gold"} if i%2==0 else {}
    if fo is not None: props["first_open_time"]=str(now-fo*86_400_000)
    body={"context":{"appId":APP,"installationId":f"tgt-{RUN}-{i}","platform":p,"bundleId":b,"appVersion":v,"appBuild":bn,"locale":f"{lang}_{c}"},
          "languageCode":lang,"countryCode":c,"userProperties":props,"customSignals":{"store":"thane"} if i==0 else {}}
    r=requests.post(f"{B}/v1/rpc/dm.sdk.v1.RemoteConfigService/FetchConfig",json=body,headers=H,timeout=10)
    assert r.ok, r.text
time.sleep(1)
t=requests.get(f"{B}/admin/remote-config/{APP}/targets",headers=A).json()
apps={(a["bundle_id"],a["platform"]):a for a in t["apps"]}
check("targets lists apps by bundle id + platform", ("in.dmart","ios") in apps and ("in.dmart.stg","android") in apps, t["apps"])
check("app versions newest first", apps[("in.dmart","ios")]["versions"][:2]==["3.4.0","3.3.0"], apps[("in.dmart","ios")])
langs={l["value"]:l["count"] for l in t["languages"]}; ctry={c["value"]:c["count"] for c in t["countries"]}
check("language counts", langs.get("en",0)>=3 and langs.get("mr",0)>=1, langs)
check("country counts", ctry.get("IN",0)>=4 and ctry.get("AE",0)>=1, ctry)
check("user property + custom signal names", any(u["value"]=="tier" for u in t["user_properties"]) and any(s["value"]=="store" for s in t["custom_signals"]), t)
def est(expr):
    r=requests.post(f"{B}/admin/remote-config/{APP}/estimate",json={"expression":expr},headers=A); return r
base={"prefix":f"tgt-{RUN}-"}
def mine(expr): return {"all":[{"installation_id":base},expr]}
r=est(mine({"platform":{"eq":"ios"}})).json()
check("estimate counts matches", r["matched"]==3 and r["installations"]>=5 and r["percent"] is not None, r)
r=est(mine({"all":[{"bundle_id":{"eq":"in.dmart"}},{"app_version":{"gte":"3.4.0"}}]})).json()
check("estimate with app + version", r["matched"]==3, r)
r=est(mine({"first_open":{"within_days":7}})).json()
check("first_open within 7 days", r["matched"]==2, r)
r=est(mine({"first_open":{"before":time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime(now/1000-30*86400))}})).json()
check("first_open before a date", r["matched"]==1, r)
r=est(mine({"country":{"in":["ae"]}})).json()
check("country case-insensitive", r["matched"]==1, r)
r=est({"first_open":{}})
check("invalid expression → 400", r.status_code==400, r.text)
print(f"\n{sum(results)}/{len(results)} passed")
raise SystemExit(0 if all(results) else 1)
