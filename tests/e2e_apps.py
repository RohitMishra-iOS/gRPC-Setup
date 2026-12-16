# App registry (Project overview → Add app): per-platform validation, duplicates, config files.
# Run against a server started with tests/e2e.env:  python3 tests/e2e_apps.py
import json, plistlib, requests, uuid
B = "http://127.0.0.1:8090"; A = {"x-admin-key": "test-admin"}
P = f"proj-{uuid.uuid4().hex[:6]}"; U = f"{B}/admin/projects/{P}/apps"
results = []
def check(name, ok, detail=""):
    results.append(ok); print(("PASS " if ok else "FAIL ") + name + ("" if ok else f" → {detail}"))

r = requests.post(U, json={"platform": "ios", "bundle_id": "in.dmart", "nickname": "DMart Ready", "app_store_id": "1234567890"}, headers=A)
ios = r.json().get("app", {}); check("register Apple app", r.ok and ios["id"].startswith("1:ios:") and ios["bundle_id"] == "in.dmart", r.text)
r = requests.post(U, json={"platform": "ios", "bundle_id": "in.dmart"}, headers=A); check("duplicate bundle ID → 409", r.status_code == 409, r.text)
r = requests.post(U, json={"platform": "ios", "bundle_id": "in dmart"}, headers=A); check("bad bundle ID → 400", r.status_code == 400, r.text)
r = requests.post(U, json={"platform": "ios", "bundle_id": "in.dmart.x", "app_store_id": "abc"}, headers=A); check("bad App Store ID → 400", r.status_code == 400, r.text)
r = requests.post(U, json={"platform": "android", "package_name": "in.dmart", "nickname": "DMart Android", "sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709"}, headers=A)
android = r.json().get("app", {}); check("register Android app (SHA-1 normalised)", r.ok and android["sha1"] == ["DA:39:A3:EE:5E:6B:4B:0D:32:55:BF:EF:95:60:18:90:AF:D8:07:09"] and android["bundle_id"] == "in.dmart", r.text)
r = requests.post(U, json={"platform": "android", "package_name": "dmart"}, headers=A); check("bad package name → 400", r.status_code == 400, r.text)
r = requests.post(U, json={"platform": "android", "package_name": "in.dmart.stg", "sha1": "xyz"}, headers=A); check("bad SHA-1 → 400", r.status_code == 400, r.text)
r = requests.post(U, json={"platform": "web"}, headers=A); check("web needs a nickname → 400", r.status_code == 400, r.text)
r = requests.post(U, json={"platform": "web", "nickname": "DMart Web", "hosting": True}, headers=A); web = r.json().get("app", {}); check("register web app", r.ok and web["hosting"] is True, r.text)
r = requests.post(U, json={"platform": "web", "framework": "unity", "nickname": "x"}, headers=A); check("unity web → 400", r.status_code == 400, r.text)
r = requests.post(U, json={"platform": "ios", "framework": "unity", "bundle_id": "in.dmart.game"}, headers=A); check("unity Apple app", r.ok and r.json()["app"]["framework"] == "unity", r.text)
r = requests.post(U, json={"platform": "android", "framework": "flutter", "package_name": "in.dmart.flutter"}, headers=A); fl_a = r.json().get("app", {})
r = requests.post(U, json={"platform": "ios", "framework": "flutter", "bundle_id": "in.dmart.flutter"}, headers=A); fl_i = r.json().get("app", {})
check("flutter apps", fl_a.get("framework") == "flutter" and fl_i.get("framework") == "flutter", r.text)

apps = requests.get(U, headers=A).json()["apps"]; check("list in registration order", [a["id"] for a in apps][:3] == [ios["id"], android["id"], web["id"]], apps)

f = requests.get(f"{U}/{ios['id']}/config", headers=A).json()
pl = plistlib.loads(f["content"].encode())
check("DMService-Info.plist (Firebase-style keys)", f["filename"] == "DMService-Info.plist" and pl["PROJECT_ID"] == P and pl["BUNDLE_ID"] == "in.dmart" and pl["DM_APP_ID"] == ios["id"]
      and pl["SERVER_URL"].startswith("http") and pl["PLIST_VERSION"] == "1" and pl["STORAGE_BUCKET"] == "default" and "API_KEY" in pl
      and all(pl[f"IS_{s}_ENABLED"] is True for s in ["ANALYTICS", "CRASHLYTICS", "PERFORMANCE", "REMOTE_CONFIG", "MESSAGING"]), pl)
check("plist key order like GoogleService-Info", list(pl.keys())[:5] == ["API_KEY", "PLIST_VERSION", "BUNDLE_ID", "PROJECT_ID", "STORAGE_BUCKET"], list(pl.keys()))
f = requests.get(f"{U}/{android['id']}/config", headers=A).json(); js = json.loads(f["content"])
cl = js["client"][0]
check("dm-services.json (google-services layout)", f["filename"] == "dm-services.json" and js["project_info"]["project_id"] == P and cl["client_info"]["dm_app_id"] == android["id"]
      and cl["client_info"]["android_client_info"]["package_name"] == "in.dmart" and cl["certificate_hash"] == android["sha1"] and "current_key" in cl["api_key"][0]
      and cl["services"]["messaging_service"]["enabled"] is True, js)
open("/tmp/dm-services.json", "w").write(f["content"])
f = requests.get(f"{U}/{web['id']}/config", headers=A).json(); check("web config (firebaseConfig keys)", all(k in f["content"] for k in ["apiKey:", "projectId:", "storageBucket:", "appId:", "serverUrl:"]) and web["id"] in f["content"], f)
f = requests.get(f"{B}/admin/projects/{P}/flutter-config", params={"ids": f"{fl_a['id']},{fl_i['id']}"}, headers=A).json()
check("dm_options.dart", f["filename"] == "dm_options.dart" and "static const DMOptions android" in f["content"] and "iosBundleId: \"in.dmart.flutter\"" in f["content"] and "androidPackageName: \"in.dmart.flutter\"" in f["content"] and "projectId:" in f["content"], f.get("content", f)[:300])
r = requests.patch(f"{U}/{android['id']}", json={"nickname": "Android prod", "sha1": ["da39a3ee5e6b4b0d3255bfef95601890afd80709", "DA:39:A3:EE:5E:6B:4B:0D:32:55:BF:EF:95:60:18:90:AF:D8:07:09", "0000000000000000000000000000000000000000"]}, headers=A)
check("edit nickname + SHA-1 list (deduped)", r.ok and r.json()["app"]["nickname"] == "Android prod" and len(r.json()["app"]["sha1"]) == 2, r.text)
r = requests.patch(f"{U}/{ios['id']}", json={"services": {"messaging": False, "performance": False}}, headers=A)
pl = plistlib.loads(requests.get(f"{U}/{ios['id']}/config", headers=A).json()["content"].encode())
check("switch services off → IS_*_ENABLED false", r.ok and r.json()["app"]["services"]["messaging"] is False and pl["IS_MESSAGING_ENABLED"] is False and pl["IS_PERFORMANCE_ENABLED"] is False and pl["IS_ANALYTICS_ENABLED"] is True, (r.text, pl))
r = requests.patch(f"{U}/{ios['id']}", json={"services": {"ads": True}}, headers=A); check("unknown service → 400", r.status_code == 400, r.text)
r = requests.patch(f"{U}/{ios['id']}", json={"sha1": ["x"]}, headers=A); check("SHA-1 on Apple app → 400", r.status_code == 400, r.text)
r = requests.delete(f"{U}/{web['id']}", headers=A); check("delete", r.ok and requests.get(f"{U}/{web['id']}/config", headers=A).status_code == 404, r.text)
r = requests.get(U, headers={}); check("admin key required", r.status_code in (401, 403), r.status_code)
print(f"\n{sum(results)}/{len(results)} passed"); raise SystemExit(0 if all(results) else 1)
