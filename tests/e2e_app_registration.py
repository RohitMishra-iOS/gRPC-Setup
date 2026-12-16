# Registration enforcement: iOS / Android SDK calls from apps that aren't registered in the project
# are refused (403 APP_NOT_REGISTERED) and listed for the console; registering lets them in at once.
# Run against a server started with tests/e2e.env:  python3 tests/e2e_app_registration.py
import requests, uuid
B = "http://127.0.0.1:8090"; A = {"x-admin-key": "test-admin"}; H = {"x-api-key": "test-key"}
P = "dmart-ready-ios"; RUN = uuid.uuid4().hex[:6]
results = []
def check(name, ok, detail=""):
    results.append(ok); print(("PASS " if ok else "FAIL ") + name + ("" if ok else f" → {detail}"))
def fetch(platform, bundle, path="RemoteConfigService/FetchConfig", extra=None):
    body = {"context": {"appId": P, "installationId": f"reg-{RUN}-{platform}-{bundle}", "platform": platform, "bundleId": bundle, "appVersion": "1.0"}}
    body.update(extra or {})
    return requests.post(f"{B}/v1/rpc/dm.sdk.v1.{path}", json=body, headers=H, timeout=10)

R = f"{B}/admin/projects/{P}/registration"
r = requests.put(R, json={"require_registered_apps": True}, headers=A); check("turn on for the project", r.ok and r.json()["effective"] is True, r.text)
ios_id = f"in.dmart.reg{RUN}"
r = fetch("ios", ios_id); check("unregistered iOS app → 403 APP_NOT_REGISTERED", r.status_code == 403 and "APP_NOT_REGISTERED" in r.text and ios_id in r.text, (r.status_code, r.text[:200]))
r = fetch("ios", ios_id, "PerformanceService/UploadPerformance", {"records": []}); check("…also for other services (Performance)", r.status_code == 403, (r.status_code, r.text[:200]))
u = requests.get(f"{B}/admin/projects/{P}/unregistered-apps", headers=A).json()["apps"]
check("listed under unregistered-apps", any(a["bundle_id"] == ios_id and a["platform"] == "ios" for a in u), u[:3])
r = fetch("ios", ""); check("iOS client without bundle ID → 403", r.status_code == 403 and "bundle" in r.text, r.text[:200])
r = requests.post(f"{B}/admin/projects/{P}/apps", json={"platform": "ios", "bundle_id": ios_id}, headers=A); app = r.json()["app"]
r = fetch("ios", ios_id); check("registered → allowed at once", r.ok, (r.status_code, r.text[:200]))
u = requests.get(f"{B}/admin/projects/{P}/unregistered-apps", headers=A).json()["apps"]
check("registering clears it from unregistered-apps", not any(a["bundle_id"] == ios_id for a in u), u[:3])
r = fetch("android", ios_id); check("same id on Android still refused (per platform)", r.status_code == 403, r.status_code)
r = fetch("macos", ios_id); check("macOS uses the Apple registration", r.ok, (r.status_code, r.text[:200]))
r = fetch("web", "whatever"); check("web clients aren't checked", r.ok, (r.status_code, r.text[:200]))
requests.delete(f"{B}/admin/projects/{P}/apps/{app['id']}", headers=A)
r = fetch("ios", ios_id); check("deleted → refused again", r.status_code == 403, r.status_code)
D = f"{B}/admin/projects/{P}/unregistered-apps/ios/{ios_id}"
r = requests.delete(D, headers=A); check("decline an unregistered app", r.ok and r.json()["declined"]["bundle_id"] == ios_id, (r.status_code, r.text[:200]))
r = fetch("ios", ios_id); check("declined → still refused", r.status_code == 403, r.status_code)
u = requests.get(f"{B}/admin/projects/{P}/unregistered-apps", headers=A).json()["apps"]
check("declined → gone from unregistered-apps, retries included", not any(a["bundle_id"] == ios_id for a in u), u[:3])
r = requests.delete(f"{B}/admin/projects/{P}/unregistered-apps/ios/in.dmart.never{RUN}", headers=A); check("decline unknown app → 404", r.status_code == 404, r.status_code)
r = requests.put(R, json={"require_registered_apps": False}, headers=A); r2 = fetch("ios", ios_id)
check("turned off for the project → allowed", r.ok and r.json()["effective"] is False and r2.ok, (r.text, r2.status_code))
r = requests.put(R, json={"require_registered_apps": None}, headers=A)
check("reset → follows DM_REQUIRE_REGISTERED_APPS (false in e2e.env)", r.ok and r.json()["require_registered_apps"] is None and r.json()["default"] is False, r.text)
print(f"\n{sum(results)}/{len(results)} passed"); raise SystemExit(0 if all(results) else 1)
