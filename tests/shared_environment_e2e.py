"""Pre-activation cross-site acceptance: candidate TID on the real Pages origin,
with real published VID. Only candidate TID static files are intercepted.
Disposable Chromium storage, no changes to real user profiles or remote data."""
from pathlib import Path
from urllib.parse import urlparse
from playwright.sync_api import sync_playwright,expect
import json
BASE="https://peridotan.github.io/"
TID=BASE+"threat-investigation-dashboard/"
VID=BASE+"vulnerability-intelligence-dashboard/"
KEY="peridotan-security-environment-v2"
LEGACY_TID="peridotan-security-environment-v1"
LEGACY_VID="vulnerability-intelligence-watchlist-v0.9"
ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/"qa-ui"
OUT.mkdir(exist_ok=True)
with sync_playwright() as p:
    browser=p.chromium.launch()
    ctx=browser.new_context(viewport={"width":1366,"height":768})
    errors=[]; requests=[]
    def route_candidate(route):
        name=urlparse(route.request.url).path.removeprefix("/threat-investigation-dashboard/")
        if name in ("","index.html"):
            route.fulfill(path=str(ROOT/"index.html"),content_type="text/html")
        elif name.endswith((".js",".css")) and "/" not in name and (ROOT/name).is_file():
            route.fulfill(path=str(ROOT/name),content_type="application/javascript" if name.endswith(".js") else "text/css")
        else:route.continue_()
    ctx.route(TID+"**",route_candidate)
    ctx.on("request",lambda r:requests.append((r.method,r.url,r.post_data)))
    t=ctx.new_page();v=ctx.new_page()
    for page in (t,v):page.on("pageerror",lambda e:errors.append(str(e)))
    catalogs={}
    for name in ("exploited","emerging"):
        res=ctx.request.get(VID+"data/"+name+".json",timeout=60000)
        assert res.ok
        catalogs[name]=res.json()
    first=catalogs["exploited"]["vulnerabilities"][0]
    vendor,product=first["vendorProject"],first["product"]
    # Synthetic profile entries using one real catalog pair plus a unique sentinel.
    marker="SuiteQA-local-only-7c492b"
    legacy=[{"vendor":vendor.lower(),"product":product.lower()}]
    tid={"schema_version":"1.0","platforms":["Windows"],"technologies":["PowerShell"],"products":[{"vendor":vendor,"product":""},{"vendor":marker,"product":"Synthetic"}]}
    t.goto(TID+"#my-environment",wait_until="networkidle")
    expect(t.locator("#load-status")).to_contain_text("MITRE ATT&CK Enterprise data loaded",timeout=60000)
    t.evaluate("([a,b])=>{localStorage.setItem('peridotan-security-environment-v1',JSON.stringify(a));localStorage.setItem('vulnerability-intelligence-watchlist-v0.9',JSON.stringify(b))}",[tid,legacy])
    t.reload(wait_until="networkidle")
    v.goto(VID+"?scope=my",wait_until="networkidle")
    expect(v.locator("#load-status")).to_contain_text("Emerging loaded",timeout=60000)
    expect(v.locator("#watchlist-panel")).to_have_attribute("data-profile-mode","legacy")
    def counts():
        return tuple(int(v.locator("#cmb-"+key+"-total").inner_text().replace(",","")) for key in ("kev","em"))
    before=counts()
    t.locator("#shared-env-start").click()
    t.locator("#shared-env-choice").select_option("union")
    expect(t.locator("#shared-env-confirm")).to_be_enabled(timeout=60000)
    rows=t.locator(".shared-env-impact-row")
    expect(rows).to_have_count(2)
    assert tuple(int(x) for x in rows.evaluate_all("xs=>xs.map(e=>e.dataset.before)"))==before
    expected=tuple(int(x) for x in rows.evaluate_all("xs=>xs.map(e=>e.dataset.after)"))
    for w,h in [(1366,768),(390,844),(320,640)]:
        t.set_viewport_size({"width":w,"height":h})
        assert t.evaluate("document.documentElement.scrollWidth<=innerWidth+2")
        t.locator("#shared-env-panel").screenshot(path=str(OUT/f"migration-{w}.png"))
    t.set_viewport_size({"width":1366,"height":768})
    t.once("dialog",lambda d:d.dismiss())
    t.locator("#shared-env-confirm").click()
    assert t.evaluate(f"localStorage.getItem('{KEY}')") is None
    t.once("dialog",lambda d:d.accept())
    t.locator("#shared-env-confirm").click()
    expect(t.locator("#shared-env-state")).to_have_attribute("data-mode","shared")
    expect(v.locator("#watchlist-panel")).to_have_attribute("data-profile-mode","shared")
    for key,num in zip(("kev","em"),expected):
        expect(v.locator("#cmb-"+key+"-total")).to_have_text(f"{num:,}")
    print("PASS actual VID count parity after migration",before,expected,flush=True)
    v.locator("#open-watchlist").click()
    expect(v.locator("#watchlist-legacy-controls")).to_be_hidden()
    assert v.locator("#shared-profile-editor-link").get_attribute("href").endswith("#my-environment")
    # Add and delete exact raw product entries; punctuation/alias is not silently merged.
    t.locator("#environment-vendor-input").fill("msft")
    t.locator("#environment-product-input").fill("windows")
    t.locator("#environment-product-add").click()
    expect(t.locator("#environment-products")).to_contain_text("msft")
    expect(v.locator("#watchlist-items")).to_contain_text("msft")
    t.locator("[data-remove-environment-product]").last.click()
    expect(v.locator("#watchlist-items")).not_to_contain_text("msft")
    t.once("dialog",lambda d:d.accept())
    t.locator("#environment-clear").click()
    expect(v.locator("#cmb-kev-total")).to_have_text("0")
    expect(v.locator("#cmb-em-total")).to_have_text("0")
    v.reload(wait_until="networkidle")
    expect(v.locator("#watchlist-panel")).to_have_attribute("data-profile-mode","shared")
    expect(v.locator("#watchlist-status")).to_have_text("0 entries")
    v.locator("#scope-all").click()
    expect(v.locator("#cmb-kev-total")).to_have_text(f"{len(catalogs['exploited']['vulnerabilities']):,}")
    expect(v.locator("#cmb-em-total")).to_have_text(f"{len(catalogs['emerging']['vulnerabilities']):,}")
    assert json.loads(t.evaluate(f"localStorage.getItem('{LEGACY_VID}')"))==legacy
    assert json.loads(t.evaluate(f"localStorage.getItem('{LEGACY_TID}')"))==tid
    assert not any(marker in u or marker in (body or "") for method,u,body in requests)
    assert not errors,errors
    print("PASS same-origin cross-tab add/delete/clear, legacy preservation, All scope and no marker in network URLs/bodies",flush=True)
    ctx.close();browser.close()
