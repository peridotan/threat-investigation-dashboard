"""Suite UI regression using the checked-in public ATT&CK dataset and actual app."""
import functools,http.server,threading
from pathlib import Path
from playwright.sync_api import sync_playwright,expect
server=http.server.ThreadingHTTPServer(("127.0.0.1",0),functools.partial(http.server.SimpleHTTPRequestHandler,directory="."))
threading.Thread(target=server.serve_forever,daemon=True).start()
url=f"http://127.0.0.1:{server.server_port}/"
out=Path("qa-ui")
out.mkdir(exist_ok=True)
with sync_playwright() as p:
    browser=p.chromium.launch()
    for theme in ("light","dark"):
        for size,scale in (("standard",1),("large",1.15),("xlarge",1.3)):
            page=browser.new_page(viewport={"width":1366,"height":768})
            errors=[]
            page.on("pageerror",lambda e:errors.append(str(e)))
            page.add_init_script(f"""localStorage.setItem('peridotan-security-suite-font-size-v1','{size}');localStorage.setItem('peridotan-security-suite-theme-v1','{theme}');""")
            page.goto(url,wait_until="networkidle")
            expect(page.locator("#load-status")).to_contain_text("MITRE ATT&CK Enterprise data loaded",timeout=60000)
            assert page.locator("html").get_attribute("data-font-size")==size
            assert float(page.locator("html").evaluate("e=>getComputedStyle(e).getPropertyValue('--suite-font-scale')"))==scale
            assert page.locator("body").evaluate("e=>e.classList.contains('dark')")== (theme=="dark")
            assert page.locator("button[data-font-size][aria-pressed=true]").count()==1
            assert page.locator(".suite-topbar-links a").count()==4
            expect(page.locator(".suite-topbar-links [aria-current=page]")).to_have_attribute("data-suite-key","investigate")
            if theme=="dark":
                assert page.locator("#investigation-query").evaluate("e=>getComputedStyle(e,'::placeholder').color")== "rgb(180, 195, 212)"
            data=page.request.get(url+"data/dashboard.json").json()
            expect(page.locator("#kpi-techniques")).to_have_text(f"{len(data['techniques']):,}")
            linked_count=len({t for a in data["actors"] for t in a.get("techniques",[])})
            expect(page.locator("#kpi-actor-linked-techniques")).to_have_text(f"{linked_count:,}")
            for w,h in [(1920,1080),(1366,768),(1280,720),(390,844),(360,780),(320,640)]:
                page.set_viewport_size({"width":w,"height":h})
                assert page.evaluate("document.documentElement.scrollWidth<=innerWidth+2"),(theme,size,w,"horizontal overflow")
                for sel in [".suite-topbar-links a",".suite-topbar-tools button","#investigation-query"]:
                    for loc in page.locator(sel).all():
                        rect=loc.bounding_box()
                        assert rect and rect["x"]>=-1 and rect["x"]+rect["width"]<=w+1,(theme,size,w,sel,rect)
                if size=="standard" and w>=1280:
                    y=page.locator("#investigation-query").bounding_box()["y"]
                    print("Search position",theme,w,h,y,flush=True)
                    assert y<h/2,(theme,w,"search too low",y)
                if size=="standard" and w in (1366,390):
                    page.screenshot(path=str(out/f"{theme}-{w}.png"))
                print("PASS UI",theme,size,w,h,flush=True)
            page.set_viewport_size({"width":1366,"height":768})
            # Test actual investigation with context entry; selecting an entity must not auto-run.
            page.goto(url+"?from=security-intelligence-portal&entity=actor:G0032",wait_until="networkidle")
            expect(page.locator("#load-status")).to_contain_text("MITRE ATT&CK Enterprise data loaded",timeout=60000)
            expect(page.locator("#external-launch-context")).to_contain_text("Security Intelligence Portal")
            expect(page.locator("#investigation-query")).to_have_value("G0032")
            expect(page.locator("#investigation-result-status")).to_have_text("WAITING")
            expect(page.locator("#investigation-start")).to_be_enabled()
            page.locator("#investigation-start").click()
            expect(page.locator("#investigation-result-status")).to_have_text("RESULT",timeout=30000)
            assert page.locator("#investigation-result-body").inner_text().strip()
            if size=="standard":
                page.locator("#investigation-result").screenshot(path=str(out/f"result-{theme}.png"))
            assert not errors,errors
            print("PASS actor explicit investigation",theme,size,flush=True)
            page.close()
    page=browser.new_page(viewport={"width":1366,"height":768})
    page.goto(url,wait_until="networkidle")
    page.locator("#open-usage-manual").click()
    assert page.locator("#usage-manual").evaluate("e=>e.open")
    page.locator("button[data-font-size=xlarge]").click()
    page.locator("#theme").click()
    page.reload(wait_until="networkidle")
    assert page.locator("html").get_attribute("data-font-size")=="xlarge"
    assert page.locator("body").evaluate("e=>e.classList.contains('dark')")
    print("PASS presentation preferences persist",flush=True)
    # Existing v2 synthetic profile is editable; migration still requires explicit confirmation.
    ctx=browser.new_context(viewport={"width":1366,"height":768})
    p1=ctx.new_page();p2=ctx.new_page()
    p1.goto(url+"#my-environment",wait_until="networkidle")
    expect(p1.locator("#environment-product-add")).to_be_visible()
    expect(p1.locator("#shared-env-start")).to_be_visible()
    expect(p1.locator("#shared-env-confirm")).to_be_disabled()
    expect(p1.locator("#shared-env-state")).to_have_attribute("data-mode","legacy")
    p2.goto(url,wait_until="networkidle")
    profile={"schema_version":"2.0","revision":1,"updated_at":"2026-12-01T00:00:00Z","platforms":["Windows"],"products":[{"vendor":"Example vendor","product":"Example product"}],"technologies":["PowerShell"]}
    p2.evaluate("(p)=>localStorage.setItem('peridotan-security-environment-v2',JSON.stringify(p))",profile)
    expect(p1.locator("#shared-env-state")).to_have_attribute("data-mode","shared")
    expect(p1.locator("#environment-products")).to_contain_text("Example product")
    p1.locator("#environment-vendor-input").fill("Synthetic vendor")
    p1.locator("#environment-product-input").fill("Synthetic product")
    p1.locator("#environment-product-add").click()
    expect(p2.locator("#env-product-count")).to_have_text("2")
    expect(p1.locator("#environment-products")).to_contain_text("Synthetic product")
    p1.locator("[data-remove-environment-product]").last.click()
    expect(p2.locator("#env-product-count")).to_have_text("1")
    p2.evaluate("localStorage.setItem('peridotan-security-environment-v2','{')")
    expect(p1.locator("#shared-env-state")).to_have_attribute("data-mode","error")
    expect(p1.locator("#environment-product-add")).to_be_disabled()
    assert p1.evaluate("localStorage.getItem('peridotan-security-environment-v2')")=="{"
    ctx.close()
    # Compare against real published VID data via exact static public URLs.
    # Local test server routes only the two public dataset requests.
    import json
    ctx=browser.new_context(viewport={"width":1366,"height":768})
    q=ctx.new_page()
    published="https://peridotan.github.io/vulnerability-intelligence-dashboard/data/"
    catalogs={}
    for name in ("exploited","emerging"):
        res=q.request.get(published+name+".json",timeout=60000)
        assert res.ok,(name,res.status)
        catalogs[name]=res.json()
        assert catalogs[name]["vulnerabilities"]
        q.route("**/vulnerability-intelligence-dashboard/data/"+name+".json",lambda route:route.fulfill(json=catalogs[route.request.url.rsplit("/",1)[-1].removesuffix(".json")]))
    first=catalogs["exploited"]["vulnerabilities"][0]
    vendor=first["vendorProject"]; product=first["product"]
    tid={"schema_version":"1.0","platforms":["Windows"],"products":[{"vendor":vendor,"product":""}],"technologies":["PowerShell"]}
    old=[{"vendor":vendor.lower(),"product":product.lower()}]
    q.goto(url+"#my-environment",wait_until="networkidle")
    q.evaluate("([t,v])=>{localStorage.setItem('peridotan-security-environment-v1',JSON.stringify(t));localStorage.setItem('vulnerability-intelligence-watchlist-v0.9',JSON.stringify(v))}",[tid,old])
    q.reload(wait_until="networkidle")
    q.locator("#shared-env-start").click()
    q.locator("#shared-env-choice").select_option("union")
    expect(q.locator(".shared-env-impact-row")).to_have_count(2,timeout=60000)
    for theme in ("light","dark"):
        if (q.locator("#theme").get_attribute("aria-pressed")=="true")!=(theme=="dark"):q.locator("#theme").click()
        for width in (390,320):
            q.set_viewport_size({"width":width,"height":844})
            assert q.evaluate("document.documentElement.scrollWidth<=innerWidth+2")
            rect=q.locator("#shared-env-panel").bounding_box()
            assert rect and rect["width"]>=width*.76,(width,rect)
            q.locator("#shared-env-panel").screenshot(path=str(out/f"migration-compact-{theme}-{width}.png"))
    q.set_viewport_size({"width":1366,"height":768})
    for name,catalog in catalogs.items():
        def ids(wide):
            out=set()
            for item in catalog["vulnerabilities"]:
                pairs=[{"vendor":item.get("vendorProject") or "Unknown","product":item.get("product") or "Unknown"}] if name=="exploited" else item.get("affectedProducts") or []
                if any(str(p["vendor"]).strip().lower()==vendor.strip().lower() and (wide or str(p["product"]).strip().lower()==product.strip().lower()) for p in pairs):
                    out.add(item["cveID"])
            return out
        before,after=ids(False),ids(True)
        loc=q.locator(f'.shared-env-impact-row[data-source="{name}"]')
        expect(loc).to_have_attribute("data-before",str(len(before)))
        expect(loc).to_have_attribute("data-after",str(len(after)))
    expect(q.locator("#shared-env-confirm")).to_be_enabled()
    assert q.evaluate("localStorage.getItem('peridotan-security-environment-v2')") is None
    q.locator("#shared-env-choice").select_option("vid")
    for name in catalogs:
        loc=q.locator(f'.shared-env-impact-row[data-source="{name}"]')
        assert loc.get_attribute("data-before")==loc.get_attribute("data-after")
    q.locator("#shared-env-cancel").click()
    expect(q.locator("#shared-env-preview")).to_be_hidden()
    assert q.evaluate("localStorage.getItem('peridotan-security-environment-v2')") is None
    q.locator("#shared-env-start").click()
    q.locator("#shared-env-choice").select_option("vid")
    expect(q.locator("#shared-env-confirm")).to_be_enabled(timeout=60000)
    legacy=q.evaluate("Object.fromEntries(['peridotan-security-environment-v1','vulnerability-intelligence-watchlist-v0.9'].map(k=>[k,localStorage.getItem(k)]))")
    q.once("dialog",lambda d:d.dismiss())
    q.locator("#shared-env-confirm").click()
    assert q.evaluate("localStorage.getItem('peridotan-security-environment-v2')") is None
    q.once("dialog",lambda d:d.accept())
    q.locator("#shared-env-confirm").click()
    expect(q.locator("#shared-env-state")).to_have_attribute("data-mode","shared")
    actual=q.evaluate("JSON.parse(localStorage.getItem('peridotan-security-environment-v2'))")
    assert actual["revision"]==1 and actual["products"]==old
    assert actual["platforms"]==tid["platforms"] and actual["technologies"]==tid["technologies"]
    assert q.evaluate("Object.fromEntries(['peridotan-security-environment-v1','vulnerability-intelligence-watchlist-v0.9'].map(k=>[k,localStorage.getItem(k)]))")==legacy
    q.once("dialog",lambda d:d.accept())
    q.locator("#environment-clear").click()
    expect(q.locator("#env-product-count")).to_have_text("0")
    q.reload(wait_until="networkidle")
    expect(q.locator("#shared-env-state")).to_have_attribute("data-mode","shared")
    expect(q.locator("#env-product-count")).to_have_text("0")
    assert q.evaluate("JSON.parse(localStorage.getItem('peridotan-security-environment-v2')).revision")==2
    ctx.close()
    print("PASS real VID catalog migration impact, cancellation, confirmation, backup and empty reload",flush=True)
    print("PASS explicit migration, shared editor, cross-tab updates and corrupt profile protection",flush=True)
    browser.close()
print("PASS 36 viewport/font/theme configurations and 6 actor investigations")
