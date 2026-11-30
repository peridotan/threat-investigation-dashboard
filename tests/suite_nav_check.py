import functools,http.server,threading
from playwright.sync_api import sync_playwright,expect
server=http.server.ThreadingHTTPServer(("127.0.0.1",0),functools.partial(http.server.SimpleHTTPRequestHandler,directory="."))
threading.Thread(target=server.serve_forever,daemon=True).start()
keys=["portal","library","investigate","vulnerability"]
paths=["security-intelligence-portal/","security-intelligence-library/","threat-investigation-dashboard/","vulnerability-intelligence-dashboard/"]
with sync_playwright() as p:
    browser=p.chromium.launch()
    for w,h in [(1920,940),(1366,768),(1024,768),(390,844),(320,640)]:
        for size in ["standard","large","xlarge"]:
            page=browser.new_page(viewport={"width":w,"height":h})
            page.add_init_script(f"localStorage.setItem('peridotan-security-suite-font-size-v1','{size}')")
            page.goto(f"http://127.0.0.1:{server.server_port}/",wait_until="networkidle")
            links=page.locator(".suite-topbar-links [data-suite-key]")
            expect(links).to_have_count(4)
            assert links.evaluate_all("xs=>xs.map(a=>a.dataset.suiteKey)")==keys
            expect(page.locator(".suite-topbar-links [aria-current=page]")).to_have_count(1)
            expect(page.locator(".suite-topbar-links [aria-current=page]")).to_have_attribute("data-suite-key","investigate")
            for i,path in enumerate(paths):
                if keys[i]!="investigate":
                    assert "/"+path in links.nth(i).get_attribute("href")
            for link in links.all():
                rect=link.bounding_box()
                assert rect and rect["x"]>=-1 and rect["x"]+rect["width"]<=w+1,(w,size,rect)
                assert link.evaluate("e=>e.scrollWidth<=e.clientWidth+2"),(w,size)
            print(f"PASS {w}x{h} {size}")
            page.close()
    browser.close()
print("PASS 15 navigation viewport/font combinations")
