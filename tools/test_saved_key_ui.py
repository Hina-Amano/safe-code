"""Exercise the saved-key picker with isolated native responses."""
import argparse
from pathlib import Path
from playwright.sync_api import expect, sync_playwright

parser = argparse.ArgumentParser()
parser.add_argument("--cdp")
parser.add_argument("--screenshots", type=Path)
args = parser.parse_args()
root = Path(__file__).resolve().parents[1]
with sync_playwright() as pw:
    browser = (pw.chromium.connect_over_cdp(args.cdp) if args.cdp
               else pw.chromium.launch(channel="chrome", headless=True))
    context = browser.new_context(viewport={"width": 800, "height": 595}, device_scale_factor=1.5)
    page = context.new_page()
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.add_init_script("""
        window.__safeCodeDesktop=true;
        let keys=[{id:'first',name:'测试网关'}], current='first';
        if(new URLSearchParams(location.search).has('mac-panel')){
          window.__safeCodePlatform='macos';window.__safeCodeNativeDialogs=true;
          keys.push({id:'second',name:'工作网关'});
          if(location.hash==='#many')
            for(let i=2;i<12;i++)keys.push({id:String(i),name:'网关 '+i});
        }
        window.launches=0;let pending=null, authorized=new Set(['first']);
        window.chrome={webview:{postMessage({op,args,id}){
          let result=null,error=null;
          const status=()=>({configured:true,running:true,deviceAlias:'本机设备',startedAt:Date.now()-720000,
                             missingWebAccount:current==='first'?true:undefined});
          switch(op){
            case 'services.preferences':case 'services.confirm':result={};break;
            case 'window.fitDialog':
              if(args.id==='key-list-dialog')window.panelHeight=args.height;
              break;
            case 'desktopKey.mode':result=true;break;
            case 'notice.state':result={accepted:true};break;
            case 'desktopKey.status':case 'desktopKey.refreshModels':result=status();break;
            case 'desktopKey.dashboardBalance':
              result={snapshotId:'view',usedNanos:1200000000,remainingNanos:98800000000,
                      models:window.rowsHidden?[]:[{model:'example',input:45,output:7,cacheRead:0,cacheWrite:0,costNanos:1200000000,unpricedTokens:0}]};break;
            case 'desktopKey.clearUsageRows':
              if(args.snapshotId!=='view')error='用量已更新';else window.rowsHidden=true;
              break;
            case 'desktopKey.list':result=keys.map(k=>({...k,running:k.id===current,current:k.id===current}));break;
            case 'desktopKey.save':keys.push({id:'second',name:args.name});result=true;break;
            case 'desktopKey.rename':
              keys.find(key=>key.id===args.id).name=args.name;result=true;break;
            case 'desktopKey.savedBalance':result={remainingNanos:args.id==='first'?98800000000:null};break;
            case 'desktopKey.enable':
              if(window.failSwitch)error='目标网关暂不可用';
              else if(!authorized.has(args.savedId)){pending=args.savedId;result={requiresDevice:true};}
              else {current=args.savedId;result=status();}
              break;
            case 'desktopKey.cancelDevice':pending=null;break;
            case 'desktopKey.authorizeDevice':
              if(!args.riskAccepted || !pending)error='缺少设备授权';
              else {authorized.add(pending);current=pending;pending=null;result=status();}
              break;
            case 'claudeDesktop.reopen':window.launches++;break;
          }
          queueMicrotask(()=>window.safeCodeNativeResponse({id,result,error}));
        }}};
    """)
    def assets(route):
        resource = root / route.request.url.split("safe-code.local/", 1)[-1].split("?", 1)[0]
        if resource.is_file():
            route.fulfill(path=str(resource))
        else:
            route.fulfill(status=404, body="")
    page.route("**/*", assets)
    page.goto("https://safe-code.local/web/index.html")
    picker = page.locator("#api-switch-key")
    expect(picker).to_be_visible()
    warning = page.locator("#api-web-account-warning")
    expect(warning).to_be_visible()
    expect(warning).to_contain_text("补录 CloudCLI 网页授权")
    if args.screenshots:
        args.screenshots.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(args.screenshots / "api-access.png"))
    expect(page.locator("#api-models")).to_contain_text("example")
    spend = page.locator("#api-spend").inner_text()
    page.get_by_role("button", name="清空", exact=True).click()
    expect(page.locator("#api-model-table")).to_be_hidden()
    page.locator("#api-usage-refresh").click()
    expect(page.locator("#api-model-table")).to_be_hidden()
    expect(page.locator("#api-spend")).to_have_text(spend)
    def check_access_buttons():
        buttons = page.locator(".key-access-actions > button:visible")
        expect(buttons).to_have_count(5)
        archive, replace, refresh, disable, launch = buttons.evaluate_all("""buttons => buttons.map(b => {
            const {left, right, top, height} = b.getBoundingClientRect();
            return {left, right, top, height, clipped: b.scrollWidth > b.clientWidth + 1};
        })""")
        for button in (archive, replace, refresh, disable, launch):
            assert button["height"] == 36 and not button["clipped"], button
        assert archive["top"] == replace["top"] == refresh["top"]
        assert disable["top"] == launch["top"] == archive["top"] + 44
        assert archive["left"] == disable["left"] and archive["right"] == disable["right"]
        assert replace["left"] == launch["left"] and refresh["right"] == launch["right"]

    page.locator("#api-manage-key").click()
    progress = page.locator("#desktop-key-progress")
    expect(progress).to_contain_text("补录 CloudCLI 网页授权")
    check_access_buttons()
    page.locator("#desktop-key-refresh").click()
    expect(progress).to_contain_text("模型列表已更新")
    expect(progress).to_contain_text("补录 CloudCLI 网页授权")
    page.locator("#desktop-key-close").click()
    picker.click()
    page.locator("#key-add").click()
    page.locator("#key-label").fill("VPS 环境")
    page.locator("#key-code").fill("fixture")
    page.get_by_role("button", name="保存 Key", exact=True).click()
    rows = page.locator(".key-row")
    expect(rows.nth(0)).to_contain_text("余额 $98.80")
    expect(rows.nth(1)).to_contain_text("不限额")
    expect(rows.nth(0)).to_contain_text("正在使用")
    for old, new in (("测试网关", "本地测试"), ("VPS 环境", "工作网关")):
        page.get_by_role("button", name="编辑备注："+old).click()
        expect(page.locator("#key-code")).to_be_hidden()
        expect(page.locator("#key-label")).to_have_value(old)
        page.locator("#key-label").fill(new)
        page.get_by_role("button", name="保存备注").click()
        expect(page.get_by_role("button", name="编辑备注："+new)).to_be_visible()
    page.locator("#key-list-close").click()
    picker.click()
    expect(rows.nth(0)).to_contain_text("本地测试")
    expect(rows.nth(0)).to_contain_text("正在使用")
    assert page.evaluate("launches===0")
    if args.screenshots:
        page.screenshot(path=str(args.screenshots / "key-list.png"))
    page.evaluate("window.failSwitch=true")
    page.get_by_role("button", name="切换到 工作网关").click()
    expect(page.locator("#key-list-status")).to_have_text("目标网关暂不可用")
    assert page.evaluate("launches===0")
    page.evaluate("window.failSwitch=false")
    page.get_by_role("button", name="切换到 工作网关").click()
    expect(page.locator("#host-dialog")).to_be_visible()
    page.locator("#host-close").click()
    expect(rows.nth(0)).to_contain_text("正在使用")
    page.get_by_role("button", name="切换到 工作网关").click()
    page.locator("#host-risk").check()
    page.locator("#host-enable").click()
    expect(page.locator("#key-list-dialog")).not_to_be_visible()
    expect(warning).to_be_hidden()
    picker.click()
    expect(rows.nth(1)).to_contain_text("正在使用")
    page.get_by_role("button", name="切换到 本地测试").click()
    page.wait_for_function("launches===2")
    expect(warning).to_be_visible()
    # AppKit moves this WebView into a smaller window, then fits that window to the body.
    page.goto("https://safe-code.local/web/index.html?mac-panel")
    expect(warning).to_be_visible()
    expect(warning).to_contain_text("补录 CloudCLI 网页授权")
    page.locator("#api-manage-key").click()
    page.set_viewport_size({"width": 360, "height": 400})
    page.evaluate("safeCodePresentNativeDialog('desktop-key-dialog')")
    check_access_buttons()
    if args.screenshots:
        page.screenshot(path=str(args.screenshots / "key-access-mac-layout.png"))
    page.set_viewport_size({"width": 800, "height": 595})
    page.goto("https://safe-code.local/web/index.html?mac-panel")
    picker.click()
    expect(rows).to_have_count(2)
    page.set_viewport_size({"width": 440, "height": 200})
    page.evaluate("safeCodePresentNativeDialog('key-list-dialog')")
    def fit_panel(width):
        page.set_viewport_size({"width": width, "height": 200})
        page.evaluate("safeCodePresentNativeDialog('key-list-dialog')")
        height = page.evaluate("panelHeight")
        page.set_viewport_size({"width": width, "height": height})
        assert page.locator("#key-list").evaluate("(e)=>e.scrollHeight <= e.clientHeight+1"), "Key rows clipped inside the list"
        assert page.locator("#key-list-dialog").evaluate("""e=>
            e.scrollWidth<=e.clientWidth+1 && e.scrollHeight<=e.clientHeight+1 &&
            Math.abs(e.getBoundingClientRect().width-innerWidth)<=1"""), "Native panel does not fit content"
        for row in rows.all():
            box=row.bounding_box()
            assert box["y"]>=0 and box["y"]+box["height"]<=height+1
    fit_panel(440)
    if args.screenshots:
        page.screenshot(path=str(args.screenshots / "key-list-mac-layout.png"))
    page.get_by_role("button",name="编辑备注：工作网关").click()
    page.locator("#key-label").fill("工作网关"*16)
    fit_panel(320)
    page.get_by_role("button",name="保存备注").click()
    expect(rows.nth(1)).to_contain_text("工作网关"*16)
    fit_panel(320)
    page.goto("https://safe-code.local/web/index.html?mac-panel#many")
    page.reload()  # Reload the fixture when only the fragment changed.
    picker.click()
    expect(rows).to_have_count(12)
    page.set_viewport_size({"width": 440, "height": 420})
    page.evaluate("safeCodePresentNativeDialog('key-list-dialog')")
    panel = page.locator("#key-list-dialog")
    assert panel.evaluate("e=>e.scrollHeight>e.clientHeight")
    assert page.locator("#key-list").evaluate("e=>e.scrollHeight<=e.clientHeight+1")
    rows.last.scroll_into_view_if_needed()
    assert panel.evaluate("e=>e.scrollTop>0")
    assert not errors, errors
    context.close()
    if not args.cdp:
        browser.close()
    print("Saved-key picker: add, balances, failure, switch, return, launch passed")
