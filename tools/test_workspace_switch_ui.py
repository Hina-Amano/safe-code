"""Workspace phases, reduced motion and saved SSH profile switching through the normal UI."""
import argparse
from datetime import datetime, timezone
import os
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
PROJECT_LINKS = {
    'VPS 推荐': 'https://www.rainyun.com/Agentom_',
    'QQ 群': 'https://qm.qq.com/q/Bzd5aqxW36',
    'GitHub': 'https://github.com/Muchuaner/safe-code',
}
BRIDGE = """
window.__safeCodeDesktop = true;
window.__safeCodeAcceptance = true;
window.__safeCodeConnectionAcceptance = true;
window.calls = [];
window.holdConnect = true;
window.failDisconnect = false;
window.holdList = false;
window.saved = [
  {host:'192.0.2.18', username:'dev', port:22},
  {host:'192.0.2.18', username:'dev', port:2222},
  {host:'198.51.100.24', username:'ops', port:22}
];
window.chrome = {webview:{postMessage({id,op,args}) {
  window.calls.push({op,args});
  let result = null, error;
  const reply = () => safeCodeNativeResponse({id,result,error});
  if(op === 'notice.state') result = {accepted:true};
  if(op === 'services.preferences') result = {enabled:false,diagnosticsEnabled:false,confirmed:true};
  if(op === 'login.servers') {
    result = structuredClone(window.saved);
    if(window.holdList) { window.finishList = reply; return; }
  }
  if(op==='login.note'){
    const match=window.saved.find(p=>p.host===args.host&&p.username===args.username&&p.port===args.port);
    if(!match||window.failNote)error='无法保存';
    else result=match.note=args.note;
  }
  if(op==='codexLogin.status')result='signedIn';
  if(op === 'connection.disconnect') {
    if(window.failDisconnect) error = '请先安全卸载目录，再切换服务器。';
    else window.adminHost = null;
  }
  if(op === 'connect') {
    window.finishConnect = issue => {
      if(issue) {error = issue; reply();return;}
      const server = {hostname:args.port === 2222 ? 'atlas-build' : args.username === 'ops' ? 'studio-dev' : 'atlas-dev',
        osId:'ubuntu',osVersion:'24.04',username:args.username,assignedIps:[args.host],observedEgressIp:'8.8.4.4',
        systemLocale:'en_US.UTF-8',timezone:'America/New_York',statuses:{account:true,localization:true}};
      window.adminHost=args.host;
      const match=window.saved.find(p=>p.host===args.host&&p.username===args.username&&p.port===args.port);
      const reused=!!args.savedProfile&&!!match?.connected;
      if(match)match.connected=true;
      result={server,reused};reply();
    };
    if(!window.holdConnect)window.finishConnect(window.connectError);
    return;
  }
  if(op==='deployment.settings.get')result={accountSaved:true,localeRegion:'us_ny'};
  if(op==='resources')result={cpuPercent:18.4,memoryUsedBytes:3.2*1024**3,memoryTotalBytes:8*1024**3,diskUsedBytes:26*1024**3,diskTotalBytes:80*1024**3};
  if(op==='metrics')result={latencyMs:32,lossPercent:0};
  if(op==='desktop.resolution.get')result={width:1280,height:800};
  if(op==='safeCodeApi.publicStatus')result=window.gatewayFixture??null;
  if(op==='ip.info')result={location:'韩国 · Gwacheon-si (Gwacheon-daero)',city:'Gwacheon-si',regionCode:'kr',score:86,geoSource:'fixture'};
  if(op==='environment.assess')result={riskScore:18,level:'low',message:'低风险'};
  if(op==='desktopKey.enable') window.apiKey={configured:true,running:true,gatewayConnected:true,
    deviceAlias:window.__safeCodePlatform+'-fixture',startedAt:Date.now()-433000};
  if(op==='desktopKey.disable') {
    window.apiKey = window.unbindBlocked
      ? {configured:true,running:false,unbindPending:true,error:'解绑未确认，请重试。'}
      : {configured:false,running:false};
    result=window.apiKey;
  }
  if(op==='desktopKey.status'||op==='desktopKey.enable')result=window.apiKey??{configured:false,running:false};
  if(op==='desktopKey.dashboardBalance')result={remainingNanos:window.apiModels?98786400000:98900000000,usedNanos:window.apiModels?1213600000:1100000000,
    snapshotId:'usage-fixture',subscription:window.apiSubscription,models:window.apiModels??[{model:'claude-sonnet',input:18500,output:1300,cacheRead:6200,cacheWrite:0,costNanos:1100000000,unpricedTokens:0}]};
  if(op==='window.gateway.open'&&args.fromApiAccess) {
    if(!window.adminHost)error='请通过「服务器模式」登录签发当前 Key 的服务器，再回到 API 接入打开网关管理。';
    else if(window.adminHost!==window.issuer)error='当前服务器与正在使用的 Key 不匹配。';
    else result=true;
  }
  if(op==='bridge.status')result={connected:false,running:false,configuration:''};
  queueMicrotask(reply);
}}};
"""


def check_api_shortcuts(page, platform, capture):
    page.locator('#disconnect-server').click()
    page.clock.set_fixed_time(datetime(2026, 12, 8, 16, tzinfo=timezone.utc))
    page.evaluate("""window.apiSubscription = {
      state: 'available', source: 'cloudcli_plugin',
      windows: {five_hour: {used: 2, resets_at: Date.parse('2026-12-08T09:30:00-08:00')/1000},
                seven_day: {used: 0, resets_at: Date.parse('2026-12-13T22:00:00+09:00')/1000}}
    }""")
    page.locator('#desktop-key-login').click()
    page.locator('#desktop-key-input').fill('sc1.isolated-fixture')
    page.locator('#desktop-key-enable').click()
    manage = page.locator('#api-manage-gateway')
    expect(manage).to_be_enabled()
    assert manage.evaluate("button=>button.previousElementSibling.id==='api-client-language'")
    manage.click()
    expect(page.locator('#app-message-body')).to_contain_text('登录签发当前 Key 的服务器')
    page.locator('#app-message-confirm').click()

    page.locator('#api-server-mode').click()
    page.locator('#ip').fill('192.0.2.18')
    page.locator('#username').fill('dev')
    page.locator('#password').fill('isolated-fixture')
    page.locator('#connect').click()
    page.locator('#desktop-key-workspace').click()
    expect(manage).to_be_enabled()
    expect(page.locator('#api-state-label')).to_have_text('连通成功')
    page.wait_for_function("calls.filter(m=>m.op==='desktopKey.mode'&&m.args.enabled===true).length===2")
    page.evaluate("window.apiShortcutStart=calls.length;window.issuer='192.0.2.7'")
    manage.click()
    expect(page.locator('#app-message-body')).to_contain_text('不匹配')
    page.locator('#app-message-confirm').click()
    page.evaluate("window.issuer='192.0.2.18'")
    manage.click()
    expect(manage).to_be_enabled()
    expect(page.locator('#api-open-claude')).to_be_enabled()
    expect(page.locator('#api-screen')).to_be_visible()
    assert page.evaluate("""() => {
      const ops=calls.slice(apiShortcutStart);
      return ops.filter(m=>m.op==='window.gateway.open').length===2
        && !ops.some(m=>['desktopKey.disable','desktopKey.mode','connection.disconnect','connect','claudeDesktop.reopen'].includes(m.op));
    }""")
    page.set_viewport_size({'width':660,'height':495})
    quota = page.locator('#api-subscription')
    expect(quota.locator('.quota-timezone')).to_have_text('重置 · 北京时间')
    expect(quota.locator('.quota-timezone')).to_be_visible()
    for window, displayed in [('five_hour', '12/09 01:30'), ('seven_day', '12/13 21:00')]:
        reset = quota.locator(f'[data-reset="{window}"]')
        expect(reset).to_have_text(displayed)
        expect(reset).to_be_visible()
    expect(quota).to_have_attribute('title', '')
    assert quota.evaluate("""rail => {
        const [first, second] = rail.querySelectorAll('.quota-window');
        return rail.parentElement.classList.contains('api-summary')
          && first.getBoundingClientRect().top === second.getBoundingClientRect().top;
    }""")
    assert page.locator('.api-actions').evaluate('footer=>footer.scrollWidth===footer.clientWidth')
    capture('api-manage-gateway')
    page.set_viewport_size({'width':660,'height':495})
    assert page.locator('.api-usage-heading').evaluate('header=>header.scrollWidth===header.clientWidth')
    assert quota.evaluate("""rail => {
        const [first, second] = rail.querySelectorAll('.quota-window');
        return rail.scrollWidth === rail.clientWidth
          && first.getBoundingClientRect().top === second.getBoundingClientRect().top;
    }""")
    expect(quota.locator('[data-reset="seven_day"]')).to_be_visible()
    page.set_viewport_size({'width':660,'height':495})
    page.evaluate('window.apiSubscription.windows.five_hour.used = 3')
    page.locator('#api-usage-refresh').click()
    expect(quota.locator('[data-limit="five_hour"]')).to_have_text('97%')
    assert page.evaluate("calls.some(call=>call.op==='desktopKey.dashboardBalance'&&call.args.refreshSubscription===true)")

    page.evaluate("""window.apiModels = [
      ...['6.3-astra','6.2-astra','6.2-sol','6.1-terra','6.1-sol','6-astra','6-sol','6-luna','5.6-luna']
        .map(name=>'safecode-codex-gpt-'+name),
      ...['fable-5-2','fable-5-1','fable-5','opus-5-5','opus-5','opus-4-8','sonnet-5-5','sonnet-5',
          'sonnet-4-6','haiku-5-5','haiku-4-5'].map(name=>'claude-'+name)
    ].map((model,i) => ({model, input:i?0:146000, output:i?0:1100, cacheRead:i?0:4000,
       cacheWrite:0, costNanos:i?0:1213600000, unpricedTokens:0}))""")
    page.locator('#api-usage-refresh').click()
    expect(page.locator('#api-models tr')).to_have_count(20)
    expect(page.locator('#api-models tr').first).to_contain_text('$1.2136')
    height = 780 if platform == 'windows' else 740
    page.set_viewport_size({'width':720, 'height':height})
    rows = page.locator('#api-usage-content')
    assert rows.evaluate("""e=>e.querySelector('tbody tr:nth-child(9)').getBoundingClientRect().bottom
        <= e.getBoundingClientRect().bottom""")
    capture('api-usage-default')
    for width, h in [(720,height), (660,535 if platform == 'windows' else 495)]:
        page.set_viewport_size({'width':width, 'height':h})
        assert rows.evaluate("""e=>{
          e.scrollTop = e.scrollHeight;
          const r=e.getBoundingClientRect(), last=e.querySelector('tbody tr:last-child').getBoundingClientRect();
          const footer=document.querySelector('.api-actions').getBoundingClientRect();
          return last.bottom<=r.bottom+1 && last.top>=e.querySelector('thead th').getBoundingClientRect().bottom-1
             && r.bottom<=footer.top && footer.bottom<=innerHeight && e.scrollWidth===e.clientWidth;
        }"""), (platform,width,h)
    capture('api-usage-minimum')
    expect(page.locator('#api-models small')).to_have_count(0)  # Older gateway without image metadata.
    page.evaluate('window.apiModels[0].generatedImages = 54')
    page.locator('#api-usage-refresh').click()
    expect(page.locator('#api-models small')).to_have_text('已出图 54 张 · 图片未计价')
    expect(page.locator('#api-models tr').first).to_contain_text('$1.2136')
    for width, h in [(720,height), (660,535 if platform == 'windows' else 495)]:
        page.set_viewport_size({'width':width, 'height':h})
        assert rows.evaluate("""e=>{
          e.scrollTop=0;
          const info=e.querySelector('tbody small').getBoundingClientRect();
          const next=e.querySelector('tbody tr:nth-child(2)').getBoundingClientRect();
          return info.top>=e.querySelector('thead th').getBoundingClientRect().bottom-1
            && info.bottom<=next.top && info.bottom<=e.getBoundingClientRect().bottom
            && e.scrollWidth===e.clientWidth;
        }"""), (platform,width,h)
        capture('api-generated-images-'+str(width))

    page.locator('#api-server-mode').click()
    page.locator('#disconnect-server').click()
    page.locator('#ip').fill('198.51.100.24')
    page.locator('#username').fill('ops')
    page.locator('#password').fill('isolated-fixture')
    page.evaluate("window.connectError='请先完成任务、停用本机控制，并安全卸载目录，再更换连接。';window.unbindBlocked=true")
    page.locator('#connect').click()
    stop = page.locator('#disable-key-mode')
    expect(stop).to_have_text('一键停用 API Key 模式')
    expect(stop).to_be_visible()
    page.set_viewport_size({'width':535,'height':128 if platform=='macos' else 173})
    assert stop.evaluate('button=>button.getBoundingClientRect().bottom<=innerHeight')
    capture('one-click-disable-key')
    stop.click()
    expect(page.locator('#connection-progress-text')).to_have_text('解绑未确认，请重试。')
    expect(stop).to_have_text('重试停用 API Key 模式')
    page.evaluate('window.unbindBlocked=false;window.connectError=null')
    stop.click()
    expect(page.locator('#connection-progress-text')).to_contain_text('已停用 API Key 模式')
    expect(stop).to_be_hidden()
    assert page.evaluate("calls.filter(m=>m.op==='desktopKey.disable').length")==2
    expect(page.locator('#workspace-screen')).to_have_attribute('data-phase','failed')
    page.set_viewport_size({'width':820,'height':700})
    page.locator('#retry-connect').click()
    expect(page.locator('#workspace-hostname')).to_have_text('studio-dev')


def check_workspace_layout(page, platform, widths):
    """Sidebar layout at the minimum window size: the whole sidebar is visible without
    scrolling, server and network cards share one label and value column, IP 归属 stays on
    one line, the resource meters line up with their labels, and the status bar stays on one row."""
    for width in widths:
        page.set_viewport_size({'width': width, 'height': 720 if platform=='windows' else 680})
        problems = page.evaluate("""() => {
          const problems = [];
          const rect = selector => document.querySelector(selector).getBoundingClientRect();
          const near = (a,b) => Math.abs(a-b) <= 1;
          const centerY = r => (r.top+r.bottom)/2;
          if (getComputedStyle(document.querySelector('.sidebar')).backgroundColor !== 'rgb(246, 246, 246)' ||
              getComputedStyle(document.querySelector('.workspace-main')).backgroundColor !== 'rgba(0, 0, 0, 0)' ||
              getComputedStyle(document.querySelector('#workspace-screen')).backgroundColor !== 'rgb(255, 255, 255)') problems.push('neutral workspace surfaces');
          const sidebar=rect('.sidebar'), main=rect('.workspace-main');
          if (!near(sidebar.right, main.left) || !near(sidebar.top, main.top)) problems.push('sidebar beside page');
          const server=rect('.connection-card'), network=rect('.network-card');
          if (!near(server.left, network.left) || !near(server.right, network.right) || server.bottom > network.top) problems.push('stacked cards');
          const labelLeft = rect('.ip-address-label').left;
          const labels=[...document.querySelectorAll('.ip-address-label,.server-resources dt,.network-top .metric-label,.ip-intel .kv-label,.environment-rating .kv-label')];
          if (!labels.every(l => near(l.getBoundingClientRect().left, labelLeft))) problems.push('label column');
          const valueRight = rect('#resource-cpu').right;
          for (const v of document.querySelectorAll('#resource-memory,#resource-disk,.network-top strong,#ip-location,.ip-rating strong,#environment-rating-result'))
            if (!near(v.getBoundingClientRect().right, valueRight)) problems.push('value column');
          const readings=[...document.querySelectorAll('.server-resources > div')];
          for (const [i,cell] of readings.entries()) {
            const label=cell.querySelector('dt').getBoundingClientRect(), meter=cell.querySelector('meter').getBoundingClientRect();
            if (!near(label.left,meter.left) || !near(meter.width, rect('.server-resources meter').width) || !near(meter.right, valueRight)) problems.push('resource column '+i);
          }
          const side=document.querySelector('.sidebar');
          if (side.scrollHeight>side.clientHeight+1) problems.push('sidebar scrolls '+side.scrollHeight+'/'+side.clientHeight);
          const place=document.querySelector('#ip-location');
          const placeStyle=getComputedStyle(place), lineHeight=parseFloat(placeStyle.lineHeight)||parseFloat(placeStyle.fontSize)*1.4;
          if (place.getBoundingClientRect().height>lineHeight*1.5) problems.push('IP location wraps');
          const actions=[...document.querySelectorAll('.connection-details-row button')].filter(b=>!b.hidden).map(b=>b.getBoundingClientRect());
          if (!actions.every(a => near(a.left, actions[0].left))) problems.push('server actions');
          const rail=rect('.workspace-bottom');
          const entries=[...document.querySelectorAll('.gateway-statuses .gateway-status,#mount-guard-status,#services-entry')].map(e=>e.getBoundingClientRect()).filter(r=>r.height);
          for (const r of entries) {
            if (r.left<rail.left || r.right>rail.right || r.top<rail.top || r.bottom>rail.bottom) problems.push('footer overflow');
            if (!near(centerY(r),centerY(entries[0]))) problems.push('split footer');
          }
          if (rail.height>38) problems.push('empty footer row');
          const screen=document.querySelector('#workspace-screen');
          if (screen.scrollWidth>screen.clientWidth) problems.push('horizontal overflow');
          return problems;
        }""")
        assert not problems, (platform, width, problems)
    page.set_viewport_size({'width': 820, 'height': 720 if platform=='windows' else 680})


def run(evidence=None):
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=os.getenv('SAFECODE_TEST_BROWSER',
                                     '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'))
        for platform in ('windows', 'macos'):
            page = browser.new_page(viewport={'width': 820, 'height': 700}, device_scale_factor=1.5,
                                    timezone_id='America/Los_Angeles',
                                    reduced_motion='no-preference' if platform == 'windows' else 'reduce')
            errors = []
            page.on('pageerror', lambda error: errors.append(str(error)))

            def files(route):
                prefix = 'https://safe-code.local/'
                path = ROOT / route.request.url.removeprefix(prefix).split('?')[0]
                if route.request.url.startswith(prefix) and path.is_file():
                    route.fulfill(path=path)
                elif route.request.url in PROJECT_LINKS.values():
                    route.fulfill(content_type='text/html', body='<title>Test destination</title>')
                else:
                    route.abort()

            def capture(name):
                if evidence:
                    evidence.mkdir(parents=True, exist_ok=True)
                    page.screenshot(path=evidence / (platform+'-'+name+'.png'))

            page.context.route('**/*', files)
            page.add_init_script('window.__safeCodePlatform="'+platform+'";'+BRIDGE)
            page.goto('https://safe-code.local/web/index.html')
            page.wait_for_function('window.safeCodeNativeReady')
            page.set_viewport_size({'width':360,'height':536})
            home=page.locator('#login-screen').get_by_role('navigation',name='项目与社区')
            expect(home.get_by_role('link')).to_have_count(3)
            capture('home')
            for name,url in PROJECT_LINKS.items():
                link=home.get_by_role('link',name=name,exact=True)
                expect(link).to_have_attribute('href',url)
                expect(page.locator('#workspace-screen .resource-link').filter(has_text=name)).to_have_attribute('href',url)
                with page.expect_popup() as opened:
                    if name=='GitHub':
                        link.focus()
                        link.press('Enter')
                    else:
                        link.click()
                popup=opened.value
                popup.wait_for_url(url)
                popup.close()
            assert not page.evaluate("calls.some(m=>m.op==='connect')")
            page.evaluate("document.querySelector('#restore-saved-login').hidden=false")
            page.set_viewport_size({'width':360,'height':500})
            assert page.locator('#back').bounding_box()['y']+page.locator('#back').bounding_box()['height']<=500
            page.evaluate("document.querySelector('#restore-saved-login').hidden=true")
            page.set_viewport_size({'width':820,'height':700})
            page.locator('#ip').fill('192.0.2.18')
            page.locator('#username').fill('dev')
            page.locator('#password').fill('fixture')
            page.locator('#connect').click()
            page.wait_for_function("calls.some(m=>m.op==='connect')")
            assert page.locator('#workspace-screen > :visible').evaluate_all('els=>els.map(e=>e.id)') == ['connection-progress']
            assert page.evaluate("calls.filter(m=>m.op==='window.resize').at(-1).args.layout") == 'connecting'
            page.set_viewport_size({'width':535,'height':106 if platform=='windows' else 66})
            page.wait_for_function("() => {const r=document.querySelector('#connection-progress').getBoundingClientRect();return r.top>=0 && r.bottom<=innerHeight}")
            page.evaluate("new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r)))")
            capture('connecting')
            page.set_viewport_size({'width':820,'height':720 if platform=='windows' else 680})
            page.evaluate("window.motion=[];const animate=Element.prototype.animate;Element.prototype.animate=function(k,o){motion.push({step:this.classList.contains('step'),delay:o.delay,origin:k[0].transform});return animate.call(this,k,o);};finishConnect()")
            expect(page.locator('#workspace-hostname')).to_have_text('atlas-dev')
            expect(page.locator('#switch-server')).to_be_visible()
            expect(page.locator('#ip-location')).to_have_text('韩国')
            expect(page.locator('#ip-location')).to_have_attribute('title','韩国 · Gwacheon-si (Gwacheon-daero)')
            page.wait_for_function("calls.some(m=>m.op==='metrics')")
            steps = page.evaluate("motion.filter(m=>m.step)")
            if platform == 'windows':
                assert len(steps)==8 and steps[0]['delay'] < steps[-1]['delay'] and steps[0]['origin']=='translateX(-14px)'
            else:
                assert not page.evaluate('motion')
            page.wait_for_timeout(490)
            if platform == 'windows':
                expect(page.locator('#public-gateway-runtime')).to_have_text('公网网关 · 状态不可用')
            else:
                expect(page.locator('#public-gateway-runtime')).to_be_hidden()
            check_workspace_layout(page, platform, (820, 1024))
            capture('deployment')
            long_readings = {'#server-ingress':'2001:db8:9abc:def0:1234:5678:9abc:def0',
                             '#ip-location':'美国 · 加利福尼亚州 · 洛杉矶',
                             '#rating-state':'多个位置来源存在分歧',
                             '#resource-disk':'1024.1 / 2048.0 G'}
            def set_readings(values):
                return page.evaluate("""values=>Object.fromEntries(Object.entries(values).map(([s,text])=>{
                  const e=document.querySelector(s), previous=e.textContent;
                  e.textContent=text;return [s,previous];
                }))""", values)
            previous = set_readings(long_readings)
            try:
                check_workspace_layout(page, platform, (820, 1024))
            finally:
                set_readings(previous)
            page.locator('#maintenance-mode').click()
            page.wait_for_timeout(460)
            for width in (900,820):
                page.set_viewport_size({'width':width,'height':720 if platform=='windows' else 680})
                assert page.evaluate("""() => {
                    const rows=[...document.querySelectorAll('.advanced-card')];
                    const box=e=>e.getBoundingClientRect();
                    const right=box(document.querySelector('#desktop-resolution')).right;
                    const keys=['#deployment-mode','#maintenance-mode','#desktop-key-workspace'];
                    const icons=keys.map(s=>box(document.querySelector(s+' svg')));
                    return icons.every(r=>r.width===icons[0].width&&r.left===icons[0].left)&&rows.every(row=>{
                      const buttons=[...row.querySelectorAll('.deploy-button:not([hidden])')];
                      return buttons.every(button=>{
                        const r=box(button);
                        return r.width===100&&r.height===28&&Math.abs((right-r.right)/106-Math.round((right-r.right)/106))<0.01
                          &&button.scrollWidth<=button.clientWidth&&r.left>=box(row.querySelector('.advanced-copy')).right;
                      });
                    });
                }""")
            capture('maintenance')
            page.locator('#bridge-manage').scroll_into_view_if_needed()
            capture('service-actions')
            page.locator('.desktop-card').scroll_into_view_if_needed()
            title=page.locator('.desktop-card h3').bounding_box()
            page.mouse.click(title['x']+title['width']/2,title['y']+title['height']/2)
            assert page.evaluate("calls.some(m=>m.op==='desktop')")
            page.locator('#desktop-resolution').click()
            expect(page.locator('#resolution-dialog')).to_be_visible()
            page.locator('#resolution-dialog .close').click()
            awaitable = page.locator('#server-switch-dialog')
            page.locator('#switch-server').click()
            expect(awaitable.locator('.server-option')).to_have_count(3)
            expect(awaitable.locator('.server-option').first).to_be_disabled()
            first_note=awaitable.locator('.edit-server-note').first
            edit=awaitable.locator('.server-note input')
            first_note.click()
            edit.fill('西海岸 · 自用')
            capture('edit-note')
            edit.press('Enter')
            expect(awaitable.locator('.server-option').first).to_contain_text('西海岸 · 自用')
            assert page.evaluate("window.saved[0].note==='西海岸 · 自用' && saved[1].note===undefined && !('password' in calls.find(c=>c.op==='login.note').args)")
            first_note.click()
            edit.fill('不应保存')
            edit.press('Escape')
            expect(edit).to_have_count(0)
            expect(awaitable).to_be_visible()
            capture('picker')
            page.keyboard.press('Escape')
            expect(awaitable).to_be_hidden()
            assert not page.evaluate("calls.some(m=>m.op==='connection.disconnect')")
            page.evaluate("window.holdList=true")
            page.locator('#switch-server').click()
            page.locator('#server-switch-other').click()
            page.locator('#back').click()
            page.evaluate("finishList();window.holdList=false")
            expect(page.locator('#workspace-hostname')).to_have_text('atlas-dev')
            assert not page.evaluate("calls.some(m=>m.op==='connection.disconnect')")
            page.evaluate("window.failDisconnect=true")
            page.locator('#switch-server').click()
            awaitable.locator('.server-option').nth(1).click()
            expect(page.locator('#app-message-body')).to_contain_text('安全卸载')
            page.locator('#app-message-confirm').click()
            expect(page.locator('#workspace-hostname')).to_have_text('atlas-dev')
            page.evaluate("window.failDisconnect=false;window.holdConnect=false")
            page.evaluate("""window.gatewayFixture={enabled:true,installed:true,backend:'cloudcli',gatewayRevision:999,active:2,concurrency:4,waiting:1,
              subscription:{state:'available',windows:{five_hour:{used:12.5},seven_day:{used:86}}}}""")
            page.locator('#switch-server').click()
            awaitable.locator('.server-option').nth(1).click()
            expect(page.locator('#workspace-hostname')).to_have_text('atlas-build')
            if platform=='windows':
                quota=page.locator('#footer-claude-limits')
                expect(quota.locator('[data-limit=five_hour]')).to_have_text('87.5%')
                expect(quota.locator('[data-limit=seven_day]')).to_have_text('14%')
                for width in (820, 1024):
                    page.set_viewport_size({'width':width,'height':700})
                    assert quota.evaluate("""q=>{
                      const rail=document.querySelector('.workspace-bottom').getBoundingClientRect();
                      const limits=[...q.children].filter(e=>!e.hidden).map(e=>e.getBoundingClientRect());
                      return limits.every(r=>r.width && r.left>=rail.left && r.right<=rail.right && r.bottom<=rail.bottom);
                    }"""), width
                page.set_viewport_size({'width':820,'height':700})
            args=page.evaluate("calls.filter(m=>m.op==='connect').at(-1).args")
            assert args['savedProfile'] and 'password' not in args and args['port']==2222
            expect(page.locator('#disconnect-server svg')).to_have_count(1)
            page.locator('#switch-server').click()
            expect(awaitable.locator('.server-option').nth(1)).to_contain_text('已连接')
            expect(awaitable.locator('.server-option').nth(1)).to_contain_text('西海岸 · 自用')
            capture('connected')
            page.evaluate("""window.holdConnect=true;window.startFast=calls.length;
                window.observed=[]; window.apiKey={configured:true,running:true,gatewayConnected:true,startedAt:1234};
                new MutationObserver(()=>observed.push(document.querySelector('#workspace-screen').dataset.phase))
                    .observe(document.querySelector('#workspace-screen'),{attributes:true,attributeFilter:['data-phase']})""")
            awaitable.locator('.server-option').nth(1).click()
            page.wait_for_function("calls.slice(startFast).some(c=>c.op==='connect')")
            expect(page.locator('#connection-progress')).to_be_hidden()
            page.evaluate('finishConnect();window.holdConnect=false')
            expect(page.locator('#workspace-hostname')).to_have_text('atlas-dev')
            page.wait_for_function("calls.slice(startFast).some(c=>c.op==='inspect')")
            assert page.evaluate("""!observed.includes('connecting') && apiKey.running && apiKey.startedAt===1234 &&
                !calls.slice(startFast).some(c=>['window.resize','desktopKey.disable','desktopKey.enable','desktopKey.mode'].includes(c.op))""")
            page.evaluate("window.apiKey=null")
            page.locator('#switch-server').click()
            first_note.click()
            edit.fill('')
            page.evaluate('window.failNote=true')
            edit.press('Enter')
            expect(page.locator('#server-switch-status')).to_contain_text('保存失败')
            page.evaluate('window.failNote=false')
            edit.press('Enter')
            expect(awaitable.locator('.server-option strong').first).to_have_text('192.0.2.18')
            page.keyboard.press('Escape')
            page.locator('#switch-server').click()
            awaitable.locator('.server-option').filter(has_text='198.51.100.24').click()
            expect(page.locator('#workspace-hostname')).to_have_text('studio-dev')
            page.locator('#switch-server').click()
            page.locator('#server-switch-other').click()
            page.locator('#ip').fill('203.0.113.64'); page.locator('#username').fill('dev')
            page.locator('#password').fill('temporary-fixture')
            page.evaluate("window.holdConnect=true")
            page.locator('#connect').click()
            page.wait_for_function("calls.filter(m=>m.op==='connect').at(-1).args.host==='203.0.113.64'")
            page.evaluate("finishConnect('服务器暂不可达，请重试。')")
            expect(page.locator('#retry-connect')).to_be_visible()
            assert page.locator('#workspace-screen > :visible').count()==1
            page.locator('#retry-connect').click()
            page.wait_for_function("calls.filter(m=>m.op==='connect'&&m.args.host==='203.0.113.64').length===2")
            page.locator('#cancel-connect').click()
            page.evaluate("finishConnect()")
            expect(page.locator('#connection-progress-text')).to_have_text('已取消连接。')
            page.locator('#edit-connection').click()
            expect(page.locator('#login-screen')).to_be_visible()
            expect(page.locator('#back')).to_have_text('重新连接上一台服务器')
            page.evaluate('window.holdConnect=false')
            page.locator('#back').click()
            expect(page.locator('#workspace-hostname')).to_have_text('studio-dev')
            check_api_shortcuts(page, platform, capture)
            assert not errors, errors
            page.close()
        browser.close()


if __name__ == '__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--evidence',type=Path)
    run(parser.parse_args().evidence)
    print('Workspace switching, API gateway shortcut and one-click disable passed on both UI paths.')
