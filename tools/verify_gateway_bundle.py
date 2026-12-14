"""Check the actual desktop payload before either installer is assembled."""
from pathlib import Path


def verify_gateway_bundle(pages, core):
    root = Path(__file__).resolve().parents[1]
    dashboard = ('gateway.html', 'gateway.js', 'gateway.css', 'gateway-status.js', 'gateway-charts.js',
                 'multi-gateway.js', 'multi-gateway.css', 'user-errors.js')
    for name in ('index.html', 'native.js', 'app.js', *dashboard):
        if (pages / name).read_bytes() != (root / 'web' / name).read_bytes():
            raise ValueError(f'网关界面组件与发布源码不一致：{name}')
    html = (pages / 'gateway.html').read_text()
    if not all(name in html for name in ('multi-gateway.js', 'multi-gateway.css', 'gateway-version')):
        raise ValueError('网关总览缺少版本或绑定入口。')
    bundle = core.read_bytes()
    for name in dashboard:
        if (pages / name).read_bytes() not in bundle:
            raise ValueError(f'独立管理网页组件未正确内嵌：{name}')
    for name in ('gateway_directory.py', 'server.py', 'configure_cloudcli.py', 'management.py'):
        if (root / 'tools' / 'desktop-api' / name).read_bytes() not in bundle:
            raise ValueError(f'网关后端组件未正确内嵌：{name}')
    for name in ('agent.py', 'codex_login.py', 'gateway_web.py', 'gateway_firewall.py', 'browser-bridge.js', 'cloudcli-lock.json',
                 'desktop_gateway.py', 'codex_bridge.zip', 'usage-plugins.zip'):
        if (f'SafeCode.Core.Remote.{name}'.encode() not in bundle or
                (root / 'src' / 'SafeCode.Core' / 'Remote' / name).read_bytes() not in bundle):
            raise ValueError(f'部署组件未正确内嵌，请重新编译客户端。缺少 {name}')
    # The loose-resource adapter belongs only to the standalone Windows client.
    windows = core.with_name('SafeCode.Desktop.dll')
    mac = core.with_name('SafeCode.MacBackend.dll')
    if windows.is_file() == mac.is_file():
        raise ValueError('无法确定客户端平台，请清理输出目录后重新编译。')
    script_name = b'SafeCode.CodexEffortMenu.mjs'
    adapter = (root / 'src' / 'Shared' / 'codex-effort.mjs').read_bytes()
    if script_name in bundle or adapter in bundle:
        raise ValueError('共享组件中仍有旧菜单脚本，请清理后重新编译。')
    if windows.is_file():
        desktop = windows.read_bytes()
        if script_name not in desktop or adapter not in desktop:
            raise ValueError('Windows 独立版缺少匹配的 GPT 菜单组件，请重新编译客户端。')
    else:
        backend = mac.read_bytes()
        if script_name in backend or adapter in backend or b'MacClaudeMenu' in backend:
            raise ValueError('Mac 客户端中仍有旧菜单补丁，请清理后重新编译。')
    script = (pages / 'multi-gateway.js').read_text()
    for entry in ('生成绑定码', '绑定设备', 'multi.create', 'multi.claim'):
        if entry not in script:
            raise ValueError(f'网关绑定功能不完整：{entry}')
