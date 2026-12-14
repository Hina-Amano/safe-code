"""Rebuild the offline CloudCLI plugins from pinned upstream sources (Node + npm)."""
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import urllib.request
import zipfile

TARGET = Path(__file__).resolve().parents[1]/'src/SafeCode.Core/Remote/usage-plugins.zip'
SOURCES = {
    'claude-usage': ('HandyS11', '34629981900442cf706b5f471131d98e14710b7c',
                     '87e3fce0295f5cfba25232f101268f80f7664c6d5bf75cb0853e7d6ed979c1aa'),
    'codex-usage': ('dongwook-chan', 'cba6a38ec62b1163559f43ff835f5f4d2bd53a9d',
                    '37dfe8d086e507f4d9943297257de97ea1bebba52fe6e207f1bb303dab272384'),
}


def build_plugin(bundle, name, owner, commit, digest):
    repo = 'cloudcli-plugin-' + name
    url = f'https://codeload.github.com/{owner}/{repo}/tar.gz/{commit}'
    with urllib.request.urlopen(url, timeout=60) as response:
        data = response.read(4 * 1024 * 1024)
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f'{name} 源码归档校验失败')
    with tempfile.TemporaryDirectory() as tmp:
        with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as archive:
            archive.extractall(tmp, filter='data')
        project = Path(tmp)/f'{repo}-{commit}'
        subprocess.run(['npm', 'ci', '--include=dev', '--ignore-scripts', '--no-audit', '--no-fund'],
                       cwd=project, check=True)
        subprocess.run(['node', 'node_modules/typescript/bin/tsc', '-p', 'tsconfig.json',
                        '--sourceMap', 'false', '--declarationMap', 'false', '--declaration', 'false'],
                       cwd=project, check=True)
        write_plugin(bundle,name,project)


def write_plugin(bundle,name,project):
    manifest = json.loads((project/'manifest.json').read_text())
    if (manifest['name'], manifest['entry'], manifest['server']) != (name, 'dist/index.js', 'dist/server.js'):
        raise ValueError(f'{name} 插件入口已变更')
    files = ['LICENSE', 'package.json', 'manifest.json', 'icon.svg']
    files.extend(sorted(p.relative_to(project).as_posix() for p in (project/'dist').glob('*.js')
                        if not p.name.endswith('.test.js')))
    if not {manifest['entry'], manifest['server']}.issubset(files):
        raise ValueError(f'{name} 缺少编译产物')
    for path in files:
        info = zipfile.ZipInfo(f'{name}/{path}')
        info.create_system = 3
        info.external_attr = 0o100644 << 16
        bundle.writestr(info, (project/path).read_bytes(), compress_type=zipfile.ZIP_DEFLATED)


if __name__ == '__main__':
    import argparse
    parser=argparse.ArgumentParser()
    parser.add_argument('--upstream',action='store_true',help='Use the pinned TypeScript sources instead of the offline distribution')
    args=parser.parse_args()
    output = io.BytesIO()
    with zipfile.ZipFile(output, 'w') as bundle:
        for plugin, source in SOURCES.items():
            if args.upstream:
                build_plugin(bundle, plugin, *source)
            else:
                write_plugin(bundle,plugin,TARGET.parents[3]/'third_party'/'usage-plugins'/plugin)
    if hashlib.sha256(output.getvalue()).hexdigest() not in (TARGET.parent/'agent.py').read_text():
        raise ValueError('离线插件与网关校验值不一致，请核对插件来源与编译环境。')
    TARGET.write_bytes(output.getvalue())
    print('USAGE_PLUGINS_SHA256:', hashlib.sha256(output.getvalue()).hexdigest())
