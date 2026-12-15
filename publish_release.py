# -*- coding: utf-8 -*-
"""
NetDebugger 一键发布到 GitHub Releases（只依赖标准库，不需要 gh CLI）。

用法：
  1) 先在 net_debugger.py 里把 VERSION 改成要发布的版本号
  2) 双击 release.bat（推荐），它会重新打包 exe 再调用本脚本
     或命令行：python publish_release.py [exe路径]
  3) 脚本会提示输入 GitHub Personal Access Token（只需 classic token，勾选 repo 权限）

Token 只在本机内存里用，不写入任何文件。自动获取顺序：
  1) 环境变量 GITHUB_TOKEN
  2) git 凭据管理器（git credential fill，本机已登录时免输入）
  3) 都没有才提示手动输入
"""
import os, sys, json, re, getpass, subprocess, urllib.request, urllib.error

REPO = 'WuJaw/NetDebugger'
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, 'net_debugger.py')
DEFAULT_EXE = os.path.join(HERE, 'NetDebugger_V1.0.exe')
ASSET_NAME = 'NetDebugger_V1.0.exe'   # 附件名固定，软件靠 API 拿地址，不依赖名字


def token_from_git_credential():
    """从本机 git 凭据管理器读取 github.com 的 token，取不到返回空串。"""
    try:
        p = subprocess.run(
            ['git', 'credential', 'fill'],
            input='protocol=https\nhost=github.com\n\n',
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            universal_newlines=True)
        vals = {}
        for line in p.stdout.splitlines():
            if '=' in line:
                k, v = line.split('=', 1)
                vals[k.strip()] = v.strip()
        return vals.get('password', '')
    except Exception:
        return ''


def read_version():
    txt = open(SRC, encoding='utf-8').read()
    m = re.search(r"^VERSION\s*=\s*'([^']+)'", txt, re.M)
    if not m:
        raise RuntimeError('在 net_debugger.py 里找不到 VERSION 常量')
    return m.group(1)


def api(req, token):
    req.add_header('Authorization', 'Bearer %s' % token)
    req.add_header('Accept', 'application/vnd.github+json')
    req.add_header('User-Agent', 'NetDebugger-publisher')
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            raw = r.read()
            return json.loads(raw.decode('utf-8')) if raw else None
    except urllib.error.HTTPError as e:
        body = e.read().decode('utf-8', 'replace')
        raise RuntimeError('GitHub API HTTP %s: %s' % (e.code, body[:300]))


def ensure_release(tag, version, token):
    """返回 (release_id, is_new)。已存在同 tag 则复用，并删掉旧 exe 附件。"""
    url = 'https://api.github.com/repos/%s/releases' % REPO
    try:
        rel = api(urllib.request.Request(url, method='POST', data=json.dumps({
            'tag_name': tag,
            'name': 'NetDebugger v%s' % version,
            'body': 'NetDebugger v%s 自动发布。' % version,
            'draft': False,
            'prerelease': False,
        }).encode('utf-8'), headers={'Content-Type': 'application/json'}), token)
        return rel['id'], True
    except RuntimeError as e:
        if 'HTTP 422' not in str(e):
            raise
    # tag 已存在：查出来复用
    rel = api(urllib.request.Request(url + '/tags/' + tag), token)
    for a in rel.get('assets', []):
        api(urllib.request.Request('https://api.github.com/repos/%s/releases/assets/%s'
                                   % (REPO, a['id']), method='DELETE'), token)
        print('  已删除旧附件：%s' % a['name'])
    return rel['id'], False


def upload_asset(release_id, exe_path, token):
    size = os.path.getsize(exe_path)
    url = 'https://uploads.github.com/repos/%s/releases/%s/assets?name=%s' % (
        REPO, release_id, ASSET_NAME)
    with open(exe_path, 'rb') as f:
        data = f.read()
    req = urllib.request.Request(url, method='POST', data=data, headers={
        'Content-Type': 'application/octet-stream',
        'Content-Length': str(size),
    })
    req.add_header('Authorization', 'Bearer %s' % token)
    req.add_header('Accept', 'application/vnd.github+json')
    req.add_header('User-Agent', 'NetDebugger-publisher')
    try:
        with urllib.request.urlopen(req, timeout=300) as r:
            return json.loads(r.read().decode('utf-8'))
    except urllib.error.HTTPError as e:
        raise RuntimeError('上传失败 HTTP %s: %s' % (
            e.code, e.read().decode('utf-8', 'replace')[:300]))


def main():
    exe = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_EXE
    if not os.path.isfile(exe):
        raise SystemExit('找不到 exe：%s' % exe)
    version = read_version()
    tag = 'v%s' % version
    print('仓库：%s' % REPO)
    print('版本：%s（tag %s）' % (version, tag))
    print('附件：%s（%.1f MB）' % (exe, os.path.getsize(exe) / 1048576.0))
    token = os.environ.get('GITHUB_TOKEN', '').strip()
    if token:
        print('Token 来源：环境变量 GITHUB_TOKEN')
    if not token:
        token = token_from_git_credential()
        if token:
            print('Token 来源：git 凭据管理器（免输入）')
    if not token:
        print('\n需要 GitHub Personal Access Token（classic，勾选 repo 权限）。')
        token = getpass.getpass('Token: ').strip()
    if not token:
        raise SystemExit('没有 token，已取消。')

    print('\n[1/2] 准备 Release…')
    rid, is_new = ensure_release(tag, version, token)
    print('  Release %s（%s），id=%s' % (tag, '新建' if is_new else '已存在，复用', rid))

    print('\n[2/2] 上传 exe…')
    a = upload_asset(rid, exe, token)
    print('  完成：%s' % a.get('browser_download_url'))

    print('\n发布成功。软件里点「检查更新」即可看到 v%s。' % version)
    print('Release 页面：https://github.com/%s/releases/tag/%s' % (REPO, tag))


if __name__ == '__main__':
    main()
