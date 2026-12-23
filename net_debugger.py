# -*- coding: utf-8 -*-
"""
网络调试助手（独立版）
========================================
- TCP Server : 最多 512 路设备主动连入（无槽位，按 IP:PORT 标识，左侧设备列表）
- UI         : 单页 + 下拉框选已连设备（IP:端口），显示/发送都针对选中设备
- 日志       : 每设备每小时一个文件，按 日期/小时 分文件夹 logs/20261207/10/91400022_20261207_10.log，缓冲写入 + 每秒 flush
- UI         : tkinter（标准库，零额外依赖）

运行：python net_debugger.py  或双击 run_net.bat
"""

import os
import sys
import re
import time
import socket
import struct
import ipaddress
import json
import subprocess
import threading
import queue
import datetime
import tempfile
import urllib.request
import urllib.error
from concurrent.futures import ThreadPoolExecutor
import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext

try:
    from PIL import Image, ImageGrab
except ImportError:
    Image = ImageGrab = None   # 截图功能不可用（不影响主程序）


def _res_path(name):
    """兼容源码运行与 PyInstaller 打包后的资源路径"""
    base = getattr(sys, '_MEIPASS', os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, name)


def _set_window_icon(win):
    """给 Toplevel 设置程序图标（与主窗口一致）；失败则忽略"""
    try:
        win.iconbitmap(_res_path('app.ico'))
    except (tk.TclError, OSError):
        pass


# ==================== 配置 ====================
VERSION = '1.0.1'

# ---- 自动更新配置（参考 LogAnalyzer / SerialDebugger）----
# 发布新版：在 GitHub 仓库建 Release，tag 用 v<版本号>，把 NetDebugger.exe 作为附件上传。
UPDATE_REPO = 'WuJaw/NetDebugger'
UPDATE_API = 'https://api.github.com/repos/%s/releases/latest' % UPDATE_REPO
UPDATE_MIRRORS = (
    'https://gh-proxy.com/',
    'https://ghfast.top/',
)

MAX_TCP_CLIENTS   = 512   # 资源保护上限（非槽位），设备按 IP:PORT 标识
LOG_DIR           = 'logs'
FLUSH_INTERVAL    = 1.0     # 日志刷盘周期（秒）
UI_POLL_MS        = 100     # UI 刷新周期（毫秒）
MAX_DISPLAY_LINES = 1000    # 单页最大显示行数
RECV_SIZE         = 4096
DEFAULT_TCP_PORT  = 9000
# 用户提供的 0x88 查询帧样例（PART_NO=91401240, CRC B588），作生成函数的校验基准
QUICK_SEND_FRAME  = bytes.fromhex('3E 0D 88 91 40 12 40 91 40 12 40 FF B5 88 3F')


# ==================== 心跳 F0 回复 ====================
# 协议 V3.0.16 基站心跳数据(B2D) / 回复(D2B):
#   基站心跳: 3E 10 E0 [BS4] [src4] [Version4] [CRC2] 3F  (18字节, 约15秒一条)
#   老式心跳: 3E 19 A1 [ID4] ... 3F  (27字节, 旧 Locator)
#   F0 回复 : 3E 0C F0 [BS4] [src4] [CRC2] 3F  (14字节)
#             两处 ID 均填基站 Part No；CRC 范围 = 0C 起至 src4 末尾(10字节)

def _crc16_ccitt(data):
    """CRC-16/CCITT: 双反射, 0x1021, init=0, xorout=0"""
    crc = 0
    for b in data:
        b = int('{:08b}'.format(b)[::-1], 2)
        crc ^= (b << 8) & 0xFFFF
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return int('{:016b}'.format(crc)[::-1], 2) & 0xFFFF


def build_hb_reply(id_bytes):
    """由心跳帧的4字节基站ID生成 F0 回复帧(bytes)。
    协议 V3.0.16: 3E 0C F0 [BS4] [src4] [CRC2] 3F，两处 ID 均为基站 Part No。"""
    idb = bytes(id_bytes)
    body = bytes([0x0C, 0xF0]) + idb + idb
    c = _crc16_ccitt(body)
    return bytes([0x3E]) + body + bytes([c >> 8, c & 0xFF, 0x3F])


def is_ble_param_supported(part_no):
    """只有 91 系列 Locator（9140/9150）支持 BLE 参数读写。
    75 系列（物联网基站/单元）按 V3.0.16 协议没有 0x88/0x89 命令，禁止发帧。"""
    if not part_no:
        return False
    return str(part_no).replace(' ', '').upper().startswith('91')


def build_88_query_frame(part_no):
    """
    按指定 PART_NO 生成 0x88 查询帧（15字节）。
    帧结构: 3E 0D 88 [ID4] [ID4] FF [CRC2] 3F，两处 ID 均替换，CRC 重算。
    """
    try:
        idb = bytes.fromhex(part_no.replace(' ', '')) if part_no else b''
    except ValueError:
        return None
    if len(idb) != 4:
        return None
    body = bytes([0x0D, 0x88]) + idb + idb + bytes([0xFF])
    c = _crc16_ccitt(body)
    return bytes([0x3E]) + body + bytes([c >> 8, c & 0xFF, 0x3F])


def build_89_set_frame(part_no, index, params):
    """
    按指定 PART_NO 生成 0x89 参数设置帧。
    帧结构: 3E [0D+参数长度] 89 [ID4] [ID4] index [参数] [CRC2] 3F
    协议来源: miniEngine_v1.0.9.03/ChengPacket.py loc_param_set()
    """
    try:
        idb = bytes.fromhex(part_no.replace(' ', '')) if part_no else b''
    except ValueError:
        return None
    if len(idb) != 4 or not isinstance(params, (bytes, bytearray)):
        return None
    params = bytes(params)
    body = bytes([0x0D + len(params), 0x89]) + idb + idb + \
           bytes([index & 0xFF]) + params
    c = _crc16_ccitt(body)
    return bytes([0x3E]) + body + bytes([c >> 8, c & 0xFF, 0x3F])


# ==================== Locator BLE 参数解析 ====================
# 来源：协议文档 6.5.3 Locator BLE parameter 表
# 查询回复：A1 帧中 0xFF(全部参数) 后按 index+data 顺序排列

BLE_PARAM_SPEC = {
    0x02: ('归属基站PartNo', 4),
    0x06: ('ibeacon发射功率', 1),
    0x11: ('蓝牙工作模式', 1),
    0x12: ('iBeacon发送周期', 1),
    0x13: ('IBeacon UUID', 16),
    0x14: ('IBeacon major', 2),
    0x15: ('IBeacon minor', 2),
    0x16: ('蓝牙扫描信道', 1),
    0x17: ('上行RSSI过滤', 1),
}

_BLE_ENUM = {
    0x06: {1: '低', 2: '正常', 3: '高'},
    0x11: {0: '无蓝牙', 1: '导航', 2: '定位导航一体（只读）'},
    0x12: {0: '关闭iBeacon功能', 2: '300ms', 3: '400ms', 4: '500ms', 5: '750ms',
           6: '1s', 7: '2s', 8: '3s', 9: '4s'},
    0x16: {1: '37ch', 4: '39ch', 5: '37ch + 39ch'},
}


def _describe_ble_param(idx, val):
    """把单个参数原始字节转成可读描述"""
    if idx == 0x02:
        return val.hex().upper()
    if idx == 0x13:
        h = val.hex().upper()
        return '%s-%s-%s-%s-%s' % (h[0:8], h[8:12], h[12:16], h[16:20], h[20:32])
    if idx in (0x14, 0x15):
        return str(int.from_bytes(val, 'big'))
    if idx == 0x17:
        return '%d dBm' % (val[0] - 256 if val[0] >= 128 else val[0])
    if idx in _BLE_ENUM:
        v = val[0]
        desc = _BLE_ENUM[idx].get(v)
        return desc if desc else '未定义值 0x%02X' % v
    return val.hex().upper()


def parse_ble_params(data):
    """
    从一包数据里解析 0xFF 全部参数回复，返回 [(index, name, raw, desc), ...]；
    不是参数回复帧则返回 None。
    兼容 9140（A1 帧，0xFF 在偏移19）与 9150（08 帧，0xFF 在偏移11）：
    不依赖帧类型和固定偏移，直接搜 0xFF 后跟 0x02（首个参数=归属基站PartNo）作锚点。
    """
    st = data.find(0x3E)
    while st >= 0:
        # 帧尾：优先用长度字节（偏移1）定位，避免长度字节恰好等于 0x3F 被误判
        if st + 1 < len(data):
            en = st + 1 + data[st + 1]
            if en >= len(data) or data[en] != 0x3F:
                en = -1
        else:
            en = -1
        if en < 0:
            en = data.find(0x3F, st + 2)
        if en < 0:
            break
        fr = data[st:en + 1]
        if len(fr) >= 25 and fr[2] in (0xA1, 0x08):
            # 找参数区起始：0xFF 后紧跟 0x02（归属基站PartNo）
            pos = -1
            for j in range(3, len(fr) - 3):
                if fr[j] == 0xFF and fr[j + 1] == 0x02:
                    pos = j
                    break
            if pos >= 0:
                rows = []
                i = pos + 1
                while i + 1 < len(fr) - 3:      # 末尾留 CRC2 + 3F
                    idx = fr[i]
                    if idx == 0x00:             # 结束标志
                        break
                    if idx not in BLE_PARAM_SPEC:
                        break
                    name, ln = BLE_PARAM_SPEC[idx]
                    if i + 1 + ln > len(fr) - 3:
                        break
                    val = fr[i + 1:i + 1 + ln]
                    rows.append(('0x%02X' % idx, name,
                                 ' '.join('%02X' % x for x in val),
                                 _describe_ble_param(idx, val)))
                    i += 1 + ln
                if rows:
                    return rows
        st = data.find(0x3E, st + 1)
    return None


def capture_window_to_clipboard(root):
    """
    截取整个软件窗口，放入系统剪贴板（CF_DIB 位图），可直接 Ctrl+V 粘贴。
    返回 (True, None) 或 (False, 错误信息)。
    """
    if ImageGrab is None:
        return False, '未安装 Pillow（pip install pillow）'
    try:
        root.update_idletasks()
        x = root.winfo_rootx()
        y = root.winfo_rooty()
        w = root.winfo_width()
        h = root.winfo_height()
        if w <= 0 or h <= 0:
            return False, '窗口尺寸无效'
        img = ImageGrab.grab(bbox=(x, y, x + w, y + h))
        _set_clipboard_image(img)
        return True, None
    except Exception as e:
        return False, str(e)


def _set_clipboard_image(img):
    """把 PIL Image 写入 Windows 剪贴板（CF_DIB, 32bit BGRA bottom-up）。
    32bit 每行天然 4 字节对齐，无 stride 补齐问题（24bit 在宽度*3 非 4 倍数时会撕裂）。"""
    import ctypes
    from ctypes import wintypes

    CF_DIB = 8
    GMEM_MOVEABLE = 0x0002
    width, height = img.size
    # RGBA -> BGRA（通道重排全在 PIL/C 层完成）+ 垂直翻转成 bottom-up
    im = img.convert('RGBA')
    r, g, b, a = im.split()
    pixels = Image.merge('RGBA', (b, g, r, a)).transpose(
        Image.FLIP_TOP_BOTTOM).tobytes()
    header = struct.pack('<IiiHHIIiiII',
                         40, width, height, 1, 32, 0,
                         len(pixels), 0, 0, 0, 0)
    dib = header + pixels

    kernel32 = ctypes.windll.kernel32
    user32 = ctypes.windll.user32
    kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
    kernel32.GlobalAlloc.restype = wintypes.HGLOBAL
    kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalLock.restype = wintypes.LPVOID
    kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalFree.argtypes = [wintypes.HGLOBAL]
    user32.OpenClipboard.argtypes = [wintypes.HWND]
    user32.EmptyClipboard.argtypes = []
    user32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
    user32.SetClipboardData.restype = wintypes.HANDLE
    user32.CloseClipboard.argtypes = []

    hg = kernel32.GlobalAlloc(GMEM_MOVEABLE, len(dib))
    if not hg:
        raise OSError('GlobalAlloc 失败')
    ptr = kernel32.GlobalLock(hg)
    if not ptr:
        kernel32.GlobalFree(hg)
        raise OSError('GlobalLock 失败')
    ctypes.memmove(ptr, dib, len(dib))
    kernel32.GlobalUnlock(hg)

    # 剪贴板可能被其他进程短暂占用，重试几次
    opened = False
    for _ in range(6):
        if user32.OpenClipboard(0):
            opened = True
            break
        time.sleep(0.05)
    if not opened:
        kernel32.GlobalFree(hg)
        raise OSError('OpenClipboard 失败（被占用）')
    try:
        user32.EmptyClipboard()
        if not user32.SetClipboardData(CF_DIB, hg):
            kernel32.GlobalFree(hg)
            raise OSError('SetClipboardData 失败')
    finally:
        user32.CloseClipboard()


def extract_part_no(data):
    """从一包数据里提取基站 PART_NO：偏移3~6的4字节，返回大写HEX或None。
    与帧类型无关：9140/9150 及新设备的 27/E0/31/24/25 等帧均在同一位置携带。
    帧尾用长度字节（偏移1）定位，避免长度字节恰好等于 0x3F 时被误判为结束符。"""
    st = data.find(0x3E)
    while st >= 0:
        if st + 1 < len(data):
            en = st + 1 + data[st + 1]      # 长度字节 = 帧长 - 2，en 指向帧尾 0x3F
            if en >= len(data) or data[en] != 0x3F:
                en = -1                      # 长度不可信，退回搜索
        else:
            en = -1
        if en < 0:
            en = data.find(0x3F, st + 2)     # 从偏移2找，跳过长度字节
        if en < 0:
            break
        fr = data[st:en + 1]
        # PART_NO 固定在偏移3~6，所有帧类型都带（A1/60/27/E0/31/24/25...），
        # 不按帧类型白名单过滤，否则新帧类型设备会一直识别不出来。
        if len(fr) >= 7:
            return fr[3:7].hex().upper()
        st = data.find(0x3E, st + 1)
    return None


def extract_hb_ids(data, pending):
    """
    从 TCP 字节流中提取心跳帧的基站 ID，处理粘包/半包。
    支持两类心跳：
      - E0 基站心跳 (V3.0.16): 3E 10 E0 [BS4] ... 3F，18字节
      - A1 老式心跳:            3E 19 A1 [ID4] ... 3F，27字节
    ID 均在偏移 3~6。帧尾用长度字节(偏移1)定位，避免帧内数据出现 0x3F 被误当结束符。
    pending: bytearray 跨 recv 残留；返回 (ids列表, pending)
    """
    pending.extend(data)
    ids = []
    while True:
        st = pending.find(0x3E)
        if st < 0:
            pending.clear()
            break
        if st > 0:
            del pending[:st]
        if len(pending) < 3:
            break
        ln = pending[1]                 # length = SOF 与 EOF 之间的字节数
        if ln < 2 or ln > 64:           # 非法长度，丢一字节重新找帧头
            del pending[:1]
            continue
        total = ln + 2                  # 整帧 = SOF + length字节数据 + EOF
        if len(pending) < total:
            if len(pending) > 128:      # 噪声堆积保护
                pending.clear()
            break
        if pending[total - 1] != 0x3F:  # 帧尾校验失败，丢一字节重新找
            del pending[:1]
            continue
        cmd = pending[2]
        if (ln == 0x10 and cmd == 0xE0) or (ln == 0x19 and cmd == 0xA1):
            ids.append(bytes(pending[3:7]))
        del pending[:total]
    return ids, pending


# ==================== 本机网卡 IP ====================
def get_local_ips():
    """返回本机所有 IPv4（排除回环）。第一个元素是默认出口 IP，标注为主网卡。"""
    ips = []
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(('8.8.8.8', 80))
        primary = s.getsockname()[0]
        s.close()
        if primary and primary != '0.0.0.0':
            ips.append(primary)
    except Exception:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip != '127.0.0.1' and ip not in ips:
                ips.append(ip)
    except Exception:
        pass
    # 代理 TUN / APIPA 地址排到物理网卡之后，避免「（主）」标到虚拟网卡上
    ips.sort(key=lambda ip: 1 if ip.startswith(('198.18.', '169.254.', '127.')) else 0)
    return ips


# 本机网卡分类：LAN（有线）/ WLAN（无线）/ VIRTUAL（虚拟、蓝牙、TUN 等）
NIC_TAG = {'LAN': '[LAN]', 'WLAN': '[WLAN]', 'VIRTUAL': '[虚拟]'}
NIC_COLOR = {'LAN': '#008000', 'WLAN': '#0066cc', 'VIRTUAL': '#888888'}
_VIRTUAL_NAME_HINTS = ('vmware', 'virtual', 'virtualbox', 'vbox', 'tap-', 'tun',
                       'hyper-v', 'meta', '蓝牙', 'bluetooth', 'loopback', '环回',
                       '代理', 'wan miniport', 'wi-fi direct')
_WLAN_NAME_HINTS = ('wlan', 'wi-fi', 'wifi', 'wireless', '无线')


def classify_nic(name, itype, mac, ip):
    """按接口类型/名称/MAC 把本机 IP 归到 LAN / WLAN / VIRTUAL。"""
    low = (name or '').lower()
    mac_u = (mac or '').upper()
    if any(h in low for h in _VIRTUAL_NAME_HINTS):
        return 'VIRTUAL'
    if mac_u.startswith('00-50-56'):     # VMware OUI
        return 'VIRTUAL'
    try:
        if int(itype) in (9, 53, 131):    # Loopback / TUN / 其它虚拟介质
            return 'VIRTUAL'
    except (TypeError, ValueError):
        pass
    try:
        if int(itype) in (71, 105):       # Wireless80211 / WirelessWAN
            return 'WLAN'
    except (TypeError, ValueError):
        pass
    if any(h in low for h in _WLAN_NAME_HINTS):
        return 'WLAN'
    if ip.startswith(('198.18.', '169.254.', '127.')):
        return 'VIRTUAL'
    return 'LAN'


_PS_NIC_CMD = (
    "Get-NetAdapter | ForEach-Object { $a = $_; Get-NetIPAddress "
    "-InterfaceIndex $_.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
    "ForEach-Object { [PSCustomObject]@{ IP=$_.IPAddress; Name=$a.Name; "
    "Type=[int]$a.InterfaceType; MAC=$a.MacAddress } } } | ConvertTo-Json -Compress"
)


def get_local_ip_types():
    """返回 {ip: 'LAN'|'WLAN'|'VIRTUAL'}；非 Windows 或查询失败返回空 dict。"""
    if sys.platform != 'win32':
        return {}
    try:
        raw = _run_cmd(['powershell', '-NoProfile', '-Command', _PS_NIC_CMD], timeout=8)
        if not raw.strip():
            return {}
        data = json.loads(raw)
        if isinstance(data, dict):
            data = [data]
        out = {}
        for item in data:
            ip = str(item.get('IP', ''))
            if ip:
                out[ip] = classify_nic(item.get('Name', ''), item.get('Type'),
                                       item.get('MAC', ''), ip)
        return out
    except Exception:
        return {}


# ==================== 局域网 IP 扫描 ====================
_NO_WINDOW = 0x08000000 if sys.platform == 'win32' else 0   # 隐藏 subprocess 控制台窗口


def _run_cmd(args, timeout=4):
    """跑系统命令并返回文本，失败返回空串。统一隐藏窗口、兼容编码。"""
    try:
        p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=timeout, creationflags=_NO_WINDOW)
        raw = p.stdout or b''
        for enc in ('gbk', 'utf-8', 'mbcs'):
            try:
                return raw.decode(enc)
            except (UnicodeDecodeError, LookupError):
                continue
        return raw.decode('utf-8', 'replace')
    except Exception:
        return ''


def detect_subnets():
    """从 ipconfig 解析本机 IPv4/掩码，返回 [(ip, mask), ...]，失败回退 get_local_ips 的 /24。"""
    pairs = []
    text = _run_cmd(['ipconfig', '/all'], timeout=6)
    # 按适配器块解析：一个块里找 IPv4 和 子网掩码
    ip_re = re.compile(r'(?:IPv4|IP Address|IP 地址)[^\n:]*:\s*(\d+\.\d+\.\d+\.\d+)', re.I)
    mask_re = re.compile(r'(?:Subnet Mask|子网掩码)[^\n:]*:\s*(\d+\.\d+\.\d+\.\d+)', re.I)
    blocks = re.split(r'\n\s*\n', text)
    for b in blocks:
        mip = ip_re.search(b)
        mmask = mask_re.search(b)
        if mip and mmask:
            ip, mask = mip.group(1), mmask.group(1)
            if ip.startswith('127.') or ip == '0.0.0.0':
                continue
            if ip.startswith('198.18.'):   # 代理软件虚拟网卡基准段，跳过
                continue
            pairs.append((ip, mask))
    if not pairs:
        for ip in get_local_ips():
            if not ip.startswith('198.18.'):
                pairs.append((ip, '255.255.255.0'))
    # 按 ARP 表里该网段的设备数排序：活跃的真实局域网排最前。
    # 不用默认出口 IP——代理软件会把它指向虚拟网卡 198.18.x。
    arp = read_arp_table()
    def net_hits(p):
        try:
            net = ipaddress.ip_network('%s/%s' % (p[0], p[1]), strict=False)
        except Exception:
            return 0
        return sum(1 for a in arp if ipaddress.ip_address(a) in net)
    pairs.sort(key=lambda p: -net_hits(p))
    return pairs


def subnet_to_cidr(ip, mask):
    """IP + 掩码 -> CIDR 网段字符串，如 10.10.5.0/24。"""
    try:
        return str(ipaddress.IPv4Network('%s/%s' % (ip, mask), strict=False))
    except Exception:
        a = ip.split('.')
        return '%s.%s.%s.0/24' % (a[0], a[1], a[2])


def ping_one(ip, timeout_ms=300, src=None):
    """ping 单个 IP，返回 (是否在线, 延迟ms或None)。
    src 指定源地址（Windows -S），用于绕开代理 TUN 网卡对 ICMP 的全局代答：
    不指定时代理会劫持所有 ping，任何 IP 都回 TTL=64 <1ms，扫描全是假在线。
    """
    if sys.platform == 'win32':
        args = ['ping', '-n', '1', '-w', str(timeout_ms)]
        if src:
            args += ['-S', src]
        args.append(ip)
    else:
        args = ['ping', '-c', '1', '-W', str(max(1, timeout_ms // 1000)), ip]
    t0 = time.perf_counter()
    txt = _run_cmd(args, timeout=max(2, timeout_ms // 1000 + 2))
    if re.search(r'(ttl=|TTL=|生存时间)', txt):
        return True, int((time.perf_counter() - t0) * 1000)
    if 'Reply from' in txt or '来自' in txt and '回复' in txt:
        return True, int((time.perf_counter() - t0) * 1000)
    return False, None


def read_arp_table():
    """读系统 ARP 表，返回 {ip: mac}。"""
    txt = _run_cmd(['arp', '-a'], timeout=6)
    table = {}
    for line in txt.splitlines():
        m = re.search(r'(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]{17})\s+(\w+)', line)
        if m:
            table[m.group(1)] = m.group(2).upper().replace('-', ':')
    return table


# 常见 MAC OUI 前缀 -> 厂商/类型（用于"是电脑还是设备"粗判）
_OUI_HINTS = [
    ('00:1A:4B', 'Apple/苹果'), ('00:1E:67', 'Intel/英特尔'),
    ('00:24:D7', 'Intel/英特尔'), ('3C:22:FB', 'Apple/苹果'),
    ('A4:83:E7', 'Apple/苹果'), ('F0:9F:C2', 'Ubiquiti'),
    ('B8:27:EB', '树莓派'), ('DC:A6:32', '树莓派'),
    ('00:0C:29', 'VMware虚拟机'), ('00:50:56', 'VMware虚拟机'),
    ('08:00:27', 'VirtualBox虚拟机'), ('52:54:00', 'KVM/QEMU虚拟机'),
    ('00:1B:63', 'Apple/苹果'), ('00:26:BB', 'Apple/苹果'),
    ('EC:FA:BC', '乐鑫/ESP'), ('24:0A:C4', '乐鑫/ESP'),
    ('00:1D:43', 'Cisco/思科'), ('00:23:EB', 'Cisco/思科'),
    ('00:19:E0', 'Cisco/思科'), ('00:11:32', 'Synology/群晖'),
    ('90:09:D0', 'Synology/群晖'), ('00:1E:90', 'Dell/戴尔'),
    ('3C:D9:2B', 'HP/惠普'), ('00:24:8C', 'Samsung/三星'),
    ('D8:32:E6', '小米'), ('28:C6:8E', 'TP-Link'),
    ('00:1F:1F', '华为'), ('48:5D:60', '华为'),
]


def guess_device_type(ip, mac, name):
    """粗判设备类型：虚拟机/苹果/路由/?, 有名称倾向电脑或网络设备。"""
    if mac:
        for prefix, label in _OUI_HINTS:
            if mac.upper().startswith(prefix):
                return label
    if name:
        return '有名称主机'
    if mac:
        return '未知设备(有MAC)'
    return '未知'


def resolve_name(ip):
    """反查主机名：先 NetBIOS（电脑名），再反向 DNS。返回名称或空串。"""
    nb = _run_cmd(['nbtstat', '-A', ip], timeout=1)
    for line in nb.splitlines():
        if '<00>' in line:
            parts = line.split()
            if parts and parts[0] not in ('NODE', '名称', 'Name'):
                return parts[0].strip()
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        if host and not host.startswith('['):
            return host
    except Exception:
        pass
    return ''


def scan_subnet(cidr, progress_cb=None, stop_evt=None):
    """扫描一个网段：并发 ping -> ARP 表 -> 反查名称。
    通过 progress_cb(dict) 逐个回调结果行；stop_evt 可中止。
    行字段：ip / online / latency / mac / name / devtype。
    """
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except Exception:
        return
    if net.num_addresses > 4096:
        # 太大网段只扫 /24 子集，避免上万次 ping
        net = ipaddress.ip_network('%s/24' % str(net.network_address), strict=False)
    hosts = [str(h) for h in net.hosts()]
    host_set = set(hosts)

    # 选物理网卡 IP 作 ping 源地址：代理 TUN 网卡（198.18.x）会代答所有 ICMP，
    # 不指定 -S 的话任何 IP 都"在线"。优先取与目标网段同段的本机 IP，排除虚拟段。
    src = ''
    for ip, mask in detect_subnets():
        try:
            # 比较网段本身（不是 IP 是否落在子集内），这样扫 /28 子集也能选到
            # 10.10.5.170/24 这个主网卡 IP
            if ipaddress.ip_network('%s/%s' % (ip, mask), strict=False) == \
               ipaddress.ip_network(str(net.network_address) + '/' +
                                    str(net.prefixlen), strict=False):
                src = ip
                break
            if ipaddress.ip_address(ip) in net:
                src = ip
                break
        except Exception:
            pass
    if not src:
        # 同网段没找到，取与目标同前三段的本机 IP；再不行取任意非虚拟网卡 IP
        prefix = '.'.join(str(net.network_address).split('.')[:3])
        for ip in get_local_ips():
            if ip.startswith('198.18.') or ip.startswith('127.'):
                continue
            if ip.startswith(prefix):
                src = ip
                break
        if not src:
            for ip in get_local_ips():
                if not ip.startswith('198.18.') and not ip.startswith('127.'):
                    src = ip
                    break

    # 扫前 + ping 后各读一次 ARP：前者抓已缓存设备，后者抓 ping 刷新的缓存
    arp = read_arp_table()
    results = {}

    def do_ping(ip):
        if stop_evt is not None and stop_evt.is_set():
            return ip, False, None
        return (ip,) + ping_one(ip, src=src)

    with ThreadPoolExecutor(max_workers=48) as ex:
        done = 0
        for ip, online, latency in ex.map(do_ping, hosts):
            done += 1
            if progress_cb:
                progress_cb(('progress', done, len(hosts)))
            if stop_evt is not None and stop_evt.is_set():
                break
            # 在线和离线都记录并回调：用户要能看出哪些 IP 空闲、哪些被占用
            # MAC 只给在线的取：ARP 表是历史缓存，离线 IP 的旧 MAC 会误导（看着像有人用）
            row = dict(ip=ip, online=bool(online), latency=latency,
                       mac=(arp.get(ip, '') if online else ''), name='', devtype='')
            results[ip] = row
            if progress_cb:
                progress_cb(('row', dict(row)))

    arp.update(read_arp_table())   # ping 后系统已刷新 ARP 缓存
    for row in results.values():   # 用刷新后的 ARP 表补 MAC（仅在线行）
        if row['online'] and not row['mac']:
            row['mac'] = arp.get(row['ip'], '')

    # 注意：不用 ARP 表补全"禁 ping 设备"。ARP 缓存会保留大量已离线主机的旧 MAC
    # （本机实测 163 条里多数已 ping 不通），代理 TUN 还会留下假条目。
    # 只认 ping -S 物理网卡的结果，避免把离线设备误报成在线。
    # MAC 仍从 ARP 表取，仅用于给已确认在线的 IP 标注厂商。

    # ping 结果已全部回调，先通知界面"扫描完成"——不等名称反查。
    if progress_cb:
        progress_cb(('done', len(results)))

    # 名称反查放独立后台线程：nbtstat 单台可耗 3~5s，同步做会拖慢整轮扫描。
    # 这里异步补，补到谁就回调更新谁，界面先出结果、名称随后逐个填上。
    online_ips = [ip for ip, r in results.items() if r['online']]
    if not online_ips:
        return

    def name_worker():
        def do_name(ip):
            if stop_evt is not None and stop_evt.is_set():
                return ip, ''
            return ip, resolve_name(ip)
        with ThreadPoolExecutor(max_workers=32) as ex:
            for ip, name in ex.map(do_name, online_ips):
                if stop_evt is not None and stop_evt.is_set():
                    break
                results[ip]['name'] = name
                results[ip]['devtype'] = guess_device_type(
                    ip, results[ip]['mac'], name)
                if progress_cb:
                    progress_cb(('row', dict(results[ip])))   # 同 ip 覆盖更新
        if progress_cb:
            progress_cb(('names_done', len(online_ips)))

    threading.Thread(target=name_worker, daemon=True).start()


# ==================== 日志 ====================
class HourlyLogWriter:
    """单个通道的按小时轮转日志写入器（线程安全）"""

    def __init__(self, prefix, log_dir=LOG_DIR, addr=''):
        self.prefix = prefix
        self.log_dir = log_dir
        self.addr = addr          # 'IP:PORT'，写进每行日志标签
        self.cur_hour = None
        self.fp = None
        self.buf = []
        self.lock = threading.Lock()
        os.makedirs(log_dir, exist_ok=True)

    def set_addr(self, addr):
        """重连后端口变化，更新日志行内的 IP:PORT"""
        with self.lock:
            self.addr = addr

    def _filename(self, dt):
        day = dt.strftime('%Y%m%d')
        hour = dt.strftime('%H')
        return os.path.join(self.log_dir, day, hour, '%s_%s_%s.log' % (
            self.prefix, day, hour))

    def set_prefix(self, prefix):
        """识别到基站 PART_NO 后切换文件名前缀；立即关闭旧文件，下一包写新文件"""
        with self.lock:
            if prefix == self.prefix:
                return False
            self.prefix = prefix
            if self.fp:
                self._flush_locked()
                self.fp.close()
                self.fp = None
                self.cur_hour = None
            return True

    def _rotate(self, dt):
        hour_key = dt.strftime('%Y%m%d_%H')
        if hour_key == self.cur_hour:
            return
        if self.fp:
            self._flush_locked()
            self.fp.close()
            self.fp = None
        self.cur_hour = hour_key
        path = self._filename(dt)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self.fp = open(path, 'a', encoding='utf-8')

    def write(self, direction, data):
        now = datetime.datetime.now()
        ts = now.strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]
        hexstr = ' '.join('%02X' % b for b in data)
        with self.lock:
            tag = '%s %s' % (self.prefix, self.addr) if self.addr else self.prefix
            line = '%s [%s] %s %s\n' % (ts, tag, direction, hexstr)
            self._rotate(now)
            self.buf.append(line)

    def _flush_locked(self):
        if self.buf and self.fp:
            self.fp.writelines(self.buf)
            self.buf.clear()
            self.fp.flush()

    def flush(self):
        with self.lock:
            self._flush_locked()

    def close(self):
        with self.lock:
            self._flush_locked()
            if self.fp:
                self.fp.close()
                self.fp = None
                self.cur_hour = None


class LogManager:
    """统一管理所有写入器，后台定时 flush"""

    def __init__(self, log_dir=LOG_DIR):
        self.log_dir = log_dir
        self.writers = {}
        self.lock = threading.Lock()
        self.stop_evt = threading.Event()
        self.thread = threading.Thread(target=self._flush_loop, daemon=True)
        self.thread.start()

    def get(self, name, addr=None):
        with self.lock:
            if name not in self.writers:
                self.writers[name] = HourlyLogWriter(name, self.log_dir, addr or '')
            elif addr:
                self.writers[name].set_addr(addr)   # 同一槽位重连后更新端口
            return self.writers[name]

    def _flush_loop(self):
        while not self.stop_evt.wait(FLUSH_INTERVAL):
            with self.lock:
                writers = list(self.writers.values())
            for w in writers:
                w.flush()

    def shutdown(self):
        self.stop_evt.set()
        with self.lock:
            for w in self.writers.values():
                w.close()
            self.writers.clear()


# ==================== 端口占用检测 ====================
def port_has_listener(host, port):
    """
    检测端口上是否已有程序在监听。
    Windows 的 SO_REUSEADDR 允许第二个 socket 绑同一端口且不报错（连接会被
    其中一个进程抢走），所以启动前必须先探测，避免两个助手同时监听同一端口。
    先用不带 SO_REUSEADDR 的独占绑定区分"空闲"和"占用/TIME_WAIT"，
    再用 connect_ex 区分"活跃监听"和"仅 TIME_WAIT"。
    """
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.bind((host, port))
        return False
    except OSError:
        pass
    finally:
        probe.close()

    targets = ['127.0.0.1']
    if host not in ('0.0.0.0', '', '127.0.0.1'):
        targets.insert(0, host)
    for ip in get_local_ips():
        if ip not in targets:
            targets.append(ip)
    for ip in targets:
        s = socket.socket()
        s.settimeout(0.15)
        try:
            if s.connect_ex((ip, port)) == 0:
                return True
        except OSError:
            pass
        finally:
            s.close()
    return False


# ==================== TCP 服务端 ====================
class TCPServer:
    """阻塞式 socket + 每连接一线程；无槽位，按 'IP:PORT' 唯一标识连接"""

    def __init__(self, host, port, ui_q, log_mgr, hb_enabled_cb=None):
        self.host = host
        self.port = port
        self.ui_q = ui_q
        self.log_mgr = log_mgr
        self.hb_enabled_cb = hb_enabled_cb or (lambda: False)
        self.sock = None
        self.running = False
        self.clients = {}       # 'IP:PORT' -> dict(conn, addr_tuple, log, stop, thread)
        self.lock = threading.Lock()
        self.server_thread = None
        self.conn_seq = 0       # 连接序号，用于识别同一设备的最新端口

    def start(self):
        if self.running:
            return False, '服务已在运行'
        if port_has_listener(self.host, self.port):
            return False, ('端口 %d 已被占用（另一个程序正在监听），'
                           '请关闭对方或换端口' % self.port)
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((self.host, self.port))
            s.listen(MAX_TCP_CLIENTS)
            s.settimeout(0.5)
        except OSError as e:
            return False, '监听失败: %s' % e
        self.sock = s
        self.running = True
        self.server_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self.server_thread.start()
        self._sys('TCP 服务已启动，监听 %s:%d' % (self.host, self.port))
        return True, ''

    def stop(self):
        self.running = False
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
        with self.lock:
            clients = list(self.clients.values())
        for c in clients:
            c['stop'].set()
            try:
                c['conn'].shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                c['conn'].close()
            except OSError:
                pass
        self._sys('TCP 服务已停止')

    def _accept_loop(self):
        while self.running:
            try:
                conn, addr = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            name = '%s:%d' % (addr[0], addr[1])
            with self.lock:
                if len(self.clients) >= MAX_TCP_CLIENTS and name not in self.clients:
                    full = True
                else:
                    full = False
                    self.conn_seq += 1
                    seq = self.conn_seq
            if full:
                try:
                    conn.sendall(('BUSY: max %d connections\r\n' % MAX_TCP_CLIENTS).encode('ascii'))
                except OSError:
                    pass
                conn.close()
                self._sys('拒绝新连接 %s（已达上限 %d）' % (name, MAX_TCP_CLIENTS))
                continue
            conn.settimeout(0.5)
            # 日志前缀先用清洗后的 IP_端口（识别 PART_NO 后自动切换）
            log = self.log_mgr.get('%s_%d' % (addr[0], addr[1]), name)
            stop = threading.Event()
            cli = {'conn': conn, 'addr': addr, 'log': log, 'stop': stop,
                   'thread': None, 'send_lock': threading.Lock(),
                   'part_no': None, 'seq': seq}
            with self.lock:
                self.clients[name] = cli
            t = threading.Thread(target=self._client_loop, args=(name, cli), daemon=True)
            cli['thread'] = t
            t.start()
            self.ui_q.put(('status', name, 'connected', name))
            self._sys('%s 接入' % name)

    def _client_loop(self, name, cli):
        conn = cli['conn']
        log = cli['log']
        stop = cli['stop']
        send_lock = cli['send_lock']
        pending = bytearray()   # 心跳拆包残留（粘包/半包）
        while not stop.is_set():
            try:
                data = conn.recv(RECV_SIZE)
                if not data:
                    break
                # PART_NO 按连接缓存：同一端口只采集一次，新连接(端口变化)重新采集
                if cli['part_no'] is None:
                    partno = extract_part_no(data)
                    if partno:
                        cli['part_no'] = partno
                        log.set_prefix(partno)
                        self._sys('%s 识别 PART_NO=%s，日志写入该文件' % (name, partno))
                log.write('RX', data)
                self.ui_q.put(('data', name, 'RX', data))
                rows = parse_ble_params(data)
                if rows:
                    self.ui_q.put(('params', name, rows))
                if self.hb_enabled_cb():
                    ids, pending = extract_hb_ids(data, pending)
                    for idb in ids:
                        reply = build_hb_reply(idb)
                        with send_lock:
                            try:
                                conn.sendall(reply)
                            except OSError:
                                break
                        log.write('TX', reply)
                        self.ui_q.put(('data', name, 'TX', reply))
                        self._sys('%s 心跳回复 ID=%s' % (name, idb.hex().upper()))
            except socket.timeout:
                continue
            except OSError:
                break
        try:
            conn.close()
        except OSError:
            pass
        with self.lock:
            if self.clients.get(name) is cli:
                self.clients.pop(name, None)
        self.ui_q.put(('status', name, 'disconnected', ''))
        self._sys('%s 断开' % name)

    def list_clients(self):
        """返回已连设备 [('IP:PORT', PART_NO或None, seq), ...]"""
        with self.lock:
            return [(name, cli['part_no'], cli['seq'])
                    for name, cli in sorted(self.clients.items(),
                                            key=lambda kv: kv[1]['seq'])]

    def send(self, name, data):
        with self.lock:
            cli = self.clients.get(name)
        if not cli:
            return False, '无连接'
        with cli['send_lock']:
            try:
                cli['conn'].sendall(data)
            except OSError as e:
                return False, str(e)
        cli['log'].write('TX', data)
        self.ui_q.put(('data', name, 'TX', data))
        return True, ''

    def _sys(self, msg):
        self.ui_q.put(('sys', msg))


# ==================== 单设备页 + 设备标签页管理 ====================
class DeviceView(ttk.Frame):
    """单个设备页：显示区 + BLE 参数表 + 发送区（无下拉框）。
    一台设备（同一 dev_key）一个实例，重连换端口时复用、更新 addr。"""

    def __init__(self, parent, dev_key, send_cb, hold_scroll_cb=None):
        super().__init__(parent)
        self.dev_key = dev_key
        self.addr = None        # 当前绑定的 'IP:PORT'
        self.partno = None      # 已识别的 PART_NO
        self.addrs = set()      # 该设备出现过的所有 addr（用于重连复用判定）
        self.send_cb = send_cb
        self.hold_scroll_cb = hold_scroll_cb or (lambda: False)
        self.hex_mode = tk.StringVar(value='HEX')
        self.hist = []          # 显示行
        self.pending = []       # 未刷入 Text 的新行
        self.params = []        # BLE 参数解析结果

        # --- 显示区 ---
        mid = ttk.Frame(self)
        mid.pack(fill='both', expand=True, padx=4, pady=(4, 2))
        self.display = scrolledtext.ScrolledText(
            mid, wrap='none', height=12,
            font=('Consolas', 10) if sys.platform == 'win32' else ('Courier New', 10),
            background='#ffffff', foreground='#1e1e1e', insertbackground='#000000')
        self.display.pack(fill='both', expand=True)
        self.display.configure(state='disabled')

        # BLE 参数表已移到独立窗口「校准蓝牙参数设置」，此处只保留解析数据 self.params

        # --- 发送区（无目标设备下拉）---
        bot = ttk.Frame(self)
        bot.pack(fill='x', padx=4, pady=(2, 4))
        ttk.Label(bot, text='显示:').pack(side='left')
        ttk.Combobox(bot, textvariable=self.hex_mode, values=['HEX', 'ASCII'],
                     state='readonly', width=7).pack(side='left', padx=(2, 8))
        self.entry = ttk.Entry(bot)
        self.entry.pack(side='left', fill='x', expand=True)
        self.entry.bind('<Return>', lambda e: self._on_send())
        ttk.Button(bot, text='发送', command=self._on_send, width=7).pack(side='left', padx=(4, 2))
        ttk.Button(bot, text='清屏', command=self._clear, width=6).pack(side='left', padx=2)

    def title(self):
        """页签标题：PART_NO（未识别显示 ----）+ 当前端口"""
        return '%s / %s' % (self.partno or '----', self.addr or '-')

    def bind_client(self, addr, partno):
        """重连换端口时更新绑定，历史与参数保留。"""
        self.addr = addr
        if partno:
            self.partno = partno
        if addr:
            self.addrs.add(addr)

    def queue_data(self, direction, data):
        if self.hex_mode.get() == 'HEX':
            s = ' '.join('%02X' % b for b in data)
        else:
            s = data.decode('utf-8', errors='replace').replace('\r', '\\r').replace('\n', '\\n')
        arrow = '<<' if direction == 'RX' else '>>'
        line = '%s %s %s' % (datetime.datetime.now().strftime('%H:%M:%S'), arrow, s)
        self.hist.append(line)
        if len(self.hist) > MAX_DISPLAY_LINES:
            del self.hist[:-MAX_DISPLAY_LINES]
        self.pending.append(line)

    def flush_display(self):
        if not self.pending:
            return
        new = self.pending[:]
        self.pending = []
        self.display.configure(state='normal')
        self.display.insert('end', '\n'.join(new) + '\n')
        lines = int(self.display.index('end-1c').split('.')[0])
        if lines > MAX_DISPLAY_LINES:
            self.display.delete('1.0', '%d.0' % (lines - MAX_DISPLAY_LINES))
        self.display.configure(state='disabled')
        if not self.hold_scroll_cb():
            self.display.see('end')

    def redraw(self):
        """页签首次显示时重放历史。参数由独立窗口负责显示。"""
        self.display.configure(state='normal')
        self.display.delete('1.0', 'end')
        if self.hist:
            self.display.insert('end', '\n'.join(self.hist) + '\n')
        self.display.configure(state='disabled')
        self.pending = []
        if not self.hold_scroll_cb():
            self.display.see('end')

    def set_params(self, rows):
        """缓存解析结果，供独立参数窗口按当前标签读取。"""
        self.params = rows

    def send_bytes(self, data):
        if self.addr is None:
            messagebox.showwarning('提示', '该设备当前未连接', parent=self)
            return False
        ok, err = self.send_cb(self.addr, data)
        if not ok:
            messagebox.showwarning('发送失败', err, parent=self)
        return ok

    def _on_send(self):
        raw = self.entry.get()
        if not raw:
            return
        try:
            data = bytes.fromhex(raw) if self.hex_mode.get() == 'HEX' else raw.encode('utf-8')
        except ValueError as e:
            messagebox.showerror('输入错误', 'HEX 格式错误: %s' % e, parent=self)
            return
        if self.send_bytes(data):
            self.entry.delete(0, 'end')

    def _clear(self):
        self.hist = []
        self.pending = []
        self.display.configure(state='normal')
        self.display.delete('1.0', 'end')
        self.display.configure(state='disabled')


class NetTabs(ttk.Frame):
    """设备切换栏：左侧原生 ttk.Treeview 设备列表 + 右侧共用内容区。
    设备按行排列，有多少台就加多少行（超出一屏自动滚动）；单一选中高亮，
    原生控件、非自绘。连接自动增行、掉线自动删行、同 PART_NO 重连复用。"""

    VISIBLE_ROWS = 8   # 列表一屏可见行数，超出滚动

    def __init__(self, parent, send_cb, list_clients_cb, hold_scroll_cb=None):
        super().__init__(parent)
        self.send_cb = send_cb
        self.list_clients_cb = list_clients_cb
        self.hold_scroll_cb = hold_scroll_cb or (lambda: False)
        self.views = {}          # dev_key -> DeviceView
        self.addr_to_partno = {} # 'IP:PORT' -> PART_NO 或 None
        self.addr_to_view = {}   # 'IP:PORT' -> DeviceView（含被去重淘汰的连接）
        self.freeze_display = False
        self.selected_key = None

        self._syncing = False
        self.key_to_iid = {}     # dev_key -> Treeview iid

        style = ttk.Style(self)
        style.configure('Dev.Treeview', rowheight=28)

        # 左侧原生设备列表
        self.tab_frame = ttk.Frame(self)
        self.tab_frame.pack(side='left', fill='y', padx=(6, 4), pady=(0, 6))
        self.dev_tree = ttk.Treeview(
            self.tab_frame,
            columns=('dev', 'addr'),
            show='headings',
            selectmode='browse',
            style='Dev.Treeview',
            height=self.VISIBLE_ROWS,
        )
        self.dev_tree.heading('dev', text='设备')
        self.dev_tree.heading('addr', text='地址')
        self.dev_tree.column('dev', width=108, anchor='w', stretch=False)
        self.dev_tree.column('addr', width=150, anchor='w', stretch=False)
        scroll = ttk.Scrollbar(self.tab_frame, orient='vertical',
                               command=self.dev_tree.yview)
        self.dev_tree.configure(yscrollcommand=scroll.set)
        self.dev_tree.pack(side='left', fill='y')
        scroll.pack(side='left', fill='y')
        self.dev_tree.bind('<<TreeviewSelect>>', self._on_tree_select)

        # 右侧共用内容区：当前选中的 DeviceView pack 在这里
        self.content_host = ttk.Frame(self)
        self.content_host.pack(side='left', fill='both', expand=True,
                               padx=(2, 6), pady=(0, 6))

    def freeze(self):
        """停止服务：冻结标签页，保留最后一屏和所有缓存"""
        self.freeze_display = True

    def unfreeze(self):
        self.freeze_display = False

    def _on_tree_select(self, event=None):
        """用户点选列表行时同步 selected_key，并把内容区切到该设备。"""
        if self._syncing:
            return
        sel = self.dev_tree.selection()
        if not sel:
            return
        iid = sel[0]
        for key, k_iid in self.key_to_iid.items():
            if k_iid == iid:
                if key != self.selected_key:
                    self.selected_key = key
                    self._show_current()
                break

    def _show_current(self):
        """把当前选中的 DeviceView 放到共用内容区顶端，其余隐藏。"""
        cur = self.views.get(self.selected_key)
        for key, view in self.views.items():
            if view is cur:
                view.pack(fill='both', expand=True)
            else:
                view.pack_forget()
        if cur is not None:
            cur.redraw()

    def _select_tab(self, key):
        """切换当前设备并同步列表选中态。"""
        if key not in self.views:
            return
        self.selected_key = key
        self._sync_tree()

    def _sync_tree(self):
        """按当前设备集合同步左侧列表：新增、更新、删除、选中态。"""
        self._syncing = True
        try:
            for key, iid in list(self.key_to_iid.items()):
                if key not in self.views:
                    self.dev_tree.delete(iid)
                    del self.key_to_iid[key]
            for key, v in self.views.items():
                dev_name = v.partno or (v.addr.rsplit(':', 1)[0] if v.addr else '----')
                vals = (dev_name, v.addr or '-')
                iid = self.key_to_iid.get(key)
                if iid is None:
                    iid = self.dev_tree.insert('', 'end', values=vals)
                    self.key_to_iid[key] = iid
                elif self.dev_tree.item(iid, 'values') != vals:
                    self.dev_tree.item(iid, values=vals)
            sel_iid = self.key_to_iid.get(self.selected_key)
            if sel_iid:
                if self.dev_tree.selection() != (sel_iid,):
                    self.dev_tree.selection_set(sel_iid)
                    self.dev_tree.see(sel_iid)
            elif self.dev_tree.selection():
                self.dev_tree.selection_remove(*self.dev_tree.selection())
        finally:
            self._syncing = False
        self._show_current()

    def _find_reusable(self, key, addr, partno, addrs):
        """找可复用的页签：同 dev_key / 同 PART_NO / addr 有交集（重连换端口）。"""
        v = self.views.get(key)
        if v:
            return key, v
        if partno:
            for k, view in self.views.items():
                if view.partno == partno:
                    return k, view
        for k, view in self.views.items():
            if view.addrs & addrs:
                return k, view
        return None, None

    def sync_clients(self):
        """按当前在线连接同步页签：新设备建页签、掉线删页签、重连复用。"""
        if self.freeze_display:
            return
        clients = self.list_clients_cb()   # [('IP:PORT', PART_NO或None, seq)]
        prev_sel = self.selected_key

        # 路由映射覆盖所有在线连接（被去重淘汰的连接也要能收到数据）
        self.addr_to_partno = {}
        for addr, partno, seq in clients:
            self.addr_to_partno[addr] = partno

        # 同一 IP 的多个连接 = 同一设备重连换源端口，不能按 IP:PORT 拆成多个条目。
        # 先按 IP 收集已识别的 PART_NO（部分连接可能识别、部分未识别）。
        ip_partno = {}
        for addr, partno, seq in clients:
            if partno:
                ip = addr.rsplit(':', 1)[0]
                if ip not in ip_partno or seq > ip_partno[ip][1]:
                    ip_partno[ip] = (partno, seq)

        def dev_key(addr, partno):
            if partno:
                return partno
            ip = addr.rsplit(':', 1)[0]
            got = ip_partno.get(ip)
            return got[0] if got else ('IP:' + ip)

        # 按设备分组：同一 PART_NO / 同一 IP 只留最新端口（seq 最大）
        by_dev = {}
        for addr, partno, seq in clients:
            key = dev_key(addr, partno)
            if key not in by_dev or seq > by_dev[key][2]:
                by_dev[key] = (addr, partno, seq)

        self.addr_to_view = {}
        tabs_changed = False
        for key, (addr, partno, seq) in by_dev.items():
            # 该设备（同 key）在当前所有连接里出现的 addr
            addrs = set()
            for a2, p2, _ in clients:
                if dev_key(a2, p2) == key:
                    addrs.add(a2)
            old_key, view = self._find_reusable(key, addr, partno, addrs)
            if view is None:
                view = DeviceView(self.content_host, key, self.send_cb, self.hold_scroll_cb)
                self.views[key] = view
                tabs_changed = True
                if self.selected_key is None:
                    self.selected_key = key
            elif old_key != key:
                # PART_NO 从识别前迁移到识别后：换字典 key，页签对象复用
                self.views.pop(old_key, None)
                self.views[key] = view
                view.dev_key = key
                if self.selected_key == old_key:
                    self.selected_key = key
                tabs_changed = True
            ip = addr.rsplit(':', 1)[0]
            known = ip_partno.get(ip)
            shown_partno = partno or (known[0] if known else None)
            view.bind_client(addr, shown_partno)
            # 标题随端口/PART_NO 变化更新（列表项同步时统一刷）
            if getattr(view, '_tab_title', None) != view.title():
                view._tab_title = view.title()
                tabs_changed = True
            # 被去重淘汰的连接也路由到本页签
            for a2, p2, _ in clients:
                if dev_key(a2, p2) == key:
                    self.addr_to_view[a2] = view

        # 掉线设备：该 dev_key 已无在线连接 → 删除页签
        for key in list(self.views):
            if key not in by_dev:
                view = self.views.pop(key)
                view.destroy()
                if self.selected_key == key:
                    self.selected_key = None
                tabs_changed = True

        if self.selected_key is None and self.views:
            self.selected_key = next(iter(self.views))
        if tabs_changed or self.selected_key != prev_sel:
            self._sync_tree()

    def queue_data(self, addr, direction, data):
        view = self.addr_to_view.get(addr)
        if view:
            view.queue_data(direction, data)

    def set_params(self, addr, rows):
        view = self.addr_to_view.get(addr)
        if view:
            view.set_params(rows)

    def flush_display(self):
        for view in self.views.values():
            view.flush_display()

    def current_view(self):
        """当前选中标签对应的 DeviceView；无设备返回 None。"""
        return self.views.get(self.selected_key)

    def has_devices(self):
        return bool(self.views)


class IPScannerWindow:
    """独立局域网 IP 扫描窗口：并发 ping + ARP + 名称反查，结果表格展示。"""

    COLS = [('ip', 'IP 地址', 130), ('status', '状态', 70), ('name', '名称/电脑名', 190),
            ('devtype', '设备类型', 150), ('mac', 'MAC 地址', 150), ('latency', '延迟', 70)]

    def __init__(self, parent):
        self.parent = parent
        self.win = tk.Toplevel(parent)
        self.win.title('局域网 IP 扫描')
        self.win.geometry('820x480')
        _set_window_icon(self.win)
        self.win.transient(parent)
        self.q = queue.Queue()
        self.stop_evt = threading.Event()
        self.scanning = False
        self.rows = {}          # ip -> row dict
        self._build()
        self.win.after(120, self._poll)

    def _build(self):
        top = ttk.Frame(self.win)
        top.pack(fill='x', padx=8, pady=8)
        ttk.Label(top, text='扫描网段:').pack(side='left')
        self.cidr_var = tk.StringVar()
        pairs = detect_subnets()
        cidrs = []
        for ip, mask in pairs:
            c = subnet_to_cidr(ip, mask)
            if c not in cidrs:
                cidrs.append(c)
        self.cidr_combo = ttk.Combobox(top, textvariable=self.cidr_var,
                                       values=cidrs, width=20)
        if cidrs:
            self.cidr_combo.current(0)
        self.cidr_combo.pack(side='left', padx=(4, 8))
        self.scan_btn = ttk.Button(top, text='开始扫描', command=self._start, width=10)
        self.scan_btn.pack(side='left')
        self.stop_btn = ttk.Button(top, text='停止', command=self._stop,
                                   width=8, state='disabled')
        self.stop_btn.pack(side='left', padx=(6, 0))
        ttk.Button(top, text='清空', command=self._clear, width=8).pack(side='left', padx=(6, 0))
        self.progress_var = tk.StringVar(value='就绪')
        ttk.Label(top, textvariable=self.progress_var,
                  foreground='#0066cc').pack(side='left', padx=(12, 0))

        tip = ttk.Label(self.win, foreground='#666',
                        text='说明：ping 走物理网卡（避开代理虚拟网卡代答）；在线=有人使用，离线=空闲；名称来自 NetBIOS/反向DNS，部分设备无名称属正常。')
        tip.pack(fill='x', padx=8, pady=(0, 4))

        mid = ttk.Frame(self.win)
        mid.pack(fill='both', expand=True, padx=8, pady=(0, 8))
        cols = [c[0] for c in self.COLS]
        self.tree = ttk.Treeview(mid, columns=cols, show='headings', height=16)
        for key, label, width in self.COLS:
            self.tree.heading(key, text=label,
                              command=lambda k=key: self._sort(k))
            self.tree.column(key, width=width, anchor='w')
        vsb = ttk.Scrollbar(mid, orient='vertical', command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.pack(side='left', fill='both', expand=True)
        vsb.pack(side='right', fill='y')

        bottom = ttk.Frame(self.win)
        bottom.pack(fill='x', padx=8, pady=(0, 8))
        self.summary_var = tk.StringVar(value='在线 0 / 空闲 0 / 共 0')
        ttk.Label(bottom, textvariable=self.summary_var).pack(side='left')
        ttk.Button(bottom, text='导出 CSV', command=self._export_csv,
                   width=10).pack(side='right')

    def _set_row(self, row):
        ip = row['ip']
        self.rows[ip] = row
        vals = (row['ip'], '在线' if row['online'] else '离线',
                row.get('name') or '-', row.get('devtype') or '-',
                row.get('mac') or '-',
                ('%d ms' % row['latency']) if row.get('latency') is not None else '-')
        if self.tree.exists(ip):
            self.tree.item(ip, values=vals)
        else:
            self.tree.insert('', 'end', iid=ip, values=vals)
        online = sum(1 for r in self.rows.values() if r['online'])
        self.summary_var.set('在线 %d / 空闲 %d / 共 %d' %
                             (online, len(self.rows) - online, len(self.rows)))

    def _start(self):
        if self.scanning:
            return
        cidr = self.cidr_var.get().strip()
        try:
            ipaddress.ip_network(cidr, strict=False)
        except Exception:
            messagebox.showerror('网段错误', '网段格式不对，示例：192.168.1.0/24',
                                 parent=self.win)
            return
        self._clear()
        self.scanning = True
        self.stop_evt.clear()
        self.scan_btn.configure(state='disabled')
        self.stop_btn.configure(state='normal')
        self.progress_var.set('扫描中…')
        t = threading.Thread(target=self._worker, args=(cidr,), daemon=True)
        t.start()

    def _worker(self, cidr):
        def cb(msg):
            self.q.put(msg)
        try:
            scan_subnet(cidr, progress_cb=cb, stop_evt=self.stop_evt)
        except Exception as e:
            self.q.put(('error', '扫描异常: %s' % e))
        finally:
            self.q.put(('finish', None))

    def _stop(self):
        self.stop_evt.set()
        self.stop_btn.configure(state='disabled')
        self.progress_var.set('正在停止…')

    def _clear(self):
        self.rows.clear()
        for iid in self.tree.get_children():
            self.tree.delete(iid)
        self.summary_var.set('在线 0 / 空闲 0 / 共 0')

    def _sort(self, key):
        idx = [c[0] for c in self.COLS].index(key)
        items = list(self.tree.get_children(''))
        items.sort(key=lambda iid: str(self.tree.set(iid, key)).lower())
        for pos, iid in enumerate(items):
            self.tree.move(iid, '', pos)

    def _export_csv(self):
        if not self.rows:
            messagebox.showinfo('提示', '还没有扫描结果', parent=self.win)
            return
        out_dir = os.path.dirname(sys.executable) if getattr(sys, 'frozen', False) \
            else os.path.dirname(os.path.abspath(__file__))
        path = os.path.join(out_dir, 'ip_scan_%s.csv' %
                            datetime.datetime.now().strftime('%Y%m%d_%H%M%S'))
        try:
            with open(path, 'w', encoding='utf-8-sig', newline='') as f:
                f.write('IP地址,状态,名称,设备类型,MAC地址,延迟(ms)\n')
                for r in sorted(self.rows.values(), key=lambda x: x['ip']):
                    f.write('%s,%s,%s,%s,%s,%s\n' % (
                        r['ip'], '在线' if r['online'] else '离线',
                        r.get('name') or '', r.get('devtype') or '',
                        r.get('mac') or '',
                        r.get('latency') if r.get('latency') is not None else ''))
            messagebox.showinfo('导出成功', path, parent=self.win)
        except OSError as e:
            messagebox.showerror('导出失败', str(e), parent=self.win)

    def _poll(self):
        for _ in range(2000):
            try:
                msg = self.q.get_nowait()
            except queue.Empty:
                break
            kind = msg[0]
            if kind == 'progress':
                self.progress_var.set('已检测 %d / %d' % (msg[1], msg[2]))
            elif kind == 'row':
                self._set_row(msg[1])
            elif kind == 'done':
                self.progress_var.set('扫描完成，在线 %d 台；名称后台补全中…' % msg[1])
            elif kind == 'names_done':
                self.progress_var.set('扫描完成，名称已补全 %d 台' % msg[1])
            elif kind == 'error':
                self.progress_var.set(msg[1])
            elif kind == 'finish':
                self.scanning = False
                self.scan_btn.configure(state='normal')
                self.stop_btn.configure(state='disabled')
                if self.stop_evt.is_set():
                    self.progress_var.set('已停止')
        self.win.after(120, self._poll)


class BleParamWindow:
    """独立窗口「校准蓝牙参数设置」：显示/读取/设置当前选中设备的 BLE 参数。
    窗口由 App 持有单实例，内容随主界面当前标签页自动切换。"""

    def __init__(self, parent, tabs, sys_q):
        self.tabs = tabs
        self.sys_q = sys_q
        self.win = tk.Toplevel(parent)
        self.win.title('校准蓝牙参数设置')
        # 相对主窗口居中，避免落在 (0,0) 左上角被主窗遮挡导致按钮看不见
        px, py = parent.winfo_x(), parent.winfo_y()
        pw, ph = parent.winfo_width(), parent.winfo_height()
        self.win.geometry('900x560+%d+%d' % (px + max(0, (pw - 900) // 2),
                                             py + max(0, (ph - 560) // 2)))
        _set_window_icon(self.win)
        self.win.transient(parent)
        self._cur_view = None       # 当前显示的设备页（跟随标签切换）
        self._shown_sig = None      # 避免无变化时反复重绘
        self._closed = False

        self.dev_var = tk.StringVar(value='（未连接设备）')
        top = ttk.Frame(self.win)
        top.pack(fill='x', padx=8, pady=(8, 4))
        ttk.Label(top, text='当前设备:', font=('Consolas', 10, 'bold')).pack(side='left')
        ttk.Label(top, textvariable=self.dev_var, foreground='#0057b8',
                  font=('Consolas', 10)).pack(side='left', padx=(4, 0))
        self.tip_var = tk.StringVar(value='')
        self.tip_label = ttk.Label(top, textvariable=self.tip_var,
                                   foreground='#b26a00')
        self.tip_label.pack(side='left', padx=(12, 0))

        # 参数表：自定义可滚动行列表，长内容（如 0x13 UUID）在单元格内直接换行、行高自动增加
        pf = ttk.Frame(self.win)
        pf.pack(fill='both', expand=True, padx=8, pady=4)
        self.params_hint = ttk.Label(pf, text='BLE 参数（点击「读取BLE参数」获取全部参数）:')
        self.params_hint.pack(anchor='w')

        self._col_widths = (62, 170, 280, 300)
        self._cell_font = (('Consolas', 9) if sys.platform == 'win32'
                           else ('Courier New', 9))
        head = tk.Frame(pf, bg='#e0e0e0', height=22)
        head.pack(fill='x', pady=(2, 0))
        for c, (title, w) in enumerate(zip(
                ('Index', '参数', '原始值', '解析结果'), self._col_widths)):
            head.grid_columnconfigure(c, minsize=w, weight=0)
            tk.Label(head, text=title, anchor='w', bg='#e0e0e0',
                     font=(self._cell_font[0], 9, 'bold')).grid(
                row=0, column=c, sticky='w', ipadx=4)

        self.param_canvas = tk.Canvas(pf, bg='#ffffff', highlightthickness=0)
        self.param_scroll = ttk.Scrollbar(pf, orient='vertical',
                                          command=self.param_canvas.yview)
        self.param_canvas.configure(yscrollcommand=self.param_scroll.set)
        self.param_canvas.pack(side='left', fill='both', expand=True)
        self.param_scroll.pack(side='right', fill='y')
        self.rows_frame = tk.Frame(self.param_canvas, bg='#ffffff')
        self._canvas_win = self.param_canvas.create_window(
            (0, 0), window=self.rows_frame, anchor='nw')
        self.rows_frame.bind('<Configure>',
                             lambda e: self.param_canvas.configure(
                                 scrollregion=self.param_canvas.bbox('all')))
        self.param_canvas.bind('<Configure>', self._on_canvas_configure)
        self.param_canvas.bind('<Enter>',
                               lambda e: self.param_canvas.bind_all(
                                   '<MouseWheel>', self._on_mousewheel))
        self.param_canvas.bind('<Leave>',
                               lambda e: self.param_canvas.unbind_all('<MouseWheel>'))
        self._row_widgets = []
        self._sel_row = None

        # 读取 / 设置 操作栏
        bar = ttk.Frame(self.win)
        bar.pack(fill='x', padx=8, pady=(4, 8))
        self.read_btn = ttk.Button(bar, text='读取BLE参数', width=13,
                                   command=self._read_params)
        self.read_btn.pack(side='left')
        ttk.Label(bar, text='参数:').pack(side='left', padx=(10, 2))
        self.set_param_var = tk.StringVar()
        self.set_param_combo = ttk.Combobox(
            bar, textvariable=self.set_param_var, state='readonly', width=22)
        self.set_param_combo['values'] = [
            '0x%02X %s' % (idx, name) for idx, (name, _) in BLE_PARAM_SPEC.items()]
        self.set_param_combo.current(3)   # 默认 0x12 iBeacon发送周期
        self.set_param_combo.pack(side='left', padx=(2, 6))
        ttk.Label(bar, text='值(HEX):').pack(side='left')
        self.set_value_entry = ttk.Entry(bar, width=22)
        self.set_value_entry.pack(side='left', padx=(2, 2))
        self.set_value_entry.bind('<Return>', lambda e: self._set_param())
        self.set_btn = ttk.Button(bar, text='设置参数', width=10,
                                  command=self._set_param)
        self.set_btn.pack(side='left', padx=(6, 2))

        self.win.protocol('WM_DELETE_WINDOW', self.close)
        self._sync()   # 立即显示当前标签设备
        self.win.after(150, self._poll)

    def _current(self):
        """当前选中的设备页（跟随主界面标签切换）。"""
        return self.tabs.current_view()

    def _sync(self, force=False):
        """把参数表同步成当前选中设备的参数；设备切换或参数变化才重绘。"""
        view = self._current()
        supported = is_ble_param_supported(view.partno) if view is not None else False
        if view is None:
            self._cur_view = None
            self.dev_var.set('（未连接设备）')
            sig = None
            tip, hint = '', 'BLE 参数（点击「读取BLE参数」获取全部参数）:'
        elif not view.partno:
            self._cur_view = view
            self.dev_var.set('---- / %s' % (view.addr or '-'))
            sig = (id(view), None, view.addr, False)
            tip, hint = ('（PART_NO 未识别，暂不可读写）',
                         'BLE 参数（等待设备识别 PART_NO）:')
        elif not supported:
            self._cur_view = view
            self.dev_var.set('%s / %s' % (view.partno, view.addr or '-'))
            sig = (id(view), view.partno, view.addr, False)
            tip = '该类型基站不支持蓝牙参数设置，读写已禁用'
            hint = 'BLE 参数：%s 为非 91 系列设备（物联网基站/单元），协议无 BLE 参数命令' % view.partno
        else:
            self._cur_view = view
            self.dev_var.set('%s / %s' % (view.partno, view.addr or '-'))
            sig = (id(view), view.partno, view.addr,
                   tuple(tuple(r) for r in view.params))
            tip, hint = '', 'BLE 参数（点击「读取BLE参数」获取全部参数）:'

        self.tip_var.set(tip)
        self.params_hint.configure(text=hint)
        # state 只在变化时应用，避免每轮轮询重设输入框打断用户输入
        state = 'normal' if supported else 'disabled'
        combo_state = 'readonly' if supported else 'disabled'
        state_sig = (state, combo_state)
        if getattr(self, '_state_sig', None) != state_sig:
            self._state_sig = state_sig
            self.read_btn.configure(state=state)
            self.set_btn.configure(state=state)
            self.set_param_combo.configure(state=combo_state)
            self.set_value_entry.configure(state=state)

        if force or sig != self._shown_sig:
            self._shown_sig = sig
            self._redraw_params(view.params if (view is not None and supported) else [])

    def _on_canvas_configure(self, event=None):
        """窗口缩放时让内部行容器撑满画布宽度。"""
        self.param_canvas.itemconfigure(self._canvas_win, width=event.width)

    def _on_mousewheel(self, event):
        if self.param_canvas.winfo_exists():
            self.param_canvas.yview_scroll(int(-1 * (event.delta / 120)), 'units')

    def _redraw_params(self, rows):
        """重建参数行；每格 Label 按 wraplength 自动换行，行高随之增加。"""
        for w in self.rows_frame.winfo_children():
            w.destroy()
        self._row_widgets = []
        self._sel_row = None
        for i, row in enumerate(rows):
            bg = '#ffffff' if i % 2 == 0 else '#fafafa'
            line = tk.Frame(self.rows_frame, bg=bg)
            line.pack(fill='x')
            # columnconfigure(minsize) 固定像素列宽；Label 不设 width，靠 wraplength 换行撑高
            for c, w in enumerate(self._col_widths):
                line.grid_columnconfigure(c, minsize=w, weight=0)
            labels = []
            for c, (text, w) in enumerate(zip(row, self._col_widths)):
                lbl = tk.Label(line, text=str(text), wraplength=w - 10,
                               justify='left', anchor='nw', bg=bg,
                               font=self._cell_font, padx=4, pady=3)
                lbl.grid(row=0, column=c, sticky='nw')
                lbl.bind('<Button-1>', lambda e, k=i: self._select_row(k))
                labels.append(lbl)
            line.bind('<Button-1>', lambda e, k=i: self._select_row(k))
            self._row_widgets.append((line, labels))
        if self._row_widgets:
            self._select_row(0)

    def _select_row(self, idx):
        """点击行高亮（蓝色），替代原 Treeview 的选中态。"""
        for i, (line, labels) in enumerate(self._row_widgets):
            bg = '#dceaf7' if i == idx else ('#ffffff' if i % 2 == 0 else '#fafafa')
            line.configure(bg=bg)
            for lbl in labels:
                lbl.configure(bg=bg)
        self._sel_row = idx

    def _poll(self):
        if self._closed:
            return
        try:
            self._sync()
        except tk.TclError:
            self._closed = True
            return
        self.win.after(150, self._poll)

    def _read_params(self):
        view = self._current()
        if view is None:
            messagebox.showwarning('提示', '当前没有已连接的设备页签', parent=self.win)
            return
        if not is_ble_param_supported(view.partno):
            messagebox.showwarning(
                '不支持', '当前设备 %s 不是 91 系列 Locator，协议不支持 BLE 参数读取' % (
                    view.partno or '（PART_NO 未识别）'), parent=self.win)
            return
        frame = build_88_query_frame(view.partno)
        if frame is None:
            messagebox.showwarning('提示', '当前设备尚未识别 PART_NO，无法构造读取帧',
                                   parent=self.win)
            return
        if view.send_bytes(frame):
            self.sys_q.put(('sys', '读取BLE 参数 -> %s [%s]' % (view.addr, view.partno)))

    def _set_param(self):
        view = self._current()
        if view is None:
            messagebox.showwarning('提示', '当前没有已连接的设备页签', parent=self.win)
            return
        if not view.partno:
            messagebox.showwarning('提示', '当前设备尚未识别 PART_NO，无法设置参数',
                                   parent=self.win)
            return
        if not is_ble_param_supported(view.partno):
            messagebox.showwarning(
                '不支持', '当前设备 %s 不是 91 系列 Locator，协议不支持 BLE 参数设置' % (
                    view.partno, ), parent=self.win)
            return
        label = self.set_param_var.get()
        try:
            index = int(label.split()[0], 16)
        except (ValueError, IndexError):
            messagebox.showwarning('提示', '请先选择要设置的参数', parent=self.win)
            return
        raw = self.set_value_entry.get().strip()
        try:
            params = bytes.fromhex(raw)
        except ValueError as e:
            messagebox.showerror('输入错误', 'HEX 格式错误: %s' % e, parent=self.win)
            return
        expect = BLE_PARAM_SPEC[index][1]
        if len(params) != expect:
            messagebox.showwarning(
                '输入错误',
                '%s 需要 %d 字节，当前输入 %d 字节' % (
                    BLE_PARAM_SPEC[index][0], expect, len(params)),
                parent=self.win)
            return
        frame = build_89_set_frame(view.partno, index, params)
        if view.send_bytes(frame):
            self.sys_q.put(('sys', '设置BLE参数 -> %s [%s] %s = %s' % (
                view.addr, view.partno, label, params.hex().upper())))

    def close(self):
        self._closed = True
        try:
            self.win.destroy()
        except tk.TclError:
            pass


# ==================== 自动更新（GitHub Releases） ====================
def _ver_key(s):
    """'v1.2' / '1.2.0' / 'V01.03' → 可比较整数元组；末尾 0 视为同版本。"""
    nums = [int(x) for x in re.findall(r'\d+', str(s or ''))]
    while len(nums) > 1 and nums[-1] == 0:
        nums.pop()
    return tuple(nums) if nums else (0,)


def check_update(timeout=15):
    """查询最新 Release。返回 dict(tag,url,size,notes,newer)；newer=远端版本>本地。"""
    req = urllib.request.Request(UPDATE_API, headers={
        'User-Agent': 'NetDebugger/%s' % VERSION,
        'Accept': 'application/vnd.github+json',
    })
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = json.loads(r.read().decode('utf-8'))
    assets = data.get('assets') or []
    exes = [a for a in assets
            if str(a.get('name', '')).lower().endswith('.exe')
            and '.update.exe' not in str(a.get('name', '')).lower()]
    if not exes:
        raise ValueError('最新 Release 里没有 .exe 附件。')
    exes.sort(key=lambda a: ('netdebugger' not in str(a.get('name', '')).lower(),
                             str(a.get('name', ''))))
    a = exes[0]
    tag = str(data.get('tag_name') or '')
    return dict(tag=tag, name=a.get('name', ''), url=a['browser_download_url'],
                size=int(a.get('size') or 0),
                notes=str(data.get('body') or '')[:400],
                newer=_ver_key(tag) > _ver_key(VERSION))


def _valid_exe(path, expect_size):
    """校验 PE(MZ 头) + 大小，防止镜像返回错误页被当成新版本。"""
    if not os.path.isfile(path):
        return False
    if expect_size and os.path.getsize(path) != expect_size:
        return False
    try:
        with open(path, 'rb') as f:
            return f.read(2) == b'MZ'
    except OSError:
        return False


def download_update(url, dest, progress=None, timeout=60, expect_size=0, status=None):
    """多源下载：国内镜像依次尝试，最后回退 GitHub 原地址；校验 MZ 头 + 大小。"""
    tmp = dest + '.part'
    urls = [(m + url, m.rstrip('/')) for m in UPDATE_MIRRORS]
    urls.append((url, 'GitHub'))
    last_err = None
    for u, label in urls:
        if status:
            status('正在从 %s 下载…' % label)
        if progress:
            progress(0, expect_size)
        try:
            req = urllib.request.Request(u, headers={
                'User-Agent': 'NetDebugger/%s' % VERSION})
            with urllib.request.urlopen(req, timeout=timeout) as r, open(tmp, 'wb') as f:
                total = int(r.headers.get('Content-Length') or 0) or expect_size
                done = 0
                while True:
                    chunk = r.read(64 * 1024)
                    if not chunk:
                        break
                    f.write(chunk)
                    done += len(chunk)
                    if progress:
                        progress(done, total)
            if not _valid_exe(tmp, expect_size):
                raise ValueError('下载内容不是有效的 exe（镜像可能返回错误页或旧文件）')
            os.replace(tmp, dest)
            if status:
                status('下载完成（来源：%s）' % label)
            return done
        except Exception as e:
            last_err = e
            try:
                if os.path.exists(tmp):
                    os.remove(tmp)
            except OSError:
                pass
    raise RuntimeError('所有下载源均失败，最后一次错误：%s' % last_err)


def _write_update_bat(exe_path, new_path, pid, version=None):
    """自替换脚本：等旧 exe 可独占 → 移为历史备份 → 新 exe 就位 → 重启 → 删自身。"""
    ver = version or VERSION
    tmpdir = tempfile.gettempdir()
    bat = os.path.join(tmpdir, '_netdebugger_update_%d.bat' % pid)
    exe_dir = os.path.dirname(exe_path).replace('\\', '/')
    log = '%s/netdebugger_update_error.log' % tmpdir.replace('\\', '/')
    lines = [
        '@echo off',
        'set "OLD=%s"' % exe_path,
        'set "NEW=%s"' % new_path,
        'set "BASE=%s/NetDebugger.v%s.exe.bak"' % (exe_dir, ver),
        'set "LOG=%s"' % log,
        'set "BAK=%BASE%"',
        'if not exist "%BAK%" goto wait',
        'set /a N=0',
        ':next',
        'set /a N+=1',
        'set "BAK=%BASE%.%N%"',
        'if exist "%BAK%" if %N% LSS 99 goto next',
        ':wait',
        'set /a TRY=0',
        ':waitloop',
        'move /Y "%OLD%" "%BAK%" >nul 2>nul',
        'if not errorlevel 1 goto install',
        'set /a TRY+=1',
        'if %TRY% GTR 90 goto giveup',
        'ping -n 2 127.0.0.1 >nul',
        'goto waitloop',
        ':install',
        'move /Y "%NEW%" "%OLD%" >nul 2>nul',
        'if not errorlevel 1 goto done',
        'move /Y "%BAK%" "%OLD%" >nul 2>nul',
        'echo move NEW to OLD failed, rolled back at %DATE% %TIME% > "%LOG%"',
        'del "%~f0"',
        'exit /b 1',
        ':done',
        'start "" "%OLD%"',
        'del "%~f0"',
        'exit /b 0',
        ':giveup',
        'echo old exe still locked after timeout at %DATE% %TIME% > "%LOG%"',
        'del "%~f0"',
        'exit /b 1',
    ]
    with open(bat, 'w', encoding='ascii', newline='\r\n') as f:
        f.write('\r\n'.join(lines) + '\r\n')
    return bat


def apply_update(new_path):
    """启动自替换脚本并关闭当前进程。源码模式不支持，抛异常。"""
    if not getattr(sys, 'frozen', False):
        raise ValueError('源码运行模式不支持自动替换自身，请用打包后的 exe 更新。')
    exe = os.path.abspath(sys.executable)
    bat = _write_update_bat(exe, os.path.abspath(new_path), os.getpid(), VERSION)
    subprocess.Popen(['cmd', '/c', bat],
                     creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    return bat


class _Tooltip:
    """轻量悬浮提示：鼠标停在控件上 0.5 秒后显示一行说明。"""
    def __init__(self, widget, text):
        self.widget = widget
        self.text = text
        self.tip = None
        self._after = None
        widget.bind('<Enter>', self._on_enter)
        widget.bind('<Leave>', self._on_leave)
        widget.tooltip = self

    def set_text(self, text):
        self.text = text

    def _on_enter(self, event):
        self._after = self.widget.after(500, self._show)

    def _show(self):
        if self.tip or not self.widget.winfo_exists():
            return
        x = self.widget.winfo_rootx() + 10
        y = self.widget.winfo_rooty() + self.widget.winfo_height() + 4
        self.tip = tk.Toplevel(self.widget)
        self.tip.wm_overrideredirect(True)
        self.tip.wm_geometry('+%d+%d' % (x, y))
        tk.Label(self.tip, text=self.text, bg='#ffffe0', relief='solid',
                 borderwidth=1, font=('Tahoma', 8)).pack(ipadx=4, ipady=2)

    def _on_leave(self, event):
        if self._after:
            self.widget.after_cancel(self._after)
            self._after = None
        if self.tip:
            self.tip.destroy()
            self.tip = None


class App:
    def __init__(self, root):
        self.root = root
        self._last_title = ''
        # 窗口按屏幕自适应：不超过工作区，留出任务栏余量并居中。
        # 避免低分辨率屏上底部发送区被挤出窗口。
        sw, sh = self.root.winfo_screenwidth(), self.root.winfo_screenheight()
        win_w = min(1100, max(760, sw - 40))
        win_h = min(860, max(560, sh - 100))
        x = max(0, (sw - win_w) // 2)
        y = max(0, (sh - win_h) // 2)
        geom = '%dx%d+%d+%d' % (win_w, win_h, x, y)
        self.root.geometry(geom)
        self.q = queue.Queue()
        self.log_mgr = LogManager(LOG_DIR)
        self.hb_enabled = False   # 回复心跳勾选状态（普通 bool，供网络线程安全读取）
        self.hold_scroll = False  # 保持滚动位置勾选状态
        self.tcp = TCPServer('0.0.0.0', DEFAULT_TCP_PORT, self.q, self.log_mgr,
                             hb_enabled_cb=lambda: self.hb_enabled)
        self._update_title()
        self._build_ui()
        self.root.protocol('WM_DELETE_WINDOW', self._on_close)
        self.root.after(UI_POLL_MS, self._poll)
        # 隐藏构建过程（含网卡查询），布局算完后一次性以最终尺寸显示，避免先闪小窗再放大
        self.root.update_idletasks()
        self.root.deiconify()
        self.root.geometry(geom)

    def _build_ui(self):
        # 顶部全局栏：左起依次排布，相邻控件间距统一 GAP
        bar = ttk.Frame(self.root)
        bar.pack(fill='x', padx=6, pady=6)
        GAP = 6

        self.hb_var = tk.BooleanVar(value=False)
        ttk.Button(bar, text='刷新IP', command=self._refresh_ips, width=6).pack(
            side='left', padx=(0, GAP))

        ttk.Label(bar, text='绑定网卡:').pack(side='left')
        self.bind_var = tk.StringVar(value='0.0.0.0（全部网卡）')
        self.bind_combo = ttk.Combobox(bar, textvariable=self.bind_var,
                                       state='readonly', width=22)
        self.bind_combo.pack(side='left', padx=(2, GAP))
        self.bind_combo.bind('<<ComboboxSelected>>', self._apply_bind_color)

        ttk.Label(bar, text='TCP 端口:').pack(side='left')
        self.port_var = tk.StringVar(value=str(DEFAULT_TCP_PORT))
        ttk.Entry(bar, textvariable=self.port_var, width=7).pack(side='left', padx=(2, GAP))
        self.tcp_btn = ttk.Button(bar, text='启动服务', command=self._toggle_tcp, width=11)
        self.tcp_btn.pack(side='left', padx=(0, GAP))
        ttk.Button(bar, text='扫描IP', command=self._open_ip_scanner,
                   width=6).pack(side='left', padx=(0, GAP))

        self.hold_var = tk.BooleanVar(value=False)
        style = ttk.Style()
        style.configure('HoldOff.TButton', foreground='#555555')
        style.configure('HoldOn.TButton', foreground='#0066cc')
        self.hold_btn = ttk.Button(bar, text='锁滚', width=6,
                                   style='HoldOff.TButton',
                                   command=self._on_hold_toggle)
        self.hold_btn.pack(side='left', padx=(0, GAP))
        _Tooltip(self.hold_btn, '保持滚动位置：已关闭（点击开启）')
        self.snap_btn = ttk.Button(bar, text='截图', width=6,
                                   command=self._on_screenshot)
        self.snap_btn.pack(side='left', padx=(0, GAP))
        ttk.Button(bar, text='版本记录', width=10,
                   command=self.on_version_history).pack(side='left', padx=(0, GAP))
        self.btn_update = ttk.Button(bar, text='检查更新', width=10,
                                     command=self.on_update)
        self.btn_update.pack(side='left')
        self._updating = False
        self._refresh_ips()

        # 设备标签页：连接自动建页签、掉线自动删除
        self.net_tabs = NetTabs(
            self.root,
            send_cb=lambda addr, data: self.tcp.send(addr, data),
            list_clients_cb=self.tcp.list_clients,
            hold_scroll_cb=lambda: self.hold_scroll)
        self.net_tabs.pack(fill='both', expand=True, padx=6, pady=(0, 6))

        # 底部：BLE 参数入口（点击弹出独立窗口「校准蓝牙参数设置」）
        quick_bar = ttk.Frame(self.root)
        quick_bar.pack(fill='x', padx=6, pady=(2, 6))
        ttk.Button(quick_bar, text='BLE 参数', width=12,
                   command=self._open_ble_params).pack(side='left')
        ttk.Checkbutton(quick_bar, text='回复心跳', variable=self.hb_var,
                        command=self._on_hb_toggle).pack(side='left', padx=(8, 2))
        self.ble_win = None   # 参数窗口单实例

    def _open_ip_scanner(self):
        """弹出独立 IP 扫描窗口（多个实例各自独立，互不干扰）"""
        IPScannerWindow(self.root)

    def _open_ble_params(self):
        """打开独立参数窗口（单实例复用），内容跟随当前选中标签页。"""
        if self.ble_win is not None and not self.ble_win._closed:
            try:
                self.ble_win.win.lift()
                self.ble_win.win.focus_force()
                self.ble_win._sync(force=True)
                return
            except tk.TclError:
                pass
        self.ble_win = BleParamWindow(self.root, self.net_tabs, self.q)

    def _on_hb_toggle(self):
        self.hb_enabled = bool(self.hb_var.get())
        self.q.put(('sys', '回复心跳已%s' % ('开启' if self.hb_enabled else '关闭')))

    def _on_hold_toggle(self):
        self.hold_scroll = not self.hold_scroll
        self.hold_var.set(self.hold_scroll)
        self.hold_btn.configure(style='HoldOn.TButton' if self.hold_scroll else 'HoldOff.TButton')
        self.hold_btn.tooltip.set_text('保持滚动位置：%s（点击%s）' % (
            '已开启' if self.hold_scroll else '已关闭',
            '关闭' if self.hold_scroll else '开启'))
        self.q.put(('sys', '保持滚动位置已%s' % ('开启' if self.hold_scroll else '关闭')))

    # ---- 版本记录 / 检查更新 ----
    def on_version_history(self):
        """弹窗显示版本记录。"""
        text = (
            'NetDebugger 版本记录\n'
            '────────────────────────\n'
            'V1.0.0  基础版本：TCP Server、设备页签显示/发送、\n'
            '        回复心跳、BLE 参数、IP 扫描\n'
            'V1.0.1  左侧设备列表改为原生 Treeview（无槽位，按\n'
            '        IP:PORT 标识）；最大连接 512；标题栏显示\n'
            '        版本与实时连接数；绑定网卡下拉区分\n'
            '        LAN/WLAN/虚拟并标色；回复心跳移至 BLE 参数\n'
            '        右侧；启动不再闪小窗；新增检查更新与版本记录\n'
        )
        messagebox.showinfo('版本记录', text, parent=self.root)

    def on_update(self):
        if self._updating:
            return
        self._updating = True
        self.btn_update.configure(state='disabled')
        threading.Thread(target=self._update_worker, daemon=True).start()

    def _update_worker(self):
        try:
            self.q.put(('update_ck', check_update()))
        except urllib.error.HTTPError as e:
            self.q.put(('update_err',
                        '检查失败：GitHub 返回 HTTP %s。若该仓库还没有 Release，先按发布步骤建一个。' % e.code))
        except Exception as e:
            self.q.put(('update_err', '检查更新失败：%s' % e))

    def _dl_worker(self, url, path, size=0):
        try:
            n = download_update(url, path, expect_size=size)
            self.q.put(('update_dl_done', path, n))
        except Exception as e:
            self.q.put(('update_err', '下载失败：%s' % e))

    def _apply_update_ck(self, info):
        if not info['newer']:
            self._updating = False
            self.btn_update.configure(state='normal')
            messagebox.showinfo('检查更新',
                                '已是最新版本 v%s（远端 %s）。' % (VERSION, info['tag']),
                                parent=self.root)
            return
        mb = '发现新版本 %s（当前 v%s），是否下载并更新？\n\n附件：%s（%.1f MB）' % (
            info['tag'], VERSION, info['name'], info['size'] / 1048576.0)
        if info['notes']:
            mb += '\n\n更新说明：\n%s' % info['notes']
        if not messagebox.askyesno('检查更新', mb, parent=self.root):
            self._updating = False
            self.btn_update.configure(state='normal')
            return
        dest = os.path.join(os.path.dirname(os.path.abspath(sys.executable)),
                            '%s.update.exe' % info['name'])
        threading.Thread(target=self._dl_worker,
                         args=(info['url'], dest, info['size']), daemon=True).start()

    def _apply_update_done(self, path, n):
        try:
            apply_update(path)
        except Exception as e:
            self._updating = False
            self.btn_update.configure(state='normal')
            messagebox.showerror('更新失败', str(e), parent=self.root)
            return
        self.tcp.stop()
        self.log_mgr.shutdown()
        self.root.destroy()

    def _apply_update_err(self, msg):
        self._updating = False
        self.btn_update.configure(state='normal')
        messagebox.showerror('检查更新', msg, parent=self.root)

    def _on_screenshot(self):
        """截取整个窗口放入剪贴板，可直接 Ctrl+V 粘贴"""
        ok, err = capture_window_to_clipboard(self.root)
        if ok:
            self.q.put(('sys', '截图已复制到剪贴板，可直接粘贴'))
        else:
            messagebox.showerror('截图失败', err, parent=self.root)

    def _toggle_tcp(self):
        if self.tcp.running:
            self.net_tabs.freeze()   # 停止服务前冻结标签页，保留最后一屏
            self.tcp.stop()
            self.tcp_btn.configure(text='启动服务')
        else:
            try:
                port = int(self.port_var.get())
            except ValueError:
                messagebox.showerror('错误', '端口必须是数字')
                return
            self.tcp.port = port
            self.tcp.host = self._parse_bind_ip(self.bind_var.get())
            ok, err = self.tcp.start()
            if ok:
                self.net_tabs.unfreeze()   # 重新启动，恢复正常同步
                self.tcp_btn.configure(text='停止服务')
            else:
                messagebox.showerror('错误', err, parent=self.root)

    @staticmethod
    def _parse_bind_ip(text):
        """从下拉选项里提取 IP；无 IP（如全部网卡）返回 0.0.0.0。"""
        m = re.search(r'\d+\.\d+\.\d+\.\d+', text or '')
        return m.group(0) if m else '0.0.0.0'

    def _apply_bind_color(self, event=None):
        """按当前绑定网卡类型给下拉框文字着色。"""
        ip = self._parse_bind_ip(self.bind_var.get())
        kind = getattr(self, '_ip_types', {}).get(ip)
        color = NIC_COLOR.get(kind)
        try:
            self.bind_combo.configure(foreground=color or '#000000')
        except tk.TclError:
            pass

    def _refresh_ips(self):
        ips = get_local_ips()
        self._ip_types = get_local_ip_types()
        order = {'LAN': 0, 'WLAN': 1, 'VIRTUAL': 2}

        def kind_of(ip):
            k = self._ip_types.get(ip)
            return k if k is not None else (
                'VIRTUAL' if ip.startswith(('198.18.', '169.254.', '127.')) else 'LAN')

        ips.sort(key=lambda ip: order[kind_of(ip)])
        options = ['0.0.0.0（全部网卡）']
        for i, ip in enumerate(ips):
            options.append('%s %s%s' % (NIC_TAG[kind_of(ip)], ip, '（主）' if i == 0 else ''))
        cur_ip = self._parse_bind_ip(self.bind_var.get())
        self.bind_combo['values'] = options
        if not any(self._parse_bind_ip(o) == cur_ip for o in options):
            self.bind_var.set(options[0])
        self._apply_bind_color()

    def _write_sys(self, msg):
        """系统消息写入 logs/日期/小时/system.log（界面不再显示）"""
        try:
            now = datetime.datetime.now()
            hour_dir = os.path.join(LOG_DIR, now.strftime('%Y%m%d'), now.strftime('%H'))
            os.makedirs(hour_dir, exist_ok=True)
            path = os.path.join(hour_dir, 'system.log')
            with open(path, 'a', encoding='utf-8') as f:
                f.write('%s %s\n' % (now.strftime('%Y-%m-%d %H:%M:%S'), msg))
        except OSError:
            pass

    def _poll(self):
        for _ in range(2000):
            try:
                msg = self.q.get_nowait()
            except queue.Empty:
                break
            kind = msg[0]
            if kind == 'data':
                _, name, direction, data = msg
                self.net_tabs.queue_data(name, direction, data)
            elif kind == 'status':
                pass   # 只打标记，循环结束后统一同步一次，避免重连风暴时反复重绘
            elif kind == 'params':
                _, name, rows = msg
                self.net_tabs.set_params(name, rows)
            elif kind == 'sys':
                self._write_sys(msg[1])
            elif kind == 'update_ck':
                self._apply_update_ck(msg[1])
            elif kind == 'update_dl_done':
                self._apply_update_done(msg[1], msg[2])
            elif kind == 'update_err':
                self._apply_update_err(msg[1])
        self.net_tabs.sync_clients()
        self.net_tabs.flush_display()
        self._update_title()
        self.root.after(UI_POLL_MS, self._poll)

    def _update_title(self):
        """标题栏实时显示当前 TCP 连接数。"""
        with self.tcp.lock:
            n = len(self.tcp.clients)
        title = '网络调试助手 V%s  |  TCP Server x%d' % (VERSION, n)
        if title != self._last_title:
            self._last_title = title
            self.root.title(title)

    def _on_close(self):
        if not messagebox.askokcancel('退出', '退出将断开所有连接，日志已自动保存。继续？'):
            return
        self.tcp.stop()
        self.log_mgr.shutdown()
        self.root.destroy()


def _enable_dpi_awareness():
    """让进程感知 DPI：tkinter 坐标与屏幕物理像素一致，截图 bbox 不再偏移。
    必须在创建 Tk 窗口之前调用。"""
    if sys.platform != 'win32':
        return
    import ctypes
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)   # SYSTEM_DPI_AWARE
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


if __name__ == '__main__':
    _enable_dpi_awareness()
    root = tk.Tk()
    root.withdraw()   # 先隐藏，等 App 构建完再显示
    try:
        root.iconbitmap(_res_path('app.ico'))
    except Exception:
        pass
    App(root)
    root.mainloop()
