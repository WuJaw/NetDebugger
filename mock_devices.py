# -*- coding: utf-8 -*-
"""本地虚拟基站模拟器：用于验证 NetDebugger 左侧设备列表的显示效果。

先运行 run_net.bat 启动网络调试助手（默认监听 0.0.0.0:9000），
再运行本脚本：python mock_devices.py --count 8

每台虚拟设备绑定不同回环源地址 127.0.0.2~127.0.0.254，
避免被 NetDebugger 按同 IP 归并，最多 253 台。
"""

import argparse
import select
import socket
import sys
import threading
import time


def crc16_ccitt(data):
    """CRC-16/CCITT 双反射，0x1021，init=0，xorout=0（与 NetDebugger 一致）"""
    crc = 0
    for b in data:
        b = int('{:08b}'.format(b)[::-1], 2)
        crc ^= (b << 8) & 0xFFFF
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return int('{:016b}'.format(crc)[::-1], 2) & 0xFFFF


def make_frame(cmd, part_no, src, tail=b'\x00' * 4):
    """构造合法帧：3E | len | cmd | part4 | src4 | tail4 | crc2 | 3F"""
    body = bytes([0x0D, cmd]) + part_no + src + tail[:4]
    crc = crc16_ccitt(body)
    return bytes([0x3E]) + body + bytes([crc >> 8, crc & 0xFF, 0x3F])


def make_heartbeat(part_no, version):
    """心跳 E0 帧（18 字节）：3E 10 E0 [BS4] [src4] [Version4] [CRC2] 3F"""
    body = bytes([0x10, 0xE0]) + part_no + part_no + version
    crc = crc16_ccitt(body)
    return bytes([0x3E]) + body + bytes([crc >> 8, crc & 0xFF, 0x3F])


def device_worker(idx, host, port, interval, stop_evt, quiet=False):
    src_ip = '127.0.0.%d' % (idx + 2)
    part_no = bytes.fromhex('9140%04X' % (0x1000 + idx))
    name = 'DEV%02d (%s)' % (idx + 1, part_no.hex().upper())

    def log(msg):
        if not quiet:
            print(msg, flush=True)

    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind((src_ip, 0))
        s.settimeout(1.0)
        s.connect((host, port))
    except OSError as e:
        log('[%s] 连接失败: %s' % (name, e))
        s.close()
        return

    log('[%s] 已连接 %s:%d (源 %s)' % (name, host, port, src_ip))
    seq = 0
    try:
        # 首包带 PART_NO，让 NetDebugger 识别并写入对应设备行/日志
        s.sendall(make_frame(0x88, part_no, part_no))
        while not stop_evt.is_set():
            seq += 1
            # 交替发心跳与业务帧；开心跳自动回复时能看到 RX/TX 成对
            if seq % 2 == 1:
                pkt = make_heartbeat(part_no, bytes([0x01, 0x00, 0x00, seq & 0xFF]))
            else:
                pkt = make_frame(0x27, part_no, part_no,
                                 bytes([0x00, 0x00, 0x00, seq & 0xFF]))
            try:
                s.sendall(pkt)
            except OSError:
                break
            r, _, _ = select.select([s], [], [], 0.2)
            if r:
                try:
                    reply = s.recv(4096)
                    if not reply:
                        break
                    log('[%s] 收到回复: %s' % (name, reply.hex(' ').upper()))
                except OSError:
                    break
            stop_evt.wait(interval)
    finally:
        s.close()
        log('[%s] 断开' % name)


def main():
    ap = argparse.ArgumentParser(description='NetDebugger 本地虚拟设备模拟器')
    ap.add_argument('--count', type=int, default=8, help='虚拟设备数量 (1~253，默认 8)')
    ap.add_argument('--host', default='127.0.0.1', help='NetDebugger 监听地址 (默认 127.0.0.1)')
    ap.add_argument('--port', type=int, default=9000, help='NetDebugger 监听端口 (默认 9000)')
    ap.add_argument('--interval', type=float, default=2.0, help='发帧间隔秒 (默认 2.0)')
    args = ap.parse_args()

    count = max(1, min(253, args.count))
    print('启动 %d 台虚拟设备 -> %s:%d，Ctrl+C 退出' % (count, args.host, args.port),
          flush=True)
    stop_evt = threading.Event()
    threads = []
    try:
        for i in range(count):
            t = threading.Thread(target=device_worker,
                                 args=(i, args.host, args.port, args.interval, stop_evt),
                                 daemon=True)
            t.start()
            threads.append(t)
            time.sleep(0.03)     # 错开连接，便于观察逐个上线
        while not stop_evt.is_set():
            time.sleep(0.5)
    except KeyboardInterrupt:
        print('\n正在退出...', flush=True)
    finally:
        stop_evt.set()
        for t in threads:
            t.join(timeout=2)
    print('已停止' , flush=True)


if __name__ == '__main__':
    main()
