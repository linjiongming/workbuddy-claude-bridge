#!/usr/bin/env python3
"""从正在运行的 WorkBuddy 桌面端进程里取出 at-rest 加密密钥（build key）。

背景
----
WorkBuddy 桌面端 5.6+ 把 auth/*.info 里的 accessToken / refreshToken 写成
`$wbEncrypted` 信封（AES-256-GCM，AAD 由 `WB-AAD\\0` 常量拼成）。解信封需要一个
"build key"：它在每次 WorkBuddy 大版本升级后可能变化，编译在 WorkBuddy-app.exe
里，由原生绑定 `electron.workbuddyStorage.loggerGet()` 返回给 JS 侧，桌面端再通过
IPC 下发给 CLI 子进程。

桌面端不落盘明文密钥，所以唯一的稳妥办法是在它运行时从
`daemon-app-server` 进程的堆里把那份 bootstrap JSON 读出来：

    {"version":1,"policy":"fields","symmetricKey":{"keyId":"...","keyBase64":"..."},...}

拿到后写进网关 config.json 的 accounts.atRestKeys，网关就能自己解桌面端信封了。

用法
----
    python scripts/extract-at-rest-key.py            # 自动找 WorkBuddy daemon 进程
    python scripts/extract-at-rest-key.py --pid 1234

输出示例
--------
    symmetricKey keyId=9127dea1b44020a7 keyBase64=x0qv...QFU=

说明
----
* 只读本机、同用户权限的进程内存（OpenProcess + ReadProcessMemory），不写入、不注入。
* 只打印 keyId / keyBase64，不打印其它内存内容。
* 需要以启动 WorkBuddy 的同一个 Windows 用户运行。
"""

from __future__ import annotations

import argparse
import ctypes
import ctypes.wintypes as wt
import json
import re
import subprocess
import sys

PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
MEM_COMMIT = 0x1000
PAGE_GUARD = 0x100
PAGE_NOACCESS = 0x01
CHUNK = 4 * 1024 * 1024
NEEDLE = b'keyBase64"'
KEY_B64 = re.compile(rb'keyBase64":"([A-Za-z0-9+/=]{44})"')
KEY_ID = re.compile(rb'keyId":"([0-9a-f]{16})"')
MAX_BYTES = 1500 * 1024 * 1024


class MBI(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wt.DWORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wt.DWORD),
        ("Protect", wt.DWORD),
        ("Type", wt.DWORD),
    ]


def _k32():
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.VirtualQueryEx.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.POINTER(MBI), ctypes.c_size_t]
    k.VirtualQueryEx.restype = ctypes.c_size_t
    k.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
    k.OpenProcess.restype = wt.HANDLE
    k.ReadProcessMemory.argtypes = [
        wt.HANDLE,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    k.ReadProcessMemory.restype = wt.BOOL
    return k


def find_workbuddy_pids() -> list[int]:
    """WorkBuddy-app.exe 的所有进程（daemon / main 里都可能留有 bootstrap 明文）。"""
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "Get-Process WorkBuddy-app -ErrorAction SilentlyContinue | "
             "Select-Object -ExpandProperty Id"],
            capture_output=True, text=True, timeout=60,
        ).stdout
    except Exception:
        return []
    return [int(x) for x in out.split() if x.strip().isdigit()]


def scan(pid: int) -> list[tuple[bytes, bytes]]:
    k32 = _k32()
    handle = k32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
    if not handle:
        raise SystemExit(f"OpenProcess 失败（pid={pid}，权限不足？）")
    addr = 0
    total = 0
    hits: list[tuple[bytes, bytes]] = []
    while total < MAX_BYTES:
        mbi = MBI()
        if not k32.VirtualQueryEx(handle, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)):
            break
        base = mbi.BaseAddress or 0
        size = mbi.RegionSize or 0
        addr = base + size
        if not size:
            break
        if mbi.State != MEM_COMMIT or (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)):
            continue
        if not (mbi.Protect & 0x06 or mbi.Protect & 0x40 or mbi.Protect & 0x80):
            continue
        offset = 0
        while offset < size:
            n = min(CHUNK, size - offset)
            buf = ctypes.create_string_buffer(n)
            got = ctypes.c_size_t(0)
            if k32.ReadProcessMemory(handle, ctypes.c_void_p(base + offset), buf, n, ctypes.byref(got)) and got.value:
                data = buf.raw[: got.value]
                total += len(data)
                if NEEDLE in data:
                    for m in KEY_B64.finditer(data):
                        start = max(0, m.start() - 400)
                        window = data[start: m.end()]
                        rel = m.start() - start
                        marks = {}
                        for name in (b'"symmetricKey"', b'"userKey"', b'"developerPublicKey"'):
                            idx = window.rfind(name)
                            if idx >= 0 and idx < rel:
                                marks[idx] = name
                        if not marks:
                            continue
                        nearest = marks[max(marks)]
                        if nearest != b'"symmetricKey"':
                            continue  # userKey / developerPublicKey 这类网关用不到
                        if rel - max(marks) > 400:
                            continue
                        ids = KEY_ID.findall(window)
                        if ids:
                            hits.append((ids[-1], m.group(1)))
            offset += n
    return hits


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pid", type=int, default=None)
    args = ap.parse_args()

    if sys.platform != "win32":
        print("只在 Windows 上需要（其它平台桌面端不用信封）", file=sys.stderr)
        return 2

    pids = [args.pid] if args.pid else find_workbuddy_pids()
    if not pids:
        print("没找到 WorkBuddy-app 进程，先把 WorkBuddy 桌面端启动起来", file=sys.stderr)
        return 1

    seen = set()
    for pid in pids:
        try:
            hits = scan(pid)
        except SystemExit:
            continue
        for key_id, key_b64 in hits:
            key_id = key_id.decode()
            key_b64 = key_b64.decode()
            if key_id in seen:
                continue
            seen.add(key_id)
            print(f"symmetricKey keyId={key_id} keyBase64={key_b64}")
            print('  -> 写进 config.json: "atRestKeys": [{"keyId": "%s", "keyBase64": "%s"}]' % (key_id, key_b64))

    if not seen:
        print("没扫到 bootstrap：确认 WorkBuddy 桌面端已登录并保持运行，再重试", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
