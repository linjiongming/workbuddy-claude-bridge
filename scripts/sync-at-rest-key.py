#!/usr/bin/env python3
"""确保网关 config.json 的 accounts.atRestKeys 可用（开机自维护）。

做三件事：
  1. 用 config.json 里已有的 atRestKeys 试着解一份加密的 WorkBuddy 凭据；
     解得开就直接退出（不碰内存，秒级完成）。
  2. 解不开 / 没配密钥 → 从运行中的 WorkBuddy 进程里捞 build key
     （调用同目录的 extract-at-rest-key.py）。
  3. 把新密钥写回 config.local.json（不进仓库），再验证一次能否解开。

退出码：0 = 密钥可用，或已写入配置（可能还需等 WorkBuddy 写盘）；1 = 没捞到/写不进去。
"""
from __future__ import annotations

import base64
import binascii
import importlib.util
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
GATEWAY = HERE.parent / "workbuddy-anthropic-gateway"
CONFIG = GATEWAY / "config.json"
# 机器相关的 build key 只写本机覆盖文件，永不进仓库
LOCAL_CONFIG = GATEWAY / "config.local.json"

AUTH_DIRS = [
    Path(os.environ.get("APPDATA", "")) / "CodeBuddyExtension" / "Data" / "Public" / "auth",
    Path(os.environ.get("LOCALAPPDATA", "")) / "CodeBuddyExtension" / "Data" / "Public" / "auth",
]
MAGIC = b"WB-AAD\0"


def _u32(n: int) -> bytes:
    return n.to_bytes(4, "big")


def _lp(s: str) -> bytes:
    raw = s.encode("utf-8")
    return _u32(len(raw)) + raw


def _aad(key_id: str, suite: int, label: str, code: int) -> bytes:
    return (
        MAGIC
        + bytes([1])
        + _lp(label)
        + _lp("sym-v1")
        + _u32(suite)
        + _lp(key_id)
        + bytes([code])
        + bytes([0])
        + bytes([0])
    )


def decrypt_field(value, keys: dict[str, bytes]) -> str | None:
    """解 workbuddy-desktop.info 里的 $wbEncrypted 字段；失败返回 None。"""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    if not isinstance(value, dict):
        return None
    raw = value.get("envelope")
    if not isinstance(raw, str):
        return None
    try:
        env = json.loads(base64.b64decode(raw))
    except (binascii.Error, json.JSONDecodeError, ValueError):
        return None
    key = keys.get(env.get("keyId", ""))
    if not key or len(key) != 32:
        return None
    suite = env.get("suite", 1)
    try:
        data = base64.b64decode(env["ciphertext"])
        nonce = base64.b64decode(env["nonce"])
        tag = base64.b64decode(env["authTag"])
    except (KeyError, binascii.Error):
        return None
    for label, code in (("WBEV1", 2), ("WBEF1", 1)):
        try:
            plain = AESGCM(key).decrypt(nonce, data + tag, _aad(env["keyId"], suite, label, code))
            return plain.decode("utf-8")
        except Exception:
            continue
    return None


def load_keys(cfg: dict) -> dict[str, bytes]:
    keys: dict[str, bytes] = {}
    for item in (cfg.get("accounts") or {}).get("atRestKeys") or []:
        try:
            raw = base64.b64decode(item.get("keyBase64", ""))
        except (binascii.Error, ValueError):
            continue
        if len(raw) == 32 and item.get("keyId"):
            keys[item["keyId"]] = raw
    return keys


def find_encrypted_info() -> Path | None:
    for d in AUTH_DIRS:
        if not d.is_dir():
            continue
        for f in sorted(d.glob("*.info")):
            try:
                text = f.read_bytes().decode("utf-8-sig", "replace")
            except OSError:
                continue
            if "wbEncrypted" in text:
                return f
    return None


def key_works(cfg: dict) -> bool:
    keys = load_keys(cfg)
    if not keys:
        return False
    info = find_encrypted_info()
    if info is None:
        # 目录里已没有加密文件（凭据已被替换成明文）：密钥留着无害，算可用
        return True
    try:
        data = json.loads(info.read_bytes().decode("utf-8-sig"))
    except (OSError, json.JSONDecodeError):
        return False
    auth = data.get("auth") if isinstance(data.get("auth"), dict) else data
    return decrypt_field(auth.get("accessToken"), keys) is not None


def extract_keys() -> list[dict]:
    spec = importlib.util.spec_from_file_location("extract_at_rest_key", HERE / "extract-at-rest-key.py")
    if spec is None or spec.loader is None:
        return []
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    found: list[dict] = []
    for pid in mod.find_workbuddy_pids():
        try:
            hits = mod.scan(pid)
        except SystemExit:
            continue
        for key_id, key_b64 in hits:
            item = {"keyId": key_id.decode(), "keyBase64": key_b64.decode()}
            if item not in found:
                found.append(item)
    return found


def main() -> int:
    try:
        import cryptography  # noqa: F401
    except ImportError:
        print("[key-sync] 缺少 cryptography：pip install cryptography", file=sys.stderr)
        return 1

    cfg = json.loads(CONFIG.read_text(encoding="utf-8-sig")) if CONFIG.exists() else {}
    local = json.loads(LOCAL_CONFIG.read_text(encoding="utf-8-sig")) if LOCAL_CONFIG.exists() else {}
    merged = json.loads(json.dumps(cfg))
    merged.setdefault("accounts", {}).update(local.get("accounts") or {})
    if key_works(merged):
        print("[key-sync] atRestKeys 可用，无需更新")
        return 0

    print("[key-sync] atRestKeys 缺失或已失效，尝试从 WorkBuddy 进程捞 build key…")
    keys = extract_keys()
    if not keys:
        print("[key-sync] 没捞到 build key（WorkBuddy 没在运行？）", file=sys.stderr)
        return 1

    local.setdefault("accounts", {})["atRestKeys"] = keys
    tmp = LOCAL_CONFIG.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(local, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp.replace(LOCAL_CONFIG)
    for k in keys:
        print(f"[key-sync] 写入 keyId={k['keyId']} -> {LOCAL_CONFIG.name}")

    merged.setdefault("accounts", {})["atRestKeys"] = keys
    if key_works(merged):
        print("[key-sync] 新密钥验证通过")
        return 0
    print(
        "[key-sync] 新密钥还解不开凭据（WorkBuddy 可能刚登录完/还没写盘）。"
        "配置已更新，网关会按 60s 重扫；下次开机再跑一次即可",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
