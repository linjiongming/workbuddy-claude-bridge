import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { createDecipheriv } from "node:crypto";
import type { AtRestKey, Config } from "./config.ts";

export type Credential = {
  uid: string;
  uin: string | null;
  nickname: string | null;
  accessToken: string;
  refreshToken: string | null;
  expiresAt: number | null;
  refreshExpiresAt: number | null;
  lastRefreshTime: number | null;
  domain: string | null;
  enterpriseId: string | null;
  sourcePath: string;
};

export type SkippedFile = { path: string; reason: string };

/** 桌面端加密信封的形状：{ $wbEncrypted: 1, envelope: base64(JSON) } */
type Envelope = {
  suite: number;
  keyId: string;
  nonce: string;
  authTag: string;
  ciphertext: string;
};

function isEncrypted(v: unknown): boolean {
  if (typeof v === "string") return v.includes("wbEncrypted");
  if (v && typeof v === "object" && !Array.isArray(v)) {
    const o = v as Record<string, unknown>;
    if (o.$wbEncrypted !== undefined || typeof o.envelope === "string") return true;
    return Object.keys(o).some((k) => k.toLowerCase().includes("encrypted"));
  }
  return false;
}

/** WB-AAD\0 / WBEV1(field) / WBEF1(file)：桌面端 AtRestCrypto 的认证上下文常量。 */
const MAGIC = Buffer.from("WB-AAD\0", "ascii");
const FRAMING = [
  { label: "WBEV1", code: 2 }, // field
  { label: "WBEF1", code: 1 }, // file
] as const;
const SCHEME = "sym-v1";

function u32(n: number): Buffer {
  const b = Buffer.allocUnsafe(4);
  b.writeUInt32BE(n);
  return b;
}

function lp(s: string): Buffer {
  const body = Buffer.from(s, "utf8");
  if (body.length === 0) throw new Error("empty authenticated string");
  return Buffer.concat([u32(body.length), body]);
}

function buildAad(keyId: string, suite: number, label: string, code: number): Buffer {
  return Buffer.concat([
    MAGIC,
    Buffer.from([1]),
    lp(label),
    lp(SCHEME),
    u32(suite),
    lp(keyId),
    Buffer.from([code]),
    Buffer.from([0]), // sequence 缺省
    Buffer.from([0]), // final 缺省
  ]);
}

function envelopeOf(value: Record<string, unknown>): Envelope | null {
  const raw = value.envelope;
  if (typeof raw !== "string") return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(Buffer.from(raw, "base64").toString("utf8"));
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
  const e = parsed as Record<string, unknown>;
  if (typeof e.keyId !== "string" || typeof e.nonce !== "string") return null;
  if (typeof e.authTag !== "string" || typeof e.ciphertext !== "string") return null;
  return {
    suite: typeof e.suite === "number" ? e.suite : 1,
    keyId: e.keyId,
    nonce: e.nonce,
    authTag: e.authTag,
    ciphertext: e.ciphertext,
  };
}

/** 用配置里的 at-rest 密钥解一个加密字段；GCM 认证失败即视为解不开（不做猜测）。 */
export function decryptField(value: unknown, keys: Map<string, Buffer>): string | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const env = envelopeOf(value as Record<string, unknown>);
  if (!env) return null;
  const key = keys.get(env.keyId);
  if (!key || key.length !== 32) return null;
  for (const framing of FRAMING) {
    try {
      const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(env.nonce, "base64"), {
        authTagLength: 16,
      });
      decipher.setAAD(buildAad(env.keyId, env.suite, framing.label, framing.code));
      decipher.setAuthTag(Buffer.from(env.authTag, "base64"));
      const plain = Buffer.concat([
        decipher.update(Buffer.from(env.ciphertext, "base64")),
        decipher.final(),
      ]);
      return plain.toString("utf8");
    } catch {
      // 换下一个 framing 再试；全失败则返回 null
    }
  }
  return null;
}

/** 令牌只接受裸字符串，或在配置了 at-rest 密钥时解密成功的信封。 */
function tokenString(v: unknown, keys: Map<string, Buffer>): string | null {
  if (typeof v === "string") return v.trim() || null;
  if (isEncrypted(v)) {
    const plain = decryptField(v, keys);
    if (plain) return plain.trim() || null;
    return null;
  }
  return null;
}

/** 展示用字段可以宽松些：字符串、数字、或包了一层的对象。 */
function displayString(v: unknown, keys: Map<string, Buffer>): string | null {
  if (typeof v === "string") return v.trim() || null;
  if (typeof v === "number") return String(v);
  if (isEncrypted(v)) {
    const plain = decryptField(v, keys);
    return plain ? plain.trim() || null : null;
  }
  if (v && typeof v === "object" && !Array.isArray(v)) {
    const o = v as Record<string, unknown>;
    for (const k of ["nickname", "name", "value", "text", "uid", "uin"]) {
      const inner = displayString(o[k], keys);
      if (inner) return inner;
    }
  }
  return null;
}

function num(v: unknown): number | null {
  if (typeof v === "number" && Number.isFinite(v)) return v;
  if (typeof v === "string" && v.trim() && Number.isFinite(Number(v))) return Number(v);
  return null;
}

export function parseInfo(
  text: string,
  sourcePath: string,
  keys: Map<string, Buffer> = new Map(),
): { credential: Credential | null; reason: string } {
  let json: Record<string, unknown>;
  try {
    json = JSON.parse(text.replace(/^﻿/, "")) as Record<string, unknown>;
  } catch {
    return { credential: null, reason: "JSON 解析失败" };
  }

  const account = (json.account ?? {}) as Record<string, unknown>;
  const nestedAuth = json.auth as Record<string, unknown> | undefined;
  const auth = nestedAuth && Object.keys(nestedAuth).length > 0 ? nestedAuth : json;

  const accessToken = tokenString(auth.accessToken, keys);
  if (!accessToken) {
    return {
      credential: null,
      reason: isEncrypted(auth.accessToken)
        ? "accessToken 为 $wbEncrypted 加密信封，但 accounts.atRestKeys 里没有可解开的密钥"
        : "accessToken 缺失或不是字符串",
    };
  }

  const uid =
    displayString(account.uid, keys) ??
    displayString(auth.uid, keys) ??
    displayString(account.uin, keys) ??
    displayString(auth.uin, keys);
  if (!uid) return { credential: null, reason: "缺少 uid" };

  const refreshExpiresAt = num(auth.refreshExpiresAt);
  if (refreshExpiresAt !== null && refreshExpiresAt < Date.now()) {
    return { credential: null, reason: "refreshToken 已过期" };
  }

  return {
    credential: {
      uid,
      uin: displayString(account.uin, keys),
      nickname: displayString(account.nickname, keys),
      accessToken,
      refreshToken: tokenString(auth.refreshToken, keys),
      expiresAt: num(auth.expiresAt),
      refreshExpiresAt,
      lastRefreshTime: num(auth.lastRefreshTime),
      domain: displayString(auth.domain, keys),
      enterpriseId: displayString(account.enterpriseId, keys) ?? displayString(auth.enterpriseId, keys),
      sourcePath,
    },
    reason: "",
  };
}

/** 越大越新鲜。用于同一 uid 多份凭据之间取舍。 */
function freshness(c: Credential): number {
  return c.lastRefreshTime ?? c.expiresAt ?? 0;
}

/** 有 refreshToken 的凭据更耐用，优先于单纯的新鲜度。 */
function score(c: Credential): number {
  return (c.refreshToken ? 1e15 : 0) + freshness(c);
}

const RESCAN_TTL_MS = 60_000;

export class AccountPool {
  cfg: Config;
  credentials: Credential[] = [];
  skipped: SkippedFile[] = [];
  /** 本进程内刷新出来的新令牌，键为 uid；重启后失效，靠重新扫描补上。 */
  refreshed: Map<string, string> = new Map();
  cursor = 0;
  scannedAt = 0;
  atRestKeys: Map<string, Buffer>;

  constructor(cfg: Config) {
    this.cfg = cfg;
    this.atRestKeys = new Map();
    for (const k of cfg.accounts.atRestKeys ?? []) this.addAtRestKey(k);
  }

  addAtRestKey(k: AtRestKey): void {
    try {
      const buf = Buffer.from(k.keyBase64, "base64");
      if (buf.length === 32) this.atRestKeys.set(k.keyId, buf);
    } catch {
      // 配置写错就当没配
    }
  }

  scan(force = false): void {
    if (!force && Date.now() - this.scannedAt < RESCAN_TTL_MS) return;

    const byUid = new Map<string, Credential>();
    const skipped: SkippedFile[] = [];

    const files: string[] = [...this.cfg.accounts.extraFiles];
    for (const dir of this.cfg.accounts.dirs) {
      if (!existsSync(dir)) continue;
      let names: string[];
      try {
        names = readdirSync(dir);
      } catch {
        continue;
      }
      for (const name of names) {
        if (!name.endsWith(".info")) continue;
        files.push(join(dir, name));
      }
    }

    for (const file of files) {
      if (!existsSync(file)) {
        skipped.push({ path: file, reason: "文件不存在" });
        continue;
      }
      let text: string;
      try {
        if (!statSync(file).isFile()) continue;
        text = readFileSync(file, "utf8");
      } catch (error) {
        skipped.push({ path: file, reason: `读取失败: ${String(error)}` });
        continue;
      }

      const { credential, reason } = parseInfo(text, file, this.atRestKeys);
      if (!credential) {
        skipped.push({ path: file, reason });
        continue;
      }

      const existing = byUid.get(credential.uid);
      if (!existing || score(credential) > score(existing)) {
        byUid.set(credential.uid, credential);
      }
    }

    this.credentials = [...byUid.values()];
    this.skipped = skipped;
    this.scannedAt = Date.now();
  }

  tokenFor(cred: Credential): string {
    return this.refreshed.get(cred.uid) ?? cred.accessToken;
  }

  /** preferred 可以是 uid、uin 或备注名（大小写不敏感）；否则按顺序轮询。 */
  pick(preferred?: string | null): Credential | null {
    this.scan();
    const list = this.credentials;
    if (list.length === 0) return null;

    if (preferred) {
      const needle = preferred.trim().toLowerCase();
      const hit = list.find(
        (c) =>
          c.uid.toLowerCase() === needle ||
          (c.uin ?? "").toLowerCase() === needle ||
          (c.nickname ?? "").toLowerCase() === needle,
      );
      if (hit) return hit;
    }

    const chosen = list[this.cursor % list.length];
    this.cursor = (this.cursor + 1) % Math.max(list.length, 1);
    return chosen;
  }

  label(cred: Credential): string {
    return cred.nickname ?? cred.uin ?? cred.uid.slice(0, 8);
  }

  /** 刷新令牌。成功则记录到内存覆盖层并返回新凭据。 */
  async refresh(cred: Credential): Promise<Credential | null> {
    const refreshToken = cred.refreshToken;
    if (!refreshToken) return null;

    const base = this.cfg.upstream.baseUrl.replace(/\/+$/, "");
    const url = base + this.cfg.upstream.refreshPath;

    let res: Response;
    try {
      res = await fetch(url, {
        method: "POST",
        headers: {
          "x-refresh-token": refreshToken,
          "x-auth-refresh-source": "plugin",
          "user-agent": "WorkBuddy",
        },
        signal: AbortSignal.timeout(20_000),
      });
    } catch {
      return null;
    }
    if (!res.ok) return null;

    let body: Record<string, unknown>;
    try {
      body = (await res.json()) as Record<string, unknown>;
    } catch {
      return null;
    }

    const code = num(body.code);
    if (code !== null && code !== 0 && code !== 200) return null;

    const data = (body.data ?? body) as Record<string, unknown>;
    const next = tokenString(data.accessToken, this.atRestKeys);
    if (!next) return null;

    this.refreshed.set(cred.uid, next);
    return {
      ...cred,
      accessToken: next,
      refreshToken: tokenString(data.refreshToken, this.atRestKeys) ?? cred.refreshToken,
      expiresAt: num(data.expiresAt) ?? cred.expiresAt,
    };
  }
}
