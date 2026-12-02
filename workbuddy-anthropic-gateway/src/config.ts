import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { randomBytes } from "node:crypto";

const here = dirname(fileURLToPath(import.meta.url));

export const ROOT = resolve(here, "..");
export const DATA_DIR = join(ROOT, "data");
export const CONFIG_PATH = join(ROOT, "config.json");
/** 本机专属覆盖：不进仓库（.gitignore 已忽略），用于放 atRestKeys 这类机器相关配置 */
export const LOCAL_CONFIG_PATH = join(ROOT, "config.local.json");

export type ModelsConfig = {
  default: string;
  map: Record<string, string>;
  fallbackOrder: string[];
};

export type UpstreamConfig = {
  baseUrl: string;
  chatPath: string;
  refreshPath: string;
  timeoutMs: number;
};

export type AtRestKey = {
  /** 桌面端信封里声明的 keyId（sha256(key) 前 16 位十六进制） */
  keyId: string;
  /** 32 字节裸密钥的 base64 */
  keyBase64: string;
};

export type AccountsConfig = {
  dirs: string[];
  extraFiles: string[];
  /** 解 WorkBuddy 桌面端 5.6+ 的 $wbEncrypted 信封所需；缺省则跳过加密文件 */
  atRestKeys: AtRestKey[];
};

export type Config = {
  port: number;
  host: string;
  models: ModelsConfig;
  upstream: UpstreamConfig;
  accounts: AccountsConfig;
  modelFallback: boolean;
  keepAliveMs: number;
  minMaxTokens: number;
};

/** 展开 %APPDATA% 这类 Windows 环境变量，以及开头的 ~ */
export function expandEnv(input: string): string {
  let out = input;
  const tilde = out.match(/^~(?=[\\/]|$)/);
  if (tilde && process.env.USERPROFILE) {
    out = process.env.USERPROFILE + out.slice(1);
  }
  out = out.replace(/%([A-Za-z_][A-Za-z0-9_]*)%/g, (whole, name: string) => {
    const v = process.env[name] ?? process.env[name.toUpperCase()];
    return v ?? whole;
  });
  return out;
}

const DEFAULTS: Config = {
  port: 8789,
  host: "127.0.0.1",
  models: {
    default: "deepseek-v4.1-flash",
    map: {
      "claude-opus": "deepseek-v4.1-flash",
      "claude-sonnet": "deepseek-v4.1-flash",
      "claude-haiku": "deepseek-v4.1-flash",
    },
    fallbackOrder: ["deepseek-v4.1-flash", "glm-5.3-flash", "hy3"],
  },
  upstream: {
    baseUrl: "https://copilot.tencent.com",
    chatPath: "/v2/chat/completions",
    refreshPath: "/v2/plugin/auth/token/refresh",
    timeoutMs: 300_000,
  },
  accounts: {
    dirs: [
      "%APPDATA%/CodeBuddyExtension/Data/Public/auth",
      "%LOCALAPPDATA%/CodeBuddyExtension/Data/Public/auth",
    ],
    extraFiles: [],
    atRestKeys: [],
  },
  modelFallback: true,
  keepAliveMs: 15_000,
  minMaxTokens: 8192,
};

function pick<T>(value: T | undefined, fallback: T): T {
  return value === undefined || value === null ? fallback : value;
}

function readJson(file: string): Record<string, unknown> | null {
  if (!existsSync(file)) return null;
  try {
    return JSON.parse(readFileSync(file, "utf8").replace(/^﻿/, "")) as Record<string, unknown>;
  } catch {
    return null;
  }
}

/** 深合并：对象递归合并，数组与标量直接覆盖（local 优先）。 */
function mergeDeep(base: Record<string, unknown>, override: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = { ...base };
  for (const [key, value] of Object.entries(override)) {
    const prev = out[key];
    if (
      value &&
      typeof value === "object" &&
      !Array.isArray(value) &&
      prev &&
      typeof prev === "object" &&
      !Array.isArray(prev)
    ) {
      out[key] = mergeDeep(prev as Record<string, unknown>, value as Record<string, unknown>);
    } else {
      out[key] = value;
    }
  }
  return out;
}

export function loadConfig(): Config {
  let raw: Partial<Config> = (readJson(CONFIG_PATH) ?? {}) as Partial<Config>;
  // config.local.json 覆盖 config.json：本机 build key、代理、端口等不需要提交的内容放这里
  const local = readJson(LOCAL_CONFIG_PATH);
  if (local) raw = mergeDeep(raw as Record<string, unknown>, local) as Partial<Config>;

  const models = raw.models ?? ({} as Partial<ModelsConfig>);
  const upstream = raw.upstream ?? ({} as Partial<UpstreamConfig>);
  const accounts = raw.accounts ?? ({} as Partial<AccountsConfig>);

  return {
    port: pick(raw.port, DEFAULTS.port),
    host: pick(raw.host, DEFAULTS.host),
    models: {
      default: pick(models.default, DEFAULTS.models.default),
      map: pick(models.map, DEFAULTS.models.map),
      fallbackOrder: pick(models.fallbackOrder, DEFAULTS.models.fallbackOrder),
    },
    upstream: {
      baseUrl: pick(upstream.baseUrl, DEFAULTS.upstream.baseUrl),
      chatPath: pick(upstream.chatPath, DEFAULTS.upstream.chatPath),
      refreshPath: pick(upstream.refreshPath, DEFAULTS.upstream.refreshPath),
      timeoutMs: pick(upstream.timeoutMs, DEFAULTS.upstream.timeoutMs),
    },
    accounts: {
      dirs: pick(accounts.dirs, DEFAULTS.accounts.dirs).map(expandEnv),
      extraFiles: pick(accounts.extraFiles, DEFAULTS.accounts.extraFiles).map(expandEnv),
      atRestKeys: pick(accounts.atRestKeys, DEFAULTS.accounts.atRestKeys),
    },
    modelFallback: pick(raw.modelFallback, DEFAULTS.modelFallback),
    keepAliveMs: pick(raw.keepAliveMs, DEFAULTS.keepAliveMs),
    minMaxTokens: pick(raw.minMaxTokens, DEFAULTS.minMaxTokens),
  };
}

const API_KEY_PATH = () => join(DATA_DIR, "api-key.txt");

/** 首次运行自动生成网关密钥；同时接受 Authorization: Bearer 与 x-api-key */
export function ensureApiKey(): string {
  mkdirSync(DATA_DIR, { recursive: true });
  const p = API_KEY_PATH();
  if (existsSync(p)) {
    const existing = readFileSync(p, "utf8").trim();
    if (existing) return existing;
  }
  const key = "sk-wb-" + randomBytes(24).toString("hex");
  writeFileSync(p, key + "\n", "utf8");
  return key;
}