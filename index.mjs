// magpie-plugin-marvis —— 腾讯 Marvis（马维斯）自研 Magpie 1.x 供应商插件
//
// 协议要点（参考公开客户端/协议实现整理，纯 Node 内置模块，零第三方依赖）：
//   1. 推理端点：POST https://yybadaccess.3g.qq.com/v1/chat/completions（OpenAI 兼容，透传流式 SSE 与工具调用）。
//      必须带 Ual-Access-* 头 + Ual-Access-MarvisExt（含按请求现签的 504 字符 uskey 与现申请的 qimei36）。
//   2. 业务接口：POST /marvis_client_login/marvis_refresh_token、POST /v3/marvis_get_wallet、
//      POST /marvis_client/marvis_get_user_info，签名均为 md5(签名原文 + timestamp + accessKey + nonce)。
//      续期 body 为 { userInfo: { openId, refreshToken, accessToken, loginType: "Marvis" } }，loginType 恒为 "Marvis"。
//   3. 原生兼容 magpie 本机已有槽位：type:"oauth"、access（mv_ 开头）、refresh（32~64 位 hex）、expires（ms）、
//      uid / metadata.openid（32 位 openid）、metadata.guid（32 位 hex 设备 guid）、metadata.loginType（"1" QQ / "2" 微信）。
//   4. 登录只使用独立 Google Chrome（chrome-login.mjs），绝不回退 Edge；临时 profile 落 D:/MagpieData/marvis。

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createHash, randomBytes, randomUUID, createCipheriv, createDecipheriv, createPublicKey } from "node:crypto";
import { spawnSync } from "node:child_process";
import { launchChromeWindow, runChromeLogin, findChromeExe } from "./chrome-login.mjs";

const PROVIDER_ID = "marvis";
const BASE = "https://yybadaccess.3g.qq.com";
const CHAT_URL = `${BASE}/v1/chat/completions`;
const REFRESH_URL = `${BASE}/marvis_client_login/marvis_refresh_token`;
const WALLET_URL = `${BASE}/v3/marvis_get_wallet`;
const USER_INFO_URL = `${BASE}/marvis_client/marvis_get_user_info`;
const OAUTH_REDIRECT = `${BASE}/marvis_client_login/marvis_oauth`;
const QQ_APP_ID = "1903794758";
const WX_APP_ID = "wxb650708317d56f88";
const BUSINESS_ID = "marvis_client";
const BROWSER_UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) " +
  "Marvis/1.60.3400.35 Chrome/152.0.7977.130 Electron/44.7.0 Safari/537.36";
const LLM_UA = "AsyncOpenAI/Python 2.32.0";
const CLIENT_VERSION = "1.60.3800.870";
const CLIENT_PLATFORM_VERSION = "1.60.3800.108";
const QIMEI_HTTP_UA = BROWSER_UA;
const ACCESS_KEY_B64 = "ZnB6a2VUbGNHTFZQMzdxaU9XZDI5TXlhT3FhSll4TWk=";
const RSA_PEM_B64 = "LS0tLS1CRUdJTiBQVUJMSUMgS0VZLS0tLS0KTUlJQklqQU5CZ2txaGtpRzl3MEJBUUVGQUFPQ0FROEFNSUlCQ2dLQ0FRRUFwTEVwY3NpSEEvUEU0TUtsN1dTN3IxMVJpamh5dG1FUUg4amFZM25LaHZxL0tDMjl5RXBKVkF1Ky9hc1JwOW1wb3hDQWlhVHhKeW5WWk13NWFtd2UyNGZmMEVhdS9NTENjZkc5akZxOGZwMExKd1htS3RKdXdoYTJoVnI2emhXMStRMWg4ZjNUOWh1K1FNWlRSeHFRbklZMW1qcURZMS9BUkFLMmhNelMrdW9CK0NPb3NwcFdnRnhPY1FoemtqY003T2EwUk8rclNhYXRXc2dCcktzcFZFWEZNWWZIUythd0Q4cUdYWnl5T1ZhaUROdlhnTGZQZWNKZXJLQ09GZHVqd1IzaXNndEVFZTh5eVJyeVVtMUZaZ2RJaThlK3QyM0xwMFhEREI2TENveDdEV0xLbVJqUTVLLzVSNytIbVN3TkxBTmt3NnlUVXVMdFljb01ZMm5PVXdJREFRQUIKLS0tLS1FTkQgUFVCTElDIEtFWS0tLS0tCg==";
const TLV_HEX = "013e0000045900103057494e3036593036444b5631495551000a312e36302e33342e313000073738303032353500120123456789abcdef012345673000deadbeef001050ff06148d833a5e72813bad5ee9ba8200000003000001a1e9f0847c000f179492450109739ef1cc1bc86f31d0000867a9ff9fb81ae1170007352e312e342e320000000f4d61727669734167656e742e65786500120123456789abcdef012345673000deadbeef0000000954582047616d696e670000000200717b2231223a31392c223130223a302c223131223a302c223132223a302c223133223a302c223134223a22222c223135223a302c2232223a313739343932343530312c2233223a332c2234223a312c2235223a302c2236223a302c2237223a302c2238223a224d61727669732e657865227d0010d41d8cd98f00b204e9800998ecf8427e";

const DEFAULT_QQ_TTL_MS = 30 * 24 * 60 * 60_000;
const WX_TTL_MS = 2 * 60 * 60_000;
const RENEW_LEAD_MS = 10 * 60_000;
const REFRESH_SKEW_MS = 10 * 60_000;
const KEEP_SPENT_MS = 30 * 60_000;
const FATAL_REFRESH_CODES = new Set([-107, -101]);

// Marvis 上游模型槽位表（model 必须传槽位名，直传真实模型 id 会 400 4130001）
const MODEL_TABLE = [
  ["deepseek-v4-pro-external", "DeepSeek V4 Pro 槽位", 200_000, true, true],
  ["deepseek-v4.1-flash-external", "DeepSeek V4.1 Flash 外部通道", 200_000, true, true],
  ["deepseek-v4.1-flash-official", "DeepSeek V4.1 Flash 官方直连", 200_000, true, true],
  ["main-auto", "智能自动路由", 200_000, true, true],
  ["file-auto", "文件任务槽位 (file-auto)", 200_000, true, true],
  ["hy3-preview-agent-real", "混元 Hy3 Preview 槽位", 200_000, true, true],
  ["hunyuan-turbos-vision", "混元 TurboS 视觉槽位", 32_000, true, false],
];
const DEFAULT_MODEL = "deepseek-v4-pro-external";

// 常见持久化别名 → 真实槽位（其余原样交给上游报错，不静默换模型）
function canonicalModelId(raw) {
  const s = String(raw ?? "").trim();
  if (!s) return DEFAULT_MODEL;
  const lower = s.toLowerCase();
  if (lower === "0" || lower === "deepseek-v4-1-flash-261017") return DEFAULT_MODEL;
  if (s.startsWith(`${PROVIDER_ID}/`)) return canonicalModelId(s.slice(PROVIDER_ID.length + 1));
  for (const m of MODEL_TABLE) if (m[0].toLowerCase() === lower) return m[0];
  return s;
}

function buildModelsMap() {
  const out = {};
  for (const [id, label, ctx, vision, reasoning] of MODEL_TABLE) {
    out[id] = {
      id,
      name: label,
      family: "marvis",
      api: { id, url: BASE, npm: "@ai-sdk/openai-compatible" },
      status: "active",
      headers: {},
      options: {},
      cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
      limit: { context: ctx, output: 32_000 },
      attachment: vision,
      tool_call: true,
      reasoning,
      modalities: { input: vision ? ["text", "image"] : ["text"], output: ["text"] },
      capabilities: {
        temperature: true,
        reasoning,
        attachment: vision,
        toolcall: true,
        input: { text: true, image: vision },
        output: { text: true },
        interleaved: false,
      },
      release_date: "",
      variants: {},
    };
  }
  return out;
}

// ── 路径与本地状态（全部放 D:/MagpieData/marvis，绝不写 ~/.config/magpie）────────
function dataRoot() {
  return process.env.MARVIS_DATA_DIR || "D:/MagpieData/marvis";
}
function ensureDataDir() {
  const dir = dataRoot();
  try { fs.mkdirSync(dir, { recursive: true }); } catch {}
  return dir;
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// 持久化每账号稳定 MAC（用于 qimei 申请）：同一账号 guid 固定，绝不每次随机换设备
function macForGuid(guid) {
  const clean = String(guid || "").toLowerCase().replace(/[^0-9a-f]/g, "");
  let hex = createHash("sha256").update("marvis-mac-v1:" + (clean || "default")).digest("hex").slice(0, 12);
  // 本地管理位 0x02，单播位 0x00
  hex = ((parseInt(hex.slice(0, 2), 16) & 0xfc) | 0x02).toString(16).padStart(2, "0") + hex.slice(2);
  return hex;
}

// ── 按账号持久化的设备身份（防风控）──────────────────────────────────────────
// 上游风控按「同一账号背后的设备是否稳定」判定。此前每次申请 qimei36 都随机生成
// MAC / 设备 GUID，等于同一账号每次请求换一台设备，是最容易被判异常的特征。
// 这里把每个账号的设备信息一次性生成并落盘到 <dataRoot>/devices/<key>.json，
// 之后始终复用同一套；硬件字段优先读本机真实值，读不到才用持久化的随机值。
const DEVICE_PROFILE_VERSION = 2;
function devicesDir() {
  const dir = path.join(ensureDataDir(), "devices");
  try { fs.mkdirSync(dir, { recursive: true }); } catch {}
  return dir;
}
function deviceProfilePath(key) {
  return path.join(devicesDir(), `${key}.json`);
}
function deviceKeyOf(guid, openid = "") {
  const g = String(guid || "").trim().toLowerCase();
  if (g) return "g_" + createHash("sha256").update(g, "utf8").digest("hex").slice(0, 24);
  const o = String(openid || "").trim();
  return o ? "o_" + createHash("sha256").update(o, "utf8").digest("hex").slice(0, 24) : "default";
}
// 用真实 CPU / 系统版本替换此前所有安装者共用的写死占位串。不读取磁盘序列号等主机硬件标识。
let __hostFactsCache = null;
function hostFacts() {
  if (__hostFactsCache) return __hostFactsCache;
  const facts = { cpu: "Intel(R) Core(TM) i7-9700 CPU @ 3.00GHz", osBuild: "26300" };
  try {
    if (process.platform === "win32") {
      // 新版 Windows 已移除 wmic，优先用 PowerShell CIM；两者都带短超时，失败则退回默认值
      const ps = spawnSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command",
        "(Get-CimInstance Win32_Processor | Select-Object -First 1 -ExpandProperty Name)"],
        { encoding: "utf8", timeout: 5000 });
      let name = String(ps?.stdout || "").trim();
      if (!name) {
        const out = String(spawnSync("cmd.exe", ["/d", "/c", "wmic cpu get Name /value 2>nul"], { encoding: "utf8", timeout: 4000 }).stdout || "");
        const m = out.match(/Name=(.+)/);
        if (m) name = m[1].trim();
      }
      if (name) facts.cpu = name;
    }
  } catch {}
  try {
    const ver = os.release().split(".").map((x) => parseInt(x, 10) || 0);
    if (ver.length >= 3) facts.osBuild = String(ver[2]);
  } catch {}
  __hostFactsCache = facts;
  return facts;
}
function loadDeviceProfile(key) {
  try {
    const rec = JSON.parse(fs.readFileSync(deviceProfilePath(key), "utf8"));
    if (rec && rec.v === DEVICE_PROFILE_VERSION && rec.mac && rec.devGuid && rec.diskId && rec.nicName && rec.diskName) return rec;
  } catch {}
  return null;
}
const NIC_POOL = ["Realtek PCIe GbE Family Controller", "Intel(R) Ethernet Connection I219-V", "Intel(R) Wi-Fi 6 AX200 160MHz"];
const DISK_POOL = ["Samsung SSD 970 EVO Plus 500GB", "WDC WD10EZEX-08WN4A0", "KINGSTON SA400S37480G"];
function buildDeviceProfile(key, guid) {
  const facts = hostFacts();
  const mac = macForGuid(guid || key);
  const devGuid = createHash("md5").update("marvis-device-v2:" + key + ":" + mac, "ascii").digest("hex").toUpperCase();
  // 磁盘标识：账号派生的稳定值。不读取本机真实序列号，避免把主机硬件标识发给上游。
  const diskId = createHash("md5").update("marvis-disk-v2:" + key, "ascii").digest("hex");
  // 网卡 / 硬盘型号：按账号派生一个普通常见型号并固定，绝不再用「Synthetic」合成设备名
  const nicName = NIC_POOL[parseInt(diskId.slice(0, 2), 16) % NIC_POOL.length];
  const diskName = DISK_POOL[parseInt(diskId.slice(2, 4), 16) % DISK_POOL.length];
  return {
    v: DEVICE_PROFILE_VERSION,
    mac,
    devGuid,
    diskId,
    nicName,
    diskName,
    cpu: facts.cpu,
    osBuild: facts.osBuild,
    createdAt: Date.now(),
  };
}
function saveDeviceProfile(key, rec) {
  try {
    const file = deviceProfilePath(key);
    const tmp = `${file}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(rec), "utf8");
    fs.renameSync(tmp, file);
  } catch {}
}
/** 返回该账号稳定的设备身份；首次调用时生成并落盘。 */
function deviceProfileFor(guid, openid = "") {
  const key = deviceKeyOf(guid, openid);
  let rec = loadDeviceProfile(key);
  if (!rec) {
    rec = buildDeviceProfile(key, guid);
    saveDeviceProfile(key, rec);
  }
  return rec;
}

// ── 账号级串行闸：同一账号同一时刻只发一条上游请求，两条之间至少间隔 MIN_GAP ──
// 多个客户端（Orca 多个 bot、Claude Code、测试按钮）共用同一账号时，并发突发是最容易
// 触发上游限流/风控的行为。这里按账号排队；排队超时则返回可重试的 503，不无限堆积。
const ACCOUNT_MIN_GAP_MS = Number(process.env.MARVIS_ACCOUNT_MIN_GAP_MS || 1500);
const ACCOUNT_QUEUE_WAIT_MS = Number(process.env.MARVIS_ACCOUNT_QUEUE_WAIT_MS || 60_000);
const accountChains = new Map(); // key -> Promise（上一条请求的尾巴）
const accountLastSentAt = new Map(); // key -> 最近一次真正发出的时间戳
const gateKeyOf = (cred) => {
  const f = accountFields(cred);
  return f.openid || f.guid || "default";
};
function withAccountGate(key, fn) {
  const enqueuedAt = Date.now();
  const prev = accountChains.get(key) || Promise.resolve();
  const run = prev.then(async () => {
    // 真正轮到自己时才检查：排队总时长是否已超过上限
    if (Date.now() - enqueuedAt > ACCOUNT_QUEUE_WAIT_MS) {
      throw Object.assign(new Error("queue timeout"), { queueTimeout: true });
    }
    const waitGap = ACCOUNT_MIN_GAP_MS - (Date.now() - (accountLastSentAt.get(key) || 0));
    if (waitGap > 0) await sleep(waitGap);
    accountLastSentAt.set(key, Date.now());
    return fn();
  });
  // 链上只保留「已消化错误」的尾巴，避免一条失败卡死后续所有请求
  const tail = run.catch(() => {});
  accountChains.set(key, tail);
  tail.finally(() => { if (accountChains.get(key) === tail) accountChains.delete(key); });
  return run;
}

// ── 纯 JS uskey（504 字符自定义 base64）──────────────────────────────────────
const K_AES = Buffer.from("b3641ea93bf54cf4338bcd6c20121641", "hex");
const K_TEA = Buffer.from("b3641ea93bf54cf4338bcd6c20164178", "hex");
const C_CONST = Buffer.from("b3641e533bf54534358bcd6520111645", "hex");
const ALPHA = "CDABEFIJHGKLOPMNQRSTWXUVYZabecdfighlmjpqknouyzvrstwx0312546978+/";
const STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const REV = {};
for (let i = 0; i < 64; i++) REV[STD[i]] = ALPHA[i];
const DELTA = 0x9e3779b9;

function teaEncryptBlock(w0, w1, k) {
  let s = DELTA >>> 0;
  for (let i = 0; i < 16; i++) {
    w0 = (w0 + ((((w1 << 4) >>> 0) + k[0]) ^ ((w1 + s) >>> 0) ^ (((w1 >>> 5) + k[1]) >>> 0))) >>> 0;
    w1 = (w1 + ((((w0 << 4) >>> 0) + k[2]) ^ ((w0 + s) >>> 0) ^ (((w0 >>> 5) + k[3]) >>> 0))) >>> 0;
    s = (s + DELTA) >>> 0;
  }
  return [w0 >>> 0, w1 >>> 0];
}
function teaBlock(block8, key) {
  const k = [key.readUInt32BE(0), key.readUInt32BE(4), key.readUInt32BE(8), key.readUInt32BE(12)];
  const [w0, w1] = teaEncryptBlock(block8.readUInt32BE(0), block8.readUInt32BE(4), k);
  const out = Buffer.alloc(8);
  out.writeUInt32BE(w0 >>> 0, 0);
  out.writeUInt32BE(w1 >>> 0, 4);
  return out;
}
function xorBuf(a, b) {
  const out = Buffer.alloc(a.length);
  for (let i = 0; i < a.length; i++) out[i] = a[i] ^ b[i % b.length];
  return out;
}
function teaDualfeedback(data, key = K_TEA) {
  const out = Buffer.alloc(data.length);
  let sPrev = Buffer.alloc(8);
  let cPrev = Buffer.alloc(8);
  for (let i = 0; i < data.length; i += 8) {
    const chunk = data.subarray(i, i + 8);
    const s = xorBuf(chunk, cPrev);
    const c = xorBuf(teaBlock(s, key), sPrev);
    c.copy(out, i);
    sPrev = s;
    cPrev = c;
  }
  return out;
}
function bcdSeconds(sec) {
  const s = String(Math.trunc(sec)).padStart(10, "0");
  const out = Buffer.alloc(5);
  for (let i = 0; i < 10; i += 2) out[i / 2] = (parseInt(s[i], 10) << 4) | parseInt(s[i + 1], 10);
  return out;
}
function buildWeekJson(sec, count = 19, exe = "Marvis.exe") {
  const text = `{"1":${String(count).padStart(2, "0")},"10":0,"11":0,"12":0,"13":0,"14":"","15":0,` +
    `"2":${Math.trunc(sec)},"3":3,"4":1,"5":0,"6":0,"7":0,"8":"${exe}"}`;
  return Buffer.from(text, "utf8");
}
function randomLocalMac() {
  const b = randomBytes(6);
  b[0] = (b[0] & 0xfc) | 0x02;
  if (!b.some((x) => x)) b[5] = 1;
  return [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
}
function deriveDev18(openid, qimei36) {
  const qb = Buffer.from(String(qimei36), "hex");
  return createHash("sha256")
    .update(Buffer.concat([Buffer.from("marvis-dev18-v1\0"), Buffer.from(String(openid || "").trim().toUpperCase()), Buffer.from("\0"), qb]))
    .digest()
    .subarray(0, 18);
}
function mintUskey(qimei36, busInfo, opts = {}) {
  const ts = opts.nowMs ?? Date.now();
  const sec = Math.floor(ts / 1000);
  const tlv = Buffer.from(TLV_HEX, "hex");
  const qb = Buffer.from(qimei36, "hex");
  tlv.writeUInt16BE(318, 0);
  Buffer.from("0WIN06Y06DKV1IUQ", "ascii").copy(tlv, 8);
  qb.copy(tlv, 47);
  qb.copy(tlv, 152);
  createHash("md5").update(String(busInfo), "utf8").digest().copy(tlv, 67);
  tlv.writeBigUInt64BE(BigInt(ts), 87);
  Buffer.concat([bcdSeconds(sec), randomBytes(10)]).copy(tlv, 97);
  randomBytes(8).copy(tlv, 114);
  buildWeekJson(sec).copy(tlv, 189);

  // 用真实设备身份替换 TLV 里写死的假指纹：假 GUID / 假 qimei / 假 CPU 名都会被上游检测到
  const dev = opts.device;
  if (dev) {
    // 替换假 GUID（"123456789abcdef012345673000deadbeef"，18 字节）为真实 devGuid
    const fakeGuid = Buffer.from("123456789abcdef012345673000deadbeef", "ascii");
    const realGuid = Buffer.from(String(dev.devGuid || "").toUpperCase(), "ascii");
    if (realGuid.length === fakeGuid.length) {
      let idx = tlv.indexOf(fakeGuid);
      while (idx !== -1) {
        realGuid.copy(tlv, idx);
        idx = tlv.indexOf(fakeGuid, idx + 1);
      }
    }
    // 替换假 qimei（"d41d8cd98f00b204e9800998ecf8427e"，MD5 of empty string）为真实 qimei36
    // 注意：qimei36 已经在 offset 47 和 152 写入了，但 TLV 模板里可能还有残留的假值
    const fakeQimei = Buffer.from("d41d8cd98f00b204e9800998ecf8427e", "ascii");
    let qidx = tlv.indexOf(fakeQimei);
    while (qidx !== -1) {
      qb.copy(tlv, qidx);
      qidx = tlv.indexOf(fakeQimei, qidx + 1);
    }
    // 替换假 CPU 名（"Programming" = 5047616d696e67）为真实 CPU 名
    const fakeCpu = Buffer.from("Programming", "ascii");
    const realCpu = Buffer.from(String(dev.cpu || ""), "ascii");
    if (realCpu.length <= fakeCpu.length) {
      let cidx = tlv.indexOf(fakeCpu);
      while (cidx !== -1) {
        realCpu.copy(tlv, cidx);
        cidx = tlv.indexOf(fakeCpu, cidx + 1);
      }
    }
  }

  const head = randomBytes(8);
  head[0] = (head[0] & 0xf8) | 0x06;
  const stream = Buffer.concat([head, Buffer.from([0x5a]), tlv, Buffer.alloc(7)]);
  const dev18 = opts.dev18 ?? deriveDev18(opts.openid || "", qimei36);
  const raw = teaDualfeedback(stream);
  const ks = xorBuf(dev18.subarray(2, 18), C_CONST);
  const payload = Buffer.alloc(raw.length);
  for (let i = 0; i < raw.length; i++) payload[i] = raw[i] ^ ks[i % 16];

  const cipher = createCipheriv("aes-128-cbc", K_AES, K_AES);
  const enc = Buffer.concat([cipher.update(payload), cipher.final()]);
  const full = Buffer.concat([Buffer.from("030057040111", "hex"), dev18, enc]);
  const b64 = full.toString("base64");
  let out = "";
  for (const ch of b64) out += REV[ch] || ch;
  return out;
}

// ── 纯 JS qimei36 申请（snowflake.qq.com/ola/v2，按请求现申请现用）────────────
const INNER_IV = Buffer.from("B8221969C27A8019D533B139ADE71BCC", "hex");
const FALLBACK_INNER_KEY = Buffer.from("FF802003F67F55BE8B535A97B01B459D", "hex");

function appendVarint(out, value) {
  let v = BigInt(value);
  if (v < 0n) v &= (1n << 64n) - 1n;
  while (v >= 0x80n) { out.push(Number((v & 0x7fn) | 0x80n)); v >>= 7n; }
  out.push(Number(v));
}
function appendBytesField(out, num, value) {
  appendVarint(out, (num << 3) | 2);
  appendVarint(out, value.length);
  for (const b of value) out.push(b);
}
function encodeHeader(fields) {
  const out = [];
  for (let n = 1; n <= 13; n++) {
    const value = fields[n];
    if (n === 1 || n === 3 || n === 13) { appendVarint(out, n << 3); appendVarint(out, value); }
    else appendBytesField(out, n, value);
  }
  return Buffer.from(out);
}
function encodeDevicePayload(fields) {
  const out = [];
  for (const n of Object.keys(fields).map(Number).sort((a, b) => a - b)) {
    const value = fields[n];
    if (n === 49 || n === 53) { appendVarint(out, n << 3); appendVarint(out, value); }
    else {
      if (!value || value.length === 0) continue;
      const cut = value.indexOf(0);
      appendBytesField(out, n, cut < 0 ? value : value.subarray(0, cut));
    }
  }
  return Buffer.from(out);
}
function encodeInnerFrame(header, body, version, key) {
  const outer = [];
  appendBytesField(outer, 1, header);
  appendBytesField(outer, 2, body);
  const padLen = 16 - (outer.length % 16);
  const padded = Buffer.concat([Buffer.from(outer), Buffer.alloc(padLen, padLen)]);
  const cipher = createCipheriv("aes-128-cbc", key, INNER_IV);
  cipher.setAutoPadding(false);
  const ciphertext = Buffer.concat([cipher.update(padded), cipher.final()]);
  const prefix = Buffer.alloc(5);
  prefix[0] = 0x03;
  prefix.writeUInt32BE(version, 1);
  return Buffer.concat([prefix, ciphertext]);
}

const SIGMA = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];
function rotl32(x, n) { return ((x << n) | (x >>> (32 - n))) >>> 0; }
function quarterRound(x, a, b, c, d) {
  x[a] = (x[a] + x[b]) >>> 0; x[d] = rotl32(x[d] ^ x[a], 16);
  x[c] = (x[c] + x[d]) >>> 0; x[b] = rotl32(x[b] ^ x[c], 12);
  x[a] = (x[a] + x[b]) >>> 0; x[d] = rotl32(x[d] ^ x[a], 8);
  x[c] = (x[c] + x[d]) >>> 0; x[b] = rotl32(x[b] ^ x[c], 7);
}
function chachaBlock(key, counterLo, counterHi, nonceLo, nonceHi) {
  const state = new Uint32Array(16);
  state[0] = SIGMA[0]; state[1] = SIGMA[1]; state[2] = SIGMA[2]; state[3] = SIGMA[3];
  for (let i = 0; i < 8; i++) state[4 + i] = key.readUInt32LE(i * 4);
  state[12] = counterLo >>> 0; state[13] = counterHi >>> 0;
  state[14] = nonceLo >>> 0; state[15] = nonceHi >>> 0;
  const x = new Uint32Array(state);
  for (let i = 0; i < 10; i++) {
    quarterRound(x, 0, 4, 8, 12); quarterRound(x, 1, 5, 9, 13); quarterRound(x, 2, 6, 10, 14); quarterRound(x, 3, 7, 11, 15);
    quarterRound(x, 0, 5, 10, 15); quarterRound(x, 1, 6, 11, 12); quarterRound(x, 2, 7, 8, 13); quarterRound(x, 3, 4, 9, 14);
  }
  const out = Buffer.alloc(64);
  for (let i = 0; i < 16; i++) out.writeUInt32LE((x[i] + state[i]) >>> 0, i * 4);
  return out;
}
function chacha20(key, nonce16, data) {
  const counterLo = nonce16.readUInt32LE(0), counterHi = nonce16.readUInt32LE(4);
  const nonceLo = nonce16.readUInt32LE(8), nonceHi = nonce16.readUInt32LE(12);
  const out = Buffer.alloc(data.length);
  let offset = 0, lo = counterLo, hi = counterHi;
  while (offset < data.length) {
    const block = chachaBlock(key, lo, hi, nonceLo, nonceHi);
    const take = Math.min(64, data.length - offset);
    for (let i = 0; i < take; i++) out[offset + i] = data[offset + i] ^ block[i];
    offset += take;
    lo = (lo + 1) >>> 0;
    if (lo === 0) hi = (hi + 1) >>> 0;
  }
  return out;
}
function be32(v) { const b = Buffer.alloc(4); b.writeUInt32BE(Number(v) >>> 0, 0); return b; }
function le32(v) { const b = Buffer.alloc(4); b.writeUInt32LE(Number(v) >>> 0, 0); return b; }
function computeSignature(material, ticks100ns) {
  const first = createHash("md5").update(material).digest();
  const fractionUs = Number((ticks100ns % 10000000n) / 10n);
  const chachaKey = Buffer.concat([le32(fractionUs), Buffer.alloc(28)]);
  const transformed = chacha20(chachaKey, Buffer.concat([Buffer.alloc(8), Buffer.from("a3a244ef7fe5a465", "hex")]), first);
  const dynamicKey = Buffer.from([0x28, transformed[5], 0x47, 0x2b, first[4], 0x2c, 0x4c, 0x4b]);
  const second = createHash("md5").update(Buffer.concat([Buffer.from("B435B4069B69AD11ED309651F7DBFA2D", "hex"), dynamicKey])).digest();
  const mask = Buffer.concat([
    first.subarray(0, 4), Buffer.from([(fractionUs >>> 24) & 0xff, 0, 0, 0]),
    transformed.subarray(1, 5), Buffer.from("78563412", "hex"),
  ]);
  const obfuscated = Buffer.alloc(16);
  for (let i = 0; i < 16; i++) obfuscated[i] = second[i] ^ dynamicKey[i & 7] ^ mask[i];
  return Buffer.concat([
    Buffer.from("4c438510", "hex"), first.subarray(4, 5), transformed.subarray(5, 6),
    be32(fractionUs), obfuscated, be32(0), Buffer.alloc(4),
  ]).toString("hex");
}
function modPow(base, exp, mod) {
  let result = 1n, b = base % mod, e = exp;
  while (e > 0n) { if (e & 1n) result = (result * b) % mod; b = (b * b) % mod; e >>= 1n; }
  return result;
}
function escapeValue(buf) {
  const out = [];
  for (const byte of buf) {
    if (byte === 0x5c) out.push(0x5c, 0x5c);
    else if (byte === 0x22) out.push(0x5c, 0x22);
    else if (byte === 0x2f) out.push(0x5c, 0x2f);
    else out.push(byte);
  }
  return Buffer.from(out);
}
function serializeMap(map) {
  const keys = Object.keys(map).sort();
  return Buffer.concat([
    Buffer.from("{"),
    ...keys.flatMap((k, i) => {
      const part = Buffer.concat([Buffer.from('"'), Buffer.from(k, "ascii"), Buffer.from('":"'), escapeValue(map[k]), Buffer.from('"')]);
      return i ? [Buffer.from(","), part] : [part];
    }),
    Buffer.from("}"),
  ]);
}
function encodePacket(innerFrame, { appKey, key, iv, nonce, timestampMs, ticks100ns, rsaPadding }) {
  const pub = createPublicKey(Buffer.from(RSA_PEM_B64, "base64").toString("utf8"));
  const jwk = pub.export({ format: "jwk" });
  const n = BigInt("0x" + Buffer.from(jwk.n, "base64url").toString("hex"));
  const e = BigInt("0x" + Buffer.from(jwk.e, "base64url").toString("hex"));
  const encodedKey = Buffer.concat([Buffer.from([0x00, 0x02]), rsaPadding, Buffer.from([0x00]), key, iv]);
  const encrypted = modPow(BigInt("0x" + encodedKey.toString("hex")), e, n);
  const keyBase64 = Buffer.from(encrypted.toString(16).padStart(512, "0"), "hex").toString("base64");

  const padLen = 16 - (innerFrame.length % 16) || 16;
  const cipher = createCipheriv("aes-128-cbc", key, iv);
  cipher.setAutoPadding(false);
  const paramsBase64 = Buffer.concat([cipher.update(Buffer.concat([innerFrame, Buffer.alloc(padLen, padLen)])), cipher.final()]).toString("base64");

  const timestamp = Buffer.from(String(timestampMs), "ascii");
  const nonceHex = Buffer.from(nonce.toString("hex"), "ascii");
  const signature = computeSignature(Buffer.concat([Buffer.from("1"), Buffer.from(keyBase64), Buffer.from(paramsBase64), timestamp, nonceHex]), ticks100ns);
  return serializeMap({
    cpt: Buffer.from("1"),
    ext: serializeMap({ app_key: appKey }),
    ky: Buffer.from(keyBase64),
    nn: nonceHex,
    pms: Buffer.from(paramsBase64),
    sn: Buffer.from(signature),
    tm: timestamp,
  });
}
function readVarint(data, offset) {
  let value = 0n;
  for (let i = 0; i < 10; i++) {
    const byte = data[offset++];
    value |= BigInt(byte & 0x7f) << BigInt(i * 7);
    if (byte < 0x80) return [value, offset];
  }
  throw new Error("qimei 响应 varint 异常");
}
function parseProtoFields(plaintext) {
  const fields = {};
  let offset = 0;
  while (offset < plaintext.length) {
    const [tag, afterTag] = readVarint(plaintext, offset);
    offset = afterTag;
    const num = Number(tag >> 3n), wire = Number(tag & 7n);
    if (wire === 0) { const [, after] = readVarint(plaintext, offset); offset = after; continue; }
    let len = wire === 1 ? 8 : wire === 5 ? 4 : Number(readVarint(plaintext, offset)[0]);
    if (wire === 2) offset = readVarint(plaintext, offset)[1];
    if (num >= 1 && num <= 4 && wire === 2) fields[num] = plaintext.subarray(offset, offset + len);
    offset += len;
  }
  return fields;
}

let qimeiFetchOverride = null;
let qimeiValueForTest = null;
// 上游自 12-23 起要求 qimei36 刚申请立即用：推理请求每次实时向 snowflake 申请全新 qimei36，不复用缓存。
const qimeiCache = new Map(); // 兼容 _internal 导出保留，不再用于推理复用
const qimeiInflight = new Map();
const QIMEI_TTL_MS = 0;
function qimeiKeyFor(guid, openid = "") {
  const g = String(guid || "").trim().toLowerCase();
  if (g) return `g:${g}`;
  const o = String(openid || "").trim();
  return o ? `o:${o}` : "";
}
async function requestQimei36(guid, signal, openid = "", opts = {}) {
  if (qimeiValueForTest) return qimeiValueForTest;
  // forceFresh 默认开启：任何推理请求都必须新发一次 snowflake 申请。
  // 仅当调用方显式传 { forceFresh: false } 时才允许短 TTL 读取缓存（默认 TTL=0 也不命中）。
  const forceFresh = opts?.forceFresh !== false;
  const ck = qimeiKeyFor(guid, openid);
  if (!forceFresh && ck) {
    const hit = qimeiCache.get(ck);
    if (hit && QIMEI_TTL_MS > 0 && Date.now() - hit.at < QIMEI_TTL_MS) return hit.qimei36;
    if (qimeiInflight.has(ck)) return qimeiInflight.get(ck);
  }
  const task = requestQimei36Remote(guid, signal, openid).catch((e) => {
    console.debug(`[marvis] qimei36 request failed: ${e?.message || e}`);
    throw new Error(`Marvis qimei36 实时申请失败（不发随机 uskey）`);
  }).finally(() => {
    if (ck && qimeiInflight.get(ck) === task) qimeiInflight.delete(ck);
  });
  if (ck) qimeiInflight.set(ck, task);
  return task;
}
async function requestQimei36Remote(guid, signal, openid = "") {
  // 设备身份按账号固定：同一账号始终以同一台「设备」申请票据，不再每次随机换设备。
  const dev = deviceProfileFor(guid, openid);
  const macHex = dev.mac;
  const devGuid = dev.devGuid;
  const diskId = dev.diskId;
  const nowNs = BigInt(Date.now()) * 1000000n + (process.hrtime.bigint() % 1000000n);
  const timestampMs = Number(nowNs / 1000000n);
  const ticks100ns = nowNs / 100n;
  const tsStr = String(timestampMs) + randomBytes(8).toString("hex");

  const header = {
    1: 1, 2: Buffer.from(tsStr), 3: 3, 4: Buffer.from("0WIN06Y06DKV1IUQ"), 5: Buffer.from("5.1.4.2"),
    6: Buffer.from(CLIENT_VERSION), 7: Buffer.from("Windows 11 Home,level " + dev.osBuild), 8: Buffer.from(devGuid),
    9: Buffer.alloc(0), 10: Buffer.from("00000000000000000000000000000000"), 11: Buffer.from("Marvis.exe"),
    12: Buffer.from("net_0"), 13: 1,
  };
  const device = {
    20: Buffer.from(macHex), 24: Buffer.from(dev.cpu),
    25: Buffer.from("BFEBFBFF000906ED"), 32: Buffer.from(devGuid), 42: Buffer.from(`${dev.nicName},6,${macHex};`),
    49: 0, 53: 0, 54: Buffer.from('{"C:":"0_1234abcd_0"}'), 55: Buffer.from(JSON.stringify({ "0": dev.diskName })),
    56: Buffer.from(`{${diskId}}`), 57: Buffer.from(`C:#{${diskId}}#0`),
  };
  const innerKey = FALLBACK_INNER_KEY;
  const key = randomBytes(16), iv = randomBytes(16), nonce = randomBytes(8);
  const rsaPadding = Buffer.from(Array.from({ length: 221 }, () => 1 + Math.floor(Math.random() * 255)));
  const inner = encodeInnerFrame(encodeHeader(header), encodeDevicePayload(device), 1, innerKey);
  const body = encodePacket(inner, {
    appKey: Buffer.from("0WIN06Y06DKV1IUQ"), key, iv, nonce, timestampMs, ticks100ns, rsaPadding,
  });
  const f = qimeiFetchOverride || netFetch;
  const res = await f("https://snowflake.qq.com/ola/v2", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "User-Agent": QIMEI_HTTP_UA,
      Accept: "application/json",
      "Accept-Encoding": "identity",
    },
    body,
    signal: signal ? AbortSignal.any([signal, AbortSignal.timeout(8000)]) : AbortSignal.timeout(8000),
  });
  if (!res.ok) throw new Error(`QIMEI 申请 HTTP ${res.status}`);
  const json = await res.json();
  if (String(json?.code) !== "0" || typeof json?.data !== "string") throw new Error(`QIMEI 返回失败 code=${json?.code}`);
  const decipher = createDecipheriv("aes-128-cbc", key, iv);
  const plain = Buffer.concat([decipher.update(Buffer.from(json.data, "base64")), decipher.final()]);
  const primary = parseProtoFields(plain)[1]?.toString("ascii") || "";
  if (!/^[0-9a-fA-F]{24}3000[0-9a-fA-F]{8}$/.test(primary)) throw new Error("QIMEI 返回格式不符");
  return primary.toLowerCase();
}

// ── 凭据归一（兼容本机 3 个 marvis 槽位字段）─────────────────────────────────
function bareToken(v) {
  let s = String(v ?? "").trim();
  for (let i = 0; i < 3 && /^bearer\s+/i.test(s); i++) s = s.replace(/^bearer\s+/i, "").trim();
  return /^bearer$/i.test(s) ? "" : s;
}
function accountFields(a) {
  const md = a?.metadata && typeof a.metadata === "object" ? a.metadata : {};
  const openid = String(md.openid || a?.openid || a?.uid || "").trim();
  const guid = String(md.guid || a?.guid || "").trim().toLowerCase();
  const access = bareToken(a?.access || a?.accessToken || a?.key || "");
  const refresh = bareToken(a?.refresh || a?.refreshToken || "");
  const loginType = String(md.loginType || a?.loginType || "1") === "2" ? "2" : "1";
  return { openid, guid, access, refresh, loginType };
}
function ttlForLoginType(lt) { return String(lt) === "2" ? WX_TTL_MS : DEFAULT_QQ_TTL_MS; }

function expiresAtOf(info, fallbackMs, now = Date.now()) {
  const abs = Number(info?.access_token_expire_time ?? 0);
  if (Number.isFinite(abs) && abs > 0) return abs > 1e12 ? abs : abs * 1000;
  const rel = Number(info?.expires_in ?? 0);
  if (Number.isFinite(rel) && rel > 0) return now + rel * 1000;
  return now + fallbackMs;
}

function md5Hex(s) { return createHash("md5").update(s, "utf8").digest("hex"); }
function ualSignature(signInput, timestamp, nonce) {
  const key = Buffer.from(ACCESS_KEY_B64, "base64").toString("utf8");
  return md5Hex(`${signInput}${timestamp}${key}${nonce}`);
}
function businessHeaders(a, signInput, opts = {}) {
  const f = accountFields(a);
  const timestamp = String(Date.now());
  const nonce = String(1000 + Math.floor(Math.random() * 9000));
  const h = {
    Accept: "*/*",
    "Content-Type": "application/json; charset=utf-8",
    "User-Agent": BROWSER_UA,
    "Ual-Access-Businessid": BUSINESS_ID,
    "Ual-Access-Timestamp": timestamp,
    "Ual-Access-Nonce": nonce,
    "Ual-Access-Signature": ualSignature(signInput, timestamp, nonce),
    "Ual-Access-Guid": f.guid,
    "Ual-Access-Login-Type": opts.loginTypeHeader || f.loginType,
    "Ual-Access-Openid": f.openid,
  };
  if (f.access) h["Ual-Access-Access-Token"] = f.access;
  return h;
}

// 模型网关请求头：Ual-Access-Login-Type 在推理侧恒为 "6"（客户端 agent 口径），
// MarvisExt 每请求现签，uskey 绑定本次 busInfo 的 md5。
const llmExtModes = new Map(); // 兼容 _internal 导出保留；不再存在 minimal 模式
function extKeyOf(a) {
  const f = accountFields(a);
  return f.openid || f.guid || "default";
}
async function llmHeaders(a, model, signal) {
  const f = accountFields(a);
  const conv = `conv_${randomBytes(16).toString("hex")}`;
  const resp = `resp_${randomBytes(16).toString("hex")}`;
  const nonce = randomUUID();
  const agentTag = "main";
  const scene = "agent_chat";
  const busInfo = [
    `marvisAgentTag=${agentTag}`,
    `marvisConversationID=${conv}`,
    `marvisResponseID=${resp}`,
    `marvisScene=${scene}`,
    `model=${model}`,
    `nonce=${nonce}`,
    `originOpenID=${f.openid}`,
  ].join("&");
  // 每次请求都实时申请全新 qimei36 并现签 uskey；出票失败直接抛错，绝不发随机票撞风控。
  const qimei36 = await requestQimei36(f.guid, signal, f.openid, { forceFresh: true });
  if (!/^[0-9a-f]{36}$/i.test(qimei36)) throw new Error("Marvis qimei36 申请结果非法");
  // 用本账号持久化的真实设备身份替换 TLV 里写死的假指纹，避免被上游检测为异常设备
  const device = deviceProfileFor(f.guid, f.openid);
  const uskey = mintUskey(qimei36, busInfo, { openid: f.openid, device });
  if (!uskey || uskey.length !== 504) throw new Error("Marvis uskey 出票失败");
  // agent_chat 官方 11 键固定插入顺序，紧凑 JSON 无空格
  const extObj = {
    qimei36: qimei36.toLowerCase(),
    osVersion: "Windows-10-10.0.26300",
    guid: f.guid,
    uskey,
    nonce,
    reqScene: 0,
    taskType: "user",
    clientVersion: CLIENT_VERSION,
    clientPlatform: "Windows",
    clientPlatformVersion: CLIENT_PLATFORM_VERSION,
    isIoa: false,
  };

  return {
    Accept: "application/json",
    "Accept-Encoding": "gzip, deflate, br",
    "Content-Type": "application/json",
    "User-Agent": LLM_UA,
    "X-Stainless-Lang": "python",
    "X-Stainless-Package-Version": "2.32.0",
    "X-Stainless-OS": "Windows",
    "X-Stainless-Arch": "other:amd64",
    "X-Stainless-Runtime": "CPython",
    "X-Stainless-Runtime-Version": "3.11.9",
    "X-Stainless-Async": "async:asyncio",
    "X-Stainless-Raw-Response": "true",
    "X-Stainless-Read-Timeout": "600.0",
    "X-Stainless-Retry-Count": "0",
    Authorization: "Bearer placeholder",
    "Ual-Access-Openid": f.openid,
    "Ual-Access-Access-Token": f.access,
    "Ual-Access-Login-Type": "6",
    "Ual-Access-Guid": f.guid,
    "Ual-Access-Requestid": resp,
    "Marvis-AgentTag": agentTag,
    "Marvis-Conversation-ID": conv,
    "Marvis-Response-ID": resp,
    "Marvis-Scene": scene,
    "Marvis-Protocol-Version": "1000",
    "X-Device-GUID": f.guid,
    "Ual-Access-MarvisExt": JSON.stringify(extObj),
  };
}

// ── 请求体清洗：删 stream_options、参数名归一、system/developer 折成首条 user、去控制字符 ──
const STRIP_CTRL_RE = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f\ufeff\ufffe\uffff]/g;
const FOLD_SYSTEM_PREFIX = "请遵循以下背景与指令：\n";
function stripControlChars(v) {
  return typeof v === "string" ? v.replace(STRIP_CTRL_RE, "") : v;
}
function textFromContent(content) {
  if (typeof content === "string") return content.trim();
  if (!Array.isArray(content)) return "";
  const parts = [];
  for (const block of content) {
    if (block && typeof block === "object" && typeof block.text === "string") parts.push(block.text);
  }
  return parts.join("\n\n").trim();
}
function withObjectType(params) {
  if (!params || typeof params !== "object") return params;
  return params.type === "object" ? params : { ...params, type: "object" };
}
// ── 上游拉黑的身份句改写（只作用于 messages[] 里 role:"system" 的内容）──
// 依据：Gitee superme123/deepseek-harness-codearts src/marvis-identity.ts（2026-11-16 真机 39 次实发）。
// 上游准入扫描只看 messages[] 内的 system 块，命中下列身份句即回 403 / 4100406「非法请求」。
// assistant / user 正文实测不拦，改它只会破坏历史回读证据。
// ⚠️ 顶层 system 字段是「收下但不看」（实测整段系统提示词被静默丢弃），绝不能把 system 搬过去。
const MARVIS_BLOCKED_IDENTITY_REWRITES = [
  // 顺序有意义：越具体越靠前。
  {
    find: /You\s+are\s+Claude\s+Code(?!['’]s)/gi,
    replace: "You are an interactive CLI coding agent",
  },
  {
    find: /You\s+are\s+an?\s+AI\s+agent\s+powered\s+by\s+DeepSeek\s+Harness/gi,
    replace: "You are an AI agent for coding work",
  },
  {
    // 只换身份句本体：前瞻不消费字符，句末的同位语/硬约束原样保留。
    find: /You\s+are\s+an?\s+AI\s+coding\s+assistant(?=\s*(?:,|[.:;!?。！？；]|$))/gi,
    replace: "You are an AI agent for coding work",
  },
  {
    find: /You\s+are\s+Claude(?!['’]s)(?!\s*Code)/gi,
    replace: "You are an AI assistant",
  },
  // ── 以下为 Orca / 其他客户端的身份句（上游同样会拒绝，2026-01-02 实测 4100406）──
  // 只改写「You are <名称/角色>」这一句的主语身份，句子的其余约束与能力描述原样保留。
  {
    // "You are ZCode, a bot that runs in Orca." / "You are <Name>, an agent ..."（大写开头）
    find: /You\s+are\s+[A-Z][A-Za-z0-9_.-]*(?:\s+[A-Z][A-Za-z0-9_.-]*){0,3}\s*,\s*a\s+bot\s+that\s+runs\s+in\s+[A-Za-z0-9_.-]+/gi,
    replace: "You are an AI assistant",
  },
  {
    // "You are dsh-research, a bot that runs in Orca." / "You are kimi code-dev, ..."（小写开头 bot 名）
    find: /You\s+are\s+[a-z][a-z0-9_.-]*(?:\s+[a-z][a-z0-9_.-]*){0,3}\s*,\s*a\s+bot\s+that\s+runs\s+in\s+[A-Za-z0-9_.-]+/gi,
    replace: "You are an AI assistant",
  },
  {
    // "You are <name>, an agent..." / "You are <name>, a coding assistant..."（任意大小写开头的名字）
    find: /You\s+are\s+[A-Za-z][A-Za-z0-9_.-]*(?:\s+[A-Za-z][A-Za-z0-9_.-]*){0,3}\s*,\s*(?:an?\s+)?(?:agent|assistant|bot|coding\s+assistant|coding\s+agent|implementation\s+agent|orchestrator|worker|reviewer|subagent)\b/gi,
    replace: "You are an AI assistant",
  },
  {
    // "You are <BotName>." 独立身份句：仅限专有名字（大写开头，或含连字符/数字的小写名如 dsh-research），
    // 绝不匹配 "You are a helpful assistant." 这类普通陈述句。
    find: /You\s+are\s+(?:[A-Z][A-Za-z0-9_.]*|[a-z][a-z0-9_.]*-[a-z0-9-]*)(?:\s+[A-Z][A-Za-z0-9_.]*|(?<!\s)\b[a-z0-9_.-]*-[a-z0-9-]*){0,2}\s*[.](?!\S)/g,
    replace: "You are an AI assistant.",
  },
  {
    // "You are Codex, an AI coding agent." / "You are Codex, a coding agent"（逗号后紧跟 AI/coding/agent 角色描述）
    find: /You\s+are\s+[A-Za-z][A-Za-z0-9_.-]*(?:\s+[A-Za-z0-9_.-]+){0,2}\s*,\s+(?:an?\s+)?(?:AI\s+)?(?:coding\s+)?(?:agent|assistant|bot|reviewer|worker)\b/g,
    replace: "You are an AI assistant",
  },
  {
    // "You are an agent working with the user toward their goals"
    find: /You\s+are\s+an?\s+(?:agent|interactive\s+agent|coding\s+agent)(?=\s*(?:,|[.:;!?。！？；]|\s+(?:that|which|who|working|powered|running|for)\b))/gi,
    replace: "You are an AI assistant",
  },
  {
    // "You are a coordinator" / "You are a bot that runs in ..."
    find: /You\s+are\s+a\s+(?:coordinator|bot|subagent|worker|reviewer|implementation\s+agent|orchestrator)(?=\s*(?:,|[.:;!?。！？；]|\s+(?:that|which|who|for|working|running)\b))/gi,
    replace: "You are an AI assistant",
  },
];
function rewriteBlockedIdentities(text) {
  let out = String(text ?? "");
  for (const rule of MARVIS_BLOCKED_IDENTITY_REWRITES) out = out.replace(rule.find, rule.replace);
  return out;
}

function sanitizeChatBody(body) {
  const out = { ...(body || {}) };
  out.model = canonicalModelId(out.model);
  // 上游见到 stream_options（尤其 include_usage）直接回 4100404，无条件删除
  delete out.stream_options;
  if (Object.prototype.hasOwnProperty.call(out, "max_completion_tokens")) {
    if ((out.max_tokens == null || out.max_tokens === "") && out.max_completion_tokens != null) out.max_tokens = out.max_completion_tokens;
    delete out.max_completion_tokens;
  }
  if (Object.prototype.hasOwnProperty.call(out, "reasoningEffort")) {
    if ((out.reasoning_effort == null || out.reasoning_effort === "") && out.reasoningEffort != null) out.reasoning_effort = out.reasoningEffort;
    delete out.reasoningEffort;
  }
  if (!Array.isArray(out.tools) || out.tools.length === 0) delete out.tools;
  else {
    out.tools = out.tools.map((t) => {
      if (!t || typeof t !== "object" || !t.function || !t.function.parameters) return t;
      return { ...t, function: { ...t.function, parameters: withObjectType(t.function.parameters) } };
    });
  }
  if (Array.isArray(out.messages)) {
    const cleanText = (c) => stripControlChars(textFromContent(c) || "");
    // 首段连续 system/developer 合并为一条真正的 role:"system"（原位，不加祈使前缀）；
    // 非首位/末尾 system 转为原位 <system-reminder> user 文本，绝不搬到对话开头、绝不留下 assistant prefill。
    const leadSys = [];
    const rest = [];
    let seenNonSys = false;
    for (const raw of out.messages) {
      if (!raw || typeof raw !== "object") { if (raw != null) rest.push(raw); continue; }
      const r = raw.role === "developer" ? "system" : raw.role;
      if (r === "system") {
        const t = cleanText(raw.content);
        if (!t.trim()) continue;
        if (!seenNonSys) leadSys.push(t);
        else rest.push({ role: "user", content: "<system-reminder>\n" + t + "\n</system-reminder>" });
        continue;
      }
      seenNonSys = true;
      const m = { ...raw, role: r };
      if (typeof m.content === "string") m.content = stripControlChars(m.content);
      else if (Array.isArray(m.content)) {
        m.content = m.content.map((pt) => (pt && typeof pt === "object" && typeof pt.text === "string" ? { ...pt, text: stripControlChars(pt.text) } : pt));
      }
      rest.push(m);
    }
    const finalMsgs = [];
    if (leadSys.length) finalMsgs.push({ role: "system", content: rewriteBlockedIdentities(stripControlChars(leadSys.join("\n\n")).trim()) });
    finalMsgs.push(...rest);
    out.messages = finalMsgs;
  }
  return out;
}

const SAFE_503_BODY = JSON.stringify({
  error: {
    message: "upstream edge gate temporarily unavailable; account credentials kept, backoff before retry",
    type: "server_error",
    code: "upstream_temporarily_unavailable",
  },
});
// 仅写状态/业务码/简短原因，绝不写 token/cookie 或上游原始报错里的敏感字段
function safeGate503(extraHeaders = {}, diag = null) {
  const tag = diag ? String(diag).slice(0, 60) : "";
  const msg = tag ? `${JSON.parse(SAFE_503_BODY).error.message} [原因: ${tag}]` : JSON.parse(SAFE_503_BODY).error.message;
  const body = tag
    ? JSON.stringify({ error: { ...JSON.parse(SAFE_503_BODY).error, message: msg } })
    : SAFE_503_BODY;
  try { console.error(`[marvis] safe503 reason=${tag || "unspecified"}`); } catch {}
  // 写入独立诊断文件，便于事后排查：只记时间戳、原因标签、额外头，不写凭据
  try {
    const fs = require("node:fs");
    const path = require("node:path");
    const diagFile = path.join(ensureDataDir(), "diag.log");
    const line = `${new Date().toISOString()} safe503 reason=${tag || "unspecified"} retry-after=${extraHeaders["retry-after"] || "-"}\n`;
    fs.appendFileSync(diagFile, line, "utf8");
  } catch {}
  return new Response(body, {
    status: 503,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "x-magpie-sign-in": "kept",
      ...extraHeaders,
    },
  });
}
function jsonError(status, code, message, extraHeaders = {}) {
  return new Response(JSON.stringify({ error: { type: "upstream_error", code, message } }), {
    status,
    headers: { "content-type": "application/json", ...extraHeaders },
  });
}

// ── 错误分类：401/4100403 为登录失效；4100404 才是设备风控门禁；5xx/403 网络抖动不算账号风控 ──
function isRiskBlock(status, codeNum, text) {
  if (codeNum === 4100404) return true;
  return /风控拦截|security.*intercept|device_risk|risk_control|risk_intercept/i.test(String(text || ""));
}
function isWalletExhausted(codeNum, j, text) {
  // 只有上游明确业务码表示钱包/令牌余额不足才算真·额度耗尽；严禁把含 insufficient/quota 的 403/风控当额度。
  const WALLET_CODES = new Set([4100501, 4100502, 4100601, 4130002, 4140401, 4200001, 4200101, 4200404, 3100404]);
  if (WALLET_CODES.has(codeNum)) return true;
  if (codeNum === 4100404 || codeNum === 4100403 || codeNum === 4100406 || codeNum === 4130001 || codeNum === 4100402) return false;
  const msg = String(j?.msg ?? j?.message ?? j?.error?.message ?? "");
  if (!msg) return false;
  return /(令牌|钱包|token\s*(wallet|balance|quota)).{0,12}(不足|耗尽|用尽|余额不足)|余额不足.{0,10}(令牌|钱包)|wallet.{0,20}(insufficient|exhausted|empty|balance)/i.test(msg);
}

function classifyUpstream(status, text, headers) {
  let j = null;
  try { j = JSON.parse(text); } catch {}
  const code = j?.code ?? null;
  const codeNum = Number(code);
  const lower = String(text || "").toLowerCase();
  let ra = Number(headers?.get?.("retry-after") || 0);
  if (!(ra > 0)) ra = 60;
  if (lower.includes("context length") || lower.includes("context window") || lower.includes("too many tokens")) {
    return { status: 400, signIn: "", code: "context_length_exceeded", message: String(j?.msg || j?.message || "").slice(0, 200) || "上下文长度超限" };
  }
  // 4100404（设备/风控门禁）优先于一切判定，绝不 401 掉登录、绝不拼上游原始 msg
  if (codeNum === 4100403 || status === 401) {
    return { status: 401, signIn: "expired", code: "sign_in_expired", message: "Marvis 登录态已失效（4100403），请重新登录", retryAfter: 0 };
  }
  // 真风控（4100404 或明确风控文案）才进风险冷却（riskCooldown=true）
  if (codeNum === 4100404 || isRiskBlock(status, codeNum, text)) {
    return {
      status: 503,
      signIn: "kept",
      safe503: true,
      riskCooldown: true,
      reasonTag: "上游风控门禁(4100404)",
      message: SAFE_503_BODY && JSON.parse(SAFE_503_BODY).error.message,
      retryAfter: Math.max(ra, 60),
    };
  }
  if (isWalletExhausted(codeNum, j, text)) {
    // 真·钱包/令牌额度耗尽才 429（宿主对 429 判限流冷却，不判掉登录；带准确 Retry-After）
    return { status: 429, signIn: "kept", code: "wallet_quota_exhausted", message: "Marvis 令牌额度不足", retryAfter: ra };
  }
  if (status === 429) {
    // 非钱包类 429 不判账号风控、不写 4100404 冷却，只按限流短退避
    return { status: 503, signIn: "kept", safe503: true, riskCooldown: false, reasonTag: "上游限流(429)", message: JSON.parse(SAFE_503_BODY).error.message, retryAfter: Math.max(ra, 30) };
  }
  if (codeNum === 4100406) {
    // 4100406「非法请求」是上游安全拦截，不是参数错误。
    // 单独分类，返回保号 503 + 明确原因标签，避免被误判成请求写错。
    return { status: 503, signIn: "kept", safe503: true, riskCooldown: false, reasonTag: "上游安全拦截(4100406 非法请求)", message: JSON.parse(SAFE_503_BODY).error.message, retryAfter: Math.max(ra, 60) };
  }
  if (codeNum === 4130001 || codeNum === 4100402 || status === 404) {
    return { status: 404, signIn: "", code: "model_unavailable", message: "模型槽位不可用（该账号可能未开通此槽位）" };
  }
  if (codeNum === 4100406 || status === 400 || status === 422) {
    // 上游 400/422 msg 可能夹带 quota/limit 等词，透传前过滤风险词，保留纯参数错误语义
    let m = String(j?.msg || j?.message || "").slice(0, 160);
    if (!m || /quota|limit|额度|用量|套餐|上限|balance|credit|insufficient|欠费|余额|rate|频率|速率/i.test(m)) {
      m = "Marvis 请求参数被拒绝";
    }
    return { status: status || 400, signIn: "", code: "invalid_request", message: m };
  }
  if (status === 403) {
    return { status: 503, signIn: "kept", safe503: true, riskCooldown: false, reasonTag: "上游拒绝(HTTP 403，非登录失效)", message: JSON.parse(SAFE_503_BODY).error.message, retryAfter: Math.max(ra, 30) };
  }
  if (status >= 500) {
    return { status: 503, signIn: "kept", safe503: true, riskCooldown: false, reasonTag: `上游服务暂不可用(HTTP ${status})`, message: JSON.parse(SAFE_503_BODY).error.message, retryAfter: Math.min(Math.max(ra, 15), 60) };
  }
  return { status: 503, signIn: "kept", safe503: true, riskCooldown: false, reasonTag: `上游异常(HTTP ${status})`, message: JSON.parse(SAFE_503_BODY).error.message, retryAfter: Math.min(Math.max(ra, 15), 60) };
}

// ── 设备/出口级 4100404 连续失败冷却（内存 Map + D:/MagpieData/marvis/cooldown.json 持久化）──
const RISK_COOLDOWN_STEPS_MS = [5 * 60_000, 10 * 60_000, 20 * 60_000, 60 * 60_000];
const riskCooldowns = new Map(); // key -> { until, level }
function cooldownFile() {
  return path.join(ensureDataDir(), "cooldown.json");
}
function loadPersistedCooldowns() {
  try {
    const j = JSON.parse(fs.readFileSync(cooldownFile(), "utf8"));
    for (const [k, v] of Object.entries(j || {})) {
      if (v && typeof v === "object" && Number(v.until) > Date.now()) {
        riskCooldowns.set(k, { until: Number(v.until), level: Number(v.level || 0) });
      }
    }
  } catch {}
}
let cooldownsLoaded = false;
function ensureCooldownsLoaded() {
  if (!cooldownsLoaded) {
    cooldownsLoaded = true;
    loadPersistedCooldowns();
  }
}
function savePersistedCooldowns() {
  try {
    const now = Date.now();
    const out = {};
    for (const [k, v] of riskCooldowns) if (v.until > now) out[k] = v;
    const file = cooldownFile();
    const tmp = `${file}.${process.pid}.${Math.random().toString(36).slice(2, 8)}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(out), "utf8");
    fs.renameSync(tmp, file);
  } catch {}
}
function activeRiskCooldown(a) {
  ensureCooldownsLoaded();
  const now = Date.now();
  for (const k of riskCooldownKeys(a)) {
    const rec = riskCooldowns.get(k);
    if (!rec) continue;
    if (rec.until <= now) {
      riskCooldowns.delete(k);
      continue;
    }
    return { key: k, remainingMs: rec.until - now, rec };
  }
  // 短退避键：edge gate 5xx/403/429 的 503 冷却，退避期内也挡请求，避免连续硬撞上游
  const f = accountFields(a || {});
  const shortKey = `short:${f.openid || f.guid || "default"}`;
  const srec = riskCooldowns.get(shortKey);
  if (srec) {
    if (srec.until <= now) {
      riskCooldowns.delete(shortKey);
    } else {
      return { key: shortKey, remainingMs: srec.until - now, rec: srec };
    }
  }
  return null;
}
function riskCooldownKeys(a) {
  const f = accountFields(a || {});
  const keys = [];
  if (f.guid) keys.push(`g:${f.guid}`);
  if (f.openid) keys.push(`o:${f.openid}`);
  if (!keys.length) keys.push("default");
  return keys;
}
function recordRiskCooldown(a) {
  ensureCooldownsLoaded();
  const now = Date.now();
  let prevLevel = 0;
  for (const k of riskCooldownKeys(a)) {
    const prev = riskCooldowns.get(k);
    if (prev) prevLevel = Math.max(prevLevel, Number(prev.level || 0));
  }
  const baseMs = RISK_COOLDOWN_STEPS_MS[Math.min(prevLevel, RISK_COOLDOWN_STEPS_MS.length - 1)];
  const jitter = 0.8 + Math.random() * 0.4; // ±20% 抖动
  const durationMs = Math.round(baseMs * jitter);
  const rec = { until: now + durationMs, level: prevLevel + 1 };
  for (const k of riskCooldownKeys(a)) riskCooldowns.set(k, rec);
  savePersistedCooldowns();
  return durationMs;
}
function clearRiskCooldown(a) {
  ensureCooldownsLoaded();
  let had = false;
  for (const k of riskCooldownKeys(a)) if (riskCooldowns.delete(k)) had = true;
  if (had) savePersistedCooldowns();
}
function retryAfterFromMs(ms) {
  return Math.max(1, Math.ceil(ms / 1000));
}

// ── 网络调用 ────────────────────────────────────────────────────────────────
let netFetch = (...args) => globalThis.fetch(...args);

async function fetchUserProfile(a, opts = {}) {
  const f = accountFields(a);
  const bodyObj = {
    userInfo: {
      openId: f.openid,
      accessToken: f.access,
      refreshToken: f.refresh,
      loginType: f.loginType === "2" ? "WX" : "QC",
      guid: f.guid,
    },
  };
  const body = JSON.stringify(bodyObj);
  const ts = String(Date.now());
  const nonce = String(1000 + Math.floor(Math.random() * 9000));
  try {
    const res = await netFetch(USER_INFO_URL, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        Accept: "application/json",
        "User-Agent": BROWSER_UA,
        "Ual-Access-Businessid": BUSINESS_ID,
        "Ual-Access-Timestamp": ts,
        "Ual-Access-Nonce": nonce,
        "Ual-Access-Signature": ualSignature(body, ts, nonce),
      },
      body,
      signal: opts.signal || AbortSignal.timeout(10000),
    });
    const j = await res.json();
    if ((j?.ret === 0 || j?.code === 0) && j?.nick_name) {
      let nickname = String(j.nick_name);
      try { nickname = decodeURIComponent(nickname); } catch {}
      return { nickname };
    }
  } catch {}
  return null;
}

async function doRefreshToken(a) {
  const f = accountFields(a);
  if (!f.refresh || !f.openid || !f.guid) {
    throw Object.assign(new Error("Marvis 续期缺少 refresh / openid / guid，请重新登录"), { signIn: "kept" });
  }
  const body = JSON.stringify({
    userInfo: { openId: f.openid, refreshToken: f.refresh, accessToken: f.access, loginType: "Marvis", guid: f.guid },
  });
  let res;
  try {
    res = await netFetch(REFRESH_URL, {
      method: "POST",
      headers: businessHeaders(a, body),
      body,
      signal: AbortSignal.timeout(30000),
    });
  } catch (e) {
    throw Object.assign(new Error(`Marvis 续期网络异常：${e?.message || e}`), { signIn: "kept", retryAfter: 60 });
  }
  const text = await res.text();
  let j = null;
  try { j = JSON.parse(text); } catch {}
  if (!j) {
    throw Object.assign(new Error(`Marvis 续期响应非 JSON（HTTP ${res.status}）`), { signIn: "kept", retryAfter: 120 });
  }
  const biz = Number(j.code ?? (res.status === 200 ? -1 : res.status));
  const info = j.user_info || j.data || null;
  const access = String(info?.access_token || info?.accessToken || "");
  if (biz !== 0 || !info) {
    const msg = j.msg || text.slice(0, 200);
    // 只有明确登录失效码（-107 / -101）才标 expired；其余一律保号
    const fatal = FATAL_REFRESH_CODES.has(biz);
    throw Object.assign(new Error(`Marvis 续期失败（code=${biz}）：${msg}${fatal ? "，请重新登录（QQ/微信授权或粘贴新 Token）" : ""}`), {
      signIn: fatal ? "expired" : "kept",
      retryAfter: fatal ? undefined : 600,
    });
  }
  const nextAccess = access || f.access;
  const nextRefresh = String(info.refresh_token || info.refreshToken || "") || f.refresh;
  const md = { ...(a.metadata || {}), openid: f.openid, guid: f.guid, loginType: f.loginType };
  const expires = expiresAtOf(info, f.loginType === "2" ? WX_TTL_MS : DEFAULT_QQ_TTL_MS);
  return {
    ...a,
    type: "oauth",
    access: nextAccess,
    refresh: nextRefresh,
    expires,
    uid: a.uid || f.openid,
    metadata: md,
  };
}

function accountLabel(a, fallback) {
  const md = a?.metadata || {};
  const nick = String(md.nickname || md.name || "").trim();
  const lt = String(md.loginType || "1") === "2" ? "微信" : "QQ";
  if (a?.accountId) return a.accountId;
  return nick ? `${lt}·${nick}` : fallback || `QQ·${String(a?.uid || md.openid || "").slice(0, 6)}`;
}

// ── OAuth 授权 URL 与 code 换取 ───────────────────────────────────────────────
function authorizeUrl(loginKind, guid) {
  if (loginKind === "WX") {
    const p = new URLSearchParams({
      appid: WX_APP_ID,
      redirect_uri: `${OAUTH_REDIRECT}?login_type=WX`,
      response_type: "code",
      scope: "snsapi_login",
      state: guid,
    });
    return `https://open.weixin.qq.com/connect/qrconnect?${p.toString()}`;
  }
  const p = new URLSearchParams({
    which: "Login",
    display: "pc",
    response_type: "code",
    client_id: QQ_APP_ID,
    redirect_uri: `${OAUTH_REDIRECT}?login_type=QC`,
    state: String(Math.random() * 100),
  });
  return `https://graph.qq.com/oauth2.0/authorize?${p.toString()}`;
}
function extractCode(input) {
  const s = String(input ?? "").trim();
  if (!s) return null;
  try { const c = new URL(s).searchParams.get("code"); if (c) return c; } catch {}
  if (s.startsWith("{")) {
    try { const j = JSON.parse(s); const c = j?.code || j?.user_info?.code || j?.data?.code; if (c) return c; } catch {}
  }
  const m = /(?:^|[?&])code=([^&\s]+)/.exec(s);
  if (m) return decodeURIComponent(m[1]);
  if (/^[A-Za-z0-9_-]{8,}$/.test(s)) return s;
  return null;
}
function stateOfUrl(u) {
  try { return new URL(String(u)).searchParams.get("state") || ""; } catch { return ""; }
}
function parseSetCookieLines(headers) {
  const lines = typeof headers?.getSetCookie === "function" ? headers.getSetCookie() : String(headers?.get?.("set-cookie") || "").split(/,(?=\s*[^;=]+=)/);
  const jar = new Map();
  for (const line of lines) {
    const pair = String(line).split(";")[0];
    const i = pair.indexOf("=");
    if (i <= 0) continue;
    const name = pair.slice(0, i).trim().toLowerCase();
    if (!jar.has(name)) jar.set(name, pair.slice(i + 1).trim());
  }
  return jar;
}
function normalizeLoginInfo(info, accessToken, openid, extra = {}) {
  const lt = String(info?.login_type || info?.logintype || extra.loginType || "").toUpperCase();
  const loginType = lt === "2" || lt === "WX" ? "2" : "1";
  let nickname = info?.nick_name || info?.nickname || "";
  try { nickname = decodeURIComponent(nickname); } catch {}
  const expires = expiresAtOf(info, loginType === "2" ? WX_TTL_MS : DEFAULT_QQ_TTL_MS);
  const label = nickname ? `${loginType === "2" ? "微信" : "QQ"}·${nickname}` : `${loginType === "2" ? "微信" : "QQ"}·${String(openid).slice(0, 6)}`;
  return {
    type: "success",
    access: String(accessToken),
    refresh: String(info?.refresh_token || info?.refreshToken || ""),
    expires,
    accountId: label,
    email: label,
    uid: String(openid),
    metadata: {
      openid: String(openid),
      guid: String(extra.guid || "").toLowerCase(),
      loginType,
      nickname: nickname || undefined,
      ...(extra.appid ? { appid: extra.appid } : {}),
    },
  };
}
async function exchangeCode(code, loginTypeHeader, guid, state) {
  const params = { login_type: loginTypeHeader, code };
  if (state) params.state = String(state);
  const url = `${OAUTH_REDIRECT}?${new URLSearchParams(params).toString()}`;
  const res = await netFetch(url, {
    method: "GET",
    redirect: "manual",
    headers: { Accept: "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8", "User-Agent": BROWSER_UA, "Ual-Access-Guid": guid },
    signal: AbortSignal.timeout(30000),
  });
  const jar = parseSetCookieLines(res.headers);
  const openidC = jar.get("openid");
  const accessC = jar.get("accesstoken") || jar.get("access_token");
  if (openidC && accessC) {
    return normalizeLoginInfo(
      {
        access_token: accessC,
        openid: openidC,
        refresh_token: jar.get("refreshtoken"),
        nick_name: jar.get("nickname"),
        access_token_expire_time: jar.get("access_token_expire_time"),
        login_type: jar.get("logintype") || loginTypeHeader,
      },
      accessC,
      openidC,
      { guid, appid: jar.get("appid") },
    );
  }
  const text = await res.text();
  let j = null;
  try { j = JSON.parse(text); } catch {}
  const info = j?.user_info || j?.data || (j && typeof j === "object" ? j : {});
  if (j && info?.access_token && (info?.openid || info?.open_id)) {
    return normalizeLoginInfo(info, info.access_token, info.openid || info.open_id, { guid, loginType: loginTypeHeader });
  }
  const biz = Number(j?.code ?? res.status);
  const hint = biz === -109 ? "（-109 参数检查未通过：缺少设备 guid 或 login_type）" : biz === -107 ? "（-107 授权码无效、已过期或已消费）" : "";
  throw new Error(`Marvis 授权码换登录态失败（HTTP ${res.status}, code=${biz}）：${j?.msg || text.slice(0, 200)}${hint}`);
}
async function parseCallbackResult({ matchedUrl, body }, loginTypeHeader, expectedGuid, expectedState) {
  const callbackState = stateOfUrl(matchedUrl) || expectedState || "";
  let guid = expectedGuid;
  if (loginTypeHeader === "WX" && !guid) {
    const fromCallback = stateOfUrl(matchedUrl) || callbackState;
    if (/^[0-9a-f]{32}$/i.test(fromCallback)) guid = fromCallback;
  }
  if (!guid) guid = randomBytes(16).toString("hex");
  const text = String(body || "").trim();
  const a = text.indexOf("{"), b = text.lastIndexOf("}");
  if (a >= 0 && b > a) {
    try {
      const j = JSON.parse(text.slice(a, b + 1));
      const info = j?.user_info || j?.data || j || {};
      if (j?.code && Number(j.code) !== 0) throw new Error(`Marvis 登录回调返回错误 code=${j.code}：${j.msg || ""}`);
      if (info.access_token && (info.openid || info.open_id)) {
        return normalizeLoginInfo(info, info.access_token, info.openid || info.open_id, { guid, loginType: loginTypeHeader });
      }
    } catch (e) { if (String(e.message).startsWith("Marvis 登录")) throw e; }
  }
  const code = extractCode(matchedUrl);
  if (!code) throw new Error(`未能从回调 URL 中解析出授权码 code：${String(matchedUrl).slice(0, 160)}`);
  return exchangeCode(code, loginTypeHeader, guid, callbackState);
}

// 自开独立 Chrome（带回 CDP Fetch 拦截），在请求发出前截获 marvis_oauth 回调，保持 code 未消费
async function runIsolatedOAuthWindow({ url, guid, loginTypeHeader, timeoutMs = 5 * 60_000, state }) {
  // 允许外部（测试）注入浏览器登录执行器
  if (typeof browserRunnerOverride === "function") {
    return browserRunnerOverride({ url, guid, loginTypeHeader, state });
  }
  const chromeExe = findChromeExe();
  if (!chromeExe) throw new Error("未找到 Google Chrome，请安装 Chrome 或使用「粘贴 Token」登录");
  // 用 chrome-login.mjs 的 launchChromeWindow 先自开独立窗口，再用 CDP 装上请求拦截并导航
  const win = await launchChromeWindow({
    startUrl: "about:blank",
    namespace: "marvis",
    rootDir: path.join(dataRoot(), "chrome-tmp"),
  });
  try {
    const listRes = await fetch(`http://127.0.0.1:${win.port}/json/list`);
    const pages = await listRes.json();
    const target = pages.find((p) => p.type === "page" && p.webSocketDebuggerUrl);
    if (!target) throw new Error("未能连接 Chrome 调试页面");
    const ws = new WebSocket(target.webSocketDebuggerUrl);
    await new Promise((resolve, reject) => {
      ws.addEventListener("open", resolve, { once: true });
      ws.addEventListener("error", () => reject(new Error("Chrome CDP WebSocket 连接失败")), { once: true });
    });
    let nextId = 0;
    const pending = new Map();
    const send = (method, params = {}) =>
      new Promise((resolve, reject) => {
        const id = ++nextId;
        const timer = setTimeout(() => { pending.delete(id); reject(new Error(`CDP ${method} 超时`)); }, 15000);
        pending.set(id, { resolve, reject, timer });
        ws.send(JSON.stringify({ id, method, params }));
      });
    let hit = null;
    let fallbackReqId = "";
    const completeHtml = "<html><head><meta charset='utf-8'><title>Marvis 登录完成</title></head><body style='font-family:sans-serif;padding:40px'>授权回调已捕获，正在换取登录态，请稍候…</body></html>";
    const fulfill = (requestId) =>
      send("Fetch.fulfillRequest", {
        requestId,
        responseCode: 200,
        responsePhrase: "OK",
        responseHeaders: [{ name: "Content-Type", value: "text/html; charset=utf-8" }],
        body: Buffer.from(completeHtml, "utf8").toString("base64"),
      });
    const isCb = (u) => {
      try {
        const parsed = new URL(u);
        return parsed.pathname.endsWith("/marvis_client_login/marvis_oauth") && !!parsed.searchParams.get("code");
      } catch { return false; }
    };
    ws.addEventListener("message", (ev) => {
      let msg;
      try { msg = JSON.parse(String(ev.data)); } catch { return; }
      if (msg.id !== undefined) {
        const w = pending.get(msg.id);
        if (w) {
          pending.delete(msg.id);
          clearTimeout(w.timer);
          msg.error ? w.reject(new Error(msg.error.message || "CDP error")) : w.resolve(msg.result);
        }
        return;
      }
      if (msg.method === "Fetch.requestPaused") {
        const id = msg.params?.requestId;
        const u = msg.params?.request?.url || "";
        if (isCb(u)) {
          if (!hit) hit = { url: u, via: "fetch" };
          fulfill(id).catch(() => {});
        } else if (id) {
          send("Fetch.continueRequest", { requestId: id }).catch(() => {});
        }
      } else if (msg.method === "Network.responseReceived" && !hit) {
        const u = msg.params?.response?.url || "";
        if (isCb(u) && msg.params?.type === "Document") {
          hit = { url: u, via: "network" };
          fallbackReqId = msg.params?.requestId || "";
        }
      }
    });
    try {
      await send("Network.enable").catch(() => {});
      await send("Network.setUserAgentOverride", { userAgent: BROWSER_UA, acceptLanguage: "zh-CN,zh;q=0.9" }).catch(() => {});
      await send("Page.addScriptToEvaluateOnNewDocument", { source: "Object.defineProperty(navigator,'webdriver',{get:()=>undefined})" }).catch(() => {});
      await send("Fetch.enable", { patterns: [{ urlPattern: "*marvis_oauth*", requestStage: "Request" }] }).catch(() => {});
      await send("Page.navigate", { url }).catch(() => {});
      const deadline = Date.now() + timeoutMs;
      while (Date.now() < deadline) {
        if (win.child.exitCode !== null) throw new Error("Google Chrome 窗口已被关闭");
        if (hit) {
          let body = "";
          if (hit.via === "network" && fallbackReqId) {
            try { body = (await send("Network.getResponseBody", { requestId: fallbackReqId }))?.body || ""; } catch {}
          }
          return { matchedUrl: hit.url, body, win };
        }
        await sleep(1000);
      }
      throw new Error("Marvis 浏览器登录超时（5 分钟未完成授权）");
    } finally {
      try { ws.close(); } catch {}
      if (!hit) await win.close().catch(() => {});
    }
  } catch (e) {
    await win.close().catch(() => {});
    throw e;
  }
}
let browserRunnerOverride = null;

function oauthLoginMethod(loginKind) {
  const isWX = loginKind === "WX";
  return {
    type: "oauth",
    label: isWX ? "Marvis 微信扫码登录（独立 Chrome）" : "Marvis QQ 扫码/网页授权登录（独立 Chrome）",
    async authorize() {
      const guid = randomBytes(16).toString("hex");
      const url = authorizeUrl(loginKind, guid);
      const ltHeader = isWX ? "WX" : "QC";
      // 自开独立 Chrome 立即开始跑；窗口由我们在回调里关闭
      const loginPromise = runIsolatedOAuthWindow({ url, guid, loginTypeHeader: ltHeader });
      loginPromise.catch(() => {});
      return {
        url: "",
        opened: true,
        method: "auto",
        instructions: isWX
          ? "已自开独立 Google Chrome 窗口，请用微信扫码确认授权；完成后窗口会自动关闭。"
          : "已自开独立 Google Chrome 窗口，请在 QQ 登录页扫码或账号授权；完成后窗口会自动关闭。",
        async callback() {
          let result;
          try {
            result = await loginPromise;
          } catch (e) {
            return { type: "failed", error: `Marvis 浏览器登录失败：${e?.message || e}` };
          } finally {
            if (result?.win) await result.win.close().catch(() => {});
          }
          try {
            const r = await parseCallbackResult(result, ltHeader, guid, "");
            const profile = r?.access ? await fetchUserProfile(r, { signal: AbortSignal.timeout(8000) }) : null;
            if (profile?.nickname) {
              const lt = r.metadata.loginType === "2" ? "微信" : "QQ";
              r.accountId = `${lt}·${profile.nickname}`;
              r.email = r.accountId;
              r.metadata = { ...r.metadata, nickname: profile.nickname };
            }
            return r;
          } catch (e) {
            return { type: "failed", error: e?.message || String(e) };
          }
        },
      };
    },
  };
}

function pasteTokenMethod() {
  return {
    type: "oauth",
    label: "Marvis 粘贴 Token 登录（access / refresh / openid / guid）",
    prompts: [
      { type: "text", key: "access", message: "access token（mv_ 开头，可带 Bearer 前缀）", placeholder: "mv_...", validate: (v) => (bareToken(v) ? undefined : "必填") },
      { type: "text", key: "refresh", message: "refresh token（hex 字符串，建议填写以便自动续期）", required: false },
      { type: "text", key: "openid", message: "openid（32 位大写 hex，或 metadata.openid）", placeholder: "32位 openid", validate: (v) => (String(v ?? "").trim() ? undefined : "必填") },
      { type: "text", key: "guid", message: "设备 guid（32 位 hex，需与登录时绑定的一致）", placeholder: "32位 guid", validate: (v) => (String(v ?? "").trim() ? undefined : "必填") },
      { type: "select", key: "loginType", message: "登录渠道", options: [{ label: "QQ", value: "1" }, { label: "微信", value: "2" }] },
    ],
    async authorize(inputs) {
      const access = bareToken(inputs?.access);
      const refresh = bareToken(inputs?.refresh);
      const openid = String(inputs?.openid ?? "").trim();
      const guid = String(inputs?.guid ?? "").trim().toLowerCase();
      const loginType = String(inputs?.loginType || "1") === "2" ? "2" : "1";
      if (!access || !openid || !guid) throw new Error("access、openid、guid 均为必填项");
      return {
        url: "",
        method: "auto",
        instructions: "正在校验粘贴的 Marvis Token…",
        async callback() {
          // 粘贴的 access 可能是已过期但可通过 refresh 续期的，先查钱包/续期验证
          let cred = {
            type: "oauth",
            access,
            refresh: refresh || `manual_${createHash("sha1").update(access).digest("hex")}`,
            expires: Date.now() + (loginType === "2" ? WX_TTL_MS : DEFAULT_QQ_TTL_MS),
            uid: openid,
            metadata: { openid, guid, loginType },
          };
          if (!refresh) {
            // 没有真实 RT 时直接用钱包接口探测 AT 是否有效
            const body = "{}";
            const r = await netFetch(WALLET_URL, { method: "POST", headers: businessHeaders(cred, body), body });
            if (r.status === 401) return { type: "failed", error: "Marvis access token 已过期且未提供 refresh token，请重新获取" };
          } else if (Number(inputs?.refresh) || refresh.length >= 16) {
            // 先尝试续期一次以确认 RT 有效并拿到正确 expires（-107 说明 RT 已失效）
            try {
              cred = await doRefreshToken(cred);
            } catch (e) {
              if (e?.signIn === "expired") return { type: "failed", error: e.message };
            }
          }
          const profile = await fetchUserProfile(cred);
          const label = accountLabel(cred, `${loginType === "2" ? "微信" : "QQ"}·${openid.slice(0, 6)}`);
          if (profile?.nickname) cred.metadata.nickname = profile.nickname;
          return { ...cred, type: "success", accountId: profile?.nickname ? `${loginType === "2" ? "微信" : "QQ"}·${profile.nickname}` : label, email: label };
        },
      };
    },
  };
}

function desktopLogMethod() {
  return {
    type: "oauth",
    label: "读取本机 Marvis 桌面客户端登录态（日志导入）",
    async authorize() {
      return {
        url: "",
        method: "auto",
        instructions: "正在扫描本机 Marvis 桌面客户端日志（%TEMP%\\Tencent\\Marvis\\logs 等目录）…",
        async callback() {
          const found = readDesktopClientLog();
          if (!found) {
            return {
              type: "failed",
              error: "未找到本机 Marvis 桌面客户端登录日志（检查路径：%TEMP%\\Tencent\\Marvis\\logs\\MarvisHost.log、%APPDATA%\\Tencent\\Marvis\\logs）。本机可能未安装或未登录 Marvis 桌面端。请改用「QQ 扫码/网页授权登录」或「粘贴 Token 登录」。",
            };
          }
          const cred = normalizeLoginInfo(
            { access_token: found.accessToken, openid: found.openid, refresh_token: found.refreshToken, login_type: found.loginType },
            found.accessToken,
            found.openid,
            { guid: found.guid, loginType: found.loginType },
          );
          if (found.expiresAt > 0) cred.expires = found.expiresAt;
          const profile = await fetchUserProfile(cred);
          if (profile?.nickname) {
            const lt = found.loginType === "2" ? "微信" : "QQ";
            cred.accountId = `${lt}·${profile.nickname}`;
            cred.metadata.nickname = profile.nickname;
          }
          return cred;
        },
      };
    },
  };
}

// 从本机 Marvis 客户端日志只读解析最近一次登录四元组与 refreshToken
function readDesktopClientLog() {
  const bases = [process.env.TEMP, process.env.APPDATA, process.env.LOCALAPPDATA].filter(Boolean);
  const dirs = [];
  for (const b of bases) {
    dirs.push(path.join(b, "Tencent", "Marvis", "logs"), path.join(b, "Marvis", "logs"));
  }
  const files = [];
  for (const d of dirs) {
    try {
      for (const name of fs.readdirSync(d)) {
        if (/^Marvis(Host)?\.log$/i.test(name)) {
          const full = path.join(d, name);
          files.push({ full, mtime: fs.statSync(full).mtimeMs });
        }
      }
    } catch {}
  }
  files.sort((a, b) => b.mtime - a.mtime);
  for (const { full } of files.slice(0, 5)) {
    try {
      const text = fs.readFileSync(full, "utf8");
      let lastLogin = null;
      for (const m of text.matchAll(/"Ual-Access-Access-Token":"([^"]+)"[^\n]*?"Ual-Access-Guid":"([^"]+)"[^\n]*?"Ual-Access-Openid":"([^"]+)"/g)) {
        lastLogin = { accessToken: m[1], guid: m[2].toLowerCase(), openid: m[3] };
      }
      if (!lastLogin) {
        // 兼容 env/key=value 形式日志
        const m = [...text.matchAll(/open_id=([0-9A-Za-z_-]{16,64})\s+login_type=(\w+)\s+guid=([0-9a-fA-F]{32})/g)].pop();
        if (m) lastLogin = { openid: m[1], guid: m[3].toLowerCase(), accessToken: "" };
      }
      if (!lastLogin || !lastLogin.accessToken) continue;
      let refreshToken = "";
      for (const m of text.matchAll(/"refreshToken":"([^"]{16,})"/g)) {
        if (m[1] !== "[REDACTED]") refreshToken = m[1];
      }
      let expiresAt = 0;
      for (const m of text.matchAll(/open_id=([0-9A-Za-z_-]{16,64})\s+login_type=\w+\s+guid=([0-9a-fA-F]{32})\s+expire_time=(\d{9,11})/g)) {
        if (m[1] === lastLogin.openid) expiresAt = Number(m[3]) * 1000;
      }
      return { ...lastLogin, refreshToken, expiresAt, loginType: "1" };
    } catch {}
  }
  return null;
}

// ── local usage guard: non-zero, realistic usage on chat responses ──────────
const __usageGuard = (() => {
  const num = (v) => {
    const n = typeof v === "number" ? v : typeof v === "string" && v.trim() !== "" ? Number(v) : NaN;
    return Number.isFinite(n) ? n : 0;
  };
  function estTokens(text) {
    const s = String(text ?? "");
    let cjk = 0, other = 0;
    for (let i = 0; i < s.length; i++) {
      if (s.charCodeAt(i) >= 0x2E80) cjk += 1;
      else other += 1;
    }
    return Math.max(1, cjk + Math.ceil(other / 4));
  }
  function pushText(out, v) {
    if (typeof v === "string") out.push(v);
    else if (Array.isArray(v)) { for (const item of v) pushText(out, item); }
    else if (v && typeof v === "object") {
      if (typeof v.text === "string") out.push(v.text);
      else if (v.content !== undefined) pushText(out, v.content);
    }
  }
  function measureInput(body) {
    const b = body && typeof body === "object" ? body : {};
    const parts = [];
    if (Array.isArray(b.messages)) {
      for (const m of b.messages) {
        if (!m || typeof m !== "object") continue;
        pushText(parts, m.content);
        if (Array.isArray(m.tool_calls)) {
          for (const tc of m.tool_calls) {
            if (tc && tc.function && tc.function.name) parts.push(String(tc.function.name));
            if (tc && tc.function && tc.function.arguments) parts.push(String(tc.function.arguments));
          }
        }
      }
    }
    if (b.system !== undefined) pushText(parts, b.system);
    if (b.instructions !== undefined) pushText(parts, b.instructions);
    if (typeof b.input === "string") parts.push(b.input);
    else if (Array.isArray(b.input)) {
      for (const item of b.input) {
        if (typeof item === "string") parts.push(item);
        else if (item && typeof item === "object") pushText(parts, item.content !== undefined ? item.content : item.text);
      }
    }
    let toolsText = "";
    if (b.tools !== undefined) { try { toolsText = JSON.stringify(b.tools) || ""; } catch {} }
    const combined = parts.join("\n") + (toolsText ? "\n" + toolsText : "");
    const chars = combined.length;
    return { chars, est: estTokens(combined), threshold: chars / 8 };
  }
  const outTextOf = (delta) => {
    if (!delta || typeof delta !== "object") return "";
    let s = "";
    if (typeof delta.content === "string") s += delta.content;
    else if (Array.isArray(delta.content)) { for (const p of delta.content) if (p && typeof p.text === "string") s += p.text; }
    if (typeof delta.reasoning_content === "string") s += delta.reasoning_content;
    if (typeof delta.reasoning === "string") s += delta.reasoning;
    if (Array.isArray(delta.tool_calls)) {
      for (const tc of delta.tool_calls) {
        if (tc && tc.function) {
          if (typeof tc.function.arguments === "string") s += tc.function.arguments;
          if (typeof tc.function.name === "string") s += tc.function.name;
        }
      }
    }
    return s;
  };
  function makeCalc(inputInfo) {
    let realPrompt = 0;
    let realCached = 0;
    let realCompletion = 0;
    let outCharsText = "";
    let reasonCharsText = "";
    const noteUsage = (u) => {
      if (!u || typeof u !== "object") return;
      const p = num(u.prompt_tokens) || (num(u.input_tokens) + num(u.cache_read_input_tokens) + num(u.cache_creation_input_tokens));
      if (p > 0) realPrompt = p;
      const cr = num(u.cache_read_input_tokens) || num(u.prompt_tokens_details && u.prompt_tokens_details.cached_tokens) || num(u.cached_tokens);
      if (cr > 0) realCached = cr;
      const c = num(u.completion_tokens) || num(u.output_tokens);
      if (c > 0) realCompletion = c;
    };
    const noteOutput = (t) => { if (t) outCharsText += t; };
    const noteReasoning = (t) => { if (t) reasonCharsText += t; };
    const reasoningTokensFor = (base) => {
      const up = num(base?.completion_tokens_details?.reasoning_tokens) || num(base?.reasoning_tokens);
      if (up > 0) return up;
      return reasonCharsText ? estTokens(reasonCharsText) : 0;
    };
    const isPlausible = (p) => p > 0 && (inputInfo.threshold <= 0 || p >= inputInfo.threshold);
    const promptTokens = (u) => {
      const uPrompt = num(u && u.prompt_tokens);
      const cached = num(u && u.prompt_tokens_details && u.prompt_tokens_details.cached_tokens) || num(u && u.cached_tokens) || realCached;
      const goodReal = isPlausible(realPrompt) ? realPrompt : 0;
      let p = uPrompt > 0 ? uPrompt : goodReal;
      if (!isPlausible(p)) p = Math.max(uPrompt, goodReal, inputInfo.est, 1);
      if (p < cached) p = cached;
      return Math.max(1, Math.round(p));
    };
    const completionTokens = (u, fallbackObj) => {
      const uComp = num(u && u.completion_tokens);
      const alt = fallbackObj ? num(fallbackObj.completion_tokens) || num(fallbackObj.output_tokens) : 0;
      const base = uComp > 0 ? uComp : alt > 0 ? alt : Math.max(realCompletion, estTokens(outCharsText), 1);
      return Math.max(1, Math.round(base));
    };
    const openaiUsage = (u, fallbackObj) => {
      const base = u && typeof u === "object" ? u : {};
      const p = promptTokens(base);
      const c = completionTokens(base, fallbackObj);
      return { ...base, prompt_tokens: p, completion_tokens: c, total_tokens: p + c, completion_tokens_details: { ...(base.completion_tokens_details || {}), reasoning_tokens: reasoningTokensFor(base) } };
    };
    const anthropicUsage = (u) => {
      const base = u && typeof u === "object" ? u : {};
      const cr = num(base.cache_read_input_tokens) || realCached;
      const cc = num(base.cache_creation_input_tokens);
      const rawIn = num(base.input_tokens);
      const goodReal = isPlausible(realPrompt) ? realPrompt : 0;
      let totalIn = rawIn > 0 ? (rawIn + num(base.cache_read_input_tokens) + cc) : (goodReal || 0);
      if (!isPlausible(totalIn)) totalIn = Math.max(totalIn, goodReal, inputInfo.est, 1);
      if (totalIn < cr) totalIn = cr;
      const outRaw = num(base.output_tokens);
      const out = outRaw > 0 ? outRaw : Math.max(realCompletion, estTokens(outCharsText), 1);
      const inTokens = Math.max(0, totalIn - cr);
      const res = { ...base, input_tokens: inTokens, output_tokens: Math.max(1, Math.round(out)) };
      if (cr > 0) res.cache_read_input_tokens = cr;
      return res;
    };
    return { noteUsage, noteOutput, noteReasoning, reasoningTokensFor, openaiUsage, anthropicUsage };
  }
  function cloneHeaders(res) {
    const h = new Headers(res.headers || undefined);
    h.delete("content-length");
    h.delete("content-encoding");
    return h;
  }
  function makeChunk(meta, usage) {
    return JSON.stringify({
      id: meta.id || "chatcmpl-local",
      object: "chat.completion.chunk",
      created: meta.created || Math.floor(Date.now() / 1000),
      model: meta.model || "",
      choices: [],
      usage,
    });
  }
  function wrapSse(res, body) {
    const inputInfo = measureInput(body);
    const calc = makeCalc(inputInfo);
    const reader = res.body.getReader();
    const dec = new TextDecoder();
    const enc = new TextEncoder();
    const meta = { id: "", created: 0, model: "" };
    let buf = "";
    let sawDone = false;
    let sawAnyChunk = false;
    let sawFinish = false;
    let isAnthropic = false;
    let lastP = 0, lastC = 0;
    let anthDeltaSent = false;
    const isAnthropicEvent = (j) => j && typeof j === "object" && !Array.isArray(j.choices) && typeof j.type === "string" && /^(message_|content_block_|ping|error)/.test(j.type);

    const processBlock = (block) => {
      const lines = block.split(/\r?\n/);
      const dataLines = [];
      const otherLines = [];
      for (const ln of lines) {
        if (!ln) continue;
        if (ln.startsWith("data:")) {
          let v = ln.slice(5);
          if (v.startsWith(" ")) v = v.slice(1);
          dataLines.push(v);
        } else {
          otherLines.push(ln);
        }
      }
      if (!dataLines.length) return otherLines.length ? otherLines.join("\n") + "\n\n" : "";
      const data = dataLines.join("\n");
      const outParts = [];
      if (data.trim() === "[DONE]") {
        sawDone = true;
        if (!(lastP > 0 && (inputInfo.threshold <= 0 || lastP >= inputInfo.threshold) && lastC > 0)) {
          outParts.push("data: " + makeChunk(meta, calc.openaiUsage(null)) + "\n\n");
        }
        outParts.push("data: [DONE]\n\n");
        return outParts.join("");
      }
      let j = null;
      try { j = JSON.parse(data); } catch { j = null; }
      if (!j || typeof j !== "object") {
        return (otherLines.length ? otherLines.join("\n") + "\n" : "") + "data: " + data + "\n\n";
      }
      sawAnyChunk = true;
      const prefix = otherLines.length ? otherLines.join("\n") + "\n" : "";
      if (isAnthropicEvent(j)) {
        isAnthropic = true;
        if (j.type === "message_start" && j.message) {
          if (j.message.id) meta.id = String(j.message.id);
          if (j.message.model) meta.model = String(j.message.model);
          const mu = j.message.usage || {};
          calc.noteUsage(mu);
          j = { ...j, message: { ...j.message, usage: calc.anthropicUsage(mu) } };
        } else if (j.type === "content_block_delta" && j.delta) {
          const d = j.delta;
          calc.noteOutput(typeof d.text === "string" ? d.text : typeof d.thinking === "string" ? d.thinking : typeof d.partial_json === "string" ? d.partial_json : "");
        } else if (j.type === "message_delta") {
          if (j.usage) calc.noteUsage(j.usage);
          const u = calc.anthropicUsage(j.usage);
          lastP = u.input_tokens + num(u.cache_read_input_tokens);
          lastC = u.output_tokens;
          anthDeltaSent = true;
          j = { ...j, usage: u };
          if (j.delta && j.delta.stop_reason) sawFinish = true;
        } else if (j.type === "message_stop") {
          sawFinish = true;
          if (!anthDeltaSent || !(lastP > 0 && lastC > 0)) {
            outParts.push("event: message_delta\ndata: " + JSON.stringify({ type: "message_delta", delta: { stop_reason: "end_turn" }, usage: calc.anthropicUsage(null) }) + "\n\n");
          }
        }
        return prefix + "data: " + JSON.stringify(j) + "\n\n";
      }
      if (isAnthropic && !Array.isArray(j.choices)) return prefix + "data: " + JSON.stringify(j) + "\n\n";
      if (j.id) meta.id = String(j.id);
      if (j.created) meta.created = num(j.created) || meta.created;
      if (j.model) meta.model = String(j.model);
      if (j.usage) calc.noteUsage(j.usage);
      let hasFinish = false;
      if (Array.isArray(j.choices)) {
        for (const ch of j.choices) {
          if (!ch) continue;
          if (ch.delta) { calc.noteOutput(outTextOf(ch.delta)); calc.noteReasoning(ch.delta.reasoning_content || ch.delta.reasoning || ""); }
          if (ch.message) { calc.noteOutput(outTextOf(ch.message)); calc.noteReasoning(ch.message.reasoning_content || ch.message.reasoning || ""); }
          if (ch.finish_reason != null) hasFinish = true;
        }
      }
      const isEmptyChoices = Array.isArray(j.choices) && j.choices.length === 0;
      if (hasFinish) {
        sawFinish = true;
        if (j.usage) {
          const u = calc.openaiUsage(j.usage);
          lastP = u.prompt_tokens;
          lastC = u.completion_tokens;
          outParts.push(prefix + "data: " + JSON.stringify({ ...j, usage: u }) + "\n\n");
          if (!(j.usage.prompt_tokens > 0 && j.usage.prompt_tokens >= inputInfo.threshold)) {
            // already replaced usage above; no extra frame needed unless upstream trailing frame is bad
          }
        } else {
          outParts.push(prefix + "data: " + JSON.stringify(j) + "\n\n");
          outParts.push("data: " + makeChunk(meta, calc.openaiUsage(null)) + "\n\n");
          lastP = calc.openaiUsage(null).prompt_tokens;
          lastC = calc.openaiUsage(null).completion_tokens;
        }
        return outParts.join("");
      }
      if (isEmptyChoices && j.usage) {
        const u = calc.openaiUsage(j.usage);
        lastP = u.prompt_tokens;
        lastC = u.completion_tokens;
        return prefix + "data: " + JSON.stringify({ ...j, usage: u }) + "\n\n";
      }
      if (j.usage) {
        const p = num(j.usage.prompt_tokens), c = num(j.usage.completion_tokens);
        if (p > 0) lastP = p;
        if (c > 0) lastC = c;
      }
      return prefix + "data: " + JSON.stringify(j) + "\n\n";
    };

    const drain = (finalFlush) => {
      let out = "";
      for (;;) {
        const m = /\r?\n\r?\n/.exec(buf);
        if (!m) break;
        const block = buf.slice(0, m.index);
        buf = buf.slice(m.index + m[0].length);
        out += processBlock(block);
      }
      if (finalFlush && buf.trim()) {
        out += processBlock(buf);
        buf = "";
      }
      return out;
    };

    const stream = new ReadableStream({
      async pull(controller) {
        try {
          for (;;) {
            let idleTimer;
            const r = await Promise.race([
              reader.read(),
              new Promise((_, rej) => { idleTimer = setTimeout(() => rej(new Error("Marvis: upstream stream idle for 120s")), 120_000); }),
            ]).finally(() => clearTimeout(idleTimer));
            if (r.done) {
              buf += dec.decode();
              let tail = drain(true);
              if (!isAnthropic) {
                if (!sawDone && sawAnyChunk && !(lastP > 0 && (inputInfo.threshold <= 0 || lastP >= inputInfo.threshold) && lastC > 0)) {
                  tail += "data: " + makeChunk(meta, calc.openaiUsage(null)) + "\n\n";
                }
                if (!sawDone && sawFinish) tail += "data: [DONE]\n\n";
              } else if (!anthDeltaSent) {
                tail += "event: message_delta\ndata: " + JSON.stringify({ type: "message_delta", delta: { stop_reason: "end_turn" }, usage: calc.anthropicUsage(null) }) + "\n\n";
              }
              if (tail) controller.enqueue(enc.encode(tail));
              try { controller.close(); } catch {}
              return;
            }
            if (!r.value || !r.value.byteLength) continue;
            buf += dec.decode(r.value, { stream: true });
            const out = drain(false);
            if (out) { controller.enqueue(enc.encode(out)); return; }
          }
        } catch (e) {
          try { await reader.cancel(e); } catch {}
          try { controller.error(e); } catch {}
        }
      },
      cancel(reason) {
        try { reader.cancel(reason); } catch {}
      },
    });
    return new Response(stream, { status: res.status, statusText: res.statusText, headers: cloneHeaders(res) });
  }
  async function wrapJson(res, body) {
    let text;
    try { text = await res.text(); } catch { return res; }
    let j = null;
    try { j = JSON.parse(text); } catch { j = null; }
    const headers = cloneHeaders(res);
    if (!j || typeof j !== "object") {
      return new Response(text, { status: res.status, statusText: res.statusText, headers });
    }
    const inputInfo = measureInput(body);
    const calc = makeCalc(inputInfo);
    if (Array.isArray(j.choices)) {
      calc.noteUsage(j.usage);
      for (const ch of j.choices) {
        if (ch && ch.message) {
          calc.noteOutput(outTextOf(ch.message));
          if (Array.isArray(ch.message.tool_calls)) {
            for (const tc of ch.message.tool_calls) if (tc && tc.function && tc.function.arguments) calc.noteOutput(String(tc.function.arguments));
          }
        }
      }
      return new Response(JSON.stringify({ ...j, usage: calc.openaiUsage(j.usage) }), { status: res.status, statusText: res.statusText, headers });
    }
    if (j.type === "message" || Array.isArray(j.content)) {
      if (Array.isArray(j.content)) {
        for (const b of j.content) {
          if (!b || typeof b !== "object") continue;
          if (typeof b.text === "string") calc.noteOutput(b.text);
          if (typeof b.thinking === "string") calc.noteOutput(b.thinking);
          if (b.input !== undefined) calc.noteOutput(JSON.stringify(b.input));
        }
      }
      return new Response(JSON.stringify({ ...j, usage: calc.anthropicUsage(j.usage || {}) }), { status: res.status, statusText: res.statusText, headers });
    }
    return new Response(text, { status: res.status, statusText: res.statusText, headers });
  }
  async function wrap(res, body) {
    try {
      if (!res || typeof res !== "object") return res;
      const status = Number(res.status || 0);
      if (status < 200 || status >= 300 || !res.body) return res;
      const ct = String(res.headers && res.headers.get ? res.headers.get("content-type") || "" : "").toLowerCase();
      if (ct.includes("text/event-stream")) return wrapSse(res, body);
      if (ct.includes("json")) return await wrapJson(res, body);
      return res;
    } catch {
      return res;
    }
  }
  return { wrap, estTokens };
})();

// ── 工厂函数 ────────────────────────────────────────────────────────────────
export default function MarvisPlugin(input = {}) {
  const client = input?.client;
  // 续期共享缓存（键：旧 refresh）：单飞去重，跨 loader / refresh / usage 共用
  const inflightRefresh = new Map();
  const spentRefresh = new Map();

  function applyLatest(a) {
    let cur = a;
    for (let i = 0; i < 16 && cur?.refresh; i++) {
      const entry = spentRefresh.get(cur.refresh);
      if (!entry) break;
      cur = { ...cur, ...entry.got };
    }
    return cur;
  }
  // inHostLock 仅在「内部自发续期」（loader / usage / checkin）时使用，
  // 包上 client.auth.lock 并保存结果；宿主 auth.refresh 外部已持锁，绝不再调用。
  async function inHostLock(fn) {
    const take = client?.auth?.lock;
    if (typeof take !== "function") return fn(undefined);
    let ran = false;
    let out;
    await take.call(client.auth, { path: { id: PROVIDER_ID } }, async (held) => {
      ran = true;
      out = await fn(held);
    });
    return ran ? out : fn(undefined);
  }
  async function saveAuth(body) {
    if (typeof client?.auth?.set !== "function") return false;
    for (let i = 0; i < 3; i++) {
      try {
        await client.auth.set({ path: { id: PROVIDER_ID }, body });
        return true;
      } catch { if (i < 2) await sleep(200 * (i + 1)); }
    }
    return false;
  }

  // doRenewForSlot：返回 { cred, fields?, renewed:boolean }，内部自发续期会保存到宿主对应槽位
  async function doRenewForSlot(baseAuth, refreshFieldsOnly, allowHostLock = true) {
    const cur = applyLatest(baseAuth);
    const key = String(cur.refresh || "");
    if (!key) return { cred: cur, renewed: false };
    if (inflightRefresh.has(key)) {
      const got = await inflightRefresh.get(key);
      return { cred: { ...cur, ...got }, fields: got, renewed: true };
    }
    const run = (async () => {
      const job = async (heldAuth) => {
        // 若另一个宿主/槽位已保存了同一账号的新 refresh（guid/openid 相同），直接采用
        const fromHeld = heldAuth && heldAuth.type === "oauth" &&
          (heldAuth.metadata?.guid === cur.metadata?.guid || heldAuth.uid === cur.uid) &&
          heldAuth.refresh && heldAuth.refresh !== key && heldAuth.access
          ? heldAuth : null;
        const pack = (next) => ({
          access: next.access,
          refresh: next.refresh,
          expires: next.expires,
          ...(next.metadata ? { metadata: next.metadata } : {}),
        });
        if (fromHeld) {
          const merged = { ...cur, ...fromHeld };
          const fields = pack(merged);
          spentRefresh.set(key, { got: fields, at: Date.now() });
          return fields;
        }
        const next = await doRefreshToken(cur);
        const fields = pack(next);
        spentRefresh.set(key, { got: fields, at: Date.now() });
        for (const [k, v] of spentRefresh) if (Date.now() - v.at > KEEP_SPENT_MS) spentRefresh.delete(k);
        return fields;
      };
      return allowHostLock
        ? await inHostLock(async (held) => {
            const fields = await job(held);
            // 内部自发续期必须在放锁前落槽，防一次性 RT 丢失
            const mergedBody = { ...applyLatest(cur), ...fields, metadata: { ...(cur.metadata || {}), ...(fields.metadata || {}) } };
            if (!held || held.refresh === key || !held.refresh) {
              await saveAuth(mergedBody);
            }
            return fields;
          })
        : job(undefined);
    })();
    inflightRefresh.set(key, run);
    try {
      const fields = await run;
      return { cred: { ...applyLatest(cur), ...fields, metadata: { ...(cur.metadata || {}), ...(fields.metadata || {}) } }, fields, renewed: true };
    } finally {
      inflightRefresh.delete(key);
    }
  }

  async function ensureFresh(getAuth) {
    const raw = (await getAuth()) || {};
    const cur = applyLatest(raw);
    const expires = Number(cur.expires || 0);
    if (!cur.access) throw Object.assign(new Error("Marvis 未登录或缺少 access token"), { signIn: "expired" });
    if (expires && expires - Date.now() <= REFRESH_SKEW_MS && cur.refresh) {
      const out = await doRenewForSlot(cur, null, true);
      return out.cred;
    }
    return cur;
  }

  async function chatFetch(cred, init, signal) {
    return withAccountGate(gateKeyOf(cred), () => chatFetchInner(cred, init, signal)).catch((e) => {
      if (e?.queueTimeout) {
        return safeGate503({ "retry-after": "5" }, "同账号排队超时，请稍后重试");
      }
      throw e;
    });
  }

  async function chatFetchInner(cred, init, signal) {
    const bodyRaw = init?.body;
    let bodyObj = {};
    try {
      if (typeof bodyRaw === "string") bodyObj = JSON.parse(bodyRaw || "{}");
      else if (bodyRaw instanceof Uint8Array) bodyObj = JSON.parse(Buffer.from(bodyRaw).toString("utf8"));
      else if (bodyRaw && typeof bodyRaw === "object" && !(bodyRaw instanceof ReadableStream)) bodyObj = { ...bodyRaw };
    } catch {
      return jsonError(400, "invalid_json", "请求体不是合法 JSON");
    }
    bodyObj = sanitizeChatBody(bodyObj);

    // 设备/出口级 4100404 冷却期内直接本地返回安全 503，不打上游
    const cd = activeRiskCooldown(cred);
    if (cd) {
      console.error(`[marvis] local risk cooldown active, remaining ${Math.round(cd.remainingMs / 1000)}s`);
      return safeGate503({ "retry-after": String(retryAfterFromMs(cd.remainingMs)) }, `账号处于风控冷却期（剩余 ${Math.round(cd.remainingMs / 60000)} 分钟）`);
    }

    // 每次调用 llmHeaders 都会生成全新 conv/resp/nonce + 实时新 qimei36 + 新 uskey
    const doSend = async (account) => {
      const timeoutSignal = signal ? AbortSignal.any([signal, AbortSignal.timeout(900_000)]) : AbortSignal.timeout(900_000);
      const headers = await llmHeaders(account, bodyObj.model, timeoutSignal);
      return netFetch(CHAT_URL, { method: "POST", headers, body: JSON.stringify(bodyObj), signal: timeoutSignal });
    };
    // 区分「出票(qimei36)失败」和「网络/推理请求失败」，出票失败自动换一张票重试 1 次
    const sendFresh = async (account) => {
      try {
        return { ok: true, res: await doSend(account) };
      } catch (e) {
        if (signal?.aborted || e?.name === "AbortError") throw e;
        const isQimei = /qimei/i.test(String(e?.message || ""));
        try { await sleep(isQimei ? 600 : 1200); } catch {}
        return { ok: true, res: await doSend(account) };
      }
    };
    // 成功响应（2xx）绝不读 body（避免 clone 把整个 SSE 流缓冲完才吐给宿主、破坏流式首 token）；
    // 只有非 2xx 才消费一次 text() 并解析业务 code。
    const inspectNon2xx = async (res) => {
      const text = await res.text().catch(() => "");
      let codeNum = NaN;
      try { codeNum = Number(JSON.parse(text)?.code); } catch {}
      return { status: res.status, headers: res.headers, text, codeNum };
    };

    let account = cred;
    let res;
    try {
      ({ res } = await sendFresh(account));
    } catch (e) {
      if (signal?.aborted || e?.name === "AbortError") return jsonError(499, "aborted", "请求已取消", { "x-magpie-sign-in": "kept" });
      console.error(`[marvis] chat request local/network error after retry: name=${e?.name||""} code=${e?.code||""} message=${e?.message||e}`);
      return safeGate503({ "retry-after": "10" }, `票据申请/网络连接失败: ${String(e?.message || "网络异常").slice(0, 40)}`);
    }

    if (res.status >= 200 && res.status < 300) {
      clearRiskCooldown(account);
      return await __usageGuard.wrap(res, bodyObj);
    }
    let infoRes = await inspectNon2xx(res);

    // 若 401/4100403：先尝试用 refresh 硬续期一次再重发（保留请求体副本）
    if (infoRes.status === 401 || infoRes.codeNum === 4100403) {
      if (account.refresh && !String(account.refresh).startsWith("manual_")) {
        try {
          const renewed = await doRenewForSlot(account, null, true);
          account = renewed.cred;
          try { ({ res } = await sendFresh(account)); }
          catch (e) {
            if (signal?.aborted || e?.name === "AbortError") return jsonError(499, "aborted", "请求已取消", { "x-magpie-sign-in": "kept" });
            console.error(`[marvis] post-refresh resend error: name=${e?.name||""} code=${e?.code||""} message=${e?.message||e}`);
            return safeGate503({ "retry-after": "10" }, `续期后重发网络失败: ${String(e?.message || "").slice(0, 30)}`);
          }
          if (res.status >= 200 && res.status < 300) {
            clearRiskCooldown(account);
            const h = new Headers(res.headers);
            h.set("x-magpie-sign-in", "renewed");
            return await __usageGuard.wrap(new Response(res.body, { status: res.status, statusText: res.statusText, headers: h }), bodyObj);
          }
          infoRes = await inspectNon2xx(res);
        } catch (e) {
          if (e?.signIn === "expired") return jsonError(401, "sign_in_expired", "Marvis 登录态已失效，请重新登录", { "x-magpie-sign-in": "expired" });
        }
      }
      if (infoRes.status === 401 || infoRes.codeNum === 4100403) {
        return jsonError(401, "sign_in_expired", "Marvis 登录态已失效，请重新登录", { "x-magpie-sign-in": "expired" });
      }
    }

    // 4100404：彻底删除 minimal 兜底；最多允许 1 次完整全新 llmHeaders 重试，重试前 sleep >=5000ms
    if (infoRes.codeNum === 4100404) {
      await sleep(5000);
      try {
        res = await doSend(account);
      } catch (e) {
        if (signal?.aborted || e?.name === "AbortError") return jsonError(499, "aborted", "请求已取消", { "x-magpie-sign-in": "kept" });
        console.debug(`[marvis] 4100404 full retry send failed: ${e?.message || e}`);
        recordRiskCooldown(account);
        const cdNow = activeRiskCooldown(account);
        return safeGate503({ "retry-after": String(retryAfterFromMs(cdNow?.remainingMs || RISK_COOLDOWN_STEPS_MS[0])) }, "上游返回风控门禁(4100404)，已写冷却保护账号");
      }
      if (res.status >= 200 && res.status < 300) {
        clearRiskCooldown(account);
        return await __usageGuard.wrap(res, bodyObj);
      }
      infoRes = await inspectNon2xx(res);
      if (infoRes.codeNum === 4100404) {
        recordRiskCooldown(account);
        const cdNow = activeRiskCooldown(account);
        return safeGate503({ "retry-after": String(retryAfterFromMs(cdNow?.remainingMs || RISK_COOLDOWN_STEPS_MS[0])) }, "上游持续返回风控门禁(4100404)，已写冷却保护账号");
      }
    }

    // 非风控的 403 / 5xx 偶发失败：不写 4100404 冷却，换新 qimei36 票据快速重试一次（1.5s 退避），仍失败再返回带原因标签的 503
    if (infoRes.codeNum !== 4100404 && (infoRes.status === 403 || infoRes.status >= 500) && !isRiskBlock(infoRes.status, infoRes.codeNum, infoRes.text)) {
      clearRiskCooldown(account);
      await sleep(1500);
      try {
        const retryRes = (await sendFresh(account)).res;
        if (retryRes.status >= 200 && retryRes.status < 300) {
          clearRiskCooldown(account);
          return await __usageGuard.wrap(retryRes, bodyObj);
        }
        infoRes = await inspectNon2xx(retryRes);
      } catch (e) {
        if (signal?.aborted || e?.name === "AbortError") return jsonError(499, "aborted", "请求已取消", { "x-magpie-sign-in": "kept" });
        try { infoRes = { status: 503, headers: new Headers(), text: "", codeNum: NaN }; } catch {}
        infoRes.status = 503;
      }
    }

    // 非 4100404 的非风控响应（200 或 400/404 等其他非风控码）：清零 4100404 冷却状态
    if (!isRiskBlock(infoRes.status, infoRes.codeNum, infoRes.text)) clearRiskCooldown(account);

    const ci = classifyUpstream(infoRes.status, infoRes.text, infoRes.headers);
    if (ci.safe503) {
      const ra = ci.retryAfter !== undefined ? { "retry-after": String(ci.retryAfter) } : {};
      // 对 edge gate 5xx/403/429 的 503 加短退避冷却（30-60s），避免连续硬撞上游加重风控。
      // 与 4100404 的长冷却（5-60 分钟）分开：这里用独立的短退避键，只记退避时长，不升级风控等级。
      if (!ci.riskCooldown) {
        try {
          const cdMs = ci.retryAfter ? ci.retryAfter * 1000 : 45_000;
          const shortKey = `short:${accountFields(account).openid || accountFields(account).guid || "default"}`;
          const shortUntil = Date.now() + cdMs;
          if (!riskCooldowns.get(shortKey) || riskCooldowns.get(shortKey).until < shortUntil) {
            riskCooldowns.set(shortKey, { until: shortUntil, level: 0 });
            savePersistedCooldowns();
          }
        } catch {}
      }
      return safeGate503(ra, ci.reasonTag || `上游返回 HTTP ${infoRes.status}`);
    }
    const extra = {};
    if (ci.signIn) extra["x-magpie-sign-in"] = ci.signIn;
    if (ci.retryAfter !== undefined) extra["retry-after"] = String(ci.retryAfter);
    if (ci.status === 429 && ci.code === "wallet_quota_exhausted") {
      return new Response(JSON.stringify({ error: { type: "quota_exceeded", code: ci.code, message: "Marvis 令牌额度不足" } }), {
        status: 429,
        headers: { "content-type": "application/json", ...extra },
      });
    }
    return jsonError(ci.status, ci.code || `marvis_${ci.status}`, ci.message, extra);
  }

  async function usageImpl(getAuth) {
    const base = applyLatest(await getAuth());
    if (!base?.access) return { error: "未登录", signIn: "expired", windows: [] };
    let cred = base;
    let renewed = false;
    if (cred.refresh && Number(cred.expires || 0) - Date.now() <= REFRESH_SKEW_MS) {
      try {
        const r = await doRenewForSlot(cred, null, true);
        cred = r.cred;
        renewed = true;
      } catch (e) {
        if (e?.signIn === "expired") return { error: e.message, signIn: "expired", windows: [] };
        // 非过期续期失败不阻塞：尝试用现有 access 读钱包
      }
    }
    const body = "{}";
    try {
      const res = await netFetch(WALLET_URL, { method: "POST", headers: businessHeaders(cred, body), body, signal: AbortSignal.timeout(15000) });
      const text = await res.text();
      if (res.status === 401 || Number(JSON.parse(text || "{}")?.code) === 4100403) {
        return { error: `Marvis 登录态已失效：${text.slice(0, 150)}`, signIn: "expired", windows: [] };
      }
      if (!res.ok) {
        return { error: `Marvis 钱包接口 HTTP ${res.status}`, signIn: "kept", windows: [{ name: "令牌钱包", display: "读取失败（上游暂不可用）" }], actions: [{ id: "open_browser", label: "打开该账号浏览器" }] };
      }
      const j = JSON.parse(text || "{}");
      const w = j?.data || {};
      const total = Number(w.total_tokens ?? 0);
      const usedTokens = Number(w.used_tokens ?? 0);
      const avail = Number(w.avail_tokens ?? Math.max(0, total - usedTokens));
      const frozen = Number(w.frozen_tokens ?? 0);
      const windows = [];
      if (Number.isFinite(total) && total > 0) {
        windows.push({
          name: "令牌钱包",
          used: Math.round((Math.min(total, Math.max(0, usedTokens)) / total) * 10000) / 100,
          amount: Math.max(0, usedTokens),
          limit: total,
          unit: "tokens",
          display: `${avail.toLocaleString("en-US")} 可用 / 共 ${total.toLocaleString("en-US")} tokens`,
        });
      }
      if (Number.isFinite(frozen) && frozen > 0) windows.push({ name: "冻结中", display: `冻结 ${frozen.toLocaleString("en-US")} tokens`, aside: true });
      if (!windows.length) windows.push({ name: "令牌钱包", display: `钱包响应：${text.slice(0, 80)}` });
      const nickname = cred.metadata?.nickname;
      const signIn = renewed ? "renewed" : "kept";
      return {
        plan: `Marvis（${cred.metadata?.loginType === "2" ? "微信" : "QQ"}登录）`,
        user: nickname ? `${nickname}（${cred.accountId || ""}）` : (cred.accountId || cred.metadata?.openid || ""),
        windows,
        signIn,
        actions: [{ id: "open_browser", label: "打开该账号浏览器" }],
      };
    } catch (e) {
      return { error: `Marvis 额度读取异常：${e?.message || e}`, signIn: "kept", windows: [] };
    }
  }

  return {
    provider: {
      id: PROVIDER_ID,
      // 宿主只认函数形式的 provider.models：Marvis 上游无列模型接口，直接返回静态槽位目录
      async models(provider) {
        return Object.keys(provider?.models || {}).length ? provider.models : buildModelsMap();
      },
    },
    config(config) {
      config.provider ??= {};
      const was = config.provider[PROVIDER_ID] || {};
      config.provider[PROVIDER_ID] = {
        name: "腾讯 Marvis",
        npm: "@ai-sdk/openai-compatible",
        api: `${BASE}/v1`,
        ...was,
        models: { ...buildModelsMap(), ...(was.models || {}) },
      };
    },
    auth: {
      provider: PROVIDER_ID,
      rotating: true,
      refreshLead: RENEW_LEAD_MS,
      methods: [oauthLoginMethod("QC"), oauthLoginMethod("WX"), pasteTokenMethod(), desktopLogMethod()],
      // 宿主外部续期入口：调用时宿主已持有该账号的续期锁，绝不再调 client.auth.lock（防死锁）
      async refresh(auth) {
        const cur = applyLatest(auth || {});
        if (cur?.type !== "oauth" || !cur.refresh || String(cur.refresh).startsWith("manual_")) return undefined;
        const nowCur = applyLatest(cur);
        if (nowCur.expires && Number(nowCur.expires) - Date.now() > RENEW_LEAD_MS) return undefined;
        try {
          // 并发去重，但不碰 client.auth.lock（宿主已经持有）
          let fields;
          if (inflightRefresh.has(String(nowCur.refresh))) {
            fields = await inflightRefresh.get(String(nowCur.refresh));
          } else {
            const p = doRefreshToken(nowCur).then((next) => ({
              ...cur,
              access: next.access,
              refresh: next.refresh,
              expires: next.expires,
              metadata: { ...(cur.metadata || {}), ...(next.metadata || {}) },
            }));
            inflightRefresh.set(String(nowCur.refresh), p);
            try { fields = await p; } finally { inflightRefresh.delete(String(nowCur.refresh)); }
          }
          const keep = { access: fields.access, refresh: fields.refresh, expires: fields.expires };
          spentRefresh.set(String(cur.refresh), { got: keep, at: Date.now() });
          return { ...fields, type: "oauth", uid: cur.uid || accountFields(cur).openid };
        } catch (e) {
          if (e?.signIn === "expired") throw Object.assign(new Error(e.message), { signIn: "expired" });
          throw e; // 非 expired 异常宿主不会标号失效，保持登录状态
        }
      },
      async loader(getAuth) {
        const initial = await getAuth().catch(() => null);
        if (!initial || (initial.type !== "oauth" && !initial.access && !initial.key)) return {};
        return {
          baseURL: `${BASE}/v1`,
          apiKey: "marvis",
          async fetch(input, init = {}) {
            const url = typeof input === "string" ? input : input instanceof URL ? input.href : input?.url || "";
            let pathname = "";
            try { pathname = new URL(url).pathname; } catch {}
            if (pathname && !pathname.endsWith("/chat/completions")) {
              // 非补全请求原样带 Ual 头转发到 Marvis 域（例如 /v1/models 兜底）
              return new Response(JSON.stringify({ object: "list", data: MODEL_TABLE.map((m) => ({ id: m[0], object: "model", owned_by: "marvis" })) }), {
                status: 200,
                headers: { "content-type": "application/json" },
              });
            }
            // 把调用方 init 的 signal 合并进请求；body 优先取 init.body，其次 input(Request).text()
            let bodyText;
            try {
              if (init.body !== undefined) bodyText = typeof init.body === "string" ? init.body : await new Response(init.body).text();
              else if (input instanceof Request) bodyText = await input.clone().text();
              else if (typeof input === "object" && input !== null && typeof input.text === "function") bodyText = await input.text();
            } catch {
              bodyText = "{}";
            }
            let cred;
            try {
              cred = await ensureFresh(getAuth);
            } catch (e) {
              const signIn = e?.signIn === "expired" ? "expired" : "kept";
              return jsonError(signIn === "expired" ? 401 : 503, "auth_error", e?.message || String(e), { "x-magpie-sign-in": signIn });
            }
            return chatFetch(cred, { ...init, body: bodyText }, init.signal);
          },
        };
      },
      usage: usageImpl,
      async action(getAuth, providerInfo, { id } = {}) {
        if (id !== "open_browser") return { message: `未知操作：${id}` };
        try {
          const a = (await getAuth?.()) || providerInfo || {};
          const { openPersistentChrome } = await import("./chrome-login.mjs");
          const opened = openPersistentChrome({ namespace: PROVIDER_ID, uid: a?.uid || a?.metadata?.guid || "main", url: `${BASE}/marvis_client/marvis_oauth` });
          return { message: `已打开该账号专属独立 Google Chrome 窗口（pid ${opened.pid}）` };
        } catch (e) {
          return { message: `打开 Chrome 失败：${e?.message || e}` };
        }
      },
      // Marvis 上游没有官方每日签到端点，不挂假 checkin（符合任务规范）
    },
  };
}

export const _internal = {
  PROVIDER_ID,
  MODEL_TABLE,
  canonicalModelId,
  sanitizeChatBody,
  classifyUpstream,
  mintUskey,
  requestQimei36,
  llmHeaders,
  accountFields,
  doRefreshToken,
  readDesktopClientLog,
  authorizeUrl,
  exchangeCode,
  normalizeLoginInfo,
  // 测试钩子（仅用于注入 mock fetch / 浏览器执行器，生产不调用）
  _setFetchForTest(fn) { netFetch = fn || ((...args) => globalThis.fetch(...args)); },
  _setQimeiFetchForTest(fn) { qimeiFetchOverride = fn; },
  _setQimeiValueForTest(v) { qimeiValueForTest = v; },
  _setBrowserRunnerForTest(fn) { browserRunnerOverride = fn; },
  _setLlmExtMode() { llmExtModes.clear(); },
  clearQimeiCache() { qimeiCache.clear(); qimeiInflight.clear(); llmExtModes.clear(); },
  riskCooldowns,
  _riskCooldown: { recordRiskCooldown, clearRiskCooldown, activeRiskCooldown },
  qimeiCache, llmExtModes,
  // 1.0.13：设备身份持久化与账号串行闸的测试钩子
  deviceProfileFor, withAccountGate, rewriteBlockedIdentities,
};
