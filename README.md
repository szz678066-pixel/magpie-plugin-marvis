# magpie-plugin-marvis

腾讯 Marvis（马维斯）自研 Magpie 1.x 供应商插件，provider id 为 `marvis`。纯 Node 内置模块实现，零第三方运行时依赖。

## 功能特性

- **原生兼容本机已有槽位**：直接支持 `type: "oauth"`、`access`（`mv_` 前缀）、`refresh`（hex 字符串）、`expires`（毫秒）、`uid`、`metadata.openid`、`metadata.guid`、`metadata.loginType` 字段，多槽位（`marvis`、`marvis#xxxxxx`）严格隔离各自的 openid / guid / token，绝不串号。
- **四种登录方式**（浏览器登录只自开独立 Google Chrome，绝不回退 Edge；临时 profile 落 `D:/MagpieData/marvis`）：
  1. `Marvis QQ 扫码/网页授权登录（独立 Chrome）`：官方 QQ 互联 OAuth，CDP 在请求发出前拦截 `marvis_oauth` 回调（保持 code 未消费），由 Node 携带本次专属虚拟 `guid` 换取登录态。
  2. `Marvis 微信扫码登录（独立 Chrome）`：微信 `qrconnect` 扫码，state 即设备 guid。
  3. `Marvis 粘贴 Token 登录`：粘贴 `access` / `refresh` / `openid` / `guid` / `loginType`。
  4. `读取本机 Marvis 桌面客户端登录态（日志导入）`：只读扫描 `%TEMP%\Tencent\Marvis\logs` 等目录下的 `MarvisHost.log` / `Marvis.log`。
- **自动续期与防掉登录**：
  - 续期端点 `POST https://yybadaccess.3g.qq.com/marvis_client_login/marvis_refresh_token`，body 为 `{ userInfo: { openId, refreshToken, accessToken, loginType: "Marvis", guid } }`（注意 body 内 `loginType` 恒为 `"Marvis"`，推理头里的 `Ual-Access-Login-Type` 恒为 `"6"`）。
  - 带 `Ual-Access-{Businessid,Timestamp,Nonce,Signature}` 签名（`md5(signInput + timestamp + accessKey + nonce)`）。
  - 内部自发续期使用进程内 Map 单飞去重 + `client.auth.lock`（放锁前落槽），宿主 `auth.refresh` 内不重复加锁（防死锁）。
  - 只有明确登录失效码（`-107` / `-101`）或模型网关 `4100403` / HTTP 401 标 `signIn: "expired"`；`403` / `4100404` / `429` / `5xx` 一律 `signIn: "kept"`。
- **纯 JS 设备证明（uskey + qimei36）**：按请求 busInfo 现签 504 字符 uskey（TEA dualfeedback + AES-128-CBC + 自定义 base64），并通过 `snowflake.qq.com/ola/v2` 现申请 qimei36（设备指纹按账号固定派生）；若上游返回 `4100404` 门禁，会自动用最小 `MarvisExt` 兜底重试一次。
- **请求体兼容清洗**：删除空 `tools`、为工具 schema 补 `type: "object"`、将 system/developer 身份句替换为中性中文描述（避免 `4100406` 非法请求拦截）。
- **额度展示（usage）**：查询令牌钱包 `POST /v3/marvis_get_wallet`，展示总额/已用/可用/冻结 tokens。Marvis 上游无官方签到端点，故不挂假 `checkin`。

## 数据目录

默认 `D:/MagpieData/marvis`，可用环境变量 `MARVIS_DATA_DIR` 覆盖。插件绝不直接修改 `~/.config/magpie` 下的文件。
