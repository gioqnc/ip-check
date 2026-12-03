---
name: ip-check
description: >-
  对单个 IP、代理出口或新购静态住宅/ISP 代理执行一次性深度体检，并在需要时协助安全接入 Clash Verge 链式代理后完成全链路验货。
  涵盖：① 单 IP 7 项深度核查（ARIN 归属、PTR、ipinfo/ip-api/proxycheck、Scamalytics 均值兜底核实、IPQS 欺诈分与代理/滥用、Shodan 端口与 proxy 标签、GreyNoise）；
  ② 代理出口 `IP.Check.Place` 多库交叉、423 DNSBL 黑名单、流媒体及 ChatGPT/OpenAI（含 `ios.chat.openai.com` 是否被判 `type: dc`）与 Claude 连通检测；
  ③ 对标 Claude Cage 的本地防泄露与隔离核验（代理分流、出口/城市一致性、IPv6、DNS fake-ip、STUN UDP/WebRTC、Clash `select` 不回退断流审计、宿主时区语言暴露提示）。
  当用户发来裸 IP、发来新买的代理账密（Decodo / IPRoyal / Webshare 等）要求“测一下”“验货”“帮我配进 Clash 链式代理并检测”“看看适不适合跑 Claude/支付”“查 DNS/WebRTC/IPv6 泄露”时务必触发本 skill。
---

# IP 纯净度体检、防泄露审计与 Clash 链式配置

按用户提供的输入自动选择对应模式执行，严格遵守**单次验货、不篡改未观测数据、绝不泄露账号密码、绝不绕过人机验证**四条底线。

---

## 安全与真实性红线

1. **严格脱敏（最高优先级）**：无论用户贴出还是从 `clash-verge.yaml` 中读取到的代理 `password`、`username`、`uuid`、`token`、`private-key` 及私人前置 VPS 的真实 IP/域名，**一律禁止出现在回复正文、报告、临时日志或命令回显中**（本地监听器端口如 `127.0.0.1:7900` 与待测出口公网 IP 本身除外）。
2. **只测一轮，不反复刷或补全猜测**：每个目标按流程跑一次；若某些免费第三方接口临时报错（如 `AbuseIPDB 500`、`DB-IP OVER_QUERY_LIMIT`），如实写“未取回及原因”，绝不凭记忆编造分值。
3. **不绕过 CAPTCHA / Turnstile**：遇到 Cloudflare / IPQS 人机验证门禁时，立刻停下来并提供链接让用户自查，不尝试点击或破解。
4. **先备份再改配置**：修改 Clash 配置文件前必须先生成同目录时间戳备份（如 `clash-verge.yaml.bak.<YYYYMMDD_HHMMSS>`），并用 `PyYAML` 校验语法无误。

---

## 工作模式选择

### 模式 A：仅测单个裸 IP（未提供代理端口或账密）
当用户只给了具体 IPv4 / IPv6 时使用：

```bash
python -B "<skill-dir>/scripts/check_ip.py" <IP>
```

- 并发一次拉齐 `1_arin`、`2_ptr`、`3_ipinfo` / `3_ip_api` / `3_proxycheck`、`4_scamalytics`（重点识别是否“无直接流量观测、套用运营商均值”）、`6_shodan`、`7_greynoise`、`5_ipqs`。
- 若 `5_ipqs.needs_browser` 为 `true` 且当前环境有浏览器/CDP 技能（例如已读 `web-access/SKILL.md`），打开一次 `5_ipqs.url` 提取 Fraud Score、VPN、PROXY、TOR、Recent Abuse 后立即关闭临时标签页；无浏览器自动化时提示用户自行打开核对。

---

### 模式 B：代理出口全套验货（纯净度 + `IP.Check.Place` + 防泄露审计）
当用户指定本地代理端口（如 `socks5h://127.0.0.1:7900`）、远程代理链接（`socks5://user:pass@host:port` / `http://...`），或说“测我现在的家宽/链式出口”时使用：

1. **跑 `IP.Check.Place` 多库 + AI/流媒体 + 423 DNSBL 体检**：
   ```bash
   python -B "<skill-dir>/scripts/check_proxy_quality.py" --proxy "<PROXY_URL>" --out "<TEMP_DIR>/proxy_quality.json"
   ```
   - 重点关注：`databases.ipqs`（`fraud_score`、`proxy`、`recent_abuse`）、`databases.ipinfo_demo` / `ipapi` / `ip2location` / `ipregistry`（类型是否为真消费宽带 `isp` 而非 `business` / `DCH`）、`media.chatgpt.ios_dc_flagged`（`ios.chat.openai.com` 是否直接返回 403 `"type":"dc"`）、`dnsbl.counts`。
2. **拿探测到的出口 `detected_ipv4` 跑一遍底层 7 项交叉**（核验 ARIN 归属、PTR、Shodan `proxy` 标签/代理端口、Scamalytics 均值兜底备注）：
   ```bash
   python -B "<skill-dir>/scripts/check_ip.py" <DETECTED_IP>
   ```
3. **跑对标 Claude Cage 的本地防泄露与 Clash 审计**（无重叠补充检查）：
   ```bash
   python -B "<skill-dir>/scripts/check_leak_and_clash.py" --proxy "<PROXY_URL>" --out "<TEMP_DIR>/leak_audit.json"
   ```
   - 核验 `proxy_transport`（代理端口 vs TUN 分流）、`exit_consistency`（IP/国家/城市分裂与大陆红线）、`ipv6_policy`、`dns_transport`（是否走 `198.18.x.x` fake-ip，提示物理网卡 DNS 兜底风险）、`udp_policy`（TUN vs SOCKS5 UDP STUN 实测对比）、`fail_closed_audit`（监听器与目标策略组是否为 `select` 不回退）、`system_alignment`（Windows / macOS 时区/语言对本地 CLI 与指纹浏览器的影响差异），并**明确标出**虚拟机硬边界 3 项（`egress_policy`、`filesystem_boundary`、`management_boundary`）在普通宿主上为 `N/A`。

> 提示：若在未开 Clash 的纯远程测试场景或仅需跳过某项，可用 `--skip-dnsbl` 或省略 `--clash-yaml`。

---

### 模式 C：新购代理接入 Clash Verge 链式代理 + 验货上线
当用户发来新购买的静态住宅/ISP 代理信息（如 Decodo / IPRoyal / Webshare 的 `server:port:user:pass` 或 URL），要求“帮我配好并测一下能不能登 Claude”时按此顺序执行：

1. **读取并备份配置**
   - 默认路径（按系统自动匹配，若用户指定其他 profile 以当前激活配置为准）：
     - Windows：`%APPDATA%\io.github.clash-verge-rev.clash-verge-rev\clash-verge.yaml`
     - macOS：`~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml`
   - 先做完整备份：`clash-verge.yaml.bak.<YYYYMMDD_HHMMSS>`，读取时在内存中解析 YAML，**绝不打印任何隐私字段到对话**。
2. **写入/更新两跳链式结构（核心设计原则）**
   - **落地节点**（如 `🏠 US-家宽链式`）：设为新代理的 `type: socks5`（或 `http`）、`server`、`port`、`username`、`password`、`udp: true`，**必须保留/设置 `dialer-proxy`** 指向用户稳定前置节点（如 `🇺🇸 US-自建`；不要用频繁乱跳城市的机场 `url-test` 做前置）。
   - **家宽分流组**（如 `🏠 家宽分流`）：保持 **`type: select`（手动选择）** 并选中新落地节点——**严禁设为 `url-test` 或 `fallback`**，这样落地断流时监听端口会直接断网，绝不静默降级回前置 VPS 或直连。
   - **监听器与分流规则**：确认指纹浏览器专用端口（如 `127.0.0.1:7900`）的 `proxy` 指向 `🏠 家宽分流`；确认 `claude.ai`、`claude.com`、`anthropic.com`、`claudecdn.com`、`claudeusercontent.com`、以及 IP/泄露自检站点指向 `🏠 家宽分流`；确认开启 `ipv6: false`、`dns.ipv6: false`、`dns.enhanced-mode: fake-ip`、`dns.respect-rules: true`。
   - **多 IP 套餐（例如 Decodo 3 IP 小包）**：可全部写入节点列表或依次替换测一遍，选最干净的 1 个专门给 Claude 主号固定使用。
3. **验证语法并触发重载**
   - 用 `python -c "import yaml; yaml.safe_load(...)"` 确认新 YAML 合法；
   - 若本机正在运行 Clash Verge / Mihomo，提醒用户切换/重载一次配置文件（或通过本地可读状态验证监听端口 `127.0.0.1:7900` 已生效），先用轻量命令确认出口 IP 已变为新 IP，再进入下一步。
4. **执行完整「模式 B」验货**
   - 跑齐 `check_proxy_quality.py` + `check_ip.py` + `check_leak_and_clash.py`，并在最后用**面向 Claude 上号的红绿灯判定标准**给用户明确结论：

---

## Claude 场景综合判定标准（用于最终报告）

只有同时满足以下硬指标，才建议绑定 Claude 主号并长期固定使用（定好后不要频繁换 IP）：

1. **底层身份过关**：ARIN / IPinfo 显示为真实末端消费宽带运营商（如 AT&T、Comcast、Verizon、RCN、Wave、Charter），无大段托管/小公司套皮，GeoIP 城市定位与 Cloudflare `colo` 尽量处于同一大区（如美西统一在洛杉矶/加州）。
2. **风控评分与端口过关**：
   - **IPQS Fraud Score < 25**，且 `proxy: false`、`recent_abuse: false`；
   - **Shodan** 无 `"proxy"` 标签且未公网暴露大把 `1xxxx` 代理服务端口；
   - **Scamalytics** 低风险（且核实不是“无观测均值兜底 0 分”）；
   - **`ios.chat.openai.com` 未被标记 `"type":"dc"`**；
   - **DNSBL** 常见黑名单无命中。
3. **防泄露过关**：
   - 指纹浏览器**必须强制绑定专用独立端口**（如 `127.0.0.1:7900`）并开启时区/语言与出口对齐、代理 WebRTC（避免本机 TUN 分流遗漏的 STUN 走回旧 VPS）；
   - 若需在本机终端直接跑 **Claude Code CLI** 而非只用指纹浏览器，务必同时核实或隔离本机系统时区与语言（提示宿主 `Taipei Standard Time` + `zh-CN` 的暴露风险，此时建议配合 Claude Cage 等沙箱或系统区域对齐）。
