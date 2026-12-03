# ip-check

面向 AI Agent（Claude Code / Antigravity / Codex 等）的 **IP 纯净度深度体检、代理出口验货、本地防泄露审计与 Clash Verge 链式配置** Skill，同时也支持作为独立 Python CLI 脚本直接运行。

## 功能概览

1. **单 IP 7 项深度核查（`scripts/check_ip.py`）**
   - 并发一次性拉取：ARIN RDAP 归属、Google DoH PTR 反解、`ipinfo` / `ip-api` / `proxycheck`、Scamalytics（自动识别是否无观测流量、套用运营商均值）、IPQS 状态、Shodan InternetDB（开放端口与 `proxy` 标签）、GreyNoise。
2. **代理出口全套验货（`scripts/check_proxy_quality.py`）**
   - 多库交叉查询（MaxMind、IPinfo、Scamalytics、IPRegistry、IPAPI、AbuseIPDB、IP2Location、DB-IP、IPData、IPQS）。
   - 流媒体与 AI 连通性检测：TikTok、Disney+、Netflix、YouTube、Prime Video、Reddit、ChatGPT/OpenAI（含 `ios.chat.openai.com` 是否被判 `"type":"dc"`）、Claude Trace。
   - 423 DNSBL 黑名单并发检测（支持 `--skip-dnsbl` 跳过）。
3. **本地防泄露与 Clash 断流审计（`scripts/check_leak_and_clash.py`）**
   - 对比代理端口与 OS TUN 出口一致性、IPv6 泄露检测、DNS `fake-ip` 检测、STUN UDP / WebRTC 实测、Clash Verge `select` 不回退（fail-closed）审计，以及 macOS / Windows 宿主时区与语言对齐检查。
4. **Clash Verge 链式代理配置指南（`SKILL.md`）**
   - 作为 Agent Skill 使用时，支持在先备份 YAML 的前提下，按「前置节点 + 家宽落地 + `select` 不回退」结构协助接入 Clash Verge 并跑完完整验货流程。

## 环境要求

- Python 3.10+
- `curl`（macOS / Linux / Windows 10+ 均自带）
- 可选：`PyYAML`（仅在使用 `check_leak_and_clash.py` 审计本地 `clash-verge.yaml` 时需要：`pip install pyyaml`）

## 作为 Agent Skill 安装

将仓库克隆到对应工具的 `skills` 目录即可：

```bash
# Claude Code
git clone https://github.com/gioqnc/ip-check.git ~/.claude/skills/ip-check

# Antigravity
git clone https://github.com/gioqnc/ip-check.git ~/.gemini/config/skills/ip-check
```

安装后，直接对 Agent 说例如：
- 「帮我测一下这个 IP：`1.2.3.4`」
- 「测一下我当前本地代理 `socks5h://127.0.0.1:7900` 适不适合跑 Claude」
- 「查一下本地有没有 DNS / WebRTC / IPv6 泄露」

## 独立脚本用法

### 1. 测单个裸 IP

```bash
python3 scripts/check_ip.py 1.2.3.4
```

### 2. 测代理出口纯净度 + AI/流媒体 + DNSBL

```bash
python3 scripts/check_proxy_quality.py --proxy socks5h://127.0.0.1:7900 --out /tmp/proxy_quality.json
# 跳过 423 DNSBL 加速
python3 scripts/check_proxy_quality.py --proxy socks5h://127.0.0.1:7900 --skip-dnsbl
```

### 3. 测本地防泄露与 Clash 配置审计

```bash
python3 scripts/check_leak_and_clash.py --proxy socks5h://127.0.0.1:7900 --out /tmp/leak_audit.json
```

## 安全与隐私说明

- 脚本在序列化输出时会自动对代理 URL 中的用户名与密码进行脱敏（`***:***`）。
- 仅用于网络环境自检、代理质量排查与本地配置审计；遇到第三方站点人机验证（CAPTCHA / Turnstile）时不会尝试绕过。

## License

[MIT](./LICENSE)
