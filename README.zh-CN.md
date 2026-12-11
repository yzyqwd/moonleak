# MoonLeak

**纯 MoonBit 构建的高性能敏感凭证静态扫描与 AI 双向脱敏引擎。**

[English](README.md) | [简体中文](README.zh-CN.md) | [**在线零上传 WASM Playground 体验 ↗**](https://yzyqwd.github.io/moonleak/)

[![CI](https://github.com/yzyqwd/moonleak/actions/workflows/ci.yml/badge.svg)](https://github.com/yzyqwd/moonleak/actions/workflows/ci.yml)
[![Playground](https://github.com/yzyqwd/moonleak/actions/workflows/pages.yml/badge.svg)](https://yzyqwd.github.io/moonleak/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Language](https://img.shields.io/badge/language-MoonBit-purple.svg)](https://www.moonbitlang.cn/)

---

## 为什么做 MoonLeak？

在 AI 原生研发时代，开发者与 Agent 同时面临两条紧迫的安全防线缺口：
1. **代码仓库密钥泄露**：API Key（OpenAI / Anthropic / Gemini / AWS / GitHub / Mooncakes Token）、私钥、JWT 与数据库连接串极易随提交泄露。
2. **向大模型发送日志/代码前的隐私暴露**：直接把报错日志、配置文件粘贴给 LLM 会泄露真实密钥与用户 PII，手动打码又耗时且难以还原。

**MoonLeak** 用同一套**仅依赖官方 `moonbitlang/*` 标准库、零第三方依赖的纯 MoonBit 内核**解决上述两大痛点：
- **扁平 DFA Aho-Corasick 多模式预过滤**：`O(1)`/字符 ASCII-128 转移表 + 局部窗口正则匹配，端到端较无预过滤扫描实测提速 **70×–106×**。
- **100% 兼容官方 Gitleaks TOML 规则**：内置自研 TOML 解析器与 RE2 预处理器，官方 `gitleaks.toml` **222 / 222 条规则零修改全量编译**，支持 `AND`/`OR` Allowlist、纯 `path` 规则及默认捕获组对齐。
- **香农信息熵、离线结构校验与嵌套编码解码**：内置 GitHub IEEE CRC32 校验和与 JWT Header 离线结构校验、Base64 / Base64URL / URL `%XX` 嵌套密文解码，以及 `${VAR}` / `{{...}}` 模板占位符误报抑制。
- **安全加固的 AI 双向可逆脱敏（`redact` / `restore` / `StreamRestorer`）**：发送给 LLM 前自动替换为语义化占位符（如 `{{MOONLEAK_OPENAI_API_KEY_1}}`），支持任意分片 SSE 真流式还原；对 LLM 常见轻微格式漂移（内侧空格、大小写变化如 `{{ moonleak_... }}`）自动宽容还原，同时对损坏/未知 ID 严守 Fail-Open 绝不乱猜并发出 `stderr` 残留告警；CLI 支持环境变量口令静态加密 Vault（`MOONLEAK_VAULT_KEY`，PBKDF2-HMAC-SHA256 + ChaCha20 + HMAC-SHA256）、`0600` 权限落盘及 `--delete-vault` 用后即焚。
- **SARIF 2.1.0 与单文件 Native CLI**：支持目录扫描、无需 `libgit2` 的 Git Unified Diff `stdin` 管道增量扫描、pre-commit 钩子与 GitHub Code Scanning 告警接入。
- **浏览器端零上传 WASM 本地脱敏 Playground**：编译为 **126.2 KB gzip-9** 的 `wasm-gc` 模块（0 外部网络请求），打开网页即可在本地完成流式脱敏与还原。

---

## 系统架构

```text
输入源（原始文本 / 本地文件目录 / Git Unified Diff）
   │
   ▼
[Gitleaks TOML 规则 + 44 条内置规则] ──▶ 规则编译器（TOML + RE2 预处理器）
   │
   ▼
多层检测流水线（纯 MoonBit 四端核心：Native / Wasm-GC / JS）
   ├─ 1. 扁平 ASCII-128 DFA Aho-Corasick 定位预过滤 (src/ac, O(1)/字符)
   ├─ 2. 局部窗口线性时间正则匹配 + PEM 私钥整块延伸 (src/scanner)
   ├─ 3. 香农信息熵计算与模板/占位符误报抑制 (src/entropy)
   ├─ 4. 全局 & 规则级 Allowlist (OR/AND) + 离线结构校验 (GitHub CRC32 / JWT)
   └─ 5. Base64 / Base64URL / URL %XX 嵌套编码二次解码扫描
   │
   ├──▶ 多格式报告器 (ANSI / JSON / SARIF 2.1.0)    ──▶ Native CLI + 加密 Vault (cmd/cli)
   └──▶ AI 双向脱敏 Vault & StreamRestorer          ──▶ 零上传浏览器 WASM Playground (web/playground/)
```

---

## 目录结构

```text
moonleak/
├── moon.mod                # MoonBit 模块清单（最新 DSL 格式）
├── moon.pkg                # 根包配置
├── src/
│   ├── ac/                 # 纯 MoonBit Aho-Corasick 多模式自动机
│   ├── entropy/            # 香农信息熵与占位符识别器
│   ├── rules/              # Gitleaks TOML 解析器与 RE2 兼容预处理器
│   ├── scanner/            # 多阶段扫描内核与 Git Unified Diff 解析器
│   ├── vault/              # AI 隐私双向脱敏 Vault（redact / restore）
│   └── reporter/           # 终端高亮、JSON 与 SARIF 2.1.0 报告器
├── cmd/
│   ├── cli/                # Native 单文件命令行工具
│   └── wasm/               # WASM 导出桥接层
├── web/playground/         # 浏览器零上传本地脱敏 Playground
├── rules/                  # 内置 Gitleaks 兼容 TOML 规则集
├── examples/               # 开箱即用的 GitHub Action SARIF 与 Git pre-commit 钩子
├── tests/fixtures/         # 240 样本分类 Gitleaks 对拍评测套件
├── bench/                  # 可复现同机吞吐（MB/s）、消融与 WASM 体积基准套件
└── docs/                   # 项目申报书、架构与设计文档
```

---

## 快速上手

### 命令行运行（Native CLI）

```bash
# 一键运行内置扫描与 AI 双向脱敏演示
moon run cmd/cli -- demo

# 扫描代码目录并生成 SARIF 2.1.0 报告（可直接接入 GitHub Security）
moon run cmd/cli -- scan . --format sarif --output results.sarif

# 通过 stdin 管道直接扫描 Git 暂存区新增行（无需 libgit2，原生解析 Unified Diff）
git diff --cached | moon run cmd/cli -- diff - --fail-on-leak

# 使用环境变量口令静态加密保存 Vault（PBKDF2 + ChaCha20 + HMAC-SHA256，0600 权限），
# 收到 LLM 回复后无损还原并自动用后即焚
export MOONLEAK_VAULT_KEY="your-local-session-passphrase"
moon run cmd/cli -- redact incident.log --pii --vault session.vault.json --output sanitized.log
moon run cmd/cli -- restore llm_reply.txt --vault session.vault.json --delete-vault

# 查看内置规则列表（40 条凭证规则 + 4 条可选 PII 规则）
moon run cmd/cli -- rules --pii
```

> 开箱即用的 CI 与 Git 钩子模板见 [`examples/github-action-sarif.yml`](examples/github-action-sarif.yml) 与 [`examples/pre-commit-hook.sh`](examples/pre-commit-hook.sh)。

### MoonBit 库调用

```moonbit
let engine = @moonleak.Engine::default(include_pii=true)

// 1. 扫描敏感凭证并导出标准 SARIF 2.1.0
let findings = engine.scan(raw_log, file="incident.log")
let sarif = engine.report(findings, format=Sarif)

// 2. AI 双向可逆脱敏与无损还原
let (redacted, vault) = engine.redact(raw_log, file="incident.log")
// ... 将 redacted 发送给 LLM 获得 llm_reply ...
let restored = vault.restore(llm_reply)
```

---

## 性能基准与对拍实测

> 完整可复现脚本位于 [`bench/run_bench.py`](bench/run_bench.py) 与 [`tests/fixtures/parity_suite.py`](tests/fixtures/parity_suite.py)。测试环境：Windows 11 (`x86_64`)，MoonBit `v1.0.0-rc2`（`--release`）对比 Gitleaks `v8.30.1`（`dir --no-banner`），每项 1 次预热 + 5 次正式计时取中位数（CLI 端到端总耗时，含冷启动与规则编译）。

### 端到端扫描吞吐对比（同机对比 Gitleaks v8.30.1）

| 测试语料 | 体积 | MoonLeak（默认 40 规则） | MoonLeak（`--no-decode`） | MoonLeak（官方 222 规则 `gitleaks.toml`） | Gitleaks v8.30.1（222 规则） |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `clean_10mb`（0 密钥） | 10.09 MB | **85.5 ms（118.0 MB/s）** | **58.3 ms（173.1 MB/s）** | **108.7 ms（92.9 MB/s）** | 406.9 ms（24.8 MB/s） |
| `mixed_5mb`（20 密钥） | 5.05 MB | **71.6 ms（70.4 MB/s）** | **56.5 ms（89.3 MB/s）** | **166.9 ms（30.2 MB/s）** | 372.8 ms（13.5 MB/s） |
| `dirty_1mb`（50 密钥） | 1.01 MB | **57.1 ms（17.7 MB/s）** | **53.9 ms（18.7 MB/s）** | **258.9 ms（3.9 MB/s）** | 372.5 ms（2.7 MB/s） |
| `repo_200files`（200 文件） | 0.91 MB | **126.8 ms（7.2 MB/s）** | **95.3 ms（9.5 MB/s）** | **277.5 ms（3.3 MB/s）** | 320.7 ms（2.8 MB/s） |

### 准确率对拍、AC 消融与 Wasm-GC 内核指标

| 指标 | MoonLeak（实测） | Gitleaks v8.30.1（同机实测） |
| :--- | :--- | :--- |
| 官方 `gitleaks.toml` 编译兼容 | **222 / 222（100%）** 零修改编译通过 | 基准参考 |
| 240 样本对拍（内置 40 规则） | **召回率 100.00%**（`120/120`）· **误报率 0.00%**（`0/120`）· **F1 100.00%** | — |
| 240 样本对拍（共享官方 222 规则） | **召回率 76.67%**（`92/120`，10 分类 100% 一致）· **误报率 0.83%**（`1/120`） | 召回率 76.67%（`92/120`）· 误报率 3.33%（`4/120`） |
| AC 预过滤消融（`256 KB` 干净 / 脏） | **106.7×**（`24.4 ms` vs `2,607 ms`）/ **70.7×**（`38.2 ms` vs `2,703 ms`） | — |
| 核心 Wasm-GC 体积（`cmd/wasm`） | **126.2 KB gzip-9**（原始 `334.4 KB`，0 非字符串宿主导入） | 不支持 WASM |
| Wasm-GC 核内热延迟（`100 KB`） | **2.0 ms** 扫描（`46.3 MB/s`）· **2.7 ms** 脱敏 · **0.32 ms** 100-chunk 流式还原 | 不支持 WASM |
| 双后端自动化测试（`wasm-gc` & `native`） | **230 / 230 全绿**（单测 + 44 规则对拍 + 加密单测 + 确定性属性测试） | — |

---

## 开发路线图

- [x] **M1（第 1 周）**：完成纯 MoonBit 扁平 DFA Aho-Corasick 自动机（`src/ac`）与香农熵引擎（`src/entropy`）
- [x] **M2（第 1 周）**：完成 Gitleaks TOML 规则编译器（`src/rules`，222/222 官方规则零修改编译）、核心扫描器（`src/scanner`）及 44 条内置规则
- [x] **M3（第 2 周）**：完成 AI 双向脱敏 Vault（`src/vault`）及 ANSI / JSON / SARIF 2.1.0 报告器（`src/reporter`）
- [x] **M4（第 2 周）**：完成 Native CLI（`cmd/cli`）、根包 `Engine` 门面、Git Unified Diff 增量扫描与双后端 CI
- [x] **M5（第 3 周）**：完成 Base64/URL 嵌套解码检测、GitHub CRC32 / JWT 离线结构校验、`RedactPolicy`、`StreamRestorer` 流式还原、CLI `stdin` 管道、Vault 静态加密与 LLM 占位符宽容还原
- [x] **M6（第 4 周）**：完成 240 样本分类对拍套件（`tests/fixtures/parity_suite.py`），内置规则 100% 召回 / 0% 误报，共享官方 222 规则与 Gitleaks v8.30.1 10 分类 100% 对齐
- [x] **M7（第 5 周）**：完成浏览器端零上传本地真流式 WASM Playground（`cmd/wasm` + `web/playground`，126.2 KB gzip）并部署至 GitHub Pages
- [x] **M8（第 6 周）**：完成与 Gitleaks v8.30.1 同机吞吐对比及 AC 消融基准（`bench/`）、确定性属性测试（**230 项测试**）与 GitHub Action / pre-commit 模板（`v1.0.0` 发布与 `mooncakes.io` 上架准备就绪）

---

## 开源协议

本项目基于 [Apache-2.0](LICENSE) 协议开源。
