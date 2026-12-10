# MoonLeak

**纯 MoonBit 构建的高性能敏感凭证静态扫描与 AI 双向脱敏引擎。**

[English](README.md) | [简体中文](README.zh-CN.md) | [**在线零上传 WASM Playground 体验 ↗**](https://yzyqwd.github.io/moonleak/)

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Language](https://img.shields.io/badge/language-MoonBit-purple.svg)](https://www.moonbitlang.cn/)
[![Status](https://img.shields.io/badge/status-Active%20Development-brightgreen.svg)](#开发路线图)

---

## 为什么做 MoonLeak？

在 AI 原生研发时代，开发者与 Agent 同时面临两条紧迫的安全防线缺口：
1. **代码仓库密钥泄露**：API Key（OpenAI / Anthropic / Gemini / AWS / GitHub / Mooncakes Token）、私钥、JWT 与数据库连接串极易随提交泄露。
2. **向大模型发送日志/代码前的隐私暴露**：直接把报错日志、配置文件粘贴给 LLM 会泄露真实密钥与用户 PII，手动打码又耗时且难以还原。

**MoonLeak** 用同一套**零外部依赖的纯 MoonBit 内核**解决上述两大痛点：
- **Aho-Corasick 多模式预过滤自动机**：$O(n)$ 关键词预筛选，快速跳过 95%+ 无关文本，避免无效正则开销。
- **兼容 Gitleaks TOML 规则语法**：原生解析并编译 Gitleaks 风格 TOML 规则、熵值阈值与 Allowlist 白名单，拒绝简陋硬编码。
- **香农信息熵（Shannon Entropy）与上下文评分**：有效过滤低熵占位符与测试假密钥，显著降低误报率。
- **AI 双向可逆脱敏引擎（`redact` / `restore`）**：发送给 LLM 前自动替换为语义化占位符（如 `{{MOONLEAK_OPENAI_KEY_1}}`），收到回复后无损还原。
- **SARIF 2.1.0 与单文件 Native CLI**：支持目录扫描、Git Unified Diff 增量扫描与 GitHub Code Scanning 告警接入。
- **浏览器端零上传 WASM 本地脱敏 Playground**：编译为 KB 级 WASM，打开网页 3 秒即可在本地完成“发给 AI 前的零上传脱敏”。

---

## 系统架构

```text
输入源（原始文本 / 本地文件目录 / Git Unified Diff）
   │
   ▼
[Gitleaks TOML 规则 + 内置规则库] ──▶ 规则编译器（RE2 兼容预处理）
   │
   ▼
多层检测流水线（纯 MoonBit 四端核心：Native / Wasm-GC / JS）
   ├─ 1. Aho-Corasick 多模式关键词预过滤 (src/ac)
   ├─ 2. RE2 线性时间正则匹配（天然防 ReDoS）
   ├─ 3. 香农信息熵计算与低熵过滤 (src/entropy)
   ├─ 4. Allowlist 白名单与误报上下文抑制 (src/scanner)
   └─ 5. Base64 / URL 嵌套编码二次解码扫描
   │
   ├──▶ 多格式报告器 (ANSI / JSON / SARIF 2.1.0) ──▶ Native CLI (cmd/cli)
   └──▶ AI 双向脱敏库 (redact ↔ restore)        ──▶ 零上传浏览器 WASM Playground (web/)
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
├── tests/fixtures/         # 单元测试、快照测试与 Gitleaks 对拍样例
├── bench/                  # 吞吐量（MB/s）与 WASM 体积（KB）基准测试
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

# 扫描 Git 暂存区新增行（零外部依赖解析 Unified Diff）
git diff --cached > staged.diff
moon run cmd/cli -- diff staged.diff --fail-on-leak

# 发给大模型前脱敏并导出 Vault，拿到回复后无损还原
moon run cmd/cli -- redact incident.log --pii --vault vault.json --output sanitized.log
moon run cmd/cli -- restore llm_reply.txt --vault vault.json

# 查看内置规则列表（40 条凭证规则 + 4 条可选 PII 规则）
moon run cmd/cli -- rules --pii
```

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

## 性能基准与对拍计划

> 完整可复现基准测试脚本与 Gitleaks 公开测试集对拍数据将在 M6–M8 里程碑实测并公布于 [`bench/`](bench/)。

| 指标 | MoonLeak（实测 / 目标） | Gitleaks（对比基线） |
| :--- | :--- | :--- |
| 扫描吞吐量（MB/s） | *CLI 端到端实测：161.6 MB/s 干净日志 · 24.4 MB/s 1MB 脏日志（M8 补全同机对照）* | *M8 同机实测* |
| 核心 WASM 体积（gzip-9） | **125.8 KB**（原始 `333.7 KB`，`wasm-gc`，含 44 规则 + 嵌套解码 + 流式还原） | 不支持 WASM |
| 官方 `gitleaks.toml` 编译兼容 | **222 / 222（100%）** 零修改编译通过 | 基准参考 |
| Gitleaks 公开样例召回率 | *目标 >= 95%（M6）* | 基准参考 |

---

## 开发路线图

- [x] **M1（第 1 周）**：完成纯 MoonBit Aho-Corasick 自动机（`src/ac`）与香农熵引擎（`src/entropy`）
- [x] **M2（第 1 周）**：完成 Gitleaks TOML 规则编译器（`src/rules`）、核心扫描器（`src/scanner`）及 44 条内置规则
- [x] **M3（第 2 周）**：完成 AI 双向脱敏 Vault（`src/vault`）及 ANSI / JSON / SARIF 2.1.0 报告器（`src/reporter`）
- [x] **M4（第 2 周）**：完成 Native CLI（`cmd/cli`）、根包 `Engine` 门面、Git Unified Diff 增量扫描与双后端 CI
- [x] **M5（第 3 周）**：完成 Base64/URL 嵌套解码检测、GitHub CRC32 / JWT 离线结构校验、`RedactPolicy`、`StreamRestorer` 流式还原与 CLI `stdin` 管道
- [ ] **M6（第 4 周）**：接入 Gitleaks 公开测试样例自动化对拍（200+ 样本），调优召回率与误报率
- [x] **M7（第 5 周）**：完成浏览器端零上传本地真流式 WASM Playground（`cmd/wasm` + `web/playground`，125.8 KB gzip）
- [ ] **M8（第 6 周）**：完成与 Gitleaks 同机吞吐量 Benchmark、补齐属性测试（220+ 测）并发布 `v1.0.0`

---

## 开源协议

本项目基于 [Apache-2.0](LICENSE) 协议开源。
