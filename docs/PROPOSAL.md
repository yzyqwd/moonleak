# 《项目申报书》：MoonLeak —— 纯 MoonBit 高性能敏感凭证静态扫描与 AI 双向脱敏引擎

> **提交填写速查**
> - **项目中文名**：MoonLeak：纯 MoonBit 敏感凭证静态扫描与 AI 双向脱敏引擎
> - **项目英文名 / GitHub 仓库名**：`moonleak`
> - **参赛方向**：新项目申报 - 参与季度评选（MoonBit 2026 编程黑客松 · 12月赛季）
> - **项目地址**：`https://github.com/yzyqwd/moonleak`
> - **开源协议**：Apache-2.0

---

## 一、项目背景与真实痛点

在 2026 年 AI 原生软件工程快速普及的背景下，开发者与 AI Agent 正面临**两条高度重叠的安全防线缺口**：

1. **DevSecOps 源码与提交防泄露痛点**：
   - 在高频借助 AI 编写代码、调试脚本与配置 CI/CD 的过程中，API Key（OpenAI / Anthropic / Gemini / Mooncakes Token）、云厂商凭证（AWS / 阿里云 / GCP）、JWT、私钥和数据库连接串极易被误提交至公开仓库。
   - 经对 `mooncakes.io` 与 GitHub MoonBit 社区实证调研，截至 2026 年 12 月，MoonBit 生态已覆盖解析器、网络协议、数据库与 AI Agent 框架，但在**敏感凭证静态扫描（Secret Scanning）与隐私脱敏（PII/Secret Redaction）领域仍为空白**。MoonBit 项目目前只能依赖 Go 编写的外部工具（如 Gitleaks）或 Python 脚本，无法在 MoonBit 原生工具链与 Wasm 环境中零依赖集成。

2. **AI 时代“发给 LLM 前的本地隐私脱敏”刚需痛点**：
   - 开发者日常向大模型粘贴报错日志、配置文件、代码片段或构建 AI Agent 工具链时，常常在“直接发送（泄露真实密钥与用户 PII）”和“手动打码（极耗时且事后难以还原）”之间两难。
   - 行业迫切需要一个**可编译为极小体积 WASM、在浏览器端 100% 本地零上传执行**的脱敏沙盒，同时提供**可嵌入式双向脱敏库（Vault Redaction）**——发送前将密钥/PII 替换为语义占位符，收到模型回复后再无损还原。

**MoonLeak** 正是为同时解决上述两大痛点而生：它以**纯 MoonBit** 构建零外部依赖的高性能检测与脱敏内核，原生兼容 **Gitleaks TOML 规则语法**，一次编写同时交付 **MoonBit 核心库（Native / Wasm-GC / JS）**、**单文件 Native 安全扫描 CLI（支持 SARIF 2.1.0）** 以及 **浏览器端零上传本地 AI 脱敏 WASM Playground**。

---

## 二、MoonBit 生态价值与差异化优势

1. **填补生态空白，零撞车**：不重复造已有轮子（避开标准库内置及社区已成熟的 JSON/YAML/TOML/MCP/Diff/SBOM 等包），补齐 MoonBit 生态在 **DevSecOps 与 AI 隐私保护中间件**方向的关键缺失环节。
2. **发挥 MoonBit 核心语言与多端优势**：
   - 利用强类型与代数数据类型（ADT）严谨建模规则 AST、自动机状态、命中证据与脱敏映射表，杜绝空指针与越界风险。
   - 依托 MoonBit 的全局死代码消除与 Wasm-GC / Wasm 后端优势，将完整检测与脱敏引擎编译为 **KB 级超小 WASM 产物**，实现真正的“浏览器本地零上传隐私脱敏”。
   - Native 后端零运行时依赖，单文件二进制即可作为 Git Pre-commit Hook 或 GitHub Actions CI 安全门禁运行。
3. **工业标准对齐，避免“玩具化”**：
   - **规则标准**：不采用简陋的硬编码正则列表，而是原生解析并兼容 **Gitleaks TOML 规则配置规范**（含 `rules`、`keywords`、`entropy`、`secretGroup`、`allowlists`），支持复用社区海量规则生态。
   - **输出标准**：原生生成 **SARIF 2.1.0** 报告，可直接上传至 GitHub Code Scanning / Security 告警面板。
   - **对拍标准**：引入 **Gitleaks 公开测试样例集** 进行精确度对拍，并在 README 公开与 Gitleaks 的 **吞吐量（MB/s）与 WASM 产物体积（KB）Benchmark 对比**。

---

## 三、技术方案与模块划分

### 3.1 总体架构

```text
                       ┌─────────────────────────────────────────────┐
                       │         输入源 (Source Adapters)             │
                       │  原始文本 │ 目录/文件扫描 │ Git Unified Diff  │
                       └──────────────────────┬──────────────────────┘
                                              ▼
┌────────────────────┐    ┌──────────────────────────────────────────┐
│ Gitleaks TOML 规则  │───▶│  规则编译器 (rules_compiler)              │
│ + 内置凭证/PII规则  │    │  TOML 解析 → RE2 兼容预处理 → 关键词索引  │
└────────────────────┘    └───────────────────┬──────────────────────┘
                                              ▼
                       ┌─────────────────────────────────────────────┐
                       │        多层流水线检测引擎 (scanner)           │
                       │  1. Aho-Corasick 多模式关键词预过滤自动机     │
                       │  2. RE2 线性时间正则匹配 (防 ReDoS)          │
                       │  3. 香农信息熵 (Shannon Entropy) 阈值校验     │
                       │  4. Allowlist 白名单 / 占位符 / 误报上下文过滤 │
                       │  5. (V2) Base64/URL 嵌套编码二次解码扫描      │
                       └───────────┬────────────────────┬────────────┘
                                   ▼                    ▼
              ┌──────────────────────────┐   ┌─────────────────────────┐
              │   报告引擎 (reporter)     │   │  AI 双向脱敏库 (vault)   │
              │ Text/ANSI │ JSON │ SARIF │   │ redact() ↔ restore()    │
              └────────────┬─────────────┘   └────────────┬────────────┘
                           ▼                              ▼
              ┌──────────────────────────┐   ┌─────────────────────────┐
              │   Native CLI (cmd/cli)   │   │ WASM 零上传脱敏网页      │
              │  scan / diff / redact    │   │ (web/playground)        │
              └──────────────────────────┘   └─────────────────────────┘
```

### 3.2 核心包与模块划分

| 模块路径 | 职责说明 | 后端兼容性 |
| :--- | :--- | :--- |
| `src/ac` | 纯 MoonBit 实现的 **Aho-Corasick 多模式字符串匹配自动机**（Trie 构建 + BFS 失配指针 + 大小写不敏感扫描），用于 O(n) 预过滤，跳过 95%+ 无候选关键词文本 | Native / Wasm / Wasm-GC / JS |
| `src/entropy` | **香农信息熵（Shannon Entropy）计算与字符集分析器**（Base64 / Hex / 通用字符集归一化熵值与低熵占位符识别，如 `xxxx`、`example`、`dummy`） | 四端通用 |
| `src/rules` | **Gitleaks TOML 规则解析器与 RE2 兼容预处理器**：解析规则定义、白名单（`allowlists`）、全局忽略与自定义覆盖，将规则编译为 `keywords + compiled_regex + entropy_threshold` | 四端通用 |
| `src/scanner` | **核心检测引擎**：行号/列号/字节偏移精确定位、命中去重合并、Allowlist 路径与正则过滤、指纹（Fingerprint）生成；V2 扩展 Unified Diff 增量解析与 Base64 二次扫描 | 四端通用 |
| `src/vault` | **AI 隐私双向脱敏引擎**：提供 `Vault::redact(text)`（替换为语义化可逆占位符，如 `{{MOONLEAK_OPENAI_KEY_1}}`）与 `Vault::restore(text)`（无损还原），支持规则级脱敏策略（全遮蔽/保留前后缀/可逆占位符） | 四端通用 |
| `src/reporter` | **多格式报告器**：终端彩色定位摘要（带脱敏预览片段）、机器可读 JSON、以及严格符合 OASIS 规范的 **SARIF 2.1.0** 输出 | 四端通用 |
| `cmd/cli` | **Native 单文件命令行工具**：提供 `moonleak scan`、`moonleak diff`、`moonleak redact`、`moonleak rules` 子命令、退出码门禁与 `.moonleakignore` 支持 | Native |
| `cmd/wasm` & `web/` | **WASM 导出桥接与浏览器零上传本地脱敏 Playground**：定位“发给 AI 前的零上传本地脱敏工具”，打开静态页面 3 秒即用，支持一键脱敏、高亮查看命中规则与熵值、一键还原 AI 回复 | Wasm / Wasm-GC + 静态 HTML/JS |

---

## 四、清晰的功能边界

为确保 **2 周内高质量收口核心 MVP（稳过验收）**，并在 **第 3–6 周打磨为 95 分+ 精品冲刺季度大奖**，项目严格划定以下边界：

### 4.1 V1 核心 MVP（前 2 周必须收口，对应验收底线）
- 纯 MoonBit Aho-Corasick 预过滤自动机 + 香农信息熵计算引擎。
- Gitleaks 风格 TOML 规则解析器与预处理器，内置覆盖 **40+ 常见凭证与 PII 规则**（OpenAI / Anthropic / Gemini / GitHub / AWS / Mooncakes / JWT / 私钥 / DB URL / 邮箱 / 手机号 / 身份证等）与 Allowlist 白名单。
- 核心扫描引擎（精确行/列/偏移、命中指纹、误报抑制）+ AI 双向脱敏 Vault（`redact` / `restore`）。
- 终端高亮报告、JSON 报告与 **SARIF 2.1.0** 完整输出。
- 可直接运行的 Native CLI（文件/目录递归扫描、stdin 脱敏、退出码门禁）与高覆盖率测试套件、CI 流水线。

### 4.2 V2 冲奖深度打磨（第 3–6 周重点发力）
- **Gitleaks 公开测试样例对拍套件**：批量导入 Gitleaks 官方公开规则子集与正负测试样例，输出精确兼容性、召回率与误报率统计报表。
- **Git Unified Diff 增量扫描**（零外部依赖解析 `git diff` / `git diff --cached` 补丁，精准定位新增行泄露）与 Base64/URL 嵌套编码二次解码扫描。
- **浏览器端 WASM 零上传本地脱敏 Playground**：支持部署至 GitHub Pages，打开即用，实时展示规则命中详情、熵值评分、一键脱敏与还原。
- **性能与体积 Benchmark 报告**：在相同数据集下对比 `moonleak`（Native）与 `gitleaks` 的扫描吞吐量（MB/s），并实测公布 WASM 产物体积（KB 级）。

### 4.3 明确 Non-Goals（不做项，防止范围蔓延）
- **不做在线凭证有效性验活**（不向 AWS/GitHub 等第三方 API 发探测请求，保持 100% 离线、安全、无网络副作用）。
- **不内置重型 Git 对象存储解析器（libgit2）**（通过解析标准 `git diff` 输出流实现零依赖增量扫描）。
- **不做云端托管后端或账号体系**（Playground 坚持 100% 浏览器本地 WASM 执行，贯彻“零上传”隐私承诺）。

---

## 五、开发里程碑计划

### 第一阶段：两周核心 MVP 收口（保质通过验收）

| 周期 | 里程碑 | 核心交付物与公开协作轨迹（GitHub Issues / PR） |
| :--- | :--- | :--- |
| **第 1 周（Day 1–3）** | M1：底层算法基座 | 搭建 `moon.mod` 多包工程与 GitHub Actions CI；完成 `src/ac`（Aho-Corasick 自动机）与 `src/entropy`（香农熵与低熵过滤）及单元测试 + `moon bench` 基准 |
| **第 1 周（Day 4–7）** | M2：规则引擎与核心扫描器 | 完成 `src/rules`（Gitleaks TOML 解析与 RE2 规则编译适配）与 `src/scanner`（多阶段检测流水线、行列定位、Allowlist 过滤）；集成 40+ 内置凭证与 PII 规则 |
| **第 2 周（Day 8–10）** | M3：双向脱敏与 SARIF 报告 | 完成 `src/vault`（可逆脱敏 `redact`/`restore` 与多脱敏策略）及 `src/reporter`（ANSI 终端、JSON、SARIF 2.1.0 规范校验） |
| **第 2 周（Day 11–14）** | M4：Native CLI 与 V1 验收收口 | 完成 `cmd/cli`（`scan` / `redact` / `rules`）、完整中英双语 README、可复现 Demo 示例脚本、全量单测与快照测试，发布 `v0.1.0` 达到 100% 验收标准 |

### 第二阶段：冲刺季度优秀项目奖打磨（第 3–6 周）
- **第 3 周（M5）**：完成 Git Unified Diff 增量扫描、Base64/URL 嵌套解码检测与自定义 `.moonleak.toml` 扩展机制。
- **第 4 周（M6）**：接入 Gitleaks 公开规则与正负样例自动化对拍套件，持续调优误报率与规则兼容度。
- **第 5 周（M7）**：开发并上线 **WASM 浏览器零上传本地脱敏 Playground**（GitHub Pages 静态托管），极致优化 WASM 产物体积。
- **第 6 周（M8）**：完成 `moonleak` vs `gitleaks` 吞吐量（MB/s）与 WASM 体积（KB）全量 Benchmark、补齐 `quickcheck` 属性测试与边界压测、发布 `v1.0.0` 并沉淀架构与 AI 协作复盘文档。

---

## 六、AI 辅助工程协作方式

本项目将践行黑客松「用 MoonBit 与 AI 打造可维护开源软件」理念，采用**“人主导架构与边界 + AI 辅助模块实现、测试合成与规则对拍”**的严谨工作流：
1. **契约先行（Spec-First）**：先定义清晰的数据类型、错误类型与包接口（`.mbti`），再由 AI 按单模块生成符合 MoonBit 惯用法（ADT + 模式匹配 + `///|` 块组织）的实现代码。
2. **测试驱动防幻觉**：每个核心模块均强制配套 `inspect` 快照测试、正负边界用例与 `quickcheck` 属性测试（如验证任意文本 `restore(redact(text)) == text` 恒等不变式）。
3. **过程可追踪**：按里程碑拆分 GitHub Issue 与 PR，每次合并均通过 GitHub Actions（`moon fmt --check`、`moon check`、`moon test`）门禁，保持清晰透明的开源演进记录。

---

## 七、可量化的测试与验收指标

| 评估维度 | 量化指标目标 | 验证方式 |
| :--- | :--- | :--- |
| **功能与规则完备度** | 兼容 Gitleaks 核心 TOML 规则语法；内置 **≥ 40 条**主流凭证与 PII 规则；完整支持 **SARIF 2.1.0** 与双向脱敏 `redact`/`restore` | 自动化单元测试 + SARIF 2.1.0 Schema 校验 |
| **Gitleaks 对拍基准** | 在引入的 Gitleaks 公开正负测试样例集（≥ 200 条真实/合成样本）上，**召回率 ≥ 95%，误报率 ≤ 3%** | `tests/gitleaks_compat/` 自动化对拍报告 |
| **测试规模与质量** | **≥ 150 个**单元测试与 `inspect` 快照测试 + **≥ 10 项** `quickcheck` 属性不变式测试（含脱敏-还原可逆恒等性、AC 与朴素匹配等价性）；核心模块行覆盖率 **≥ 85%** | `moon test` 全量绿灯 + GitHub Actions CI |
| **多后端与工程规范** | 核心库零外部平台依赖，同时通过 **Native / Wasm-GC / JS** 三后端编译测试；无警告、通过 `moon fmt --check` | CI 多目标构建矩阵 |
| **性能与体积指标** | 公布可复现脚本实测的 **扫描吞吐量（MB/s）vs Gitleaks** 对比数据；核心检测+脱敏引擎编译为 WASM 后 gzip 体积控制在 **KB 级（目标 ≤ 150 KB）** | `bench/` 基准脚本 + README 实测数据表 |
| **演示可复现性** | 1. 终端 1 条命令运行自带样例库扫描与 SARIF 输出；<br>2. 浏览器打开 WASM Playground 3 秒内完成零上传本地脱敏与还原演示 | README 一步复现命令 + GitHub Pages 在线链接 |
