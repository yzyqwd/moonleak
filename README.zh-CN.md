# MoonLeak

**纯 MoonBit 构建的语法保持、双向坐标映射与保故障最小复现 AI 隐私脱敏及密钥扫描引擎。**

[English](README.md) | [简体中文](README.zh-CN.md) | [更新日志](CHANGELOG.md) | [**在线零上传 WASM Playground 体验 ↗**](https://yzyqwd.github.io/moonleak/)

[![CI](https://github.com/yzyqwd/moonleak/actions/workflows/ci.yml/badge.svg)](https://github.com/yzyqwd/moonleak/actions/workflows/ci.yml)
[![Mooncakes](https://img.shields.io/badge/mooncakes-yzyqwd%2Fmoonleak%20v0.3.2-orange.svg)](https://mooncakes.io/docs/yzyqwd/moonleak)
[![Playground](https://github.com/yzyqwd/moonleak/actions/workflows/pages.yml/badge.svg)](https://yzyqwd.github.io/moonleak/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Language](https://img.shields.io/badge/language-MoonBit-purple.svg)](https://www.moonbitlang.cn/)

---

## 为什么做 MoonLeak？

在 AI 原生研发时代，开发者与 Agent 同时面临三条紧迫的安全与工程缺口：
1. **代码仓库密钥泄露**：API Key（OpenAI / Anthropic / Gemini / AWS / GitHub / Mooncakes Token）、私钥、JWT 与数据库连接串极易随提交泄露。
2. **向大模型发送日志/代码前的隐私暴露**：直接把报错日志、配置文件粘贴给 LLM 会泄露真实密钥与用户 PII，手动打码又耗时且难以还原。
3. **脱敏引入语法错误与下游诊断坐标漂移**：普通脱敏会把 YAML `api_key: sk-...` 替换成导致解析器崩溃的 `api_key: {{MOONLEAK_...}}`（`ConstructorError`）或把 `[REDACTED:...]` 静默变异为列表；同时多行 PEM 折叠与占位符长度变化会让下游编译器、Linter 或 LLM 报告的行号/列号全面错位。

**MoonLeak** 用同一套**仅依赖官方 `moonbitlang/*` 标准库、零第三方与 C 库依赖的纯 MoonBit 内核**系统性解决上述三大痛点：
- **扁平 DFA Aho-Corasick 多模式预过滤**：`O(1)`/字符 ASCII-128 转移表 + 局部窗口正则匹配，端到端较无预过滤扫描实测提速 **70×–106×**。
- **100% 兼容官方 Gitleaks TOML 规则**：内置自研 TOML 解析器与 RE2 预处理器，官方 `gitleaks.toml` **222 / 222 条规则零修改全量编译**，支持 `AND`/`OR` Allowlist、纯 `path` 规则及默认捕获组对齐。
- **香农信息熵、离线结构校验与嵌套编码解码**：内置 GitHub IEEE CRC32 校验和与 JWT Header 离线结构校验、Base64 / Base64URL / URL `%XX` 嵌套密文解码，以及 `${VAR}` / `{{...}}` 模板占位符误报抑制。
- **语法保持脱敏与 UTF-8 / UTF-16 双向坐标溯源（`src/sourcemap`）**：
  - **JSON / YAML 有限语法保持**（`--syntax auto|yaml|json|plain`）：自动为裸 YAML 占位符/掩码补齐双引号、保留块标量（`|`/`|-`/`>`）并完整替换 JSON 转义 `\n` PEM 块；`restore --map` 自动剥离语法外层引号实现 100% 字节级无损还原。
  - **UTF-16（JS / LSP）与 UTF-8（Rust / Python / 编译器）双向精确坐标映射**：完整支持多行 PEM 折叠、中文、4 字节 Emoji 与 CRLF/LF。
  - **0 静默错位显式拒绝机制**：查询落入占位符内部（`InsideRedacted`）、跨越替换边界（`SpansRedacted`）、切在 UTF-16 代理对或 UTF-8 多字节字符中间（`InvalidBoundary`）、越界（`OutOfBounds`）或快照被篡改（`VersionMismatch`，SHA-256 摘要校验）时严格拒绝，绝不伪造错误行列号；`RedactionMap` JSON 永不落盘任何原始明文密钥。
  - **`moon prove` + Z3 形式化验证内核（`src/sourcemap/core`）**：核心区间映射、往返恒等、保长、单调性、`O(log S)` 二分左剪枝安全、0-原长引号偏移与防静默错位分类契约在 GitHub Actions CI 中通过真实 Z3 求解器 **12 / 12 goals proved**。
- **保故障最小脱敏复现器（`src/repro` & `moonleak repro`）**：
  - 当敏感故障文件需要发给外部维护者排障（既不能发原文也不能发 Vault）时，通过结构化 **Delta Debugging (`ddmin`)** 自动缩减至 **1-minimal**，并在通用**关系格**（`exact_eq`、`case_eq`、`plus_tag_eq`、`domain_eq`、`length_profile`、`char_class_profile`）上搜索最小必要关系子集，合成 RFC 2606 `.invalid` / RFC 5737 测试网段等格式合法假值。
  - 严守**失败阶段/错误签名精确匹配**（绝不单看退出码）、重复运行 **Flaky 拒绝** 与 **双层零原始残留隐私审计**，仅在验证通过后导出干净目录可独立重跑的最小复现样本。
- **安全加固的 AI 双向可逆脱敏与双侧流式引擎（`StreamRedactor` / `StreamRestorer`）**：输入侧支持行帧与多行 PEM 块感知的 `StreamRedactor`（超限行严格返回 `LineTooLong`/`BlockTooLong` 拒绝，绝不输出截断半截明文），输出侧支持任意分片 SSE 流式还原与 LLM 格式漂移宽容归一；CLI 支持 `MOONLEAK_VAULT_KEY` 静态加密落盘（PBKDF2-HMAC-SHA256 + ChaCha20 + HMAC-SHA256、`0600` 权限、`--delete-vault`）。
- **SARIF 2.1.0 与单文件 Native CLI**：支持 `scan` / `diff` / `redact` / `locate` / `repro` / `restore` / `rules` / `demo`、无需 `libgit2` 的 Git Unified Diff 管道与 GitHub Code Scanning 接入。
- **浏览器端零上传双栏诊断联动 WASM Playground**：编译为 **136.0 KB gzip-9** 的 `wasm-gc` 模块（0 外部网络请求），支持语法保持脱敏、鼠标框选/一键双栏诊断坐标同步高亮、边界拒绝演练与真流式还原。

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
   ├──▶ 多格式报告器 (ANSI / JSON / SARIF 2.1.0)         ──▶ Native CLI + 加密 Vault (cmd/cli)
   ├──▶ 语法保持 SourceMap & 形式化核 (src/sourcemap)     ──▶ `locate` / `restore --map` 双向溯源
   ├──▶ 保故障最小复现器 (`ddmin` + 关系格, src/repro)    ──▶ `repro` 干净目录零残留复现包
   └──▶ Vault、StreamRedactor & StreamRestorer            ──▶ 双栏联动离线 WASM Playground (web/playground/)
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
│   ├── sourcemap/          # UTF-8/UTF-16 双向坐标映射与 JSON/YAML 语法保持
│   │   └── core/           # `moon prove` + Z3 形式化验证的纯算术区间核心
│   ├── repro/              # 保故障 ddmin 缩减器、关系格假值合成与零残留隐私审计
│   ├── vault/              # AI 隐私双向脱敏 Vault（redact / restore / StreamRestorer）
│   └── reporter/           # 终端高亮、JSON 与 SARIF 2.1.0 报告器
├── cmd/
│   ├── cli/                # Native 单文件命令行工具（scan/diff/redact/locate/repro/restore）
│   └── wasm/               # WASM 导出桥接层（含双向坐标映射导出）
├── web/playground/         # 浏览器零上传双栏诊断联动 Playground
├── rules/                  # 内置 Gitleaks 兼容 TOML 规则集
├── examples/               # GitHub Action SARIF、pre-commit 钩子与真实生态集成原型
│   └── integrations/       # 面向 `moon-repomix` 与 `maria` 的独立 Mooncakes 集成原型
├── tests/
│   ├── fixtures/           # 240 样本分类 Gitleaks 对拍评测套件
│   ├── sourcemap_eval/     # Python json / PyYAML / Node.js 独立外部解析器验证套件
│   └── repro_eval/         # 20 项异构真实外部程序 `moonleak repro` 验证套件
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

# 语法保持脱敏 + 生成双向坐标源映射 RedactionMap + 静态加密保存 Vault（mode 0600）
export MOONLEAK_VAULT_KEY="your-local-session-passphrase"
moon run cmd/cli -- redact config.yaml --syntax auto --pii \
  --vault session.vault.json --map config.map.json --output sanitized.yaml

# 将脱敏配置上的报错/诊断区间（支持 UTF-16 / UTF-8）精确回溯至原文件坐标
moon run cmd/cli -- locate --map config.map.json --view sanitized.yaml \
  --line 8 --col 12 --end-line 8 --end-col 19 --encoding utf16 --format json

# 无损还原（结合 --map 自动剥离语法保持外层引号）并自动销毁 Vault
moon run cmd/cli -- restore sanitized.yaml --vault session.vault.json \
  --map config.map.json --delete-vault

# 保故障最小脱敏复现：自动 ddmin 缩减 + 关系格最小假值合成 + 零残留审计
moon run cmd/cli -- repro failing.jsonl --sensitive-field email \
  --cmd "python3 importer.py {file}" --expect-sig "STAGE_INDEX_CASE_COLLISION" \
  --output minimal_repro.jsonl --report repro_report.json

# 查看内置规则列表（40 条凭证规则 + 4 条可选 PII 规则）
moon run cmd/cli -- rules --pii
```

> 开箱即用的 CI 与 Git 钩子模板见 [`examples/github-action-sarif.yml`](examples/github-action-sarif.yml) 与 [`examples/pre-commit-hook.sh`](examples/pre-commit-hook.sh)。
>
> **安全说明与已知限制（无 `--map` 恢复）**：凡是需要可靠校验 Vault 归属或启用 `--delete-vault` 的恢复操作，**应始终同时携带 `--map <map.json>`**。不提供 `--map` 时，两份模板完全相同的脱敏文件（如 `{"owner":"{{MOONLEAK_PII_EMAIL_1}}","timeout":30}`）无法仅凭占位符编号区分归属——MoonLeak 已在无 `--map` 与 AI 编辑尽力恢复模式下严格禁用 `--delete-vault` 避免误删 Vault，仅在携带 `--map` 且通过原文摘要完整验证时才允许自动销毁 Vault。此外，`moonleak repro` 首版默认强制要求显式 `--expect-sig <regex>`，自动签名仅通过 `--auto-sig` 作为实验能力提供。

### MoonBit 库调用（Mooncakes 单 import 极简接入）

```bash
moon add yzyqwd/moonleak
```

在 `moon.pkg` 中仅需引入 `"yzyqwd/moonleak"` 即可直接使用全部核心类型与一行式顶层 API：

```moonbit
// 1. 一行式检测 + 语法保持脱敏（默认自动识别 JSON/YAML）+ 双向坐标溯源
if @moonleak.has_secrets(raw_yaml, file="cfg.yaml") {
  let (redacted, vault, rmap) = @moonleak.redact_with_map(raw_yaml, file="cfg.yaml")
  let outcome = rmap.locate_view_line_col(8, 12, 8, 19, encoding=Utf16, view_text=Some(redacted))
  let restored = rmap.restore(redacted, vault) // 100% 字节级无损
}

// 2. 高吞吐复用 Engine（多文件/多轮会话共享 Vault + 逐文件保留 RedactionMap）
let engine = try! @moonleak.Engine::default(include_pii=true)
let vault = @moonleak.Vault::new()
let (safe_a, map_a) = engine.redact_with_vault_and_map(file_a, vault, file="a.yaml")
let (safe_b, map_b) = engine.redact_with_vault_and_map(file_b, vault, file="b.json")
let sarif = engine.report(engine.scan(raw_log, file="incident.log"), format=Sarif)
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
| 核心 Wasm-GC 体积（`cmd/wasm`） | **136.0 KB gzip-9**（原始 `367.1 KB`，含完整 SourceMap 与 0 非字符串导入） | 不支持 WASM |
| Wasm-GC 核内热延迟（`100 KB`） | **2.0 ms** 扫描（`46.3 MB/s`）· **2.7 ms** 脱敏 · **0.32 ms** 100-chunk 流式还原 | 不支持 WASM |
| 双后端自动化测试（`wasm-gc` & `native`） | **259 / 259 全绿**（单测 + 44 规则对拍 + 加密 + 坐标映射 + 共享 Vault 延迟恢复 + 保故障复现 + 流式 + 属性测试） | — |
| 形式化验证（CI 中 `moon prove` + Z3） | **12 / 12 goals proved**（`src/sourcemap/core`：往返、保长、二分左剪枝、引号偏移、边界零错位） | — |

### 独立外部解析器与双向坐标溯源验证

> 可通过 `python tests/sourcemap_eval/eval_sourcemap.py` 一键复现（详见 [`tests/sourcemap_eval/README.md`](tests/sourcemap_eval/README.md)），并已接入 GitHub Actions CI 每次自动执行。独立裁判：**Python `json`**、**PyYAML 6.0.3** 与 **Node.js `JSON.parse`**。

| 验证维度 | 基线（普通脱敏 / 坐标直接复用） | MoonLeak（`--syntax` + `RedactionMap`） |
| :--- | ---: | ---: |
| 脱敏后 YAML/JSON 解析通过且类型不变（39 份配置，含多行 YAML 与红队边界） | 21 / 39（53.8%） | **39 / 39（100.0%）** |
| `restore --map` 字节级无损还原（含引号剥离） | — | **34 / 34（100.0%）** |
| 真实报错/AST 诊断坐标精确回溯（18 文档 × UTF-16/UTF-8） | 10 / 36（27.8%） | **36 / 36（100.0%）** |
| 静默错位（Silent Misalignments） | 26 / 36 | **0** |
| 严格边界拒绝测试（14 类对抗查询，含无快照非 ASCII 与 CRLF 分裂） | — | **14 / 14（100.0%）** |
| 错误 Vault 拒收与 `--delete-vault` 三态保护（8 类对抗实测，含同摘要碰撞/AI 编辑/环境变量名） | — | **8 / 8（100.0%）** |

### 独立外部程序 `moonleak repro` 保故障最小复现验证

> 可通过 `python tests/repro_eval/eval_repro.py` 一键复现（详见 [`tests/repro_eval/README.md`](tests/repro_eval/README.md)），并已接入 GitHub Actions CI 每次自动执行。由纯 MoonBit 编译后的原生二进制 `cli.exe repro` 直接对抗真实 **SQLite**、**PyYAML**、**Node.js** 与 **Python** 校验器。

| 验证维度 | 基线（普通 `redact --pii`） | MoonLeak（`repro`） |
| :--- | ---: | ---: |
| 干净目录 2 次确定性复现（11 类异构真实故障，含正交多关系组合） | 0 / 11（0.0%） | **11 / 11（100.0%）** |
| 干净目录独立 1-Minimality 复核（Python 逐行删含 1→0 实测故障消失） | — | **11 / 11（100.0%）** |
| 对抗拒绝用例（Flaky、原值哈希、退出码失配、默认必传 `--expect-sig` 门禁、`--auto-sig` 多行/Node 尾行/引号/错误码防混淆、空输入空洞失败） | — | **9 / 9（100.0%，拒绝导出文件）** |
| 导出样本原始敏感值残留（含邮箱 `+tag` 与 JSON 转义字段） | — | **0** |

### 真实 MoonBit 生态集成原型与外部量化基线

> 可通过 `python examples/integrations/verify_integrations.py` 一键复现（详见 [`examples/integrations/README.md`](examples/integrations/README.md)）。两个独立子项目均通过单导入直接消费发布在 Mooncakes.io 的 **`yzyqwd/moonleak@0.3.2`**，并由 **Python `json` + PyYAML 6.0.3** 独立校验语法、类型与最终产物零泄漏。

| 集成原型 | 验证边界 | 基线对比集成 `yzyqwd/moonleak@0.3.2` 实测结果 | Release 中位耗时 |
| :--- | :--- | :--- | ---: |
| **[`moon_repomix_redactor`](examples/integrations/moon_repomix_redactor/)** | **真实调用上游完整 `@repomix.pack()`**（9 文件落盘仓库直跑 `Delthin/moon_repomix@0.7.0`） | 上游默认按 `SECURITY.md` 保守策略排除 **4/8** 份配置（`SecurityFinding`），同时最终打包产物中仍有 **3/10** 个唯一原始密钥（Base64 K8s + `hf_`/`gsk_`）漏入；普通脱敏使 **4/8** 份 YAML 在 PyYAML 6.0.3 中解析崩溃。接入可选 `moonleak@0.3.2` 脱敏后再走完整 `@repomix.pack()`：**9/9** 文件完整打包（**8/8** 配置 PyYAML/JSON 合法、**0/10** 最终产物泄漏、**0** 上游误报），且全部文件处理完后用最终共享 Vault 执行**延迟批量恢复 9/9 达到 `ExactSnapshotVerified`** | **165.83 ms** *(含分词器加载 + 2× 完整 `pack()`)* |
| **[`maria_privacy_guard`](examples/integrations/maria_privacy_guard/)** | **独立契约对齐原型**（按 `agent/agent_tool.mbt:80-115` 单一 `rendered` 通道建模，**未直接链接/运行 Maria 主程序**） | 在 5 轮合成工具工作流中，将模拟 `rendered` 出站负载内的合成密钥从 **5/5 → 0/5**（含 17 字节分片 stdout），出站与落盘配置 **2/2** 经 PyYAML/JSON 合法，**2/2** 跨轮延迟共享 Vault 恢复通过，漂移占位符落盘还原、PEM Line 6→9 回溯与 5 字符 `StreamRestorer` 全部通过（接入真实 Maria 主程序后的端到端效果待后续集成验证） | **26.55 ms** *(独立合成工作流)* |

### 上游 MoonBit 生态回馈

- 正式将 [`yzyqwd/moonleak@0.3.2`](https://mooncakes.io/docs/yzyqwd/moonleak) 发布至 Mooncakes.io，提供单导入根包 API（`scan`、`has_secrets`、`redact`、`redact_with_map`、`Engine::redact_with_vault_and_map`、支持共享 Vault 延迟恢复的 `Vault::fingerprint_for`、`StreamRestorer` 与 24 个重导出核心类型）。
- 向上游官方仓库提交修复 PR [`moonbitlang/regexp.mbt#22`](https://github.com/moonbitlang/regexp.mbt/pull/22)，修复 `is_word_char_at` 在 `\b`/`\B` 邻接 UTF-16 代理对（如 4 字节 Emoji）时的 `Option::unwrap` panic，四后端（`wasm` / `wasm-gc` / `js` / `native`）159/159 回归测试全绿。

---

## 开发路线图

- [x] **M1–M4**：纯 MoonBit 扁平 DFA Aho-Corasick（`src/ac`）、香农熵引擎（`src/entropy`）、222/222 Gitleaks TOML 编译器（`src/rules`）、扫描与 Git Unified Diff 引擎（`src/scanner`）、可逆 `Vault`、SARIF 2.1.0 报告器与 Native CLI
- [x] **M5–M6**：Base64/URL 嵌套解码、GitHub CRC32 / JWT 离线校验、`StreamRestorer` 流式还原、CLI 静态加密 Vault（`PBKDF2+ChaCha20+HMAC-SHA256`，`0600`）、LLM 漂移宽容还原与 240 样本 Gitleaks 对拍套件
- [x] **M7–M8**：零上传离线 WASM Playground 上线 GitHub Pages、同机 Gitleaks v8.30.1 吞吐与 AC 消融压测、确定性属性测试及 GitHub Action / pre-commit 模板
- [x] **M9（Route C — 语法保持 SourceMap 与形式化验证）**：`O(log S)` 双向 UTF-8/UTF-16 `RedactionMap`（含 CRLF/无快照非 ASCII 边界拒绝、三态恢复校验 `ExactSnapshotVerified`/`EditedBestEffort`/`Rejected`、`vault_digest` 绑定与反序列化不变量校验）、文档级多行 JSON/YAML 语法保持（锚点/标签/块标量 `|2`/多行纯文本与引号/多行流集合）、`moonleak locate`、`moon prove` + Z3 形式化验证（`src/sourcemap/core` **12/12** goals CI 实证）、39 配置外部解析器 + 8 项 Vault 防误删验证集、双栏联动 WASM Playground（`136.0 KB gzip-9`）与严格超限拒绝的 `StreamRedactor`
- [x] **M10（Route A — 保故障最小脱敏复现器）**：纯 MoonBit `src/repro`（记忆化 `ddmin` + 严格正交 6 关系格 + 合成后再缩减 + 默认强制 `--expect-sig` + 实验性多行 `--auto-sig` + `--forbid-sig` + 双层零残留审计）、`moonleak repro` CLI、20 项外部程序 CI 验证套件（**11/11** 干净目录复现与独立 1-minimality 复核 + **9/9** 精确拒绝）、多平台 Release 工作流与上游官方 PR `moonbitlang/regexp.mbt#22`
- [x] **M11（Mooncakes 正式发布与生态集成原型）**：单导入根公共 API、`Engine::redact_with_vault_and_map` 与子集指纹 `Vault::fingerprint_for` 共享 Vault 延迟恢复，正式发布 **`yzyqwd/moonleak@0.3.2`** 至 Mooncakes.io，并交付直跑上游 `Delthin/moon_repomix@0.7.0` 完整 `pack()` 的端到端集成实验与 `maria` 契约对齐中间件原型（**259/259** 双端测试全绿）

---

## 开源协议

本项目基于 [Apache-2.0](LICENSE) 协议开源。
