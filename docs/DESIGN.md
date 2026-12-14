# MoonLeak 架构设计与演进路线

> **文档定位与状态声明**
> - **项目名称**：MoonLeak —— 纯 MoonBit 高性能敏感凭证静态扫描与 AI 双向脱敏引擎
> - **仓库地址**：`https://github.com/yzyqwd/moonleak`（开源协议：Apache-2.0）
> - **申报书基线**：[PROPOSAL.md](PROPOSAL.md) 保持封存不变；本文档记录经真实性能/体积/兼容性探针验证后的工程架构与冲刺计划。

---

## 一、项目背景与定位

MoonLeak 用一套**零外部非标准库依赖的纯 MoonBit 核心**解决开发者在 AI 时代最紧迫的两条安全防线：
1. **代码与 CI 防密钥泄露**：扫描 API Key（AI / 云厂商 / VCS / 支付 / 消息）、私钥、JWT 与数据库连接串，支持 Git Unified Diff 增量扫描与标准 **OASIS SARIF 2.1.0** 输出。
2. **发给 LLM 前的本地可逆隐私脱敏**：在本地（Native CLI 或离线浏览器 WASM）将敏感凭证与 PII 替换为语义化占位符（`{{MOONLEAK_<TAG>_<N>}}`），拿到模型回复后再无损还原，全程零上传。

---

## 二、核心架构

```text
输入源（原始文本 / 目录文件 / Git Unified Diff）
   │
   ▼
[Gitleaks TOML 规则 + 44 内置规则] ──▶ 规则编译器（src/rules: TOML + RE2 预处理器）
   │
   ▼
多阶段检测流水线（纯 MoonBit 核心：Native / Wasm-GC / JS）
   ├─ 1. 扁平 ASCII-128 DFA Aho-Corasick 定位预筛 (src/ac, O(1)/char)
   ├─ 2. 命中局部窗口 RE2 线性时间匹配 + 精确捕获组偏移 (src/scanner)
   ├─ 3. PEM/PGP 整块私钥跨度延伸 (SpanMode::PemBlock)
   ├─ 4. 香农信息熵与低熵占位符抑制 (src/entropy)
   ├─ 5. 全局 & 规则级 Allowlist（支持 OR / AND 语义与纯 path 规则）
   └─ 6. Base64 / Base64URL / URL %XX 嵌套编码二次解码 & 离线结构校验（GitHub CRC32 / JWT）
   │
   ├──▶ 多格式报告器 (Text / JSON / SARIF 2.1.0)         ──▶ Native CLI + 加密 Vault (cmd/cli)
   ├──▶ 语法保持 SourceMap & 形式化核 (src/sourcemap)     ──▶ `locate` / `restore --map` + Z3 12/12 证明
   ├──▶ 保故障最小复现器 (src/repro)                     ──▶ `repro` 干净目录零残留复现包（11/11 独立 1-min + 9/9 精确拒收）
   └──▶ 可逆脱敏 Vault、StreamRedactor & StreamRestorer   ──▶ 134.7 KB 离线双栏联动 WASM Playground (cmd/wasm + web/playground/)
```

---

## 三、前期现实探针实测结果（指导工程决策）

在推进高阶功能前，对核心引擎进行了三项硬指标摸底：

| 探针项目 | 实测结果 | 工程决策 |
| :--- | :--- | :--- |
| **1. `wasm-gc --release` 核心体积** | `rules(44)+scanner+vault`（不含 `reporter`）原始 **226.68 KB**，**`gzip -9` 仅 78.89 KB** | 全局 DCE 自动裁剪 `toml`/`sha256`/`reporter`，远低于 150 KB 目标，**无需拆分子包** |
| **2. Native 吞吐与 AC 消融** | 干净仓开 AC **94.03 MB/s** vs 关 AC **0.09 MB/s**（**1,044× 加速**）；旧版 1 MB 脏文件因全文重扫正则仅 **0.37 MB/s**（2,734 ms） | **Sprint 1 重构实测**：AC 扁平 ASCII-128 DFA + 局部窗口正则后，1 MB 脏日志（20 密钥）CLI 端到端降至 **41.5 ms（24.4 MB/s，65×+ 端到端加速）**，10 MB 干净日志端到端 **62.4 ms（161.6 MB/s）** |
| **3. 官方 `gitleaks.toml`（97.7 KB / 222 规则）** | 经 RE2 预处理器增强（中置 `(?i)`、POSIX 字符类、`(?P<name>)`、`\xHH`、`\z`、裸括号转义）、默认捕获组对齐与上游 `moonbitlang/regexp@0.3.7` `\b` UTF-16 代理对崩溃规避（等长 `\u{FFFD}` 无损替换，0 开销快路径）后，**222 / 222（100%）直接编译且全量执行零崩溃**，240 样本对拍与 Gitleaks v8.30.1 10 分类 100% 对齐 | 完整复用 Gitleaks 社区规则生态，避免造玩具规则语法 |

---

## 四、模块职责

| 模块路径 | 职责 | 目标后端 |
| :--- | :--- | :--- |
| `src/ac` | 纯 MoonBit 扁平 ASCII-128 DFA Aho-Corasick 自动机（O(1) 字符转移 + 非 ASCII Unicode 回退） | Native / Wasm-GC / JS |
| `src/entropy` | 香农信息熵、5 类字符集识别、归一化熵与低熵占位符过滤 | 四端通用 |
| `src/rules` | 自研 Gitleaks TOML 解析器、RE2 兼容预处理器、44 条内置凭证/PII 规则（40 凭证 + 4 PII） | 四端通用 |
| `src/scanner` | AC 定位 + 局部窗口正则扫描、PEM/PGP 整块私钥跨度延伸、`StringView` UTF-16 安全切片、Allowlist（OR/AND）、SHA-256 指纹与 Git Unified Diff 扫描 | 四端通用 |
| `src/sourcemap` | `O(log S)` UTF-8/UTF-16 双向坐标源映射（`RedactionMap`、`LineTable`）、多行 PEM 折叠、经红队加固的 JSON/YAML 有限语法保持、严格边界拒绝与无明文序列化 | 四端通用 |
| `src/sourcemap/core` | 纯算术区间契约内核（`proof-enabled: true`），通过 `moon prove` + Z3 在 CI 证明 12 项核心不变量（往返、保长、单调、二分左剪枝安全、0-原长引号偏移、零静默错位分类） | 四端通用 + Why3/Z3 |
| `src/repro` | 保故障隐私最小复现器（结构化 `ddmin`、6 关系格最小关系搜索、格式合法假值合成、双层零残留隐私审计与确定性重跑核验） | 四端通用 |
| `src/vault` | 可逆脱敏 Vault（`Placeholder` / `Mask` / `Partial`）、`RedactPolicy`、碰撞避让与幂等脱敏、JSON 持久化与计数器恢复、`StreamRestorer` 真流式还原与 LLM 格式漂移宽容归一 | 四端通用 |
| `src/reporter` | ANSI 终端摘要、结构化 JSON 与 OASIS SARIF 2.1.0 报告器（`cmd/wasm` 不引入以保持极小体积） | 四端通用 |
| 根包 (`moonleak.mbt` / `stream_redact.mbt`) | 统一门面 `Engine`（`scan` / `redact` / `redact_with_map` / `minimize_repro` / `report`）与严格超限拒绝的输入侧流式脱敏器 `StreamRedactor` | 四端通用 |
| `cmd/cli` | Native 单文件 CLI（`scan` / `diff` / `redact --syntax/--map` / `locate` / `repro` / `restore --map` / `rules` / `demo`、`stdin` 管道、Vault `0600` 静态加密、`--delete-vault`） | Native |
| `cmd/wasm` & `web/playground` | **134.7 KB gzip-9** 离线 `wasm-gc` 桥接与浏览器零上传双栏诊断联动 + 真流式脱敏 Playground（已部署 GitHub Pages） | Wasm-GC + 静态前端 |

---

## 五、四轮务实冲刺路线

| 阶段 | 核心交付与验证门禁 |
| :--- | :--- |
| **Sprint 1（已完成）** | AC 扁平 DFA + 局部窗口正则提速、PEM/PGP 整块脱敏、`StringView` 修复 Emoji 代理对、精确捕获组偏移、`Vault` 反序列化计数器恢复与碰撞避让、官方 `gitleaks.toml` 222/222 100% 编译通过、同步 `rules/default.toml`、44 规则全量正反例单测（**109 项测试**，双后端 CI 全绿） |
| **Sprint 2（已完成）** | Base64 / URL 二次解码检测与外层无损脱敏还原、GitHub CRC32 & JWT Header 轻量离线结构校验、`RedactPolicy` 三级分类/规则策略、简洁版 `StreamRestorer` 流式还原状态机（支持 `push` / `push_bytes` 跨 UTF-8/UTF-16 切分）、CLI `stdin` 管道与 `--no-decode` / `--no-ac` / `--strict-verify` 开关（**164 项测试**，双后端 CI 全绿） |
| **Sprint 3（已完成）** | `cmd/wasm`（`wasm-gc` + `use-js-builtin-string` 零宿主导入，实测 **125.8 KB gzip-9 / 333.7 KB raw**）与 100% 离线零上传浏览器真流式 Playground（`web/playground`）；实机验证 0 外部请求、0 控制台错误、热扫描 **1.0–1.9 ms**、163-chunk 实时流式还原全流程 WASM 仅 **1.9 ms**（**172 项测试**，双后端 CI 全绿） |
| **Sprint 4（已完成）** | Vault 磁盘安全加固、LLM 占位符宽容还原、规避上游 `regexp` `\b` 遇到 UTF-16 代理对崩溃、Diff Hunk 精确计数、SARIF POSIX URI 规范化、240 样本分类对拍套件、同机 Gitleaks v8.30.1 压测、确定性属性测试（**230 项测试**）与 GitHub Action / pre-commit 模板 |
| **Sprint 5（Route C 深度升级 + 红队加固，已完成）** | `O(log S)` UTF-8/UTF-16 双向坐标映射（含 CRLF/无快照边界拒绝、三态恢复校验 `ExactSnapshotVerified`/`EditedBestEffort`/`Rejected`、`vault_digest` 绑定与反序列化不变量校验）、文档级多行 JSON/YAML 语法保持（锚点 `&k`、标签 `!!str`、块标量 `|2`/嵌套缩进/空行、多行纯文本/多行引号/多行流集合）与防错 Vault 无损还原（`--delete-vault` 严格限定需可验证 `--map` 且未经编辑）、CLI `locate`、`moon prove` + Z3 形式化验证内核（`src/sourcemap/core` CI 实证 **12/12 goals proved**）、真实外部解析器验证集（39 配置语法保持 39/39、36 诊断回溯 36/36、0 静默错位、34/34 无损还原、14/14 对抗拒绝、8/8 Vault 三态保护）、WASM Playground 双栏联动（**134.7 KB gzip-9**）与严格超限拒绝 `StreamRedactor` |
| **Sprint 6（Route A 保故障最小复现 + 全面审计加固 + 生态回馈，已完成）** | 纯 MoonBit `src/repro`（记忆化 `ddmin` + 严格正交 6 关系格 + 合成后再缩减 + 默认强制 `--expect-sig` + 实验性多行 `--auto-sig` + `--forbid-sig` + 空输入空洞失败拒绝 + 双层零残留隐私审计）、`moonleak repro` CLI（Windows `CreateProcessW /d /s /c` 安全执行）、20 项异构真实外部程序验证集（SQLite/PyYAML/Node.js/Python：**11/11** 干净目录双次复现 vs 普通脱敏 0/11、**11/11** 独立 1-minimal 复核、**9/9** 精确状态对抗拒绝、**0** 原始残留）、多平台 Release 工作流与上游官方 PR `moonbitlang/regexp.mbt#22`（**257/257** 双后端全绿） |

---

## 六、明确 Non-Goals（边界止损）

1. **不做在线凭证验活**：严禁向第三方云/AI 接口发网络探测，保持 100% 离线无副作用。
2. **不引入 `libgit2`**：增量扫描通过自研 Git Unified Diff 补丁解析器直接完成。
3. **不做云端托管后端、Chrome 扩展或 HTTP Proxy**：聚焦纯 MoonBit 核心库、Native CLI 与零上传离线 WASM 沙盒。
4. **不在 Playground 直连用户真实 LLM API Key**：规避 CORS 与浏览器密钥暴露风险。
