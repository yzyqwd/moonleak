(() => {
  "use strict";

  // -------------------- IEEE CRC32 + Base62 helper (for realistic GitHub demo token) --------------------
  const BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
  function githubCrc32Suffix(payload30) {
    let crc = 0xffffffff;
    for (let i = 0; i < payload30.length; i++) {
      crc ^= payload30.charCodeAt(i) & 0xff;
      for (let b = 0; b < 8; b++) {
        crc = (crc & 1) ? ((crc >>> 1) ^ 0xedb88320) : (crc >>> 1);
      }
    }
    crc = (crc ^ 0xffffffff) >>> 0;
    const out = new Array(6).fill("0");
    let v = crc;
    for (let i = 5; i >= 0; i--) {
      out[i] = BASE62[v % 62];
      v = Math.floor(v / 62);
    }
    return out.join("");
  }

  function toBase64(str) {
    const bytes = new TextEncoder().encode(str);
    let bin = "";
    for (const b of bytes) bin += String.fromCharCode(b);
    return btoa(bin);
  }

  function toBase64Url(str) {
    return toBase64(str).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  // Synthesize realistic demo fixtures dynamically (never embeds real credentials)
  function buildPresets() {
    const openai = ["sk-", "proj-", "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4"].join("");
    const ghPayload = "7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF";
    const ghValid = ["ghp", "_", ghPayload, githubCrc32Suffix(ghPayload)].join("");
    const ghFake = ["ghp", "_", "7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK"].join("");
    const aws = ["AK", "IA", "4X9K2M7Q8V3N6P5R"].join("");
    const dbUrl = [
      "postgres",
      "://ops:",
      "S3cr3tP4ssW0rd99",
      "@10.24.8.15:5432/prod",
    ].join("");
    const urlEncodedOpenai = [
      "sk%2D",
      "proj%2D",
      "2Ab8cD4eF6gH0iJ3kL5mN7pQ9rS1tU4vW6xY8z",
    ].join("");
    const pemHeader = ["-----BEGIN ", "RSA PRIVATE KEY-----"].join("");
    const pemFooter = ["-----END ", "RSA PRIVATE KEY-----"].join("");
    const pemBlock = [
      pemHeader,
      "MIIEpAIBAAKCAQEA7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK2mN4pQ6rS8tV0",
      "wX2yZ4aB6cD8eF0gH2jK4mN6pQ8rS0tV2wX4yZ6aB8cD0eF2gH4jK6mN8pQ0rS2t",
      pemFooter,
    ].join("\n");

    const realJwt =
      toBase64Url('{"alg":"HS256","typ":"JWT"}') +
      "." +
      toBase64Url('{"sub":"ops_9021","role":"admin","env":"prod"}') +
      ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    const fakeJwt =
      toBase64Url('{"note":"synthetic_non_jwt"}') +
      "." +
      toBase64Url('{"payload":"demo_value_123"}') +
      ".9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4";

    return {
      incident: [
        "2026-12-10T13:45:02Z ERROR 🚀 gateway-worker failed for alice.chen@acme-corp.io (phone 13829475610)",
        "OPENAI_API_KEY=" + openai,
        "GITHUB_TOKEN=" + ghValid,
        "DATABASE_URL=" + dbUrl,
        "CALLBACK=https://api.acme-corp.io/v1/hook?auth=" + urlEncodedOpenai + "&retry=2",
        "",
        "# Deployed signing key leaked in stack trace 🔥",
        pemBlock,
      ].join("\n"),

      k8s: [
        "apiVersion: v1",
        "kind: Secret",
        "metadata:",
        "  name: ai-gateway-credentials",
        "  namespace: production",
        "type: Opaque",
        "data:",
        "  # MoonLeak decodes Base64 payloads and redacts the exact outer Base64 span losslessly",
        "  OPENAI_API_KEY: " + toBase64(openai),
        "  AWS_ACCESS_KEY_ID: " + toBase64(aws),
        "  GITHUB_TOKEN: " + toBase64Url(ghValid),
      ].join("\n"),

      verify: [
        "# Offline Structural & Checksum Validation (Zero Network Requests)",
        "VALID_GITHUB_PAT=" + ghValid + "   # IEEE CRC32 Base62 checksum matches",
        "FAKE_GITHUB_PAT=" + ghFake + "    # Synthetic token -> checksum mismatch",
        "VALID_JWT=" + realJwt + "         # Valid Base64URL JSON header (alg/typ)",
        "FAKE_JWT=" + fakeJwt + "          # Missing alg/typ -> structural mismatch",
      ].join("\n"),
    };
  }

  // -------------------- Bilingual UI dictionary --------------------
  const I18N = {
    zh: {
      subtitle: "浏览器端 100% 离线零上传敏感凭证扫描与 AI 双向流式脱敏沙盒",
      m_privacy: "隐私隔离",
      m_wasm: "WASM 内核",
      m_latency: "本地扫描耗时",
      m_rules: "检测规则",
      compat_title: "当前浏览器暂不支持 WebAssembly GC + JS String Builtins",
      compat_hint: "请升级至 Chrome 130+ / Edge 130+ / Firefox 134+ / Safari 18.2+，或直接使用零依赖单文件 Native CLI：",
      presets_label: "预设演练场景：",
      preset_incident: "🔥 故障日志 + PEM 私钥 + URL 编码",
      preset_k8s: "☸️ K8s Secret（Base64 嵌套泄露）",
      preset_verify: "🔐 GitHub CRC32 & JWT 离线校验对照",
      opt_pii: "启用 PII（邮箱/手机/身份证/IP）",
      opt_decode: "Base64 / URL 嵌套解码",
      opt_strategy: "策略",
      strat_placeholder: "Placeholder（可逆还原）",
      strat_partial: "Partial（局部掩码）",
      strat_mask: "Mask（不可逆打死）",
      btn_redact: "🛡️ 本地扫描并脱敏",
      step1_title: "原始敏感输入（纯本地内存处理）",
      tab_edit: "编辑源码",
      tab_highlight: "命中高亮",
      findings_title: "检出明细",
      step2_title: "安全脱敏结果（可放心发送给大模型）",
      btn_copy: "📋 复制脱敏文本",
      vault_note: "本地内存映射表（绝不上传网络，刷新即销毁）",
      btn_copy_vault: "复制 vault.json",
      step3_title: "大模型真流式输出 & WASM 实时无损还原",
      btn_stream: "▶ 模拟 LLM 流式还原",
      btn_restore: "♻️ 整段还原",
      pane_llm_raw: "大模型原始回复（可编辑或粘贴真实回复）",
      pane_restored: "MoonBit StreamRestorer 实时还原输出",
      footer_left: "MoonLeak · 纯 MoonBit 核心引擎（Apache-2.0）· 所有检测、脱敏与流式还原均在您的浏览器本地 WASM 沙盒内完成",
      clean_msg: "✅ 未检测到敏感凭证或隐私泄露",
      copied: "✅ 已复制",
      roundtrip_ok: "✅ 往返校验通过：vault.restore(redacted) === 原始输入（100% 无损恒等）",
      roundtrip_nonrev: "ℹ️ 当前为不可逆策略（Mask / Partial），仅脱敏不保存还原映射",
    },
    en: {
      subtitle: "100% Offline Zero-Upload Browser WASM Secret Scanner & Streaming AI Redaction Sandbox",
      m_privacy: "Privacy",
      m_wasm: "WASM Core",
      m_latency: "Local Latency",
      m_rules: "Rules",
      compat_title: "Browser lacks WebAssembly GC + JS String Builtins support",
      compat_hint: "Please use Chrome 130+ / Edge 130+ / Firefox 134+ / Safari 18.2+, or run the Native CLI:",
      presets_label: "Presets:",
      preset_incident: "🔥 Incident Log + PEM Key + URL-Encoded",
      preset_k8s: "☸️ K8s Secret (Nested Base64)",
      preset_verify: "🔐 GitHub CRC32 & JWT Offline Check",
      opt_pii: "Enable PII (Email/Phone/ID/IP)",
      opt_decode: "Nested Base64 / URL Decoding",
      opt_strategy: "Strategy",
      strat_placeholder: "Placeholder (Reversible)",
      strat_partial: "Partial Mask",
      strat_mask: "Mask (Irreversible)",
      btn_redact: "🛡️ Scan & Redact Locally",
      step1_title: "Raw Sensitive Input (Local Memory Only)",
      tab_edit: "Edit Text",
      tab_highlight: "Highlights",
      findings_title: "Detected Findings",
      step2_title: "Sanitized Output (Safe to Paste into LLMs)",
      btn_copy: "📋 Copy Redacted",
      vault_note: "In-memory local Vault (never uploaded, cleared on refresh)",
      btn_copy_vault: "Copy vault.json",
      step3_title: "Live LLM Token Stream & Real-Time WASM Restoration",
      btn_stream: "▶ Simulate Streaming Restore",
      btn_restore: "♻️ Restore All",
      pane_llm_raw: "Raw LLM Reply (Editable / Paste Real Reply)",
      pane_restored: "MoonBit StreamRestorer Live Output",
      footer_left: "MoonLeak · Pure MoonBit Core (Apache-2.0) · 100% offline execution inside your browser WASM sandbox",
      clean_msg: "✅ No secrets or sensitive PII detected",
      copied: "✅ Copied",
      roundtrip_ok: "✅ Round-trip invariant verified: vault.restore(redacted) === rawInput (100% lossless)",
      roundtrip_nonrev: "ℹ️ Irreversible strategy active (Mask / Partial); mappings are not retained",
    },
  };

  // -------------------- DOM & State --------------------
  const $ = (id) => document.getElementById(id);
  const el = {
    version: $("wasm-version"),
    metricNetwork: $("metric-network"),
    metricWasmSize: $("metric-wasm-size"),
    metricLatency: $("metric-latency"),
    metricRules: $("metric-rules"),
    compatBanner: $("compat-banner"),
    compatDetail: $("compat-detail"),
    rawInput: $("raw-input"),
    highlightPreview: $("highlight-preview"),
    tabEdit: $("tab-edit"),
    tabHighlight: $("tab-highlight"),
    findingsCount: $("findings-count"),
    findingsSummary: $("findings-summary"),
    findingsList: $("findings-list"),
    redactedOutput: $("redacted-output"),
    vaultCount: $("vault-count"),
    vaultDrawer: $("vault-drawer"),
    vaultJsonView: $("vault-json-view"),
    llmReplyInput: $("llm-reply-input"),
    restoredOutput: $("restored-output"),
    streamChunkIndicator: $("stream-chunk-indicator"),
    streamStats: $("stream-stats"),
    roundtripStatus: $("roundtrip-status"),
    footerVerify: $("footer-verify"),
    optPii: $("opt-pii"),
    optDecode: $("opt-decode"),
    optStrategy: $("opt-strategy"),
    btnRedact: $("btn-redact"),
    btnCopyRedacted: $("btn-copy-redacted"),
    btnToggleVault: $("btn-toggle-vault"),
    btnCopyVault: $("btn-copy-vault"),
    btnStreamDemo: $("btn-stream-demo"),
    btnRestoreOnce: $("btn-restore-once"),
    btnLang: $("btn-lang"),
  };

  let lang = "zh";
  let wasm = null;
  let presets = buildPresets();
  let lastVaultJson = '{"version":"1","entries":[]}';
  let lastRedacted = "";
  let streamTimer = null;
  let externalReqCount = 0;

  // Monitor network requests via PerformanceObserver to verify zero external uploads
  function initNetworkMonitor() {
    const selfOrigin = window.location.origin;
    const countExternal = (entries) => {
      for (const e of entries) {
        if (e.name && !e.name.startsWith(selfOrigin) && !e.name.startsWith("data:") && !e.name.startsWith("blob:")) {
          externalReqCount += 1;
        }
      }
      const txt =
        lang === "zh"
          ? `${externalReqCount} 外部请求 · 100% 离线`
          : `${externalReqCount} external requests · Offline`;
      el.metricNetwork.textContent = txt;
      el.footerVerify.textContent =
        externalReqCount === 0
          ? "Zero external requests verified"
          : `${externalReqCount} external request(s) observed`;
    };
    try {
      countExternal(performance.getEntriesByType("resource"));
      if (typeof PerformanceObserver !== "undefined") {
        const obs = new PerformanceObserver((list) => countExternal(list.getEntries()));
        obs.observe({ type: "resource", buffered: false });
      }
    } catch (_) {
      el.metricNetwork.textContent = "0 external requests · Offline";
    }
  }

  function applyI18n() {
    const dict = I18N[lang];
    document.querySelectorAll("[data-i18n]").forEach((node) => {
      const k = node.getAttribute("data-i18n");
      if (dict[k]) node.textContent = dict[k];
    });
    initNetworkMonitor();
    if (wasm) runRedactPipeline();
  }

  function escapeHtml(s) {
    return s
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function renderHighlightedInput(text, findings) {
    if (!findings || findings.length === 0) {
      el.highlightPreview.textContent = text;
      return;
    }
    const sorted = [...findings].sort((a, b) => a.start_offset - b.start_offset);
    let html = "";
    let cursor = 0;
    for (const f of sorted) {
      if (f.start_offset < cursor || f.end_offset <= f.start_offset) continue;
      html += escapeHtml(text.slice(cursor, f.start_offset));
      const cls = `hl-secret hl-${f.severity || "high"}`;
      const title = `${f.rule_id} (${f.severity}, entropy=${f.entropy.toFixed(2)}, ${f.encoding})`;
      html += `<mark class="${cls}" title="${escapeHtml(title)}">${escapeHtml(
        text.slice(f.start_offset, f.end_offset)
      )}</mark>`;
      cursor = f.end_offset;
    }
    html += escapeHtml(text.slice(cursor));
    el.highlightPreview.innerHTML = html;
  }

  function renderRedactedOutput(text) {
    const re = /(\{\{MOONLEAK_[A-Z0-9_]+\}\}|\[REDACTED:[^\]]+\])/g;
    let html = "";
    let last = 0;
    let m;
    while ((m = re.exec(text)) !== null) {
      html += escapeHtml(text.slice(last, m.index));
      html += `<span class="hl-token">${escapeHtml(m[0])}</span>`;
      last = m.index + m[0].length;
    }
    html += escapeHtml(text.slice(last));
    el.redactedOutput.innerHTML = html;
  }

  function renderFindingsList(findings) {
    el.findingsCount.textContent = String(findings.length);
    if (findings.length === 0) {
      el.findingsSummary.textContent = "";
      el.findingsList.innerHTML = `<div class="empty-state">${escapeHtml(I18N[lang].clean_msg)}</div>`;
      return;
    }
    const counts = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const f of findings) {
      if (counts[f.severity] !== undefined) counts[f.severity]++;
    }
    el.findingsSummary.textContent = `CRIT:${counts.critical} HIGH:${counts.high} MED:${counts.medium} LOW:${counts.low}`;

    el.findingsList.innerHTML = findings
      .map((f) => {
        const encBadge =
          f.encoding && f.encoding !== "plain"
            ? `<span class="tag-meta tag-enc">${escapeHtml(f.encoding)}</span>`
            : "";
        let verBadge = "";
        if (f.verification === "valid") {
          verBadge = `<span class="tag-meta tag-verified">✓ verified</span>`;
        } else if (f.verification === "invalid-checksum") {
          verBadge = `<span class="tag-meta tag-mismatch">⚠ checksum-mismatch</span>`;
        }
        return `
          <div class="finding-item">
            <div class="finding-top">
              <span class="sev-tag sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span>
              <span class="finding-rule">${escapeHtml(f.rule_id)}</span>
              <span class="tag-meta">${escapeHtml(f.category)}</span>
              ${encBadge}
              ${verBadge}
            </div>
            <div class="finding-meta">
              L${f.line}:${f.column} · ${escapeHtml(f.masked_secret)} · entropy=${f.entropy.toFixed(2)} · ${escapeHtml(f.description)}
            </div>
          </div>
        `;
      })
      .join("");
  }

  function buildSimulatedLlmReply(vaultJson) {
    let entries = [];
    try {
      entries = JSON.parse(vaultJson).entries || [];
    } catch (_) {}
    if (entries.length === 0) {
      return lang === "zh"
        ? "未发现需要还原的占位符。请先切换到包含敏感凭证的预设并点击「本地扫描并脱敏」。"
        : "No placeholders to restore. Select a preset with secrets and click Scan & Redact.";
    }
    const lines = [];
    if (lang === "zh") {
      lines.push("🚀 根因分析与修复脚本（由大模型基于脱敏上下文生成）：");
      lines.push("");
      lines.push("1. 请立即轮换以下受影响凭证，并重启网关服务：");
      for (const e of entries) {
        if (e.rule_id === "private-key-pem" || e.rule_id === "pgp-private-key") {
          lines.push(`# 检测到泄露私钥（已整块脱敏），请吊销并替换：`);
          lines.push(e.placeholder);
        } else {
          lines.push(`- [${e.rule_id}] -> ${e.placeholder}`);
        }
      }
      lines.push("");
      lines.push("2. 修复后请通过 CI 接入 `moonleak diff - --fail-on-leak` 阻止二次泄露 ✅");
    } else {
      lines.push("🚀 Root-cause analysis & remediation snippet (LLM reply using sanitized context):");
      lines.push("");
      lines.push("1. Rotate the exposed credentials below and redeploy:");
      for (const e of entries) {
        if (e.rule_id === "private-key-pem" || e.rule_id === "pgp-private-key") {
          lines.push("# Revoke and replace the leaked private key block:");
          lines.push(e.placeholder);
        } else {
          lines.push(`- [${e.rule_id}] -> ${e.placeholder}`);
        }
      }
      lines.push("");
      lines.push("2. Add `moonleak diff - --fail-on-leak` to CI to prevent regressions ✅");
    }
    return lines.join("\n");
  }

  function runRedactPipeline() {
    if (!wasm) return;
    stopStream();
    const raw = el.rawInput.value;
    const includePii = el.optPii.checked;
    const decodeNested = el.optDecode.checked;
    const strategy = el.optStrategy.value;

    const t0 = performance.now();
    const res = JSON.parse(wasm.redact_json(raw, includePii, decodeNested, strategy));
    const dt = performance.now() - t0;

    el.metricLatency.textContent = `${dt.toFixed(2)} ms`;
    el.metricRules.textContent = `${wasm.rule_count(includePii)} rules`;

    if (!res.ok) return;
    lastRedacted = res.redacted;
    lastVaultJson = res.vault_json;

    renderHighlightedInput(raw, res.findings);
    renderFindingsList(res.findings);
    renderRedactedOutput(res.redacted);
    el.vaultCount.textContent = String(res.entries_count);
    el.vaultJsonView.textContent = res.vault_json;

    if (strategy === "placeholder") {
      const checkRestored = wasm.restore_text(res.redacted, res.vault_json);
      const exact = checkRestored === raw;
      el.roundtripStatus.textContent = exact
        ? I18N[lang].roundtrip_ok
        : "⚠ Round-trip verification mismatch";
      el.roundtripStatus.style.color = exact ? "var(--green)" : "var(--red)";
    } else {
      el.roundtripStatus.textContent = I18N[lang].roundtrip_nonrev;
      el.roundtripStatus.style.color = "var(--text-muted)";
    }

    el.llmReplyInput.value = buildSimulatedLlmReply(res.vault_json);
    el.restoredOutput.textContent = "";
    el.streamChunkIndicator.textContent = "Ready";
    el.streamStats.textContent = "Restored: 0";
  }

  function stopStream() {
    if (streamTimer !== null) {
      clearInterval(streamTimer);
      streamTimer = null;
    }
  }

  function runRestoreOnce() {
    if (!wasm) return;
    stopStream();
    const reply = el.llmReplyInput.value;
    const t0 = performance.now();
    const restored = wasm.restore_text(reply, lastVaultJson);
    const dt = performance.now() - t0;
    el.restoredOutput.textContent = restored;
    el.streamChunkIndicator.textContent = `Full restore (${dt.toFixed(2)} ms)`;
    el.streamStats.textContent = "100% restored";
  }

  function runStreamingDemo() {
    if (!wasm) return;
    stopStream();
    const reply = el.llmReplyInput.value;
    const handle = wasm.stream_open(lastVaultJson);
    if (handle < 0) {
      el.restoredOutput.textContent = reply;
      return;
    }

    // Split reply into irregular 2..5-code-point chunks that deliberately slice right
    // through `{{MOONLEAK_...}}` tokens and multi-byte Emoji characters.
    const chars = Array.from(reply);
    const chunks = [];
    const pattern = [3, 2, 5, 4, 2, 3, 4];
    let idx = 0;
    let p = 0;
    while (idx < chars.length) {
      const step = pattern[p % pattern.length];
      chunks.push(chars.slice(idx, idx + step).join(""));
      idx += step;
      p++;
    }

    el.restoredOutput.textContent = "";
    let stepIdx = 0;
    let accumulated = "";
    let totalWasmMs = 0;

    streamTimer = setInterval(() => {
      if (stepIdx >= chunks.length) {
        const t0 = performance.now();
        const tail = wasm.stream_finish(handle);
        totalWasmMs += performance.now() - t0;
        accumulated += tail;
        el.restoredOutput.textContent = accumulated;
        const count = wasm.stream_restored_count(handle);
        el.streamChunkIndicator.textContent = `Done · ${chunks.length} chunks (${totalWasmMs.toFixed(2)} ms WASM)`;
        el.streamStats.textContent = `Restored: ${count}`;
        stopStream();
        return;
      }
      const chunk = chunks[stepIdx];
      stepIdx++;
      const t0 = performance.now();
      const out = wasm.stream_push(handle, chunk);
      totalWasmMs += performance.now() - t0;
      accumulated += out;
      el.restoredOutput.textContent = accumulated;
      const preview = chunk.replace(/\n/g, "↵");
      el.streamChunkIndicator.textContent = `Chunk ${stepIdx}/${chunks.length}: "${preview}"`;
      el.streamStats.textContent = `Restored: ${wasm.stream_restored_count(handle)}`;
    }, 20);
  }

  function showCompatError(err) {
    el.compatBanner.classList.remove("hidden");
    el.compatDetail.textContent = String(err && err.message ? err.message : err);
    el.metricWasmSize.textContent = "Unsupported runtime";
  }

  async function bootWasm() {
    initNetworkMonitor();
    // Optional metadata for exact gzip-9 badge
    let meta = null;
    try {
      const metaResp = await fetch("wasm-meta.json");
      if (metaResp.ok) meta = await metaResp.json();
    } catch (_) {}

    if (typeof WebAssembly === "undefined") {
      showCompatError("WebAssembly API is not available in this browser.");
      return;
    }

    try {
      const resp = await fetch("moonleak.wasm");
      if (!resp.ok) throw new Error(`HTTP ${resp.status} loading moonleak.wasm`);
      const bytes = await resp.arrayBuffer();
      const rawKb = (bytes.byteLength / 1024).toFixed(1);
      const gzipLabel = meta && meta.gzip_kb ? `${meta.gzip_kb.toFixed(1)} KB gzip · ` : "";
      el.metricWasmSize.textContent = `${gzipLabel}${rawKb} KB raw`;

      const compileOpts = {
        builtins: ["js-string"],
        importedStringConstants: "_",
      };
      const { instance } = await WebAssembly.instantiate(bytes, {}, compileOpts);
      wasm = instance.exports;
      el.version.textContent = "v" + wasm.version();

      // Load default incident preset and immediately run local scan + redaction
      el.rawInput.value = presets.incident;
      runRedactPipeline();
    } catch (err) {
      showCompatError(err);
    }
  }

  // -------------------- Event Bindings --------------------
  document.querySelectorAll("[data-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("[data-preset]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      const key = btn.getAttribute("data-preset");
      if (presets[key]) {
        el.rawInput.value = presets[key];
        runRedactPipeline();
      }
    });
  });

  let debounceTimer = null;
  el.rawInput.addEventListener("input", () => {
    clearTimeout(debounceTimer);
    debounceTimer = setTimeout(runRedactPipeline, 80);
  });

  el.optPii.addEventListener("change", runRedactPipeline);
  el.optDecode.addEventListener("change", runRedactPipeline);
  el.optStrategy.addEventListener("change", runRedactPipeline);
  el.btnRedact.addEventListener("click", runRedactPipeline);

  el.tabEdit.addEventListener("click", () => {
    el.tabEdit.classList.add("active");
    el.tabHighlight.classList.remove("active");
    el.rawInput.classList.remove("hidden");
    el.highlightPreview.classList.add("hidden");
  });

  el.tabHighlight.addEventListener("click", () => {
    el.tabHighlight.classList.add("active");
    el.tabEdit.classList.remove("active");
    el.rawInput.classList.add("hidden");
    el.highlightPreview.classList.remove("hidden");
  });

  el.btnToggleVault.addEventListener("click", () => {
    el.vaultDrawer.classList.toggle("hidden");
  });

  el.btnCopyRedacted.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(lastRedacted);
      const old = el.btnCopyRedacted.textContent;
      el.btnCopyRedacted.textContent = I18N[lang].copied;
      setTimeout(() => { el.btnCopyRedacted.textContent = old; }, 1200);
    } catch (_) {}
  });

  el.btnCopyVault.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(lastVaultJson);
      const old = el.btnCopyVault.textContent;
      el.btnCopyVault.textContent = I18N[lang].copied;
      setTimeout(() => { el.btnCopyVault.textContent = old; }, 1200);
    } catch (_) {}
  });

  el.btnStreamDemo.addEventListener("click", runStreamingDemo);
  el.btnRestoreOnce.addEventListener("click", runRestoreOnce);

  el.btnLang.addEventListener("click", () => {
    lang = lang === "zh" ? "en" : "zh";
    applyI18n();
  });

  bootWasm();
})();
