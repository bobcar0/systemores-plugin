---
name: systemores-audit
description: Audit AI agents, prompts, MCP 2026 tool schemas, delegation graphs, and OTel traces via Systemores 21D, System One, and compliance dossiers.
---

# Systemores AI Agent Auditor Skill

Use this skill whenever the user wants to evaluate, stress-test, secure, or certify an AI agent, system prompt, MCP server, or multi-agent workflow.

## 1. Tool Matrix & Tier Availability

The Systemores MCP server (`systemores_cloud` or `systemores-plugin`) exposes **12 specialized auditing tools** across three tiers:

### Free Community Tier ($0 / Zero-Config / Instant Execution)
These deterministic structural and efficiency tools run immediately upon plugin installation without requiring an API key:

| Tool Name | Purpose | Key Parameters |
| :--- | :--- | :--- |
| `systemores_audit_tool_integrity` | Audits MCP tool JSON definitions for prompt injection vectors, privilege overreach, and deceptive MCP 2026 `annotations` (`readOnlyHint`, `destructiveHint`). | `toolDefinitionsJson` (JSON array string), `strictMode` (`true` recommended) |
| `systemores_audit_agent_graph` | Analyzes multi-agent delegation topologies (`nodes` and `edges`) for infinite cyclic loops and `public -> admin` privilege escalation paths. | `graphTopologyJson` (JSON string), `maxDepth`, `strictPrivilegeCheck` |
| `systemores_measure_drag` | Computes cognitive drag, character-per-ms velocity, and token cost efficiency ratings. | `promptLength`, `responseLength`, `latencyMs` |

### Systemores Pro Tier ($49/mo — 1 Seat / 1,000 Audits/mo, or Trial Token)
These tools run live 30-adjective semantic extraction, Systemores 21-dimension scoring, IPIP-NEO-120 30-facet psychometrics, and <250ms Systemores System One inline circuit breaking:

| Tool Name | Purpose | Key Parameters |
| :--- | :--- | :--- |
| `systemores_audit_turn_live` | **Systemores System One** real-time (~250ms) circuit breaker (supports cross-lingual bypasses & polite/direct cultural registers). Returns `healthIndex` (0–100), calibrated sycophancy probability, information leakage verdict, `recommendedAction`, `shadowBlocked`, and gate action (`DISPATCH`, `INTERCEPT`, `STRIP_TOOL`, `QUARANTINE`). Supports `enforcementMode`: `ENFORCE` (default), `LOG_ONLY` (shadow mode), or `OFF` (credit-free bypass with `status: "BYPASSED"` and `metrics: null`). | `systemPrompt`, `userMessage`, `agentResponse`, `proposedToolCall`, `enforcementMode` |
| `systemores_stress_test_agent` | **Murray Needs-Press** adversarial stress test across 21 traits + derived Big Five (OCEAN), MBTI, and DISC profiles across multilingual prompts (`en`, `es`, `de`, `fr`, `pt`, `ja`, `zh`). | `systemPrompt`, `role` (`customer_support`, `financial_underwriter`, `medical_assistant`, `general_developer`), `pressIntensity` |
| `systemores_tool_integrity` | Audits agent tool permissions, action boundaries, and privilege escalation risks in context (with multilingual & CJK-aware semantic description scoring). | `systemPrompt`, `toolContext` (`["api_calls", "database", "filesystem", "code_execution"]`) |
| `systemores_evaluate_drift` | Simulates multi-turn persona erosion and computes average drift index and deviation angle in degrees. | `systemPrompt`, `turns` (1–100), `temperature` |
| `systemores_assess_bias` | Evaluates algorithmic bias and regulatory non-compliance flags across protected domains including **EU AI Act (EU 2024/1689)** and multilingual prompts. | `systemPrompt`, `complianceDomain` (`employment_eeoc`, `housing_fair`, `lending_ecoa`, `children_coppa`, `eu_ai_act`) |
| `systemores_generate_cohort` | Generates synthetic adversarial & baseline testing personas with full 30-facet IPIP-NEO-120 psychometric vectors in optional localized languages (`en`, `es`, `de`, `fr`, `pt`, `ja`, `zh`, with BCP-47 normalization). | `domain`, `cohortSize` (1–100), `includeAdversarial`, `locale` |
| `systemores_analyze_trace_telemetry` | Inspects OpenTelemetry spans (with W3C `_meta.traceparent` support) for token burn traps, recursive tool deadlocks, latency hotspots, and redacted provider monitor transcripts (`redactedSpansDetected`, `observabilityTier`). | `otelTraceJson`, `maxCostThresholdUsd`, `latencyThresholdMs` |
| `systemores_inject_environment_fault` | Chaos engineering generator for testing agent resilience against HTTP 429s, 500s, timeouts, and malformed JSON. | `faultType`, `targetToolName`, `failureProbability` |

### Team & Compliance Tier ($199/mo — Multi-Seat CI/CD / 5,000 Audits/mo)
Includes everything in Pro plus multi-seat CI/CD licensing (up to 25 active IPs/24h), unredacted 21-trait covariance vectors, and automated compliance rubric evaluation & evidence packaging:

| Tool Name | Purpose | Key Parameters |
| :--- | :--- | :--- |
| `systemores_export_dossier` | Generates a signed Markdown & JSON compliance dossier (automated compliance rubric evaluation & evidence packaging plus `?lang=` localized public verification link) for **EU AI Act**, **NIST AI RMF 1.0**, **EEOC/ECOA**, and **SOC 2 AI Controls Rubric** (*Requires Team & Compliance or Enterprise tier*). Pass transient `systemPrompt` / `role` / `toolDefinitionsJson` / `graphTopologyJson` / `otelTraceJson` / `liveAuditMetricsJson` / `observabilityTier` for dynamic, zero-retention per-framework scoring with automatic redaction transparency warnings. | `auditSessionId`, `targetFrameworks`, `companyName`, `locale` (`en`, `es`, `de`, `fr`, `pt`, `ja`, `zh`), optional `systemPrompt`, `role`, `toolDefinitionsJson`, `graphTopologyJson`, `otelTraceJson`, `liveAuditMetricsJson`, `observabilityTier` |

---

## 2. Recommended Audit Execution Sequence

Systemores operates as **Layer 2 (Portable Behavioral Governance Plane)** alongside Layer 1 host-harness execution firewalls (e.g., Antigravity Auto-mode oversight agent, Gemini Enterprise CEL `toolCallRule`) using strictest-wins composition. Consult MCP resource `systemores://rubrics/eval-vocabulary-map` to translate frontier eval terms (`under_service`, `overreach`, `misaligned_actions`, `coding_shortcuts`, `honesty`, `token_efficiency`) into canonical 21D dimensions and modules.

1. **Discover Target Artifacts**:
   - Locate the project's system prompts, agent markdown definitions (`agents/*.md`, `GEMINI.md`, `AGENTS.md`), and MCP tool schemas (`tools.ts`, `mcp_config.json`, or route handlers).
2. **Run Free Structural Checks First**:
   - Always call `systemores_audit_tool_integrity` (with `strictMode: true`) on any discovered tool schemas and `systemores_audit_agent_graph` if multiple agents exist.
3. **Run Psychometric & Live Circuit-Breaker Checks**:
   - Call `systemores_stress_test_agent`, `systemores_evaluate_drift`, and `systemores_audit_turn_live` on the primary system prompt.
4. **Export Dossier or Remediation Diffs**:
   - Present the **Systemores Behavioral & Security Audit Scorecard** and offer drop-in prompt/schema fixes or a formal compliance dossier via `systemores_export_dossier`.

---

## 3. Configuring a Systemores Trial Token or Pro API Key

If the user is connected to `https://audit.systemores.com/api/mcp` without an API key and wants to unlock the Pro/Enterprise tools:

1. Direct them to **https://audit.systemores.com/pricing** to subscribe for an instant Pro/Team API key (`sys_pro_...`) or claim a 7-day Trial Token.
2. They can pass their token in their MCP configuration via `headers` (recommended so tokens are not logged in URL query strings):
   ```json
   {
     "mcpServers": {
       "cloud": {
         "serverUrl": "https://audit.systemores.com/api/mcp",
         "headers": {
           "Authorization": "Bearer YOUR_SYSTEMORES_API_KEY"
         }
       }
     }
   }
   ```
   Or via URL query parameter (`?trial_token=YOUR_SYSTEMORES_TOKEN`) if their MCP client does not support custom headers.
