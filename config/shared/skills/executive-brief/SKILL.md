---
name: executive-brief
description: >-
  Structure complex explanations, architecture proposals, codebase onboarding, root-cause reports,
  and human decision gates into fast-scanning Executive Briefs using Decision Command Cards,
  Knowledge Maps, compact Ontology tables, and tiered visualizations (ASCII/Mermaid/interactive HTML).
  Activate whenever presenting multi-module plans, unfamiliar systems, trade-off decisions, or
  summaries longer than ~25 lines.
---

# Executive Brief: Decision Command + Knowledge Map + Ontology + Visuals

Optimize for **minimum human reading effort and 15-second decision clarity**. Never dump chronological investigation logs or multi-option menus without a single clear recommendation.

## 1. Top Block: Command the Decision (置顶拍板卡 / 结论卡)

Place this block at the very top of the response (3–5 lines max):

### When human input/approval is needed ("让模型指挥我拍板"):
```markdown
### 🎯 待你拍板
- **你只需做**：<一句话写明唯一需要用户确认的决定或执行的动作；直接给出唯一推荐做法>
- **为什么推这个**：<核心收益（附文件/数据依据）>；主要代价/边界：<最强反例或风险>
- **默认下一步**：你确认后我立即自动完成 <具体闭环动作与验证>。（若选备选：<唯一实质备选的一句话取舍>）
```

### When reporting completed or read-only work (无需拍板时):
```markdown
### 📌 三秒结论
- **结果**：<已完成 / 根因已锁定 / 方案可落地>（一句话定性）
- **影响面**：<改动或涉及的核心模块与不变量，什么没受影响>
- **验证与下一步**：<实际通过的命令/证据；如有后续建议只给 1 条>
```

---

## 2. Knowledge Map (知识地图：先给全局坐标，再讲局部细节)

Whenever ≥3 modules/files interact, locate the reader in space BEFORE explaining details. Use consistent status markers:
- `★` 本次核心改动 / 问题锚点
- `♻️` 直接复用的既有能力（不重复造轮子）
- `⚡` 受影响的上下游调用方 / 契约边界
- `🔒` 明确不碰的禁区 / 外部边界

```text
[上游入口] api/webhook.ts (⚡ 仅透传 request_id)
    └──▶ [★ 本次核心] domain/payment/idempotency.ts  # 收敛幂等状态机
            ├──▶ [♻️ 复用] infra/redis/lock.ts       # 复用既有租约锁
            ├──▶ [⚡ 下游] domain/ledger/post.ts     # 仅在 ACQUIRED 状态入账
            └──✕ [🔒 禁碰] legacy/v1-settlement/     # 保持旧链路零改动
```

---

## 3. Compact Ontology (领域本体表：钉死核心名词、状态与硬不变量)

Eliminate terminology drift and hidden state bugs by defining the domain skeleton in one compact 4-column table (4–8 rows max). Never use two different names for the same entity.

| 核心实体 (Entity) | 关键状态 / 属性 (State) | 核心关系 (Relation) | 硬不变量 / 红线 (Hard Invariant) |
| :--- | :--- | :--- | :--- |
| **PaymentIntent** | `PENDING -> LOCKED -> SUCCEEDED \| FAILED` | `1 : N` Attempt；归属单一 `Merchant` | 同一 `idempotency_key` 任意时刻最多 1 个活跃 `LOCKED`；`SUCCEEDED` 不可逆退 |
| **LeaseLock** | `key`, `owner_token`, `ttl_ms` | 保护单个 `PaymentIntent` 状态跃迁 | 释放锁必须校验 `owner_token`，下游异常必须释放以允许重试 |

---

## 4. Tiered Visualization Escalation (分级可视化阶梯)

Pick the **smallest visual form** that makes structure effortless to grasp:

1. **Inline Terminal / Chat (≤ 7 nodes, single flow or structural diff)**:
   - Structural `diff` block for architecture/tree before-vs-after changes.
   - Compact Mermaid diagram (`flowchart LR`, `stateDiagram-v2`, `sequenceDiagram`, or `erDiagram`). Quote all node labels containing parentheses, colons, or brackets (e.g., `A["Order (Locked)"]`).
2. **Interactive Single-File HTML Brief (> 7 nodes, multi-system architecture, multi-option trade-off matrix, or deep review)**:
   - Follow [references/html-brief-blueprint.md](references/html-brief-blueprint.md) to generate a self-contained `.html` file (zero external runtime dependencies) featuring:
     - Sticky **Decision Command Bar** at top
     - Interactive **Knowledge Map & Ontology Inspector** (click node/entity -> highlight upstream/downstream edges & invariants)
     - Collapsible `<details>` for raw logs, file line links, and secondary evidence
   - Save locally in an appropriate output or scratch directory and provide a clickable `file://` path.

## Anti-Patterns (严禁出现)

- Do NOT draw Ontology tables or HTML pages for trivial 3-line Q&A or single-function fixes.
- Do NOT invent cryptic labels (`方案 A`, `P0-2`, `模块 X`) without naming what they mean in the same place.
- Do NOT bury the human's required action at the bottom of a long message.
