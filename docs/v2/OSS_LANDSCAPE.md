# v2 开源参考调研（2026-12-03）

> 分支 `sunnykui/v2-first-principles`。目的：v2 按“第一性原理”重做前，先找能直接复用或对齐的开源项目，避免重造平台层。
> 星数与最近推送时间来自 `gh repo view`（2026-12-03 当天查询）。许可证字段 `gh` 未返回，下表许可证来自项目 README 或公开报道，使用前需复核。

## 结论更新（用户拍板后，2026-12-03）

用户决定 **只学设计，不依赖别人的运行时**。因此下文“首选底座”“先做 gh-aw PoC”的建议**作废**，gh-aw 和 Symphony 只作为设计参考；具体学什么见 [`DESIGN.md`](DESIGN.md) 第 5 节和 [`research/`](research/) 下的深读笔记。下面保留初筛时的原始结论，作为研究过程记录。

## 初筛结论（已被上面的更新取代）

1. **平台层不要自己造**。GitHub 官方的 `github/gh-aw`（GitHub Agentic Workflows）已经覆盖第一性原理设计里的大半平台能力：Actions 内运行、可插拔引擎（Copilot / Claude Code / Codex / Gemini / 自定义）、只读 agent + `safe-outputs` 受控写入、Git 分支上的工作队列（优先级 + 依赖 + 认领）、账本回放、A/B 实验、模型路由、成本记账（AIC）、OpenTelemetry、repo-memory、威胁检测、自托管 runner。
2. **调度规范对齐 OpenAI Symphony 的 `SPEC.md`**。它的 `WORKFLOW.md` 仓库契约、Tracker 适配器、Agent Runner 协议、“编排器只读、写操作由 agent 经受控工具完成”的边界，和现有 autopilot 的思路几乎一致，可直接借用它的术语与状态机。
3. **我们真正独有、值得开源的部分**是：交付工作流本身（分诊 → 先写失败测试 → 跨家族审查 → 部署 → 线上验证 → 回执）、风险门禁与熔断、以“回放考卷”验证的自进化闭环、可移植的经验包。
4. **部署与验证**用 Argo CD + Argo Rollouts（金丝雀 + 指标分析 + 自动回滚）+ Kargo（预发 → 生产晋级），凭据走 OIDC。
5. **考卷**用 SWE-bench 的评测 harness，题目按 SWE-rebench 的挖掘规则从自家仓库历史 issue 生成。

## 候选清单

| 项目 | 定位 | 活跃度 | 和 v2 的关系 | 建议 |
|---|---|---|---|---|
| [github/gh-aw](https://github.com/github/gh-aw) | Markdown 写 agent 工作流，编译成 Actions；safe-outputs、work-queue、ledger、experiments、model-routing、cost、OTel | 5.8k★，12-04 仍在推送 | 平台层几乎全覆盖 | **首选底座，先做 PoC** |
| [openai/symphony](https://github.com/openai/symphony) | 规范 + Elixir 参考实现：轮询看板 → 每单独立工作区 → 跑 Codex 到 PR | 28k★，最近推送 09-15；README 标“工程预览” | 和现有 autopilot 架构同构 | **借规范和术语，不直接依赖** |
| [OpenHands](https://github.com/OpenHands/OpenHands) | 通用编码 agent，issue 打 `fix-me` / `openhands` 标签即解决 | 95k★ | 可作为一个执行引擎 | 作为可选引擎 |
| [anthropics/claude-code-action](https://github.com/anthropics/claude-code-action) | Actions 内跑 Claude Code，@claude 触发，带权限检查 | 10k★ | 执行引擎适配器 | 适配器 |
| [opencode GitHub](https://opencode.ai/docs/github/) / [run-gemini-cli](https://github.com/google-github-actions/run-gemini-cli) | 同上，分别对应 OpenCode、Gemini | 231k★ / 2.1k★ | 执行引擎适配器 | 适配器 |
| [Agent Client Protocol](https://agentclientprotocol.com/overview/agents) | 统一的 agent 接入协议；Claude Code、Codex 走 Zed 适配器，Gemini CLI 原生支持 | 4.8k★ | “用户自带 agent”的标准接口 | 自托管模式的适配层优先用它 |
| [prime-agent](https://github.com/PrimeIntellect-ai/prime-agent) | “持续 harness”：提示词、记忆、skill 描述作为持久状态，凭证据小步修改 | 23k★ | 自进化思路参考 | 借鉴机制 |
| [harness-evolve](https://github.com/oyekamal/harness-evolve) | 给 Claude Code 的 skill：从轨迹学习，过考卷才改 CLAUDE.md、skills | 3★ | 和我们的进化闭环同思路 | 只看思路，不依赖 |
| [SWE-bench](https://github.com/SWE-bench/SWE-bench) + [SWE-rebench 挖掘规则](https://arxiv.org/pdf/2505.20411) | Docker 评测 harness + 从仓库挖题 | 6.3k★ | 回放考卷 | 用来造自家考卷 |
| [Argo Rollouts](https://github.com/argoproj/argo-rollouts) / [Kargo](https://github.com/akuity/kargo) | 金丝雀、指标分析、自动回滚 / 环境晋级 | 3.6k★ / 3.8k★ | 验证阶梯后半段 | 部署模板 |
| [Langfuse](https://github.com/langfuse/langfuse) + [OTel GenAI 约定](https://opentelemetry.io/docs/specs/semconv/gen-ai/gen-ai-agent-spans/) | agent 轨迹与 token 记账 | 38k★ | 账本 | 账本格式按 OTel，后端可选 |

## gh-aw 与第一性原理设计逐项对照

| 第一性原理组件 | gh-aw 现成能力（依据：`docs/src/content/docs/reference/*.md`） | 我们要补的 |
|---|---|---|
| 策略文件 | 工作流 frontmatter + `aw.json` | 优先级 → 预算/模型/并行度的映射；风险目录清单 |
| 事件路由 / 队列 | `triggers`、`command-triggers`、`work-queue`（优先级 + FIFO + 依赖，Git 分支为权威日志） | P0–P3 标签到队列优先级的约定 |
| 交付 agent | 引擎：Copilot / Claude Code / Codex / Gemini / Pi / 自定义（`third-party-agent`） | 交付工作流提示词与 skill 包 |
| 受控写入 | `safe-outputs`（agent 只读，写操作在独立 job 校验后执行） | 合并、部署类输出的风险门禁 |
| 独立审查 | 可另起工作流 / `inline-sub-agents` | 跨家族审查规则、回执 |
| 验证阶梯 | 普通 Actions 步骤 + `playwright` | 部署 → 线上 E2E → 金丝雀的模板 |
| 账本 | `ledger`、`cost-management`（AIC）、`open-telemetry`、`audit` | 人工分钟、漏出缺陷两项指标 |
| 自进化 | `experiments`（A/B）、`model-routing`、`repo-memory`、`harbor` 导出 | 复盘 agent + 回放考卷 + 经验升级为规则 |
| 安全 | `sandbox`、`network`、`threat-detection`、`permissions` | 现有 `risk_scan` / 熔断 / 两阶段关单迁移过来 |

## 风险与未验证项

- gh-aw 迭代快：README 提到 `0.83.3`–`0.85.4` 因安全漏洞被下架，需要锁版本。
- gh-aw 绑定 GitHub 和 Actions；单次运行的时长上限、自托管 runner 上的长任务表现、访问东京集群（跳板）的方式都**未验证**。
- 文中星数为当天快照；部分功能描述来自文档开头，细节未逐篇读完。
- Symphony 最近推送是 09-15，后续维护节奏不确定。

## 建议的下一步

先做 1 到 2 天的 PoC：在一个测试仓库上，用 gh-aw + 自托管 runner（放在 VPS 上），跑通一个真实 issue 的“打标签 → 写代码 → 审查 → 部署到 Dev → 线上验证 → 回执”全流程，记录花费、耗时和卡点，再决定 v2 是“gh-aw 工作流包”还是“Symphony 规范的自托管 daemon”。
