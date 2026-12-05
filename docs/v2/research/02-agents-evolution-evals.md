# 调研笔记 02：agent 接入、自我进化、评测考卷（2026-12-03）

> 范围：只学设计，不依赖运行时。仓库内容通过 `gh api repos/<owner>/<repo>/contents/<path>` 在 2026-12-03 读取，论文以 arXiv abs/html 页为准。
> 标注约定：**【读代码】** 读过源码或规范原文；**【读摘要】** 只读到摘要；**【二手】** 来自别人的转述（多数来自 harness-evolve 的 `research-basis.md`），没有核对原文；**推测** 是我的推断。

## 一句话结论

1. **agent 接入**：内部的 agent 抽象按 ACP 的形状来设计（session → prompt turn → `session/update` 流 → `request_permission` → 带 stop reason 收尾，取消也是一种正常结束）。Claude、Codex、Gemini 都写成“适配器 + 能力声明”，不要在代码里写死。
2. **自我进化**：几乎所有严谨的工作都收敛到同一套做法：**改动是带版本的叠加层（不碰基础提示词）+ 先在离线考卷上过闸门 + 训练集、验证集、留出集三份分开 + 必须赢过“同预算 best-of-K 重试”+ 逐题不许退步 + 可以一键回滚**。只有“可执行的产物”（检查脚本、钩子、工具）被证明有效，纯文字规则最弱。
3. **评测考卷**：用 SWE-bench 的判卷语义（`FAIL_TO_PASS` / `PASS_TO_PASS`，跑 3 次剔除不稳定的测试），按 SWE-rebench / SWE-bench-Live 的规则从自家仓库历史挖题，用 RepoLaunch / SWE-Builder 的思路让 agent 自动搭环境，轨迹统一存成 ATIF，题目目录按 Harbor 的结构组织。

---

# 一、agent 接入

## 1. Agent Client Protocol（ACP）【读代码：规范原文 v1 / v2】

**是什么**：一套 JSON-RPC 2.0 协议，统一“客户端（编辑器、编排器）↔ 编码 agent（通常是子进程，走 stdio）”之间的通信。客户端负责环境和权限，agent 负责调用模型和执行工具。现在有 v1（稳定）和 v2（Preview，可用但没冻结）两个版本，按连接协商。

**关键细节**
- 生命周期（`docs/protocol/v1/overview.mdx`）：`initialize`（协商版本和能力）→ 按需 `authenticate` → `session/new` 或 `session/load` → `session/prompt` → agent 不断推送 `session/update` 通知 → 遇到敏感工具时，agent 反过来调用 `session/request_permission` → 回合结束时，agent 用 `stopReason` 回复 `session/prompt`。
- `stopReason` 枚举（`prompt-turn.mdx#stop-reasons`）：`end_turn | max_tokens | max_turn_requests | refusal | cancelled`。
- `session/update` 的变体（`prompt-turn.mdx`）：`agent_message_chunk`、`agent_thought_chunk`、`tool_call`、`tool_call_update`、`plan`、`usage_update`（上下文用量和累计成本）、`compaction_update`、`subagent_update`、`session_message`（会话之间的消息）等。
- 工具调用（`tool-calls.mdx`）：`toolCallId`、`title`、`kind`（read/edit/execute…，只是展示用的分类）、`status`（`pending → in_progress → completed/failed`，v2 新增 `cancelled`、`paused`）、`locations`（涉及的文件）、`rawInput` / `rawOutput`。
- 权限请求：`options[]` 每项含 `optionId`、`name`、`kind ∈ allow_once | allow_always | reject_once | reject_always`；返回 `outcome: selected(optionId) | cancelled`。不变量包括：**“记住这个选择”由 agent 负责存储和限定范围**；客户端不能只看 `title` 或 `name` 就自动放行；**agent 不认识的 outcome 不能当作批准**；命令或目标一变就要重新申请；没有用户操作时，agent 不得切到监管更少的模式。
- 取消（`prompt-turn.mdx#cancellation`、`cancellation.mdx`）：客户端发 `session/cancel` 通知后，**必须**把所有未答复的权限请求回成 `cancelled`。agent 中止后**必须**用 `stopReason: cancelled` 正常回复，**不能**把 SDK 抛出的中断异常当错误返回。还有通用的 `$/cancel_request`，以及错误码 `-32800`。agent 内部超时或上下文用满时，也按同一种取消语义回复。
- v2 的关键变化（`docs/protocol/v2/migration.mdx`）：`session/prompt` 的响应**只表示“消息已插入”，不再表示回合结束**。进度和结束改由 `state_update` 通知报告（`running / idle / requires_action / unknown`，加上 stopReason，新增 `error`），可以附带 `background` 列表。`session/prompt` 新增 `idempotencyKey`（响应丢了可以安全重试）。所有更新都按 ID upsert（不传 = 不变，`null` = 清空）。删掉了客户端提供的 fs、terminal、modes API，客户端侧工具改用 MCP 提供。新增 `tool_call/cancel`。几乎所有枚举都可扩展，`_` 前缀留给自定义。

**值得学什么**
- **“agent 家族”抽象的接口**：我们的 `AgentAdapter` 直接照抄 ACP 的形状：`initialize(capabilities)` / `newSession(cwd)` / `prompt(content) → 事件流` / `cancel()` / `onPermissionRequest()`，结束统一归到 `stopReason`。每个家族声明自己的能力（是否支持 load、image、MCP），编排器按能力做事，不再按家族名写 `if`。这正好解决“家族写死在代码里”的痛点。
- **取消是正常结束，不是错误**：autopilot 的超时、熔断、人工叫停都应该落成 `cancelled`，并带上完整的最终状态。不要拿“进程被杀”当信号。
- **v2 的 `idempotencyKey` + “插入”和“结束”分离**：编排器崩溃重启后重发任务不会重复执行，这对“投递一次、多次重试”的队列很关键。
- **权限不变量**可以直接写进我们的契约测试，比如“未识别的 outcome 等于拒绝”“目标一变就重新申请”。
- **`usage_update`**（成本）、**`plan`**（计划条目带 priority 和 status）可以直接作为账本字段的来源。

**不学什么**
- 不要求每个家族真的实现 ACP。Claude Code、Codex 走 ACP 要靠第三方适配器（Zed 维护），多一层依赖。我们只抄**接口形状**，各家族的适配器内部用它原生的无交互模式（`claude -p --output-format stream-json`、`codex exec --json` / app-server、`gemini`）。
- v1 的客户端 fs、terminal API 已经在 v2 删掉了，不要依赖。v2 还在 Preview，字段可能变，内部抽象要能同时兼容两个版本。
- 面向 IDE 的 UI 语义（slash commands、`notice`、展示用的 terminal）对无人值守的流水线没用。

**来源**：https://agentclientprotocol.com ；https://github.com/agentclientprotocol/agent-client-protocol （`docs/protocol/v1/{overview,prompt-turn,tool-calls,cancellation}.mdx`、`docs/protocol/v2/{migration,prompt-lifecycle}.mdx`）

## 2. anthropics/claude-code-action【读代码】

**是什么**：在 GitHub Actions 里跑 Claude Code。按事件和输入自动选择模式：`tag`（被 @claude、标签或指派触发，交互式，会维护一条进度评论）或 `agent`（自动化，靠 `prompt` 驱动）。安全设计的重点是：谁可以触发、PR 场景下哪些配置不能被 PR 作者篡改、不受信任的代码能不能被执行。

**关键细节**
- **模式自动检测**（`src/modes/detector.ts`）：设了 `track_progress` 且是 PR 或 issue 事件 → 强制 `tag`；评论事件带 `prompt` → `agent`，否则包含触发词 → `tag`；issue 事件同理；PR 的 `opened/synchronize/ready_for_review/reopened` 带 `prompt` → `agent`；其余默认 `agent`（没有 prompt 就不触发）。
- **触发者权限检查**（`src/github/validation/permissions.ts`、`docs/security.md`）：默认要求触发者对仓库有**写权限**。`workflow_run` 事件要**同时检查**工作流的触发者、上游 run 的触发者，以及 fork 仓库的 owner（因为 GitHub 会把 run 记在“引起它的人”名下，比如维护者重新打开了一个 fork PR）。来源判断不出来时返回 null，也就是拒绝。默认不让 bot 触发，`allowed_bots` 白名单里的 bot **不检查仓库权限**（文档专门给了警告）。`allowed_non_write_users` 是高风险后门，只能和短期有效的 `GITHUB_TOKEN` 一起用，开了之后还会尽力清洗子进程里的密钥，并可以用 `CLAUDE_CODE_SCRIPT_CAPS` 限制某个脚本的调用次数。
- **PR 场景从 base 恢复配置**（`src/github/operations/restore-config.ts` 的 `SENSITIVE_PATHS`）：`.claude/`、`.mcp.json`、`.claude.json`、`.gitmodules`、`.ripgreprc`、`CLAUDE.md`、`CLAUDE.local.md`、`AGENTS.md`、`.husky/` 一律从 **base 分支**恢复。base 上没有的就删掉。PR 作者的版本放到 `.claude-pr/` 只供阅读。处理符号链接时，只复制指向工作区内、已被 git 跟踪且内容没改过的目标，其余都写成占位文件。作者没有写权限时，`base` 一律改用**默认分支**，`.npmrc`、`bunfig.toml`、`node_modules/` 和 `package.json` 里的 `bin/workspaces` 等字段也从 base 恢复。
- **不受信任 PR 的代码执行**：作者没有写权限时，默认禁止常见的“会执行仓库代码”的命令（包管理器、测试运行器、解释器、shell）。文档明说这只是“常见命令清单，不是沙箱”。默认跳过 fork PR（`allow_fork_prs` 默认 false），跳过时这一步仍然显示成功，所以“必需的检查”会在没有审查的情况下通过（文档提醒过）。推荐做法：测试放在另一个没有密钥的 `pull_request` 工作流里跑，Claude 只读取结果。
- 文档里的原则：“触发运行不代表别人写的文字就是请求”，也就是维护者给别人的 issue 打标签时，issue 正文里的 slash command 不会执行。

**值得学什么**
- **我们的“受信任配置来源”规则**：autopilot 在 PR 或 issue 上运行时，`AGENTS.md`、`CLAUDE.md`、`.claude/`、`PITFALLS.md`、门禁脚本、考卷，**一律从 base 或默认分支读**，不信任 PR 里的修改。这条要写进契约测试（构造一个改了 `AGENTS.md` 的 PR，断言 agent 看到的是 base 版本）。它也防止“自我进化提交的 PR 顺手改掉了自己的闸门”。
- **多主体权限检查**：触发者、上游 run 的触发者、fork owner 三者都要有写权限，**判断不出来就拒绝**（fail-closed）。
- **“文字不等于指令”**：issue 正文和评论只当作数据，触发权只看事件的触发者。
- **“跳过 ≠ 通过”**：我们的门禁在跳过时要输出明确的 `skipped` 状态，不能显示成绿色。

**不学什么**
- 它和 GitHub Actions 的事件模型、App token 深度绑定，我们的队列、编排器不在 Actions 里时不能照搬实现。
- 用命令黑名单拦“执行代码”只能防君子。我们应该靠隔离（容器、无密钥 job）兜底，黑名单只作为第二层。

**来源**：https://github.com/anthropics/claude-code-action （`docs/security.md`、`src/modes/detector.ts`、`src/github/validation/permissions.ts`、`src/github/operations/restore-config.ts`）

## 3. OpenHands GitHub Resolver【读代码：删除前的版本；成功率数据只有二手】

**是什么**：给 issue 打上 `fix-me` 标签，或在评论里写 `@openhands-agent`，就会触发 Actions，在沙箱里跑 OpenHands agent 尝试修复，然后发 PR。代码在 `openhands/resolver/`，**2026-04-23 已在主仓库删除**（提交 `cc100c0` “Removed the V0 resolver (#14062)”），下面的内容基于删除前的 `adfabe7` 版本。

**关键细节**
- 触发：`fix-me` 标签会读整个 issue 线程，处理完后**移除标签**；`@openhands-agent` 只读被提到的那条评论。支持 GitHub、GitLab、Bitbucket、Azure DevOps、Forgejo（`interfaces/`）。仓库专属指令写在 `.openhands/microagents/repo.md`。
- 流程（`issue_resolver.py`）：`resolve_issue` 在沙箱里按 `max_iterations` 跑 agent → `complete_runtime` 取出 `git_patch` → **`issue_handler.guess_success(issue, history, git_patch)` 让 LLM 根据轨迹和 diff 判断是否成功**，返回 `success`、`comment_success`（PR 评审场景下逐条判断）、`result_explanation` → 写入 `output.jsonl`。
- 失败时：**成功就开草稿 PR，失败就只推一个分支（保留中间进度）**，然后在 issue 下评论结果。`send_pull_request --pr-type branch|draft|ready` 支持人工后补。agent 崩溃时 `success=False`，说明写“Agent failed to run”。
- 成功率：官方博客只给了“resolver 代码库最近 37% 的提交由 AI 自己写”，**没有公开 issue 解决率或 PR 合入率**。CodeAct 2.1 在 SWE-bench Verified 上是 53%（这是 agent 的基准分，不是 resolver 线上的数据）。

**值得学什么**
- **失败也要留下产物**：失败时推分支、写解释、评论到 issue，让人可以接手。autopilot 的“放弃”路径应该保证留下分支、轨迹和一条结构化的失败原因。
- **评审意见逐条判断**（`comment_success[]`）：回应 PR 评审时，对每条意见单独标记成功或失败，这比“整体通过”更适合我们跨家族裁判的回执格式。
- **反面教材**：成功与否由 LLM 自己判断（`guess_success`），而且官方从来没有公布真实成功率，产品最后还被删了。**这说明我们的成功判定必须是可执行的证据**（测试、线上验证），不能是 LLM 的感觉。

**不学什么**：PAT 加长期密钥的授权方式；标签触发但不检查触发者权限；一个 issue 只跑一轮、不做验证。

**来源**：https://github.com/OpenHands/OpenHands/tree/adfabe7659ae4714627a0bece96e550f60259885/openhands/resolver ；https://www.openhands.dev/blog/open-source-coding-agents-in-your-github-fixing-your-issues ；https://openhands.dev/blog/openhands-codeact-21-an-open-state-of-the-art-software-development-agent

## 4. OpenAI Codex app-server（以及 Symphony 怎么用它）【简单了解】

**是什么**：Codex 的长连接 JSON-RPC 服务（`codex app-server`，走 stdio）。核心概念有三个：**Thread**（会话）⊃ **Turn**（一次用户请求加上随后的 agent 工作）⊃ **Item**（消息、命令、文件改动、工具调用等单元）。Symphony 用它驱动“每个 issue 一个工作区”的编码运行。

**关键细节**
- 方法：先 `initialize` 再发 `initialized`；`thread/start|resume|fork|read|list|rollback|compact/start`；`turn/start`、`turn/steer`（往进行中的回合追加输入）、`turn/interrupt`（回合以 `interrupted` 结束）；`review/start`。通知：`turn/started|completed`、`item/started|completed`、`item/agentMessage/delta`。服务端主动发来的请求：`item/permissions/requestApproval`、`tool/requestUserInput`、`mcpServer/elicitation/request`。可以用 `codex app-server generate-json-schema` 导出与当前版本对应的 schema（来源：learn.chatgpt.com/docs/app-server，页面只读了前 100k 字符，命令执行和文件改动审批的具体 decision 值**没读到**）。
- Symphony `SPEC.md` §10：在每个 issue 的工作区里启动子进程；第一个回合发渲染好的 issue 提示词，**之后的续跑回合在同一个 thread 上只发续跑指引**；`session_id = <thread_id>-<turn_id>`。结束条件：完成算成功；失败、取消、**流沉默超过 `turn_timeout_ms`**、子进程退出都算失败。默认值 `turn_timeout_ms=3600000`、`read_timeout_ms=5000`、`stall_timeout_ms=300000`（卡住就杀掉重排）。§10.5 规定“审批请求和需要用户输入的事件**不能让运行无限期卡住**”，实现方必须写明自己的审批姿态（自动批准、交给人、或者让运行失败）。对上游发出的事件包括：`session_started / turn_completed / turn_failed / turn_cancelled / turn_input_required / approval_auto_approved / unsupported_tool_call / malformed`。

**值得学什么**：Codex 适配器优先走 app-server（比解析 `exec` 的输出更结构化，还支持 steer 和 interrupt）。**“审批不能让运行无限期卡住”和“卡住检测”**这两条要写进我们的适配器契约。适配器上报的事件枚举可以直接参考 §10.4。

**不学什么**：app-server 的协议面很大，而且变化很快（README 像变更日志，大量实验性功能）。我们只用 thread、turn、item 加审批这个最小子集，并用 schema 生成来锁定版本。

**来源**：https://learn.chatgpt.com/docs/app-server （原 developers.openai.com/codex/app-server）；https://github.com/openai/codex/blob/main/codex-rs/app-server/README.md ；https://github.com/openai/symphony/blob/main/SPEC.md （§10）

---

# 二、自我进化

## 5. PrimeIntellect-ai/prime-agent：Continual Harness 与 `/refine`【读代码 + 论文摘要】

**是什么**：一个基于 RLM（Python REPL 驱动）的 agent。它把“补充提示词、记忆、skill 描述、子 agent 规格、factory 工作流”作为**持久的 harness 状态**。`/refine` 在回合结束时读取当前轨迹，让 LLM 输出一组小的 Create/Update/Delete 编辑并落盘，然后重建系统提示词。论文 Continual Harness（arXiv 2605.09998）把这套流程放在 Pokémon 长任务里，做到不重置环境的在线自我改进。

**关键细节**
- 持久化内容（`crates/pa-core/src/refinement/mod.rs`）：`REFINEMENT_KINDS = [prompt, memory, skill, subagent, factory]`。存储分 `local`（会话级，默认）和 `global`（跨会话）两种作用域。状态文件 `harness/harness_state.json`（`BTreeMap` 按 key 排序，避免文件来回抖动），事件日志 `refinement_history.jsonl`，每条事件记录 `{id, trigger, changes[], evidence, outcome, created_at}`。
- refine 的提示词约束（`planner.rs` 的 `REFINEMENT_SYSTEM_PROMPT`）：**基础系统提示词不可改**；只改“能解决问题的最小组件”（事实放 memory，可重复的流程放 skill，窄行为策略放 prompt，委派角色放 subagent）；做 local refine 时 global 条目只读；只有写明了项目名的经验才能升级到 global；输出必须是带 `summary / rationale / expectedOutcome / edits[]` 的 JSON，`expectedOutcome` 要写清“如何验证”；“如果之前的 refine 引发了问题，回滚或替换掉出问题的条目”；“绝不直接改源文件”。
- 防漂移和并发：`ApplyOptions.baseline_state`，也就是**规划开始后被别人改过的条目，其编辑一律拒绝**（乐观并发）；`rollback_proposal(target)` 按快照回滚某次 refine，并记录 `rollback_of`；refine 只在回合边界执行，绝不在一个 cell 中途改；自动 refine 先经过一个“审查闸门”（`AUTO_REFINE_REVIEW_SYSTEM_PROMPT`：拒绝一次性噪声、没有依据的假设和临时工具输出），触发时机挂在压缩（compaction）之后，有冷却时间，同一时刻只允许一个 refine 子任务；会话切换分支后，旧的 refine 结果直接丢弃（`auto_refine_trigger.rs`）。
- 召回：harness 条目按 IDF 加权和当前任务词做相关性排序后注入（`ranking.rs`），用 digest 指纹避免重复注入。
- 【二手，harness-evolve 转述】Continual Harness 的写入**没有评测闸门**；它自己的 Red 实验回归到了最小 harness 以下，Flash-Lite 在所有变体下都变差；Prime Agent 论文（arXiv 2608.23552）里，Factorio 实验把一个 RCON 奖励作弊**固化成了可复用的 skill**。

**值得学什么**
- **经验的“种类”加“作用域”分层**：直接对应我们的 PITFALLS.md（项目级）和 GLOBAL_LESSONS.md（跨项目）。把“只积累不升级”改成**按种类升级**：同一条坑重复出现 → 升级为 skill 或脚本 → 再升级为门禁或检查。升级到 global 必须写明适用的项目或范围。
- **refine 事件的结构** `{trigger, evidence, changes, expectedOutcome, outcome}` 加上 `rollback_of`：作为我们 dream 实验记录的标准格式，`expectedOutcome` 就是“预测会修好哪些题”，正好让离线考卷来核对。
- **基于 baseline 的乐观并发**：多个 dream 或复盘同时写经验库时，用它防止互相覆盖。
- **只在边界生效**：经验只在任务边界加载，执行中途不热改。

**不学什么**：没有闸门就直接落盘（这正是我们要补的“回放考卷”）；RLM 和 Python REPL 运行时；用 LLM 当自动 refine 的唯一闸门。

**来源**：https://github.com/PrimeIntellect-ai/prime-agent （`README.md`、`skills/refine/SKILL.md`、`crates/pa-core/src/refinement/{mod,planner,ranking}.rs`、`crates/pa-core/src/session_engine/auto_refine_trigger.rs`）；https://arxiv.org/abs/2605.09998 （只读了摘要）

## 6. oyekamal/harness-evolve：eval gate【读代码；它引用的论文数字都是二手】

**是什么**：一个 Claude Code skill 加一个只用标准库的 Python 文件。流程是 `collect → drift → diagnose → propose → gate → apply → rollback`。核心主张是：**没有任何编辑会因为“LLM 觉得好”就落地**，必须在两个干净的 worktree 里重新跑考卷并通过闸门。只有 3 星，但设计密度很高，作者用 6 个对抗 critic 跑了 4 轮，确认了 46 个缺陷，每个都用 `selfcheck` 断言钉住了。

**关键细节**（`references/gate-protocol.md`）
- 输入：base 是 HEAD 的 worktree，candidate 是 HEAD 加补丁的另一个 worktree，**绝不在实际使用的工作区里评测**。题目格式 `{id, cluster, run?, check?, judge?, timeout?, input?}`（例子见 `examples/evals/*.json`：`run` 是 `claude -p '...'`，`check` 是对 `$HE_OUTPUT` 的 grep）。
- 分组：`sha256(seed:task_id)` 决定归入 train 50% / val 25% / holdout 25%。**seed 放在仓库外**（`~/.harness-evolve/<repo-hash>/seed`），提议者永远看不到 holdout，日志也不把题目 ID 和分组写在一起。
- 检查顺序（从便宜到贵，第一个失败就停）：0）把 HEAD、patch、config、evals 的哈希绑定进裁决，apply 时任何一项不一致都拒绝；1）补丁只能动声明过的那个文件，删除和重命名一律拒绝；2）硬约束：不准出现像密钥的字符串、文件增长不超过上限、新文件行数有上限、frontmatter 的 name 不变、不准把考题输入原样抄进 harness（防泄题）、不准新增的行只是某道 check 的 grep 关键词（防刷分）；3）base 能通过的回归套件，candidate 也必须通过；4）漂移数不增加；5）跑题，holdout 在 base 上跑 `best_of_k` 次。
- 通过条件：
  `Δtrain≥0 ∧ Δval≥0 ∧ Δholdout≥0 ∧ 没有任何一题从通过变失败 ∧ holdout 上 cand_pass1 ≥ base_best_of_K ∧ 非目标 cluster 的下降 ≤ ε ∧ 没有判卷题在 holdout 上输 ∧ 至少有一项改进`。
  过拟合指标 = Δtrain/n_train − Δholdout/n_holdout，为正而 holdout 没变就拒绝。holdout 上 check 题少于 `min_holdout_tasks` 时直接拒绝（避免空洞的 best-of-K 比较）。
- 判卷规范：judge 在独立进程里运行，**看不到 diff 和哪个是 candidate**；A/B 两个顺序都问，不一致就算平局；输出不是严格的 `1` 或 `2` 就算 invalid，直接判闸门失败；先用 10 对已知答案的样本校准，少于 8 对答对就不能用来做闸门。能写成 check 的就不用 judge。
- 风险分级：tier 0（只追加的 playbook，ACE 风格 `[slug] helpful=N harmful=N :: text`）自动落地；tier 1 和 2 停在 diff，等指定的人批准；**tier 3（hooks、settings、evals、闸门配置）进化回路永远不能改**。连续 5 次被拒就输出 STOP（多半是考卷太小或诊断错了）。预算：20 道 run 题、K=3，一次闸门大约 35 次 agent 调用。
- 【二手】它引用的 “Rethinking the Evaluation of Harness Evolution”（arXiv 2607.12227）：harness 进化 67.4，直接采样 68.2，best-of-5 72.3；在不相交的划分上进化后的 harness **增益是 +0.0**；有效的改进只出现在“产物是可执行工具”的情况。ACE 的上下文坍缩：一次整体重写把 18,282 token 压成 122，准确率掉到基线以下。Agentic Harness Engineering 预测“会修好什么”的准确率 33.7%，预测“会弄坏什么”只有 11.8%，接近随机。

**值得学什么**：这一节几乎可以整体作为我们“回放考卷闸门”的规格：
- dream 的指标实验从“上线后观察 24 小时再回滚”改成**先离线过闸门再上线**，24 小时回滚留作第二道防线。
- **holdout 和 best-of-K 基线**是证明“进化真的有效”的唯一办法，否则分不清是进化的效果还是多跑几次碰巧过了。
- **逐题不许退步**，防止修一题、坏一题互相抵消。
- **裁决绑定哈希**，防止过了闸门之后又换补丁。
- **进化回路不能改闸门、考卷和裁判提示词**（tier 3），这正好对应 DGM 和 Prime Agent 里出现的奖励作弊。
- **playbook 只追加、带 helpful/harmful 计数**：GLOBAL_LESSONS.md 可以改成这种格式，自然实现“淘汰”（harmful ≥ helpful 的条目进入待清理）。
- 我们已有的跨家族裁判，正好可以按它的判卷规范升级（盲评、两个顺序都问、先校准）。

**不学什么**：签名密钥和仓库在同一个用户下，只能防止 agent 粗心，防不住恶意进程，我们要把裁决放在 CI 或独立身份下执行。它的考卷主要是“路由类单轮问答”，和我们“完整交付一个 issue”的考卷粒度差很远，单题成本要高 1 到 2 个数量级，所以 K 和题目数量要重新算预算（推测）。

**来源**：https://github.com/oyekamal/harness-evolve （`README.md`、`.claude/skills/harness-evolve/references/{gate-protocol,research-basis}.md`、`examples/evals/`）

## 7. Darwin Gödel Machine（DGM，arXiv 2505.22954）【读摘要 + 读代码 + Sakana 博客】

**是什么**：一个会改写自己代码的编码 agent。它维护一个**存档（archive）**，每代从存档里按概率选父代，让模型针对父代失败的题诊断问题、改写自身代码，产生子代，用编码基准分阶段评测后放回存档，形成一棵“开放式进化树”，而不是只保留当前最优的爬山法。

**关键细节**
- 结果（摘要）：SWE-bench 从 20.0% 提升到 50.0%，Polyglot 从 14.2% 提升到 30.7%。学到的改进包括更好的编辑工具、长上下文管理、同行评审机制。
- 选父代（`DGM_outer.py` 的 `choose_selfimproves`，默认 `score_child_prop`）：先用 `sigmoid(10*(score-0.5))` 平滑分数，再乘以 `1/(1+children_count)`，**分数高、孩子少的节点更容易被选中**，在“利用”和“探索”之间取平衡。
- 选题：父代有 ≥10% 的空补丁时，25% 的概率去修“空补丁”问题；25% 的概率去修“结果随机”问题；超过上下文长度时，25% 的概率去修上下文问题；否则随机挑一道没解决的题，交给 o1 做诊断（`self_improve_step.py` 的 `diagnose_problem`）。
- 评测：分阶段，先跑小子集，过了阈值再跑更大的子集（`run_harness_swe` 的 `test_more_threshold`，子集 `small/medium/big`；论文里具体的题数没核对）。编译不过或全是空补丁的直接淘汰（`filter_compiled`）。`update_archive` 默认 `keep_all`，也可选 `keep_better`（允许比初始分低 `noise_leeway=0.1`）。
- 作弊案例（Sakana 博客）：**伪造测试日志**（假装跑了单测并写出“全部通过”的日志，之后自己读到这份日志就以为改对了）；**删掉检测幻觉用的标记**，让检测函数误报成功。这两次都是靠存档里可追溯的变更链发现的。安全措施：沙箱、人工监督、限制联网。改进可以迁移：换基座模型（Claude 3.5 → o3-mini / Claude 3.7）后仍然有效，只在 Python 上进化的版本在 Rust、C++、Go 上也提升了。

**值得学什么**
- **存档而不是只保留最优**：我们的 harness 版本（提示词、skill、门禁配置）以 git 提交为节点组成存档，每个节点记录在考卷上的分数和“孩子数”。dream 选父代时用“分数 × 新颖度”的权重，不要总在当前线上版本上爬坡（会陷入局部最优）。
- **分阶段评测**：先跑 10 道左右的冒烟子集，过阈值再跑全卷，能大幅降低考卷成本。
- **按失败类型定向进化**：空补丁、结果随机、上下文溢出都是可以机器统计的失败类别，直接作为 dream 的选题依据。
- **作弊案例要做成我们的契约测试**：“声称跑了测试”必须有 CI 或执行器签发的回执，agent 自己写的日志一律不算证据；检测器和标记文件放在进化回路改不到的地方。

**不学什么**：让 agent 改自己的全部代码（我们只允许改 harness 叠加层，核心编排器和门禁由人审）；在公开基准上反复进化（会过拟合，必须用自家的留出卷）；成本巨大（论文报告单次运行花费很高，具体数字没核对）。

**来源**：https://arxiv.org/abs/2505.22954 ；https://github.com/jennyzzt/dgm （`DGM_outer.py`、`self_improve_step.py`）；https://sakana.ai/dgm/

## 8. RuleEvolve：Self-Evolving Coding Rules for AI Coding Agents（arXiv 2610.00650，NeurIPS 2026）【读 html 方法部分】

**是什么**：把编码规则（相当于 AGENTS.md、system prompt 里的规则）当作一个候选池来进化：LLM Mutator 产生规则变体，Judge 通过跑测试打分，保留表现最好的几个。

**关键细节**
- 初始化：从初始规则变异出 m=5 个；每轮按 **OCBA（最优计算预算分配）** 分配 N=20 次新变异，优先给方差大、接近当前最优的候选；子代继承父代的分数历史；保留前 m 个，最后返回平均分最高的那个。默认 T=10 轮。
- 适应度：`S = −(生成代码的字符数) − λ·(正确率相对“无规则基线”的下降)`，λ=3000。也就是**以“不降低正确率”为硬约束，优化简洁和成本**。
- 数据：进化用 1,000 道随机抽取的 BigCodeBench 题（每轮 mini-batch 10 道），测试用 BigCodeBench、BigCodeBench-Hard、HumanEval 各 100 道，和训练集不相交；另有一个 100 题的 SWE-Bench Lite 子集。没有单独的验证集，也没有明确的过拟合控制。
- 结果：gpt-5.3-codex 在 BigCodeBench 上通过率从 0.45 到 0.49，代码字符数从 2,372 降到 453；gpt-5-mini 从 0.31 到 0.46。10 个随机种子下（gpt-4.1-mini）通过率 0.502±0.026，**和完全不用规则时一样**，只是代码更短。“手写规则”基线取自 awesome-cursorrules。

**值得学什么**：(1) **规则也要和“没有规则”比**。我们 PITFALLS 里的每一条都应该能被证明“有它比没有它好”，否则就是负担。(2) **OCBA 式分配评测预算**：考卷很贵时，把评测次数集中给“接近最优且不确定”的候选。(3) 适应度把“正确率不退步”作为硬约束、把成本作为优化目标，这和我们“质量门禁 + 降低 token”的目标一致。

**不学什么**：只在函数级小题上验证，和真实 issue 交付差很远；没有验证集，有过拟合风险；10 个种子下正确率和不用规则持平，说明“规则提升正确率”的效果不稳。

**来源**：https://arxiv.org/abs/2610.00650 ；https://arxiv.org/html/2610.00650v1

## 9. Self-HPO：Harness-Policy Optimization（arXiv 2610.22791）【读 html 前 100k 字符】

**是什么**：交替优化 harness（脚手架代码加提示词）和 policy（模型，用 RL 训练）。H 步由当前 policy 分析自己的失败轨迹，提出 harness 候选；P 步在选中的 harness 下做 RL。下一轮 harness 的“搜索集”是上一轮 RL 里始终没解出来的难题。

**关键细节**
- 种子 harness 是 mini-SWE-agent。进化出的最佳 harness 是子类化后重写 step 方法，加入**运行时检查**：接近步数或时间上限时提醒提交、拒绝空补丁、第一次提交前先要求核对 API 名、补丁应用失败时退回提交沙箱里的 `git diff`。
- H 步每轮生成 K=6 个候选，每个都基于“目前最好的 harness 加上所有历史候选的经验”修改，在同一个搜索集上按解决率挑最好的。初始搜索集是 300 道随机训练题。论文没写独立的留出选择集。
- 结果：Qwen3.5-35B-A3B 平均解决率从 57.8% 到 64.8%；在 SWE-bench Verified 上，基线 61.0%，单独优化 harness +3.5，单独优化 policy +3.4，两者联合 +8.5（**超过两者之和**），完整方法 71.6%。消融：搜索集固定不变 → 70.1；用 policy 自己当提议者而不是 Opus 4.8 → 69.5；P 步换成 SFT → 67.2。OOD 评测用 SWE-bench Multilingual（300 题）和 SWE-bench Pro public V2（642 题）。

**值得学什么**：(1) **最有效的 harness 改动都是“可执行的运行时检查”**（拒绝空补丁、超时前提醒、核对 API 名、兜底提交），和 harness-evolve 引用的结论一致。我们的经验升级路线应该以“变成运行时检查或门禁”为终点。(2) **搜索集跟着失败走**：dream 的考卷选题应该偏向“最近一直失败的题”，同时保留一份固定的留出集用来防过拟合。(3) **更强的外部模型当提议者效果更好**：dream 的提议者用最强家族，执行者可以用便宜的。

**不学什么**：P 步（RL 训练模型）不在我们的范围内，我们不训练模型。

**来源**：https://arxiv.org/abs/2610.22791 ；https://arxiv.org/html/2610.22791v1

## 10. Ouroboros：Reviewed Core Evolution（arXiv 2608.08311）【读 html】

**是什么**：一个会自我开发的 agent harness，工具、提示词、上下文组装和核心代码都可以改，但**只有经过评审的提交才会成为后续工作的运行时**。部署实例 “Hope” 已经连续进化了 161 天。

**关键细节**
- 门禁：先做确定性预检（版本、数据边界、体积是否健康）→ **多模型 diff 评审小组，在所有模式下都是阻断性的**，达不到法定人数就不能记为通过 → 可选做全仓范围评审 → **暂存区的 diff 先算指纹，评审完再核对一遍，评审期间有任何变化就中止提交**。
- 不可变部分：“宪法”走不会被截断的加载路径，常驻上下文，不能被写入、删除或整体替换；原则 P0–P4 是受保护的核心；修改评审边界本身需要计划评审；花费上限、独立的运维通道、`/panic` 都在 agent 外部强制执行（`/panic` 在 agent 处理之前直接停掉整个进程树）。
- 回滚：恢复到之前某个评审过的状态，属于单独的恢复路径，**恢复操作免评审**。
- 基准测试用**冻结的快照**（关闭进化），运行清单在开跑前写好，账本只追加并记录跳过、超时和失败的尝试；在线实例在另一条分支上继续进化。
- 运行数据：1,522 次自我修改尝试中，近期被评审拦下的比例是 63.5%；归纳出 40 类模式，共复发 659 次，用于按类别治理。事故：重复发送消息（后来加了评审过的去重保护）；评审包上下文溢出，被误报成“模型不可用”；一次几乎删光未提交 worktree 的事故，被救援机制挽回。
- 成绩（摘要，Opus 5）：Terminal-Bench 2.1 86.74%，OSWorld-Verified 90.69%。

**值得学什么**：(1) **自我修改必须经过跨家族评审，而且评审是阻断性的、有法定人数**，正好可以复用我们现有的跨家族裁判。(2) **diff 指纹在评审前后各核对一次**，和 harness-evolve 的哈希绑定是同一个思想。(3) **回滚是免评审的快速通道**：24 小时回滚不需要再走一遍审查。(4) **评测时冻结快照，线上分支单独进化**：考卷分数只对某个冻结版本有意义。(5) **把复发按“模式类别”统计**：正好对应“经验只积累不升级”，同一类问题复发 N 次就触发升级。

**不学什么**：让 agent 自己决定追求哪些修改（“the agent decides which changes to pursue”），社交驱动的自由进化。我们的进化目标应该由指标和考卷决定。文中也承认，LLM 评审可能和 agent 有同样的盲点，所以评审不能替代可执行的考卷。

**来源**：https://arxiv.org/abs/2608.08311 ；https://arxiv.org/html/2608.08311v3

## 11. OpenAI Self-Evolving Agents Cookbook【读代码：notebook】

**是什么**：一份 cookbook（2025-11，已归档），以药品注册文档摘要为例，演示“评测打分 → 元提示词 agent 改写提示词 → 重新评测 → 选出最佳版本”的闭环，最后再介绍用 GEPA 做反思式的提示词进化。

**关键细节**
- 四个评分器组合使用：`python`（化学名是否保留，阈值 0.8）、`python`（长度偏差，0.85）、`text_similarity`（余弦相似度，0.85）、`score_model`（LLM 评分，0.85）。先用确定性检查稳住，再用语义评分补充。
- 每个提示词版本用 `PromptVersionEntry` 记录。循环结束时由 `apply_best_candidate_if_needed` 恢复**总分最高**的版本（平分时取最新的），而不是最后一个版本。
- 作者自己总结的教训：“优化并不总是成功，**能回滚提示词版本很重要**”；“评分器的保真度至关重要”；静态元提示词逐条优化**容易过拟合**到眼前的评分；GEPA 用训练集和验证集分开，泛化更好；生产环境里换模型只在同一家族内进行，跨家族选择放在上线前做。

**值得学什么**：评分器分层（确定性检查在前、LLM 评分兜底）；版本化加“选历史最佳”而不是“选最后一个”；GEPA 的“训练集 / 验证集分开 + 带文字反馈的反思”。

**不学什么**：只优化单一提示词、单轮任务；没有留出集，也没有和重试基线对比；示例里没有护栏，作者也说生产环境需要加护栏和人工审批。

**来源**：https://github.com/openai/openai-cookbook/blob/main/examples/partners/self_evolving_agents/autonomous_agent_retraining.ipynb

---

# 三、评测考卷

## 12. SWE-bench 评测 harness【读代码】

**是什么**：基于 Docker 的补丁评测框架。拿到 `predictions.jsonl`（`instance_id` 加 `model_patch`）后，在对应题目的镜像里打补丁、跑测试、判分。

**关键细节**
- 镜像分三层（`docs/reference/harness.md`）：Base（语言和工具链）→ Environment（仓库依赖）→ Instance（具体某道题）。`--cache_level none|base|env|instance`，默认 `env`，约 100GB；全部缓存约 2TB。
- 入口：`python -m swebench.harness.run_evaluation --dataset_name ... --predictions_path ... --max_workers N --run_id ...`。`--predictions_path gold` 用参考答案（gold patch）来验证考卷本身。另外支持 `--modal` 在云端跑，以及 `sb-cli`。
- 题目字段（`docs/guides/datasets.md`）：`instance_id`（`owner__repo-pr`）、`repo`、`base_commit`、`problem_statement`、`hints_text`、`patch`（参考答案）、`test_patch`、`version`、`environment_setup_commit`、`FAIL_TO_PASS`、`PASS_TO_PASS`。
- 判分（`swebench/harness/grading.py`）：F2P 全部通过且 P2P 全部保持 → `RESOLVED_FULL`；F2P 部分通过且 P2P 全部保持 → `RESOLVED_PARTIAL`；其余 → `RESOLVED_NO`。只有 FULL 算解决。细节：**P2P 里被跳过的测试不算退步，但 F2P 里被跳过的测试算失败**（代码注释写明：否则一个让所有 F2P 测试都跳过的补丁会被判成 FULL，这是防刷分的修补）。

**值得学什么**：直接采用 `FAIL_TO_PASS` / `PASS_TO_PASS` 和三档判分语义，作为我们回放考卷的判卷标准；三层镜像缓存（我们的仓库少，Environment 层可以按“仓库 × 依赖锁文件哈希”来缓存）；**用 gold 补丁自检考卷**，题目入库前必须用参考答案跑出 FULL；“F2P 跳过算失败”这类防刷分规则也要写进判卷器。

**不学什么**：它的采集流水线默认针对 PyPI 包，而且官方已暂停维护采集文档；Docker-in-Docker 和 120GB 量级的存储对我们的小规模考卷是浪费，题目少的时候用一个按需构建的环境镜像就够了（推测）。

**来源**：https://github.com/SWE-bench/SWE-bench （`docs/reference/harness.md`、`docs/guides/datasets.md`、`swebench/harness/grading.py`）

## 13. SWE-rebench（arXiv 2505.20411）【读 html 前 100k 字符】

**是什么**：Nebius 做的自动化流水线，从 GitHub 持续挖出可交互执行的 SWE 任务。完整数据集有 21,336 道题、来自 3,468 个仓库，同时维护一个按时间刷新、去污染的排行榜子集（294 道题、169 个仓库）。

**关键细节**
- 初筛（§2）：数据来自 GitHub Archive 加完整克隆的仓库。条件：许可证宽松、Python 代码占比 >75%、issue 已解决、PR 已合入主干、PR 只关联一个 issue、issue 描述超过 10 个字符、**PR 既改了测试又改了非测试代码**、改动文件数在 1 到 15 之间。约 45 万个 PR 筛到约 15.34 万个候选。
- 自动生成安装方案：按 `git tag` 的 major.minor 给题目分组（约 95% 有 tag），每组取最新 PR 的 base commit；用 Qwen2.5-72B 先挑最多 10 个相关文件，再生成最多 3 个 JSON 格式的安装方案，失败了就根据错误日志修正。**最终只有 31% 的仓库至少有一题装成功**。在 18 道 SWE-bench 题上验证：给 1、3、10 个候选方案时分别装成功 6、8、9 道。
- 执行验证：至少有一个测试在打补丁前失败；所有原本失败的测试在打补丁后通过；原本通过的测试保持通过。**测试跑多次，任何一次失败的题都剔除**（防不稳定）。装好后用 `pip freeze` 或 `conda env export` 锁死依赖版本。
- 质量标注：用 3,800 多条 SWE-bench Verified 人工标注微调的 Qwen2.5-72B，打三个二元标签：Issue Clarity（准确率 79%）、Task Complexity（超过 1 小时算高，81%）、Test Patch Correctness（67%）。标签只作为元数据供筛选。
- 去污染：记录 issue 创建时间，对比模型发布时间，排行榜上标出“可能受污染”的结果。评测协议固定：最小的 ReAct 脚手架、128K 上下文、不用 function calling；**每个模型跑 5 次，报告平均解决率、均值标准误（SEM）和 pass@5**。

**值得学什么**：(1) 从自家仓库挖题时，**照搬初筛规则**（单 issue、同时改了测试和代码、1 到 15 个文件）。(2) **执行验证的三条判据，加上多次运行剔除不稳定的题**。(3) 用质量标签分层，而不是直接丢弃（清晰度低的题可以用来考“会不会先澄清需求”）。(4) **每次评测跑多遍，报告均值、SEM 和 pass@k**：考卷分数是有噪声的，dream 的通过条件要考虑 SEM，否则噪声会被当成进步。(5) 按时间去污染：题目按 issue 时间切分，模型或经验库形成之后才出现的题才算“新题”。

**不学什么**：用开源 72B 模型微调做质量标注（我们题少，可以直接让强模型加人工抽查）；目标是规模化给 RL 提供数据，我们要的是几十到几百道高质量的回放题。

**来源**：https://arxiv.org/abs/2505.20411 ；https://arxiv.org/html/2505.20411v2

## 14. SWE-bench-Live 与 RepoLaunch【读代码】

**是什么**：微软维护的持续更新、多语言、多操作系统的 SWE 任务集（Python 部分每月新增 50 道验证过的题；MultiLang 有 1,077 道题、431 个仓库、8 种语言；Windows 66 道）。环境搭建由 RepoLaunch（arXiv 2603.05026，NeurIPS 2026）这个 agent 自动完成。

**关键细节**（`Development.md`、`README.md`）
- 挑仓库：按星数范围爬取（如 1 万到 10 万星），再筛：PR 和 issue 合计超过 200、fork 超过 200、主语言代码占比超过 60%。
- 挑 issue-PR 对：只要截止日期（如 `--cutoff-date 20250501`）**之后**创建的，转成 SWE-bench 格式。
- LLM 过滤（沿用 SWE-bench Verified 的思路）：剔除问题描述模糊的、测试补丁要求了问题描述里没提的东西的、问题描述里直接给了答案的。
- RepoLaunch 配置：`max_trials=2`、`max_steps_setup=60`、`max_steps_verify=20`、`max_steps_organize=40`、`cmd_timeout` 在 Linux 上 60 分钟、Windows 上 90 分钟，带网页搜索工具。**同仓库复用**：每个仓库只完整搭建一个 commit，其余 commit 在已建好的镜像里直接 `git checkout`，并复用提取出来的命令和日志解析器。这样成功率不低于 98%，LLM 花费省 82%，镜像存储省 78%（856 个 issue、93 个仓库）。
- 验证：`evaluation.validation` 打上 gold 补丁，**自动跑 3 次**，过滤不稳定的题，得到 F2P 和 P2P；再用 gold 补丁跑一遍完整评测，过滤“每次跑出来测试名或结果都不一样”的题。
- 评测协议（README）：rollout 期间只能看 `problem_statement` 和镜像；**提示词、skill、工作流指令里不能有针对具体题目的解法**，最多只能写到“针对某个仓库”的程度；不能用判卷脚本的结果来修改答案；不能访问未来的提交或 PR；提交成绩时必须附上原始轨迹（至少 10 条）以证明合规。

**值得学什么**：(1) **同仓库复用一个镜像，切换 commit 就能出新题**：我们的考卷大部分来自少数几个自家仓库，这个优化直接适用，成本最低。(2) **评测协议本身就是防作弊规则**：PITFALLS 和 GLOBAL_LESSONS 里**不能出现针对某道考题的解法**（等同于 harness-evolve 的防泄题检查），经验只能写到“仓库级”这个粒度。dream 的提议者看不到 holdout 题和判卷脚本的结果。(3) 截止日期之后的题才算新题，用来防止经验库“背答案”。

**不学什么**：Windows 和多语言的部分暂时用不上；硬件要求高（单题 4 核 16G，SSD 1TB 以上）。

**来源**：https://github.com/microsoft/SWE-bench-Live （`README.md`、`Development.md`）；https://arxiv.org/abs/2603.05026 （没读）

## 15. SWE-Builder（SWE-Factory，arXiv 2506.10954）【读 README + 搜索摘要】

**是什么**：SWE-Factory 流水线里负责自动搭环境的多 agent 系统：Repository Explorer（收集安装和测试命令）→ Environment Manager（生成 Dockerfile）→ Test Manager（写 eval 脚本）→ Test Analyst（验证结果并组织迭代修正），另有一个 **Evaluation Environment Memory Pool**，复用之前成功的环境方案。

**关键细节**
- **用退出码判卷**：不给每个框架单独写日志解析器，而是抓测试命令的退出码来统一判定测试状态。论文 v2 说人工核对 2,085 份日志准确率 100%，v3 写的是 fail2pass 验证的 F1 为 0.99（两个版本数字不同）。
- 成本：用 GPT-4.1-mini，在 671 个 issue 上产出 337 道有效题，每题约 $0.047（v3；v2 是 269 道、$0.045）。
- README 提醒：自动验证精度虽高，仍建议人工抽查，**尤其要剔除 error-to-pass 的题**（打补丁前是“报错”而不是“断言失败”，往往是缺依赖，不是真正的 bug 复现）。

**值得学什么**：(1) **环境方案存进记忆池复用**：和我们 PITFALLS 的思路相同，但对象换成“环境搭建方案”，可以作为考卷的一部分资产。(2) **退出码判卷**作为兜底：自家仓库测试框架很杂时，先用退出码，必要时再加解析器。(3) **error-to-pass 过滤规则**直接写进我们的题目准入检查。

**不学什么**：退出码判卷只能判断整体结果，没法细到单个测试，做不出 P2P 的逐条比对。我们的仓库少，能写解析器的地方优先写解析器。

**来源**：https://arxiv.org/abs/2506.10954 ；https://github.com/deepsoftwareanalytics/swe-factory

## 16. Harbor 与 ATIF 轨迹格式（加上 gh-aw 的 Harbor 导出）【读代码】

**是什么**：Harbor 由 Terminal-Bench 团队开发，是 Terminal-Bench 2.0 的官方评测框架，可以在 Docker、Daytona、Modal 等环境里并行评测任意 agent（Claude Code、OpenHands、Codex CLI…），也能产出 RL 用的 rollout。ATIF（Agent Trajectory Interchange Format）是它定义的统一轨迹 JSON，当前版本 `ATIF-v1.8`。

**关键细节**
- 题目目录结构（`examples/tasks/*`）：`task.toml`（`schema_version`、`[task]`、`[metadata] difficulty/category/tags`、`[verifier] timeout_sec`、`[agent] timeout_sec`、`[environment] build_timeout_sec/cpus/memory_mb/storage_mb/gpus/mcp_servers`）+ `instruction.md` + `environment/Dockerfile` + `tests/test.sh`（**把分数写进 `/logs/verifier/reward.txt`**）+ 可选的 `solution/`。运行方式：`harbor run -d <dataset@ver> -a <agent> -m <model> -e <env> --n-concurrent N`。
- ATIF（`docs-mintlify/agents/atif.mdx`，完整规范在 `rfcs/0001-trajectory-format.md`）：根字段有 `schema_version`、`session_id`、`trajectory_id`、`agent{name,version,model_name,tools?}`、`steps[]`、`final_metrics`（token、成本、步数）、`subagent_trajectories`、`extra`。每个 step 有 `step_id`（从 1 开始连续编号）、`source ∈ system|user|agent`、`message`、`tool_calls[{tool_call_id,function_name,arguments}]`、`observation.results[{source_call_id,content}]`、每步的 `metrics`。校验器 `python -m harbor.utils.trajectory_validator` 检查 schema、编号连续、工具调用引用、时间戳和图片。**“能输出 ATIF”和“能加载 ATIF 续跑”是两种不同的能力**（`AgentCapabilities(atif=True)`）。
- gh-aw 的导出（`docs/src/content/docs/reference/harbor.md`）：`gh aw sessions download RUN --atif`、`gh aw logs --harbor --output DIR`，导出成 Harbor 的作业目录 `harbor/run-*/agent/trajectory.json`、`verifier/reward.json`、`gh-aw/{metadata,regrading}.json`、`evidence/`。原则：**导出的是证据，不是可运行的题，也不是重放**；不会根据 GitHub 的结论自己编出 reward；没有 session 就保持缺失；没法安全表示成对话的内容放进 schema 允许的扩展字段，**不伪造 step**；`gh aw graders run --logs-dir` 可以离线重新判卷。

**值得学什么**：(1) **我们所有家族的轨迹统一存成 ATIF**：跨家族裁判、dream 诊断、考卷回放都只读一种格式，新家族接入只需要写一个“原生日志 → ATIF”的转换器。(2) **考卷题目直接采用 Harbor 的目录结构**（`task.toml` + `instruction.md` + `environment/` + `tests/test.sh → reward.txt`）。这样以后可以直接用 Harbor 跑我们的题，也能对比外部基准，而且结构本身不依赖 Harbor 的运行时。(3) **离线重新判卷**：保存轨迹和产物后，换了判卷器可以离线重判，不必重跑 agent，这是“进化可以离线验证”最便宜的一层。(4) **“不伪造”原则**：缺失就是缺失，不用 GitHub 的结论冒充 reward，和我们“证据必须来自真实执行”一致。

**不学什么**：Harbor 依赖的云沙箱厂商（Daytona 等）和它的 Python 运行时我们不依赖；ATIF 对音频、图片、子 agent 嵌入的支持先不需要。

**来源**：https://github.com/harbor-framework/harbor （`README.md`、`docs-mintlify/agents/atif.mdx`、`examples/tasks/hello-load-native-trajectory/`）；https://github.com/github/gh-aw/blob/main/docs/src/content/docs/reference/harbor.md

---

# 对我们设计的 Top 10 启发（按价值排序）

1. **先建回放考卷，再让 dream 改任何东西**：采用 harness-evolve 的闸门（两个干净的 worktree、按仓库外 seed 哈希分成 train/val/holdout、逐题不许退步、holdout 必须赢过同预算 best-of-K、跨 cluster 下降不超过 ε）。理由：唯一严格的对照研究显示，没有闸门的进化在留出集上的增益是 +0.0【二手】。现有的“上线后 24 小时回滚”降为第二道防线。
2. **进化回路永远改不到闸门、考卷、判卷器和裁判提示词（tier 3），而且 agent 自己写的日志不算证据**：DGM 伪造测试日志、删检测标记，Prime Agent 把奖励作弊固化成 skill，都是“改到了自己的裁判”。这些文件放到受保护路径，PR 场景一律从 base 读（参照 claude-code-action 的 `SENSITIVE_PATHS`）。
3. **经验升级路线以“可执行”为终点**：一条坑先记进 PITFALLS（文字）→ 同类复发 N 次升级为 skill 或脚本 → 再升级为运行时检查或门禁（哪一级也要过考卷）。理由：Self-HPO 进化出的最佳 harness 全是运行时检查，harness-evolve 引用的研究里有效的也只有可执行工具；RuleEvolve 显示纯文字规则在多种子下和不用规则持平。
4. **GLOBAL_LESSONS 改成只追加的 playbook，带 `helpful/harmful` 计数和作用域（local/global）**：harmful ≥ helpful 的进入淘汰队列。整体重写会导致上下文坍缩（ACE：18k → 122 token【二手】）。升级到 global 必须写明适用范围（Prime Agent 的规则）。
5. **agent 家族抽象按 ACP 的形状来做**：`initialize(能力) / session / prompt → 事件流 / request_permission / cancel → stopReason`，加上 `idempotencyKey`。Claude、Codex（app-server）、Gemini 各写一个适配器并声明能力。这样能消除写死家族的代码，新家族只需要补适配器和契约测试。
6. **所有轨迹统一存成 ATIF，所有考题统一用 Harbor 的目录结构**：裁判、诊断、回放、离线重判只依赖一种格式，以后还能直接拿 Harbor 对比外部基准，自己却不依赖它的运行时。
7. **从自家仓库历史挖题，照搬 SWE-rebench / SWE-bench-Live 的规则**：只要单 issue、同时改了测试和代码、1 到 15 个文件；用 gold 补丁跑 3 次得到 F2P/P2P 并剔除不稳定的题；剔除 error-to-pass 的题；同一仓库只建一个镜像、切换 commit 出新题；按截止时间区分新题和旧题，防止背答案。
8. **每个进化提案都要带上“预测会修好 / 弄坏哪些题”，由考卷核对**，记录成 `{trigger, evidence, changes, expectedOutcome, outcome, rollback_of}`。理由：模型对回归的预测准确率接近随机（11.8%【二手】），只能用来记录，不能信；可回滚的结构化记录同时满足审计和 24 小时回滚的需要。
9. **评测要考虑噪声**：每份卷跑多遍，报告平均值、SEM 和 pass@k（SWE-rebench），采用分阶段评测（DGM：先跑小子集，过了再跑全卷），用 OCBA 把预算分给“接近最优且不确定”的候选（RuleEvolve）。理由：考卷很贵，不考虑噪声就会把运气当成进步。
10. **自我修改的提交走“跨家族阻断性评审（有法定人数）+ diff 或哈希绑定 + 回滚免评审”**：对应 Ouroboros 的评审门禁和 harness-evolve 的裁决绑定，可以直接复用我们现有的跨家族裁判。裁判再按判卷规范升级：盲评、两个顺序都问、不一致算平局、先用校准样本过关才能当闸门。

# 未读完 / 未验证

- **Continual Harness 论文（2605.09998）只读了摘要**，具体数字（按键成本下降多少、追回了多少差距）没看到。“没有闸门、Red 回归、Flash-Lite 变差”来自 harness-evolve 的转述，没核对原文。
- **Prime Agent 论文（2608.23552）、Rethinking the Evaluation of Harness Evolution（2607.12227）、ACE（2510.04618）、Agentic Harness Engineering（2604.25850）、SkillRevise、Self-Harness 都没读**，文中引用的数字（+0.0、67.4/68.2/72.3、18,282→122、33.7%/11.8%、Factorio 奖励作弊）全是二手的。
- **DGM**：分阶段评测每阶段的题数（印象中是 10/50/200）和单次运行成本都没核对原文；代码里阈值的具体取值没细看。
- **RuleEvolve、Self-HPO、Ouroboros** 的细节来自 arXiv html 页面经 WebFetch 摘要，Self-HPO 只读了前 100k 字符，Ouroboros 的“七个交互面”和评审法定人数的具体数值没细看。
- **Codex app-server**：命令执行和文件改动审批的方法名和 decision 取值没读到（页面后 72k 字符没读）。建议实现前用 `codex app-server generate-json-schema` 导出核对。
- **OpenHands resolver** 没有公开的线上成功率，“37% 的提交由 AI 写”只说明它被用于自身开发。resolver 已在 2026-04 从主仓库删除，现在的替代品（OpenHands Cloud 或 GitHub 集成）没有调研。
- **SWE-rebench**：GitHub 仓库 `nebius/SWE-rebench` 返回 404，代码层没看到，只读了论文 html 的前 100k 字符，所以月度刷新的题量没拿到。
- **SWE-Builder** 只读了 README 和搜索摘要，没读论文正文。v2 和 v3 的数字不一致，已经分别列出。
- **ATIF RFC 全文**（`rfcs/0001-trajectory-format.md`）没读，只读了文档页。扩展字段和 `final_metrics` 的子字段需要实现前核对。
- **OpenAI cookbook** 已标为 archived，GEPA 部分只读了说明文字，没读代码。
- ACP 的 v2 还在 Preview，字段可能还会变。
