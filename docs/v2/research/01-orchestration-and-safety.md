# 研究笔记 01：编排与安全（openai/symphony + github/gh-aw）

> 调研时间：2026-12-03（美西）。只读调研，只学设计，不依赖对方运行时。
> 读取版本：`openai/symphony` main `be10a1b`（2026-09-15）；`github/gh-aw` main `eede19a`（2026-12-04 UTC）。
> 读取方式：`gh api repos/<owner>/<repo>/contents/<path> -q .content | base64 -d`。
> 约定：引用原文写「文件 §章节」；“推测”字样表示不是原文直接写的，是我的推断。
> 我们系统的现状参照：Python 定时程序（零 token 预检、SQLite 状态、跨家族审查、bwrap 沙箱、风险门禁、熔断），以及 `docs/v2/RESEARCH_LOG.md` 第 1 节记录的运行数据。

## 一句话结论

- **Symphony** 给的是“调度内核”的干净规格：单一权威状态、每轮先对账再派发、内部认领状态机、两类重试、工作区路径不变量、tracker 只读内核 + host 侧执行写工具。它刻意不做持久化和强沙箱。
- **gh-aw** 给的是“安全边界”的完整样板：agent 零写权限，所有外部写都是缓冲的结构化意图（safe outputs），由独立的检测和可信执行作业校验、限额、执行；合并门禁绑定 head SHA、fail-closed、留决策证据；队列和账本都是不可变日志 + 重放投影，恢复靠运行事实而不是时钟。
- 两者合起来基本覆盖我们 v2 的“调度核心 + 写边界 + 审查 + 门禁 + 成本闸 + 进化实验”。

---

# 第一部分：openai/symphony

## S1. 系统定位与写边界

**是什么**：Symphony 是一个长驻守护进程，轮询 issue tracker，为每个 issue 建独立工作区，在里面跑编码 agent 会话。它把自己限定为“调度器/执行器 + tracker 读者”，工单写操作（改状态、评论、挂 PR）由 agent 通过 adapter 提供的工具完成，工具在 Symphony 进程里用 host 侧凭据执行。

**关键细节**
- SPEC.md §1 “Important boundary”：Symphony is a scheduler/runner and tracker reader；成功运行可以停在工作流定义的交接状态（如 `Human Review`），不一定是 `Done`。
- §3.2 六层：Policy（`WORKFLOW.md` 正文）/ Configuration（typed getters）/ Coordination（编排器）/ Execution（工作区 + agent 子进程）/ Integration（tracker adapter）/ Observability。
- §2.2 Non-Goals：不做多租户控制面、不做通用工作流引擎、不强制沙箱、不内置“怎么改工单”的业务逻辑（那在 prompt 和 agent 工具里）。

**值得学什么**
- 分层本身可以直接作为 v2 的模块边界：策略（仓库内文件）/ 配置 / 调度核心 / 执行 / 集成 / 观测。我们现在 `agent_autopilot.py`、`db.py` 各几千行（RESEARCH_LOG §1），按这六层拆是一个现成的切法。
- “成功 = 到达交接状态”而不是“= Done”，正好对应我们“写代码 → 审查 → 部署 → 线上验证”的多阶段：每一阶段的成功都是交给下一阶段，而不是关单。

**不学什么**
- 它把工单写操作的业务逻辑完全交给 prompt（agent 自己决定何时改状态）。我们要求硬不变量稳定、门禁确定性，状态推进应由确定性程序做，不应交给模型（gh-aw 的 safe outputs 模式更适合我们，见 G2）。

**来源**：`openai/symphony/SPEC.md` §1、§2、§3

## S2. 领域模型（第 4 节）

**是什么**：规格定义了 8 个实体：归一化 `Issue`、`Workflow Definition`、`Service Config`、`Workspace`、`Run Attempt`、`Live Session`、`Retry Entry`、`Orchestrator Runtime State`，并规定了标识符归一化规则。

**关键细节**
- `Issue`（§4.1.1）：`id`（不透明的派发身份，可以是看板条目 ID 而非工单 ID）、`native_ref`（不透明、非机密的 provider 标识，只给工具和 prompt 用，**禁止**做编排器 map key）、`identifier`（人类可读，必须在范围内唯一，因为它决定工作区名）、`state`、`labels`（小写）、`blocked_by`（尽力而为）、`dispatchable`（**adapter 计算**的布尔值，承载调度器无法安全推断的 provider 规则，如指派、看板归属、阻塞语义）、`priority`、`created_at`。
- `Run Attempt`（§4.1.5）：`attempt` 首次为 `null`，重试/续跑为 `>=1`。
- `Live Session`（§4.1.6）：`session_id = <thread_id>-<turn_id>`；三组 token 字段：累计 `codex_*_tokens` 和 `last_reported_*_tokens`（用于去重计算增量）；`turn_count`。
- `Retry Entry`（§4.1.7）：`attempt`、`due_at_ms`（**单调时钟**）、`timer_handle`、`error`。
- `Orchestrator Runtime State`（§4.1.8）：`running`（map）、`claimed`（set，含运行中和等重试）、`retry_attempts`（map）、`completed`（set，**仅记账，不参与派发判断**）、`codex_totals`、`codex_rate_limits`。
- §4.2：工作区 key = `identifier` 中非 `[A-Za-z0-9._-]` 字符替换为 `_`；若替换改变了原值，追加原值的稳定哈希（≥64 bit 熵）防碰撞。状态比较一律 trim + lowercase。

**值得学什么**
- `dispatchable` 由 adapter 计算、调度器只看布尔值：我们以后接 GitHub 以外的 tracker（或同一 GitHub 下不同项目规则，如“指派给我”“有某标签”“无未关闭 blocker”）时，provider 规则全部下沉到 adapter，SQLite 里的调度逻辑保持通用。
- `id` / `identifier` / `native_ref` 三分：内部主键用不透明 id，日志和路径用 identifier，provider 富信息放 native_ref 且不进核心逻辑。我们现在 agent 家族名、仓库名字面量散落各处（RESEARCH_LOG §1），这种“核心只认不透明 id”的约束能防止 provider 语义渗进核心。
- `completed` 只记账不门控：避免“曾经完成过就永不再跑”的隐性状态，重新打开的 issue 能自然重新进入。
- 工作区 key 的“清洗 + 哈希后缀”规则可以原样抄进我们的 worktree 命名。

**不学什么**
- 运行时状态全在内存（§4.1.8）。我们已有 SQLite 持久状态，崩溃后能保留在途尝试、预算、回执，这是我们比它强的地方，不要退回内存。

**来源**：`SPEC.md` §4

## S3. `WORKFLOW.md` 仓库契约 + 热重载

**是什么**：每个仓库放一个 `WORKFLOW.md`：YAML front matter 是运行配置（`tracker`/`polling`/`workspace`/`hooks`/`agent`/`codex`），正文是 Liquid 风格的严格 prompt 模板。服务必须监听文件变化并热重载，失败时保留上一份有效配置。

**关键细节**
- §5.2：front matter 必须解码为 map，否则报错；无 front matter 则全文为 prompt。未知顶层 key 应忽略（向前兼容），扩展可以新增顶层 key 但须写明 schema、默认值、是否支持热重载（§5.3）。
- §5.4：模板引擎必须严格——未知变量、未知过滤器都要渲染失败。输入只有 `issue` 和 `attempt`。
- §5.5 错误类：`missing_workflow_file`、`workflow_parse_error`、`workflow_front_matter_not_a_map`、`template_parse_error`、`template_render_error`。文件/YAML 错误**阻断新派发**；模板错误只让当次尝试失败。
- §6.1：环境变量**不全局覆盖** YAML，只在值显式写 `$VAR_NAME` 时解析；路径类才做 `~`/`$VAR` 展开，不改写 URI 和 shell 命令串。
- §6.2：热重载是 REQUIRED；无效重载**不得**让服务崩溃，保持 last known good 并发出运维可见错误；应在派发前防御性重验，以防漏掉文件监听事件；在途会话不要求重启。
- §6.3：启动时校验失败 → 拒绝启动；每 tick 校验失败 → 跳过本轮派发但对账照常。

**值得学什么**
- “策略在仓库内、版本化、经 PR 改”正是 RESEARCH_LOG §2 结论 2 想做的“经验存放从主机本地改到仓库内”。直接采用这种“front matter 配置 + 正文 prompt”的单文件契约。
- 严格模板（未知变量失败）：我们 prompt 拼装出错时应该让尝试失败，而不是静默发出一个缺字段的 prompt。
- 三级失败影响面（启动失败 / 本 tick 不派发但继续对账 / 只失败当次）可以直接成为我们配置加载的错误处理规则。
- last-known-good：配置被改坏时不停机，这对“自我进化会改配置”的系统尤其重要。

**不学什么**
- 它允许 hooks 是任意 shell（§5.3.4、§15.4 “Hooks are fully trusted configuration”）。如果自我进化会通过 PR 改这个文件，hook 就成了 agent 可写的执行面。我们应把 hook/命令类字段列为受保护文件（参见 G4）或只允许白名单命令。

**来源**：`SPEC.md` §5、§6；`elixir/README.md` Configuration

## S4. 编排状态机（第 7 节）

**是什么**：区分 tracker 状态（Todo/In Progress…）与服务内部的“认领状态”：`Unclaimed → Claimed（Running | RetryQueued）→ Released`。只有编排器能改调度状态，worker 结果都回报给它再转成显式迁移。

**关键细节**
- §7 首句：The orchestrator is the only component that mutates scheduling state.
- §7.1：worker 正常退出≠issue 永久完成；worker 可以在同一线程连续跑多个 turn（每个 turn 后重查 tracker，仍是 active 就继续，最多 `agent.max_turns`）；首 turn 发完整 prompt，后续 turn 只发 continuation guidance，不重发原任务；worker 正常退出后，编排器仍排一个约 1 秒的 continuation 重试来重查。
- §7.2 Run Attempt 阶段：`PreparingWorkspace` → `BuildingPrompt` → `LaunchingAgentProcess` → `InitializingSession` → `StreamingTurn` → `Finishing` → 终态 `Succeeded` / `Failed` / `TimedOut` / `Stalled` / `CanceledByReconciliation`。原文：Distinct terminal reasons are important because retry logic and logs differ.
- §7.3 触发器：`Poll Tick`、`Worker Exit (normal)`、`Worker Exit (abnormal)`、`Codex Update Event`、`Retry Timer Fired`、`Reconciliation State Refresh`、`Stall Timeout`。
- §7.4：派发前必须检查 `claimed` 和 `running`；每 tick 先对账再派发；重启恢复靠 tracker + 文件系统，不靠持久化编排 DB。

**值得学什么**
- 内部认领状态和外部 tracker 状态严格分离：我们 SQLite 里的“认领/运行/等重试/释放”应是独立列，不要和 GitHub label 状态混用。
- 终态原因细分（超时、停滞、被对账取消、失败）直接决定重试策略和熔断计数。建议 v2 状态表用枚举终态，而不是一个 `failed` + 文本。
- “单一写者”：所有状态迁移只经一个函数/事务，worker 只发事件。对应我们的 SQLite：写状态只经编排器一个入口，避免多处 `UPDATE`。
- 同线程多 turn + continuation guidance：省 token，且 `max_turns` 是天然的单次会话上限。

**不学什么**
- 它的 Claimed 只在内存，重启即全部回到 Unclaimed（§14.3）。我们要把认领持久化，并加“持有者 + 心跳/运行事实”判定接管（参见 G10 的运行事实驱动恢复）。

**来源**：`SPEC.md` §7、§16

## S5. 轮询、候选筛选与并发（§8.1–8.3）

**是什么**：固定间隔 tick：对账 → 预检校验 → 拉候选 → 排序 → 在有空位时派发 → 通知观测。并发有全局上限和按 tracker 状态的上限。

**关键细节**
- §8.1 tick 顺序固定；校验失败时仍先对账。
- §8.2 可派发条件（全部满足）：有 `id/identifier/title/state`；状态在 `active_states` 且不在 `terminal_states`；`dispatchable == true`；含全部 `required_labels`；不在 `running`；不在 `claimed`；全局空位；该状态空位。另定义 `issue_routable(issue)` = dispatchable 且标签匹配，用于续跑和刷新检查。
- 排序：`priority` 1..4 升序（其他值和 null 排后）→ `created_at` 最早优先（null 最后）→ `identifier` 字典序兜底。
- §8.3：`available_slots = max(max_concurrent_agents - running_count, 0)`；`max_concurrent_agents_by_state[state]`（如对 `Merging` 状态单独限 1）。
- §11.1：拉候选时 adapter 也要返回 `dispatchable=false` 的 active issue，最终过滤由调度器做；空 state 列表必须直接返回空、不发请求。

**值得学什么**
- 可派发条件写成一张显式清单，正好可做成我们的契约单测（每条一个用例）。
- 按状态并发上限：例如“部署/合并阶段全局只允许 1 个”“写代码阶段允许 N 个”，比单一全局并发更贴合我们的流水线。
- 稳定排序规则（优先级 → 创建时间 → identifier）避免饥饿和抖动。

**不学什么**
- 纯轮询。RESEARCH_LOG §2 已定“事件为主、轮询兜底”；Symphony 的 tick 逻辑可以作为兜底轮询和事件处理的共同核心，但触发源不必照搬。

**来源**：`SPEC.md` §8.1–8.3、§11.1

## S6. 重试与退避（§8.4）

**是什么**：两种重试：worker 正常退出后的 continuation 重试（固定 1 秒）和失败驱动的指数退避重试。重试到点时先按 ID 刷新 issue 再决定。

**关键细节**
- 新建重试前取消同 issue 已有的定时器。
- 失败退避：`delay = min(10000 * 2^(attempt-1), agent.max_retry_backoff_ms)`，默认上限 300000（5 分钟）。
- 到点处理：`fetch_issues_by_ids([id])` → 不存在则释放认领；终态则清工作区并释放；仍 active 且 routable → 有空位就派发，否则以 `no available orchestrator slots` 重新排队；不再 active/routable → 释放不派发。
- §16.6 伪代码：刷新失败也重新排队（attempt+1）。
- §12.3：模板拿到的 `attempt` 不区分续跑和失败重试；实现可额外暴露 `retry_kind`。

**值得学什么**
- 两类重试分开计数：continuation 不应计入熔断次数，失败重试才计入。我们熔断计数应只看失败类终态。
- “到点先刷新再决定”：避免对已关闭/已改派的 issue 继续花钱。
- 建议我们向 prompt 暴露 `retry_kind`（continuation / failure / review_revise），让 agent 知道是续做、修错还是按审查意见返工。

**不学什么**
- 它没有最大尝试次数，失败会无限按 5 分钟上限重试（规格里没有 attempts 上限，推测是刻意交给 tracker 人工干预）。我们需要 gh-aw work-queue 那样的 `max_attempts` → `attempts_exhausted` 终态（见 G10），否则无人值守时会无限烧钱。

**来源**：`SPEC.md` §8.4、§12.3、§16.6

## S7. 活动运行对账（§8.5、§8.6）

**是什么**：每 tick 对运行中的 issue 做两件事：停滞检测（基于最后一次 agent 事件时间）和 tracker 状态刷新（终态 → 杀 worker + 清工作区；非 active 或不再 routable → 杀 worker 但保留工作区）。启动时清理终态 issue 的工作区。

**关键细节**
- Part A：`elapsed_ms` 从 `last_codex_timestamp`（无事件则 `started_at`）算起，超过 `codex.stall_timeout_ms`（默认 5 分钟）→ 终止并排重试；`<=0` 关闭检测。
- Part B：刷新失败时**保持 worker 继续跑**，下 tick 再试（§8.5、§14.2）。
- §16.3：刷新结果里缺失的 ID（不再可见）→ 终止但不清工作区。
- §11.1：ID 刷新必须返回完整快照（标签、指派可能在运行中变化），且对 ID 刷新，畸形记录必须报错而不能静默省略，因为“省略”本身有语义（= 不再可见）。

**值得学什么**
- “外部状态变化立即止损”：用户在 GitHub 关掉 issue、去掉触发标签、改指派，下一轮就停 agent。我们应把“issue 关闭/去标签”作为一等的取消信号。
- 停滞检测基于“最后一次事件”而非总时长，能区分“慢但在干活”和“卡死”。
- 刷新失败时保守（保持运行）、而 ID 刷新的畸形数据报错而非省略：这两条是 fail-safe 方向的细节，值得写进契约测试。
- 终态清理 vs 非终态保留工作区：人工把单子挪回 Todo 时保留现场可续做。

**不学什么**
- 无特别不适合之处。唯一差异：我们是持久状态，启动清理要基于 SQLite 记录 + tracker，而不只是 tracker 终态列表。

**来源**：`SPEC.md` §8.5、§8.6、§11.1、§16.3

## S8. 工作区安全不变量与 hooks（§9、§15.2、§15.4）

**是什么**：每个 issue 一个确定性目录 `<workspace.root>/<workspace_key>`，跨运行复用、成功不删。三条硬不变量：agent 只在本 issue 工作区运行；工作区路径必须在 root 之下；目录名必须清洗。四个生命周期 hook。

**关键细节**
- §9.5 Invariant 1：启动 agent 子进程前校验 `cwd == workspace_path`。Invariant 2：两者都归一为绝对路径，要求 `workspace_root` 是前缀目录。Invariant 3：只允许 `[A-Za-z0-9._-]`，替换后加哈希后缀。
- §9.4 hooks：`after_create`（仅新建时，失败中止创建）、`before_run`（失败中止本次尝试）、`after_run`（无论成败都跑，失败忽略）、`before_remove`（失败忽略，继续删除）；统一 `hooks.timeout_ms` 默认 60000；POSIX 用 `sh -lc`/`bash -lc`，cwd 为工作区。
- §9.3：复用的工作区在填充失败时**不应**被破坏性重置，除非明确选择并记录了该策略。
- §15.2 推荐：专用 OS 用户、限制 root 权限、独立卷。§15.4：hook 输出在日志中截断，hook 必须有超时。
- §10.6 错误类 `invalid_workspace_cwd`。

**值得学什么**
- 三条不变量是零成本的基础防线，应作为我们 bwrap 启动前的断言 + 契约单测（路径穿越、符号链接、清洗碰撞各一条）。
- hook 失败语义四分法（致命 / 本次致命 / 忽略 / 忽略且继续）可直接用于我们的 worktree 准备、依赖安装、清理步骤。
- “复用工作区不做破坏性重置”保护在途成果。

**不学什么**
- 它明说这些不变量“不能替代审批和沙箱策略”（§15.1），且默认 root 在 `<system-temp>`。按我们全局规则，`/tmp` 是内存盘有配额，工作区应放 `~/.cache/agent-work/<任务名>/`，不照搬默认值。
- 路径前缀校验需要先 `realpath` 解析符号链接；规格只说 normalize to absolute，没说解析 symlink（推测是遗漏），我们要更严。

**来源**：`SPEC.md` §9、§15.2、§15.4

## S9. Agent Runner 协议（第 10 节）

**是什么**：Runner 包住“工作区 + prompt + app-server 客户端”。规格不重复定义 Codex 协议，只规定编排层面的要求：在工作区启动、同线程多 turn、事件上报、审批/用户输入不能无限卡住、未知工具调用要返回失败而不是卡死、三种超时。

**关键细节**
- §10.1：`bash -lc <codex.command>`，cwd = 工作区；建议行缓冲上限 10 MB。
- §10.2：thread/turn 的 cwd 显式传绝对工作区路径；turn 标题带 `<identifier>: <title>`。
- §10.3 完成条件：协议完成 → 成功；失败、取消、静默超时（`turn_timeout_ms`）、子进程退出 → 失败。stdio 时协议流与 stderr 诊断分开处理。
- §10.4 上报事件：`session_started`、`startup_failed`、`turn_completed`、`turn_failed`、`turn_cancelled`、`turn_ended_with_error`、`turn_input_required`、`approval_auto_approved`、`unsupported_tool_call`、`notification`、`other_message`、`malformed`；每个事件带 `event`、`timestamp`、pid、可选 `usage`。
- §10.5：每个实现必须写明审批/沙箱/人工确认策略；审批请求和 user-input-required **不得无限停滞**，可以满足、上报运维、自动处理或判失败。示例高信任策略：自动批准命令和文件修改，user-input-required 直接判失败。未支持的工具调用返回失败结果并继续会话。
- §10.6 三种超时：`read_timeout_ms`（握手/同步请求，默认 5s）、`turn_timeout_ms`（turn 流的**最大静默间隔**，每次输出重置，不是总时长，默认 1h）、`stall_timeout_ms`（编排器按事件不活跃判定，默认 5min）。归一错误类：`codex_not_found`、`invalid_workspace_cwd`、`response_timeout`、`turn_timeout`、`port_exit`、`response_error`、`turn_failed`、`turn_cancelled`、`turn_input_required`。
- §13.6：人类可读的事件摘要只用于观测，编排逻辑不得依赖这些字符串。
- `elixir/README.md`：参考实现在 Codex 请求人工输入/审批/MCP elicitation 时**保持认领**，并在运行状态、JSON API、看板中显示为 blocked；该 blocked 表只在内存，重启即清空。

**值得学什么**
- 这是 v2 “agent 适配器”接口的骨架：统一事件枚举 + 归一错误类 + 三种超时。RESEARCH_LOG §2 结论 2 要把写死的 claude/codex/agy 换成适配器，可以照这个事件集定义适配器协议，各家 CLI 的输出解析成这些事件。
- “不得无限停滞”作为硬规则：无人值守时任何“等人确认”都必须在有限时间内转成失败或上报，正好防我们定时任务空转。
- 静默超时 vs 总时长 vs 编排器停滞，三者分开：比单一 timeout 更能区分卡死和长任务。
- 编排逻辑不依赖人类可读字符串：我们解析 agent 输出时只认结构化字段。

**不学什么**
- 协议绑定 Codex app-server。我们要多家族（跨家族审查是核心），不能以某一家协议为准；只学“编排侧要求”，协议层自己定或采用开放标准（RESEARCH_LOG 提到 ACP）。
- 示例高信任策略（自动批准一切）不适合我们；我们已有 bwrap 沙箱 + 风险门禁。

**来源**：`SPEC.md` §10、§13.6；`elixir/README.md` How it works

## S10. Tracker 适配器与写边界（第 11 节）

**是什么**：tracker 边界刻意很小：两个必需读操作 + 可选的 provider 原生 agent 工具。不搞跨 provider 的通用 CRUD。写工具在 Symphony 进程中用 host 侧凭据执行，agent 子进程拿到结果，拿不到 token。

**关键细节**
- §11.1 必需操作：`fetch_issues_by_states(state_names)`、`fetch_issues_by_ids(issue_ids)`。结果对调度器是原子的（分页或传输失败即整体失败）；ID 刷新成功结果视为完整、输入当集合、每 ID 至多一次。
- §11.2：编排器**不得**检查 provider payload、假设 `issue.id` 是工单 ID、或按 provider 的阻塞/看板/迁移/评论语义分支。每个 adapter 必须在文档（不只代码）里发布 profile：`tracker.kind`、provider keys/默认值/机密 env 名、范围与分页、id/native_ref 映射、归一规则、工具名/schema/是否可变更/范围/错误语义、错误类映射。
- §11.4 推荐错误类：`unsupported_tracker_kind`、`invalid_tracker_config`、`missing_tracker_secret`、`tracker_request`、`tracker_status`、`tracker_response`、`tracker_pagination`、`tracker_rate_limited`；编排器只区分成功/失败。
- §10.5 工具扩展：`agent_tool_specs()`、`secret_environment_names()`、`execute_agent_tool(name, arguments, context={issue})`；context 只含归一 issue，**never the credential**。工具规格、adapter 选择、tracker 设置必须**绑定到一个会话快照**，热重载只影响后续会话，不得让在途会话“广告一个 provider、执行另一个”。adapter 必须声明凭据相关 env 名，以便从本地和远程子进程环境中**删除**。
- §15.3：不在仓库内 `WORKFLOW.md` 写明文凭据（子进程能读工作区）。
- `elixir/README.md`：GitHub adapter 的 `github_api` 工具接受相对 REST path，host 侧执行；但**原样转发**，权限范围等于该 token 的权限，无幂等键、无范围守卫、无限流策略（Linear adapter 段明确写 “adds no idempotency key, retry, scope guard, or rate-limit policy”）。

**值得学什么**
- “凭据只在 host，agent 只拿工具结果” + “adapter 声明机密 env 名并从子进程环境剥离”：这是我们 bwrap 沙箱应补的一条明确规则（env 白名单而非黑名单更好）。
- 会话快照绑定：配置热重载、自我进化改了工具配置时，在途会话不受影响。
- adapter profile 文档化要求：每个集成必须有一页“能读什么、能写什么、失败怎么表示”。

**不学什么**
- 它的写工具是“原样代理 API”，没有范围/幂等/限流守卫。这正是 gh-aw safe outputs 要解决的问题；我们写边界应采用 G2 的“结构化意图 + 可信执行器校验”，而不是给 agent 一个万能 API 代理。

**来源**：`SPEC.md` §10.5、§11、§15.3；`elixir/README.md` adapter profiles

## S11. Token 记账（§13.5）

**是什么**：从 agent 事件中提取 token 用量，优先用“线程绝对累计值”，按上次报告值算增量，避免重复计数；聚合到编排器状态；运行时长在快照时现算。

**关键细节**
- 优先绝对累计：`thread/tokenUsage/updated` 或 token-count 包装事件里的 `total_token_usage`；忽略 `last_token_usage` 这类增量负载；通用 `usage` map 不当累计值，除非事件类型明确定义。
- 对绝对值，按 `last_reported_*` 计算增量后累加（S2 的 Live Session 字段）。
- 运行时长：已结束会话累加 + 活动会话按 `started_at` 现算；不要求后台持续计时。
- 跟踪最近一次 rate-limit 负载。
- §13.3 快照：`running`（含 `turn_count`）、`retrying`、`codex_totals{input,output,total,seconds_running}`、`rate_limits`。

**值得学什么**
- RESEARCH_LOG §1 记录 `run_history.cost_known` 全为 0、Codex 和 agy 花费没有记录。Symphony 的“绝对值优先 + 上次报告值去重”是修这个问题的现成算法：适配器把各家 CLI 的用量事件归一成“累计值”，核心只做差分累加。
- 结合 gh-aw 的“未知 ≠ 0”（G15），我们应区分 `cost=null`（未知）和 `cost=0`。

**不学什么**
- 它只记 token 不记钱，也没有预算闸。预算与熔断参照 gh-aw（G15）。

**来源**：`SPEC.md` §13.3、§13.5

## S12. 故障模型与重启恢复（第 14 节）

**是什么**：五类故障（配置、工作区、agent 会话、tracker、观测），各有恢复规则；重启恢复不依赖数据库，靠启动清理 + 重新轮询 + 复用工作区。

**关键细节**
- §14.2：派发校验失败 → 跳过派发、服务存活、继续对账；worker 失败 → 指数退避；候选拉取失败 → 跳过本 tick；对账刷新失败 → 保持 worker；看板/日志失败 → 不得让编排器崩溃。
- §14.3：重启后不恢复重试定时器、不认为运行中会话可恢复。
- §14.4 运维干预点：改 `WORKFLOW.md`（热生效）、改 tracker 状态（终态 → 停 + 清理；非 active → 停不清理）、重启进程。
- §13.2：日志 sink 失败时继续运行并在剩余 sink 告警。§13.7：HTTP 看板/API 必须只是观测/控制面，**不得成为编排正确性的必要条件**；默认绑定 loopback。
- §17.8：真实集成测试被跳过时应报告为 skipped，不能静默当作通过。
- §18.2 TODO：Persist retry queue and session metadata across process restarts（官方也承认这是待做项）。

**值得学什么**
- 故障分类表 + 每类恢复动作，可作为我们 v2 设计文档的一节，并配契约测试。
- “观测面失败不影响核心”“看板不是正确性依赖”：我们的 MCP 查询入口、html 看板也应如此。
- “跳过 ≠ 通过”与我们全局规则“完成度分级”一致，可写进测试报告格式。

**不学什么**
- 无持久化恢复。它自己列为 TODO；我们已有 SQLite，应保持。

**来源**：`SPEC.md` §13.2、§13.7、§14、§17.8、§18.2

## S13. 安全姿态声明与加固指南（第 15 节）

**是什么**：规格不强制统一安全姿态，但要求实现明确写出：面向可信环境还是受限环境、依赖自动批准还是人工审批还是沙箱。并给出加固清单。

**关键细节**
- §15.1：实现应说明信任边界；工作区隔离和路径校验是基线，不能替代审批/沙箱策略。
- §15.5：tracker 数据、仓库内容、prompt 输入、工具参数都不应被假定可信，即使来自“正常工作流”。加固手段：收紧 Codex 审批/沙箱；外部 OS/容器/VM 隔离、网络限制、独立凭据；**按项目/标签/看板过滤可派发来源**，让不可信任务不自动到达 agent；收窄 provider 工具到目标范围；最小化工具、凭据、路径、网络目的地。
- 根 README：Symphony 是 “low-key engineering preview for testing in trusted environments”；`elixir/README.md`：原型，建议基于 SPEC 自行实现加固版本。
- `elixir/WORKFLOW.md` 示例实际配置：`approval_policy: never`、`thread_sandbox: workspace-write`、`networkAccess: true`、`shell_environment_policy.inherit=all`（推测：这是 OpenAI 内部高信任用法，不是安全默认值）。参考实现在未配置时的默认值更保守：`approval_policy` 为 `reject` 对象、`workspace-write`。

**值得学什么**
- 在 v2 文档开头写一节“信任边界声明”：谁能触发（issue 作者权限）、agent 能碰什么（路径/网络/凭据）、哪些操作自动、哪些需人工。
- “按来源过滤可派发任务”是最便宜的提示注入防线：只有可信作者/带特定标签的 issue 才进入派发（与 gh-aw integrity 过滤 G7 对应）。

**不学什么**
- 示例 WORKFLOW.md 的全放开配置不可照抄。

**来源**：`SPEC.md` §15；`README.md`；`elixir/README.md`；`elixir/WORKFLOW.md`

## S14. Elixir 参考实现结构与示例工作流

**是什么**：Elixir/OTP 实现，模块与规格一一对应；示例 `WORKFLOW.md` 展示了一套 Linear 状态流转和“单一 workpad 评论”约定。

**关键细节**
- `elixir/lib/symphony_elixir/` 主要模块：`orchestrator.ex`、`agent_runner.ex`、`agent_runtime_supervisor.ex`、`workspace.ex`、`path_safety.ex`、`prompt_builder.ex`、`workflow.ex`、`workflow_store.ex`、`config/schema.ex`、`tracker.ex` + `tracker/{issue,memory}.ex`、各 provider 目录（`linear/`、`github/`、`jira/`、`asana/`、`gitlab/`，每个有 `adapter.ex`、`client.ex`、`agent_tool.ex`）、`codex/{app_server,dynamic_tool}.ex`、`ssh.ex`、`status_dashboard.ex`、`http_server.ex`；mix 任务含 `specs.check`、`pr_body.check`、`workspace.before_remove`。（只看了目录名，未读源码。）
- 自带 `tracker/memory.ex`（推测：内存假 tracker，用于测试）。
- 示例 `WORKFLOW.md`：active 状态 `Todo / In Progress / Merging / Rework`，终态 `Closed / Cancelled / Canceled / Duplicate / Done`；`Human Review` 不在 active 中（即人工审查期间不派发 agent）；`Merging` 状态要求走 `land` skill，“do not call `gh pr merge` directly”；所有进度写进一条带 `## Codex Workpad` 标记的评论并复用；ticket 中的 `Validation`/`Test Plan` 段视为不可降级的验收输入；“blocked-access escape hatch” 只用于缺工具/缺权限这类真外部阻塞。
- 发布：Burrito 打包四平台单文件，nightly 需四平台冒烟通过才更新。

**值得学什么**
- 把“人工审查中”设计成非 active 状态 = 自动暂停派发，人工批准后改成 `Merging` 才恢复：这是用 tracker 状态表达人机交接的简洁做法。
- 单一 workpad 评论（找标记 → 复用 → 只更新同一个评论 ID）：避免机器人刷屏，也是我们“交接文件”的 issue 内版本。
- 内存假 tracker 用于测试：我们 v2 adapter 也应自带 fake 实现跑契约测试。
- `specs.check`（推测：校验实现与 SPEC 一致的任务）：值得借鉴为“规格-实现一致性”门禁。

**不学什么**
- 依赖 Linear 自定义状态，GitHub Issues 没有原生多状态（只有 open/closed + label）。我们在 GitHub 上要用 label 或 Projects 状态模拟。

**来源**：`openai/symphony` tree `elixir/lib`；`elixir/README.md`；`elixir/WORKFLOW.md`

## S15. SSH 远程 worker 扩展（附录 A）

**是什么**：单一中心编排器，把 worker 运行放到多台 SSH 主机上；app-server 经 SSH stdio 启动，编排器仍拥有会话生命周期。

**关键细节**
- `worker.ssh_hosts`、`worker.max_concurrent_agents_per_host`；`workspace.root` 在远端解释。
- 续跑 turn 应留在同一主机和工作区；所有主机满载时应等待，而不是静默回落到本地执行。
- 原文：Once a run has already produced side effects, a transparent rerun on another host SHOULD be treated as a new attempt, not as invisible failover.
- 要区分主机连接/启动失败与工作区内 agent 失败，避免同一单在多台主机重复执行；死主机应减少容量，而不是造成重复执行。

**值得学什么**
- “产生副作用之后的重跑 = 新尝试，不是透明故障转移”：适用于我们任何重试（包括同机），是幂等设计的核心判据。
- “容量满时等待，不静默降级到另一种执行模式”：例如沙箱不可用时不应退回无沙箱执行。

**不学什么**
- 我们目前单机运行（RESEARCH_LOG §1），多主机不是当前需要。

**来源**：`SPEC.md` Appendix A

---

# 第二部分：github/gh-aw

## G1. 三层信任模型与作业流水线

**是什么**：gh-aw 在 GitHub Actions 里跑编码 agent（Copilot、Claude Code、Codex、Gemini、Pi），安全模型分三层：底座层（runner、容器、内核、防火墙、API 代理、MCP 网关）、配置层（编译器校验的声明式配置）、计划层（编译器把工作流拆成阶段，规定每阶段的组件、权限、产出数据、下游怎么消费）。计划层的主要实现是 SafeOutputs。

**关键细节**
- 威胁模型（architecture.mdx §Threat Model）：对手可攻陷用户级组件（如容器），并在其被授予的权限内任意行为；可能试图访问/破坏其他组件状态、走非预期通道、滥用合法通道、偏离预期流程以迷惑上层控制逻辑。硬件、密码学原语、侧信道不在范围内。
- 作业流水线（§Job Execution Flow）：`Pre-Activation`（角色权限检查、stop-after 截止、skip-if-match、命令位置校验）→ `Activation`（准备上下文、**净化事件文本**、校验 lock 文件）→ `Agent`（checkout、运行时、启动 MCP 容器、生成 prompt、执行引擎、**密钥脱敏**、上传产物）→ `Detection`（下载产物、AI + 自定义分析、裁决）→ `Safe Output Jobs`（`create_issue` 等）→ `Conclusion`（汇总、摘要）。
- §Layer 2：作者写的 pre-activation、setup/post-steps、自定义 job、检测步骤、safe-output 步骤都是**可信可执行代码**，不自动被沙箱限制；只读 `GITHUB_TOKEN` 不会移除其他凭据或主机特权。“Acknowledging a warning is not enforcement.”
- §Layer 3：计划层限制被攻陷组件的影响半径；不防底座失效或配置时的权限错配。
- §Security Layers Summary 表把每个机制归到三层之一。

**值得学什么**
- 把我们的流水线按“权限阶段”重新划分：预检（零 token，判断是否该跑）→ 激活（净化输入、组装任务）→ agent（只读/沙箱）→ 审查（独立上下文）→ 可信执行（写 GitHub、合并、部署）→ 收尾（汇总、回执）。每个阶段写清输入、输出、凭据。
- 威胁模型句式可以直接用于 v2 设计文档：“假定 agent 被完全攻陷，它最多能做什么”。
- “作者写的步骤是可信代码，不是沙箱内的”：提醒我们 hook、自定义脚本、进化产出的脚本都要算在可信面里审。

**不学什么**
- 编译器 + lock 文件 + Actions job 隔离依赖 GitHub Actions 平台。我们是单机 Python 定时程序，用进程/用户/bwrap 边界实现“阶段间凭据隔离”，不引入 Actions 运行时。

**来源**：`github/gh-aw/docs/src/content/docs/introduction/architecture.mdx`

## G2. Safe Outputs：缓冲的结构化写意图（核心机制）

**是什么**：agent 作业只有只读权限，所有外部写（建 issue、评论、PR、标签……）都以结构化记录写入缓冲产物；agent 结束后，独立的、按操作类型最小授权的作业校验并执行这些请求。即使 agent 被完全攻陷也无法直接修改仓库状态。

**关键细节**
- safe-outputs.md 开头：Safe outputs separate action requests from execution；每类输出有 `max`（如 `create-issue` 默认 1）、`title-prefix`、`labels`、`target-repo`/`allowed-repos` 等策略；可配置外部 `authorization` 授权方，缺配置/授权方错误/拒绝都会阻断受保护调用。
- 未配置时默认只启用 `create-issue`（`max: 1`，标签和前缀为工作流 ID）。
- §CLI Payloads：工具 help 列出 “Allowed values (any other value is rejected)”；调用是真实请求，不是预览。
- §Output Dependencies：每次记录返回 `output_id`（如 `so_AbCdEf012345`），代表“已排队”，**不代表执行成功**；`depends-on` 引用前置 output_id，前置失败则依赖项（含传递依赖）不执行；skipped/cancelled/staged/deferred/delegated 都不算成功；缺失、歧义、成环一律 fail closed；**不提供回滚**已成功的操作。
- §System Types：`noop`（max 2）、`request-continuation`（max 1）、`report-missing-tool`、`report-missing-data` 默认启用。
- §No-Op：“`noop` MUST be called when no GitHub action is needed. This is the #1 runtime failure mode”——agent 不调用任何 safe-output 工具就会静默结束。占位文本（`test`、`probe`、`todo`…）的 noop 被识别并忽略，不占配额。`reported_no_action` 只表示 agent 报告无需行动，不独立证明任务完成。
- §report-missing-data：鼓励“说实话而不是幻觉”。
- §Global：`require-agent-success: true` 时，agent 作业失败则检测、所有 safe-output、记忆推送都跳过；`continue-on-error: true` 的步骤不阻断。`concurrency-group` 让 safe_outputs 作业排队（不取消）避免并发重复建单。
- §Custom jobs：编译器拒绝 post-steps 直接读内部 safe-output 文件；自定义处理必须经 `safe-outputs.jobs` 拿 `$GH_AW_AGENT_OUTPUT`。
- §create-issue：`expires` 自动关闭、`close-older-issues`、`group-by-day`、`deduplicate-by-title`（精确或编辑距离）在 MCP 调用边界和执行时都做；所有产出带隐藏标记 `<!-- gh-aw-workflow-id: ... -->` 便于溯源检索。
- §add-labels：`blocked` glob 先于 `allowed` 判定（如 `~*`、`*[bot]`），防止 agent 加触发型标签。
- §Code-Push Failure Handling：推送失败时后续 `add_comment` 会收到“代码未应用”的警告。

**值得学什么**
- 这是 v2 写边界的首选模式：agent 在 bwrap 里**没有** GitHub 写凭据，只往一个 JSONL 意图文件写 `{type, fields...}`；编排器在 agent 退出后按类型 schema 校验、按配额限流、去重、加溯源标记，再用 host 侧凭据执行。比 Symphony 的“host 侧代理原样 API”（S10）安全得多。
- `output_id` + `depends-on` + fail-closed：例如“评论 PR 链接”依赖“建 PR”成功；前置失败则不发误导评论。
- 强制 `noop`：无人值守时“什么都没做”必须显式说明，否则视为异常——可以直接作为我们“空转检测”的信号。
- `report-missing-tool`/`report-missing-data`：给 agent 一个合法的“我缺东西”出口，减少编造。我们 6 单 `paused`（RESEARCH_LOG §1）若有结构化缺失原因，更易分类。
- 隐藏标记 + 标题去重 + 自动过期：防机器人刷屏和重复建单。
- 被阻断的标签模式：防 agent 给自己加触发标签造成循环。

**不学什么**
- 70 多种 handler 类型（Projects、Discussions、安全公告、Azure DevOps…）远超我们需要。先只做我们流水线用到的 5–8 种（评论、建 PR、推分支、加/去标签、noop、missing-*、continuation）。

**来源**：`docs/src/content/docs/reference/safe-outputs.md`

## G3. PR 类 safe outputs：bundle 传输与补丁约束

**是什么**：agent 的提交打包成 git bundle 作为产物上传；独立的 `safe_outputs` 作业在干净 checkout 上离线 unbundle、校验、用 GitHub API 发签名提交并开 PR。PR 策略（draft、分支、补丁大小、文件范围）由配置决定，agent 无法在运行时覆盖。

**关键细节**
- safe-outputs-pull-requests.md §How it works：浅 checkout 目标仓库 base 分支 → `git bundle unbundle`（缺前置提交默认失败；`allow-full-history-fetch: true` 才允许拉历史）→ GraphQL `createCommitOnBranch` 发签名提交；`initial-commit: rest` 可避免分支先以 base SHA 出现导致外部 CI 覆盖 base 状态。
- 字段：`draft`（默认 true，**是 policy，agent 不可覆盖**）、`max`（默认 1，是**整个运行共享**的配额，含子 agent）、`if-no-changes`、`base-branch`/`allowed-base-branches`（glob）、`allowed-branches`（源分支 glob）、`excluded-files`、`max-patch-files`（默认 100）、`max-patch-size`（默认 4096 KB）、`preserve-branch-name`（默认加随机后缀防冲突）、`fallback-as-issue`（PR 被组织策略阻止时回落为 issue）、`auto-close-issue`、`signed-commits`。
- 堆叠 PR：同一运行内后续 PR 的 `base` 可指向前面 PR 的分支；成环拒绝；PR 体记录 `Depends on #N` 和 `<!-- gh-aw-stack: ... -->`。
- `push-to-pull-request-branch`：默认预检分支保护，经典保护或阻塞规则集的分支直接拒绝；非快进失败时回落为指向原分支的新 PR。
- `allowed-files` 是**排他白名单**：补丁里每个文件都必须匹配，否则拒绝（注意它不是“额外允许”）。
- 补丁传输回退：bundle 不可用时用 `git format-patch` / `git am --3way`。

**值得学什么**
- “agent 在隔离工作区里 commit，可信进程把补丁搬到干净 checkout 再推”：比让 agent 直接 `git push` 安全，也天然可以在搬运时做补丁大小、文件数、文件白名单、受保护文件检查。我们 bwrap 内 agent 产出 bundle/patch，host 侧执行器负责推送。
- 配额、draft、分支白名单都是 policy 而不是 agent 参数。
- `max-patch-files`/`max-patch-size`：防止 agent 意外改一大片（例如格式化全仓）。

**不学什么**
- GraphQL 签名提交、组织级 fork 推送等 GitHub 平台细节，暂不需要；普通 `git push` + 分支保护即可。

**来源**：`docs/src/content/docs/reference/safe-outputs-pull-requests.md`

## G4. 受保护文件（供应链防护）

**是什么**：`create-pull-request`、`push-to-pull-request-branch`、`merge-pull-request` 默认检查补丁是否触碰“控制构建、测试、部署或 agent 行为”的文件；创建/推送默认 `request-review`，合并默认 `blocked`。

**关键细节**
- 默认受保护（safe-outputs-pull-requests.md §What is protected）：依赖清单和锁文件（按 basename，任何位置，表格覆盖 npm/Bun/Deno/Go/Python/uv/Ruby/Maven/Gradle/Elixir/Haskell/.NET）；当前引擎的指令文件（Copilot/Codex `AGENTS.md`，Claude `CLAUDE.md` + `.claude/`，Codex `.codex/`）；`.github/`、`.agents/`、`.githooks/`、`.husky/`（前缀）；`CODEOWNERS`、`DESIGN.md`；顶层 `README.md`、`CONTRIBUTING.md`、`SECURITY.md`、`CODE_OF_CONDUCT.md`；**所有顶层 dot 目录**（包括新建的）。`CHANGELOG.md` 默认排除。
- 策略：`request-review`（创建 PR 并提交 `REQUEST_CHANGES` 评审列出受保护文件）、`blocked`、`fallback-to-issue`（不推送，建审查 issue 附补丁）、`allowed`。对象形式支持 `exclude`（basename、前缀、`/` 开头的精确路径 + glob）。
- 仓库级 `aw.json` 的 `protected_files.exclude` 禁止 `*`、`**`、`**/*` 这类兜底模式。
- 表达式值无法识别时按 `blocked` 处理（fail closed）。

**值得学什么**
- 这是我们“风险门禁”的现成清单。尤其是 agent 指令文件（`CLAUDE.md`/`AGENTS.md`/`.claude/`）和 CI 配置：被提示注入的 agent 改自己的指令文件或 CI 是最直接的持久化攻击。v2 应默认把这些列为“需人工审查”。
- 对“自我进化”特别关键：进化产出如果要改 prompt/配置/规则文件，必须走人工审查通道，不能自动合并。
- “无法识别的策略值按最严处理”、“禁止兜底排除模式”：配置层的 fail-closed 细节，可做静态校验。

**不学什么**
- 把顶层 README 也列为受保护，对我们自用仓库可能过严，可按仓库配置排除。

**来源**：`safe-outputs-pull-requests.md` §Protected Files；`threat-detection.md` §Supply Chain Protection

## G5. 合并门禁 `merge-pull-request`（实验性）

**是什么**：agent 可以请求合并 PR，但只在所有配置门禁通过时才执行；合并到默认分支一律拒绝；目标分支必须落在所有者声明的“非关键集成分支”白名单内。执行前对评估时的 head SHA 再验证一次，并持久化决策证据。

**关键细节**（safe-outputs-pull-requests.md §Merge Pull Request）
- `allowed-base-branches` **必填**，只支持 `*`/`**`，禁止纯通配模式（`"*"`、`"**"` 等）；agent 不能提供或放宽；评估时和最终复验时都要匹配。合并到仓库默认分支 always refused。
- 门禁：非 draft、无冲突、必需 status checks、review decision、未解决评审线程、`required-labels`、`required-title-prefix`、`allowed-branches`。
- CI：`required-checks` 中每个检查必须在**被评估的 head SHA** 上为 `success`；missing/pending/skipped/neutral/failed/stale 都阻断。`required-check-apps` 把检查名绑定到 GitHub App ID，否则“仅凭名字不能认证产出者”。编译器拒绝把本工作流自己的 `create-check-run` 作为必需检查（因为 agent 控制它的结论）。
- 审批：任一评审人最新有效的 `CHANGES_REQUESTED` 即阻断；没有 `required-approvers` 时，“没有阻断评审”**不等于**人工批准；`required-approvers` 要求名单中至少一人在该 head SHA 上 `APPROVED`，PR 作者、bot、执行合并的身份不算。
- 授权边界：标签、标题、分支名是过滤条件，**不是**人工授权。
- Caution veto：本次运行检测告警或失败即阻断；还会扫描 PR 体、标签、所有评审正文里以往的威胁检测/检测引擎错误/受保护文件通知和 `[!CAUTION]`，任何批准、通过的检查、标签都不能清除；证据缺失或畸形 fail closed。
- 修订绑定：合并 API 接收被评估的 head SHA，不匹配即失败且不重试；执行前重查所有策略字段、分支限制、评审证据、必需检查。
- 不确定结果：405/409/422 为确定失败；丢响应、超时、5xx、畸形响应时**不重试变更**，只做一次只读 PR 查询，若显示该 head 已合并则 `reconciled: true`，否则 `merged: null` 未决。
- 决策审计：成功/阻断/staged 决策写入 `merge-pull-request-decisions.jsonl`，含运行 ID、尝试号、结果、固定失败码、最小化证据（仓库、PR 号、head/base 修订、时间戳），`decision_evidence.authorization` 记录策略版本和策略配置的 SHA-256 指纹；不存标题、评审正文、原始 API 错误。
- 证据标记 `data_trust: untrusted`：PR 派生元数据是数据，不是指令。
- 恢复限制：回滚合并是补偿变更，不撤销部署、发布产物、外部效果或数据迁移。
- 毕业条件：同仓/跨仓端到端覆盖、staged 与 live 在所有门禁上一致、已知可合并性误报漏报解决、至少一个发布周期无 schema/行为变化。

**值得学什么**（这一节对我们价值最高）
- 我们的“部署前门禁”应照这个结构写：(1) 评估时锁定 head SHA；(2) 所有检查必须在该 SHA 上通过；(3) 执行前复验；(4) SHA 变了就失败、重新评估，不自动重试；(5) 不确定结果只做一次只读对账，绝不重复执行变更；(6) 持久化决策证据 + 策略指纹到 SQLite。
- “没有反对 ≠ 批准”“标签不是授权”“agent 自己控制的检查不能当门禁”：我们跨家族审查的 APPROVE 回执必须由独立审查者产出并绑定 SHA，执行 agent 自己写的“测试通过”不能当门禁证据。
- Caution veto 的“历史告警不可被后续批准清除”：一旦审查或检测标过高危，只有人工能解除，避免 agent 重试刷掉告警。
- 部署也一样：回滚不撤销外部效果，所以部署门禁应比合并门禁更严。

**不学什么**
- GitHub App ID 绑定检查产出者、跨仓库合并等平台细节，短期不需要。
- 它自己仍标为 experimental；我们只学门禁结构，不追求同等覆盖面。

**来源**：`safe-outputs-pull-requests.md` §Merge Pull Request

## G6. 威胁检测作业（相当于独立安全审查）

**是什么**：agent 作业结束、产物缓冲后，一个独立作业下载产物，用带安全系统 prompt 的 AI 引擎（可另配引擎）分析 prompt 注入、密钥泄漏、恶意补丁，并可串接自定义扫描器（Semgrep、TruffleHog、LlamaGuard）。裁决决定 safe outputs 如何执行。

**关键细节**（threat-detection.md）
- **工作流意图取自 activation 作业的 prompt，不取 agent 产物**；activation prompt 不可用则检测失败、safe outputs 被阻断（即使 warn 模式）；**绝不回落**到 agent 自带的 prompt 副本。agent 与激活之间追加的上下文被单独标为不可信运行时输入。
- 检测作业：无写权限、无法访问原 agent 运行态、只看缓冲产物（输出、补丁、上下文），不看活仓库。
- 输出 JSON：`{"prompt_injection": bool, "secret_leak": bool, "malicious_patch": bool, "reasons": []}`。
- 原因码：`threat_detected`；`agent_failure`（检测器执行失败，如供应商故障、模型下线）；`parse_error`（结果无效）。后两者表示**评估不完整**，既不是发现威胁也不是干净。
- `continue-on-error`（默认 true，warn 模式）：可复核输出（建 issue、评论、建 PR）加 `[!CAUTION]` 块、标签串和 `<!-- gh-aw-threat-detected -->` 标记；推分支转为审查 PR；**不可复核输出**（合并、关 issue、指派 agent）不执行并报失败。建 PR 时提交 `REQUEST_CHANGES` 评审。`false`（strict）：检测作业失败，safe outputs 全部不执行。
- 引擎隔离：检测引擎与主引擎不同时，不继承主引擎的 env、API target、模型别名，防止供应商 URL/密钥/自定义头流向无关引擎。
- 独立预算：`max-ai-credits` 默认 400，与主 agent 预算分开；检测作业超时默认 10 分钟。
- 自定义引擎做检测时：沙箱只提交候选报告，**只有 host 在沙箱运行成功并对原始证据做资格检查后才写最终裁决**。
- 检测有输出但无裁决时 conclusion 发警告；可选 `[aw] Detection Runs` 跟踪 issue。
- npm 锁文件校验：只取元数据、不发补丁内容、不跟随重定向，离线比对 `version/resolved/integrity`；匹配只说明元数据一致，不说明包安全。

**值得学什么**
- 这就是我们“跨家族审查”的安全版本，几条规则应直接采纳：
  1. 审查者看到的“任务意图”必须来自编排器渲染的原始任务，而不是执行 agent 自述的目标（防止被注入后的 agent 改写目标再让审查者按假目标放行）。
  2. 审查者执行失败或输出不可解析 = “评估不完整”，不能当 APPROVE；我们 Codex 6 次全 REVISE（RESEARCH_LOG §1）这类结果也要区分“真 REVISE”和“解析失败”。
  3. 审查者只看产物（diff、日志、结构化输出），不给写权限、不给执行 agent 的运行态。
  4. warn/strict 两档：warn 时只放行可人工复核的输出（建 PR、评论），不可逆操作（合并、部署、关单）一律不执行。
  5. 审查预算与执行预算分开。
  6. 最终裁决由 host 写，审查 agent 只提交候选报告。
- 结构化裁决字段（布尔 + 原因列表）便于门禁程序判断。
- AI 审查 + 确定性扫描器（密钥扫描、SAST）串联，确定性部分先跑。

**不学什么**
- 默认用同一家族引擎做检测（`Detection uses the same AI engine as the workflow`）。我们的核心是**跨家族**审查，这一点我们更严，保持。

**来源**：`docs/src/content/docs/reference/threat-detection.md`；`architecture.mdx` §Threat Detection Pipeline

## G7. 输入完整性过滤（integrity）与内容净化

**是什么**：两道输入防线。完整性过滤：MCP 网关拦截 GitHub 工具调用，按作者信任和合并状态给每条内容定级，低于 `min-integrity` 的内容在 agent 看到之前被移除。内容净化：激活阶段把事件文本做 @提及中和、bot 触发词转义、XML 标签转括号、URI 过滤、控制字符剥离、大小截断。

**关键细节**
- integrity.md 等级：`merged`（已合并 PR、默认分支可达提交）> `approved`（OWNER/MEMBER/COLLABORATOR、公开仓库非 fork PR、私有仓库全部、可信平台 bot、`trusted-users`）> `unapproved`（CONTRIBUTOR、FIRST_TIME_CONTRIBUTOR）> `none` > `blocked`（`blocked-users`，永远拒绝，不可提升）。公开仓库默认 `approved`。
- 逐项调整：`trusted-users` 提升到 approved；`approval-labels` 提升；`refusal-labels` 降到 none 且覆盖所有提升；可选按反应（👍❤️ 提升、👎😕 降级），反应者自身需达到 `endorser-min-integrity`。被过滤项记录为 `DIFC_FILTERED` 事件。
- 共享名单可由组织变量 `GH_AW_GITHUB_BLOCKED_USERS` 等与工作流名单取并集。
- 内容净化（architecture.mdx §Content Sanitization；command-triggers.md §Context Text）：`@user` → 反引号包裹；`fixes #123` → 反引号；`<script>` → `(script)`；非 HTTPS 或非白名单域名 URL → `(redacted)`；Unicode 同形字归一；0.5MB / 65k 行上限；ANSI 转义剥离。推荐只用 `steps.sanitized.outputs.text`，不直接插 `github.event.issue.body`。
- 输出侧同样净化（safe-outputs.md §Text Sanitization）：HTML 注释移除、邮箱 `@` → `(at)`、bot 提及默认前 10 个保留其余转义（`max-bot-mentions`）、非协作者 @提及转义、`allowed-github-references` 控制跨仓引用避免产生 timeline 条目。
- 域名白名单同时用于出站网络和 URL 净化（network.md §Content Sanitization）。

**值得学什么**
- 按作者信任过滤输入：我们从 issue 读需求时，只把 OWNER/MEMBER/COLLABORATOR（或指定用户）写的正文和评论交给 agent；外部评论默认过滤或单独标为不可信。这是 Symphony §15.5 “按来源过滤”的具体实现。
- `refusal-labels` 覆盖一切提升：给人工一个“紧急刹车”标签。
- 输入净化 + 输出净化：agent 产出的评论/PR 体要中和 @提及和 `fixes #N`（防自动关单，正好呼应我们全局规则禁止 `Fixes #N`）、去 HTML 注释（防隐藏指令）、URL 白名单（防数据外泄链接）。
- 同一份域名白名单驱动网络和净化，减少配置漂移。

**不学什么**
- 按表情反应调整信任的机制偏 GitHub 社区场景，自用仓库价值不大。
- MCP 网关拦截实现依赖其 gateway 组件；我们可以在拉取 issue 内容的 adapter 层直接过滤，不需要网关。

**来源**：`reference/integrity.md`；`introduction/architecture.mdx` §Content Sanitization、§Integrity Filtering；`reference/command-triggers.md` §Context Text；`reference/safe-outputs.md` §Text Sanitization、§Mention Filtering

## G8. 沙箱（AWF）与网络出站控制

**是什么**：Agent Workflow Firewall 把 agent 放进容器，接到内部 Docker 网络，iptables 把 HTTP/HTTPS 重定向到 Squid 代理，按域名白名单放行；设置完成后丢弃 iptables 能力。另有 chroot 模式（只读挂载主机系统目录）、Cloud Hypervisor/NVX microVM 运行时。网络默认只放行证书校验、JSON schema、Ubuntu 源。

**关键细节**
- sandbox.md：默认 `sandbox.agent: awf`；关闭需 `features.dangerously-disable-sandbox-agent: true` 且 `strict: false`，strict 模式永远拒绝关闭。
- 运行时档位：`docker`（默认，rootless，网络隔离）、`docker-sudo-iptables`（可访问主机服务端口）、`cloud-hypervisor`、`nvx`（fail-closed、无回落）。原文：默认 Docker 运行时以 runner 用户运行并共享 runner 的 `/tmp`，沙箱逃逸可触及 runner 进程和 token；不可信者可触发的工作流推荐 `nvx`。
- 文件系统：`$HOME`、`$GITHUB_WORKSPACE`、`/tmp` 读写；`/usr`、`/opt`、`/bin`、`/lib` 只读；**Docker socket 隐藏**（agent 不能起容器）。
- 环境变量：`--env-all` + 编译器管理的排除项；凭据排除仍生效。
- `allow-host-ports` 拒绝 22、3306、5432、6379、9200 等危险端口。
- 版本完整性：`sandbox.agent.version` + `checksums-sha256`（校验 checksums 清单），不匹配直接失败，不回落。
- network.md：`network: defaults` / `{allowed: [...]}` / `{}`（全禁）；`blocked` 优先于 `allowed`；子域自动匹配；可限定 `https://` 或 `http://`；生态标识符（`python`、`node`…）；引擎域名集**不含** npm/PyPI，选了引擎不等于开放包仓库；provider 托管的 web search/fetch 不受 `network.allowed` 约束，需单独 `hosted-web` 策略。
- architecture.mdx §MCP Gateway：挂载进 agent 容器的 gateway agent ID “应视为设计上已泄漏”，安全依赖底座隔离、网络策略和分阶段权限分离。

**值得学什么**
- 我们已有 bwrap，但缺一个“出站域名白名单”。可以在 bwrap 里用 `--unshare-net` + 本地 HTTP 代理（只放白名单域名）实现同样效果，不需要引入 AWF。
- “默认 deny、显式开放、生态分组”的配置形状；“引擎域名 ≠ 包仓库域名”的区分。
- “沙箱不可用时 fail closed、不回落到无沙箱”（与 Symphony 附录 A “不静默降级”一致）。
- 隐藏 docker socket、排除凭据 env、危险端口黑名单：可做成 bwrap 启动参数的契约测试。
- “沙箱内的任何标识符都视为已泄漏”的心态：不要用沙箱内可见的 token 做安全边界。
- provider 托管 web 工具绕过本地网络策略：我们给 Claude/Codex 开 web 搜索时同样要单独控制。

**不学什么**
- microVM、Squid、SSL bump、ARC DinD 等重型基础设施，单机 Python 系统不需要；bwrap + 网络命名空间 + 小代理即可。

**来源**：`reference/sandbox.md`；`reference/network.md`；`introduction/architecture.mdx` §AWF、§MCP Gateway

## G9. 密钥脱敏

**是什么**：上传产物前扫描 `/tmp/gh-aw` 下所有文件，替换已知密钥值；以 `if: always()` 执行，失败的运行也会脱敏。

**关键细节**
- architecture.mdx §Secret Redaction：从工作流 YAML 收集 `secrets.*` 引用；**精确字符串匹配（不是正则）**防注入；显示前 3 个字符 + 星号便于排查；支持自定义 `secret-masking` 步骤。
- threat-detection.md：检测作业有两轮脱敏（firewall 日志收集后、使用量文件生成后），脱敏失败或跳过会阻断发布，即使 `continue-on-error`；Actions 控制台掩码不会清理可下载产物内容。
- open-telemetry.mdx：OTLP 头凭据（≥4 字符）在导出 span 前掩码，含 Base64 Basic、解码后的密码、JSON 转义值；历史运行已泄漏的需要轮换，更新脱敏不会清理旧产物。

**值得学什么**
- 我们落盘的回执、日志、审查报告、自进化记录都可能带密钥；应在写入持久位置前统一做“已知密钥值精确替换”，失败则不写（fail closed）。
- “脱敏失败阻断发布”与“掩码不覆盖产物”这两条值得写进契约测试。

**不学什么**
- 无。实现很轻，适合直接做。

**来源**：`introduction/architecture.mdx` §Secret Redaction；`reference/threat-detection.md`；`reference/open-telemetry.mdx`

## G10. Work Queue：Git 账本队列，恢复靠运行事实而不是时钟

**是什么**：原生队列，权威状态是 `work-queue` 分支上的 `work-queue.jsonl` 事务日志（协议 v5），优先级 + FIFO + 任务依赖。记录类型：Work（不可变任务定义）、Claim（一次尝试）、Dispatch（一次 worker 启动）、Completion、Release。没有任何决策读取时钟。

**关键细节**（work-queue.md）
- Work 状态：`available`、`claimed`、`completed`、`cancelled`。Dispatch 状态：`reserved → started → bound → closed`。每个被取消的 Claim 使 `attempts+1`；达到 `max_attempts` 时**同一提交**把 Work 取消为 `attempts_exhausted`。原文：No decision reads a clock: there is no expiry, backoff, observation age, or deadline.
- 权限：对队列分支的写权限是唯一权威；每个作业按编译进去的角色写（producer、dispatcher、worker、reconciler、projector）；重放时检查哪个角色可以发布哪种操作、worker 只能结算绑定到自己运行尝试的 Dispatch。**agent 只拿只读快照，从不拿队列写凭据**；agent 的队列工具只“暂存意图文件”，由 agent 之后的可信步骤发布。
- 配置（`aw.json`）：`concurrency`（每池非关闭 Dispatch 上限，默认 1）、`pending_limit`（默认 4096）、`retry.max_attempts`（默认 1 = 不重试）、`pools.<name>.per_account_limit`（按 `fairness_key` 的公平上限）、`frequency`（调度器频率）。
- 调度：按优先级（1 最高）再按提交顺序；前置 Work 全部 completed、Issue/PR 依赖为 `ready` 才可调度。启动失败 → `Release{launch_failed}`，Work 回池。
- Claim 范围效果：safe output 只在 Claim 打开、Dispatch 绑定到本次运行尝试、finish 结果为 `completed`、目标仓库等于 profile 的效果范围时执行，否则 `E004` 拒绝。已执行效果追加到 `work-queue.effects.jsonl`，之后一次 `finish` 提交写 Completion（效果 >4096 字节截断并告警）。**效果先于 finish 提交；中间中断则下次尝试可能重复效果——worker 必须幂等**。前驱的效果作为 `result_refs[].descriptor` 传给后继。
- 恢复表（§Recovery，“driven by GitHub run state, never by elapsed time”）：派发请求失败 → `Release{launch_failed}`；worker 运行结束仍有打开的 Claim → `Release{worker_terminated}`；绑定的运行已完成或被删 → 定期维护写 `Release{run_terminal}`/`Release{run_missing}`；启动从未记录 → 由预留该 Dispatch 的派发器运行尝试判定；运维 → `Release{operator}`/`WorkCancellation{operator}`。迟到的 worker 发现 Claim 已关闭，无法完成。
- 发布：compare-and-swap 写分支头，最多 8 次（`cas_exhausted`）；按请求 ID 幂等，重复提交同一 Work ID 是 no-op。
- 检查点：日志超过 512 行写 checkpoint，只保留在途工作及其依赖；请求 ID 去重至少保留一个检查点间隔（最近 4096 个）。
- Tracker 投影：Issue/Project 只是**镜像，尽力而为，永不让作业失败**，账本权威。维护者关 issue = 取消/释放；有写权限者评论 = `WorkSteer`（每任务最多 8 条、每条 1024 字节，超长拒绝不截断），从下一次尝试生效，运行中的尝试保持原指令。只认投影器自己账号写的标记，复制标记无效。
- 运维命令：`replay`、`stats`、`state`、`inspect`、`submit-work`、`cancel-work`、`release`、`clear --dry-run`（交互确认，CI/非 TTY 拒绝）、`compact`、`graph`。
- 可观测：`work_queue.read/publish` span，`queue.id` 为哈希，不导出负载和 ID。错误码表：`unsupported_protocol`、`cas_exhausted`、`work_queue_pending_limit`、`claim_scope_invalid`、`run_binding_conflict`、`attempts_exhausted` 等。

**值得学什么**
- **恢复靠运行事实，不靠时钟/租约年龄**：与我们全局规则“查那件事本身的状态（真实的锁、进程、远端记录），不从旁边的记录推断”完全一致。v2 认领接管条件应是“持有进程已不存在 / agent 运行已结束”这类事实，而不是“租约过期 N 分钟”。（Symphony 的 stall timeout 是时钟判定，两者可结合：时钟只用来触发“去查事实”，不直接判定死亡。）
- Work / Claim / Dispatch 三层：任务定义不可变、每次尝试一条 Claim、每次进程启动一条 Dispatch；`attempts` 达到上限在同一事务内终结为 `attempts_exhausted`。这正好替代我们的熔断计数。
- “效果先于 finish → worker 必须幂等”是诚实的设计声明。我们也应在文档写明哪一步是提交点、中断后会重复什么，并给每个外部写配幂等键（如 PR 分支名、评论隐藏标记）。
- Claim 绑定运行尝试：迟到的旧进程不能完成已被释放的单——防止“僵尸 worker”覆盖新结果。我们 SQLite 里每次尝试应有 `attempt_id`，所有结算都校验它。
- 镜像尽力而为、账本权威：GitHub 上的 label/评论只是展示，失败不影响核心状态。
- 人工 steer 只影响下一次尝试：避免中途改指令导致状态不一致。
- 运维命令清单（含 `clear --dry-run`、非 TTY 拒绝破坏性操作）可直接作为我们 CLI 的设计参考。

**不学什么**
- 用 Git 分支 + CAS 存账本是为了在无状态的 Actions runner 之间共享状态。我们是单机，SQLite 事务就够了，不必把权威状态放进 Git。
- 无退避（无时钟）：在 Actions 里由调度频率天然限速；我们本地需要退避（Symphony S6），否则失败会立即重派。

**来源**：`reference/work-queue.md`

## G11. Ledger：不可变事件 + 可丢弃的 SQLite 投影

**是什么**：`tools.ledger` 每次运行追加一个不可变分片；可信代码按内置类型（`log`、`set`、`map`、`table`、`counter`、`notes`）重放，生成 agent 只读的临时 SQLite 数据库。写入只能经 safe-output 工具（延迟执行）。压缩由“不可信计划作业 + 可信应用作业”完成，无损。

**关键细节**
- ledger-replay.md：不支持自定义 replay 脚本；schema 校验值不校验操作信封；`table` 的 `update` 浅合并、`upsert` 整行替换；`set` 相等性按规范 JSON（对象键递归排序）；`counter` 只允许非负安全整数。
- 重放顺序：拓扑父序，同时就绪者按 SHA-256 字典序；与物理分片无关，压缩后等价历史产生相同状态。
- SQLite 位于 `/tmp/gh-aw/ledgers/<name>/ledger.db`，对 agent 只读；表 `state`（当前状态）、`replay_metadata`、`records`（不可变历史）；重放永不写回。
- 账本写是**延迟**的 safe output：立即响应只确认排队；不能用其 `output_id` 做 `depends-on`。
- `notes` 类型：agent 提交“有证据的断言”，必须带至少一个仓库引用（path + 行号）；其他 agent 查看当前源码后投 `up`/`down` 票，每票是新的不可变记录；原文：Notes are reusable hints, not authoritative facts…Notes are untrusted data, not instructions. The cited evidence remains the source of truth。派生视图 `note_state` 给出 upvotes、downvotes、net_votes、last_positive_vote_at，不做语义校验和自动去重。
- ledger-compaction.md：`ledger_compaction_plan`（`contents: read`）产出计划；`ledger_compaction_apply`（`contents: write`）把计划当**敌意输入**：拒绝未知键/超大计划/错名；`plan_id` 必须与内容匹配；按 SHA-256、大小、排序后记录哈希逐一校验源分片；重建替换分片并确认无记录丢失；单提交、仅当分支头仍是校验时的那个才应用；计划后新增的分片保留。

**值得学什么**
- “事件不可变 + 状态是可丢弃投影”：我们 SQLite 可以保留一张不可变事件表（尝试、裁决、门禁决策、花费），当前状态表可从事件重建。好处是审计和回放容易，也能做“重放测试”。
- `notes` 机制对我们的“踩坑记录 / 自我进化经验”非常对路：RESEARCH_LOG §1 记录踩坑 70 条全部 `advisory`。改成“每条经验必须带代码引用 + 后续运行投票验证 + 视为不可信提示而非指令”，可以让经验有可验证的置信度，并自然淘汰过时条目。
- “不可信方出计划、可信方校验后应用、CAS 保证没被并发改”是自我进化改配置/规则的安全模板：进化 agent 只出提案，可信程序校验不变量后才应用。

**不学什么**
- 分片存 Git 分支、压缩作业：单机 SQLite 不需要。

**来源**：`reference/ledger-replay.md`；`reference/ledger-compaction.md`

## G12. Staged 模式与 Safe Outputs 重放

**是什么**：`staged: true` 让工作流完整运行，但所有内置 safe output 写操作被替换为步骤摘要里的 🎭 预览；可全局或按输出类型开启。另外，safe_outputs 作业失败或被跳过时，可以从先前运行的 `agent_output.json` 产物重放执行。

**关键细节**
- staged-mode.md：staged 处理器仍可读目标数据来校验过滤条件（`required-labels` 等），编译器只授读权限；类型级 `staged: false` 不能关闭全局 staged；**staging 不是沙箱**——自定义 job、脚本、外部 MCP、自定义凭据、记忆/缓存持久化需单独控制；staged 运行不创建 steering issue（不得有 API 副作用）。
- safe-outputs.md §Replaying：经 Agentic Maintenance 工作流，输入运行 URL/ID，`apply_safe_outputs` 下载 `agent_output.json` 按原样执行；需要精确 `admin` 或 `maintain` 权限。
- safe-outputs.md §Continuation：“The agent output is bound to the producing run attempt. Re-running only the publishing job cannot resend an earlier request.”（续跑请求不可通过重跑发布作业重复发送。）

**值得学什么**
- 新能力上线先 staged：与我们全局规则“新能力用配置开关且默认关闭”一致。v2 每个写类型都应有 `staged` 开关，产出“本来会做什么”的预览回执，跑几轮确认后再打开真实写。
- 意图与执行分离后，执行失败（API 瞬时错误、门禁阻断）可以人工批准后重放，而不必重跑昂贵的 agent。
- 但不可重复的操作（续跑派发）要绑定原始尝试，防止重放导致重复。

**不学什么**
- 无。直接采纳。

**来源**：`reference/staged-mode.md`；`reference/safe-outputs.md` §Staged Mode、§Replaying、§Continuation Requests

## G13. 续跑请求与跳数预算（防级联）

**是什么**：`request-continuation` 让 agent 记录“本轮预算外还剩的工作”；配置 `route` 后可变成一个新任务（队列后继、需人工批准的 issue 门控后继、或派发另一个工作流）。目的地和跳数预算来自编译配置，不来自 agent。

**关键细节**（safe-outputs.md §Continuation Requests）
- `route: workqueue | issue | dispatch`；`max-depth` 1–16，默认 1；每次自动跳转消耗 1；续跑运行的预算取自身与收到的剩余值中较小者；预算耗尽时请求仍记录但不启动任何东西。
- `issue` 路由：后继只有在有 write/maintain/admin 权限的用户把审批 issue **以 completed 关闭**时才调度；以 not planned 关闭或 bot 关闭不算批准；issue 门控的后继没有自动预算，每跳都需批准。
- 威胁检测告警、检测失败、全局授权拒绝都阻断交接；staged 只预览。
- 派发接收方收到 JSON `{"version":1,"message":...,"remaining":n,"source":{...}}`，`message` 视为不可信上下文。
- rate-limiting-controls.md：`assign-to-agent`、`dispatch-workflow` 默认 max 1，“The default max of 1 ensures linear progression”；agent 指派之间硬编码 10 秒延迟、派发之间 5 秒延迟，不可关闭。

**值得学什么**
- 我们的 agent 有时会说“剩下的下次做”或想拆子任务。给它一个结构化 continuation 出口 + 系统控制的跳数预算，能防止任务无限自我续命或指数扩张。
- “需人工以特定方式关闭 issue 才算批准”是把人工审批嵌进 GitHub 原生操作的简单做法。
- 续跑消息对接收方是不可信上下文，不覆盖接收方配置。

**不学什么**
- 跨工作流派发是 Actions 概念；我们对应的是“在 SQLite 里新建一条子任务”，不需要 dispatch 机制。

**来源**：`reference/safe-outputs.md` §Continuation Requests；`reference/rate-limiting-controls.md`

## G14. 成本管理：AIC、每次/每日上限、预算提醒、零成本跳过

**是什么**：以 AI Credits（1 AIC = $0.01）为统一成本单位；默认每次运行 1000 AIC、每工作流每日 5000 AIC；接近预算时向 agent 注入提醒；能用确定性工具判断时在 pre-activation 直接跳过 agent。

**关键细节**（cost-management.md、sandbox.md、rate-limiting-controls.md）
- 首句原则：If a task can be solved using deterministic tools, use deterministic tools.
- 默认护栏：agent 步骤 20 分钟、agent 作业 60 分钟、检测作业 10 分钟、每次 1000 AIC、每工作流每 24 小时 5000 AIC；`max-turns` 默认 500；AWF 硬上限 10,000 AIC，超出则夹到硬上限。
- `max-turns` 预算与子 agent 共享，并行 worker 不获得独立预算；确认预算耗尽时停止重试。
- 每日上限：汇总同一工作流过去 24 小时所有运行；**历史不完整、API 永久失败或配额受限时停止激活，而不是用部分数据报告“未超”**；缺失的用量产物不等于零用量，除非完整作业元数据确认所有 AI 作业被跳过；无法解决的用量按每次最大值估算。手动、斜杠命令、`workflow_call` 运行跳过每日护栏（“never blocks intentional actions”）。
- 预算提醒（`sandbox.agent.token-steering`）：跨过 AIC 预算或运行截止时间的 80/90/95/99% 时，在下一个模型请求中附加提醒，说明剩余量和应做什么；约剩 5 个请求或 5 分钟时再提醒一次；每个会话只发最新一条。
- 跳过 agent：`skip-if-match` / `skip-if-no-match`（GitHub 搜索条件）在 pre-activation 运行；需要脚本判断时在 `steps:` 里往 `$GH_AW_SAFE_OUTPUTS` 写 `noop`，引擎不启动，不产生 AI 费用。
- 触发频率风险表：`push`/`check_run` 高、`pull_request`/`issues` 中高、评论中、`schedule`/`workflow_dispatch` 低。
- 准入服务（admission）：外部权威服务按规格给 AIC 额度，`on_outage: block|ignore`，明确拒绝或无效批准一律阻断。
- 统计口径：`gh aw logs --json` 中未知成本为 `null`，分组总和中任一为 `null` 则总和为 `null`；episode 级聚合按显式 `episode_id`，不靠推断拼接。
- 路由选择器不绕过模型倍率上限：按实际解析出的具体模型计费和判定。

**值得学什么**
- 我们已有零 token 预检，可以对齐其两档：搜索条件类（最便宜）+ 脚本判断类（写 noop 后退出）。
- 每次 + 每日双上限，且**不完整数据时 fail closed**、未知 ≠ 0：直接修 RESEARCH_LOG §1 记录的 `cost_known` 全 0 问题——在成本未知时，熔断应当按保守估计而不是当作 0。
- 预算阈值提醒注入：让 agent 在 80%/90% 时主动收尾、写交接，而不是被硬切。我们可以在 agent 适配器里实现（下一轮 prompt 附加提醒）。
- 人工主动触发不受每日护栏阻挡：区分“自动触发”和“用户明确要求”。
- 审查预算与执行预算分开（与 G6 一致）。

**不学什么**
- AIC 依赖 AWF 价格目录；我们直接按各家 token 单价换算美元即可，不引入额外单位。
- 准入服务对单机自用过重。

**来源**：`reference/cost-management.md`；`reference/sandbox.md` §Token steering；`reference/rate-limiting-controls.md` §Daily AI Credits Guardrail

## G15. 并发控制与防失控

**是什么**：两级并发组：每工作流（按 issue/PR/分支区分）和每引擎（默认同一引擎全局只跑一个 agent 作业）；bot 账号产生的事件不触发工作流；高风险输出默认 max 1；硬编码延迟；按用户限流；`stop-after` 截止。

**关键细节**
- concurrency.md：issue 触发 `gh-aw-<workflow>-<issue>`（不取消进行中）；PR 触发按 PR 号且新提交取消旧运行；默认 `queue: max`，连续触发排队而不是丢弃；`conclusion` 作业有独立并发组、不取消、按序；`job-discriminator` 防扇出时互相取消；safe_outputs 可用 `concurrency-group` 串行化，避免重复建单。
- rate-limiting-controls.md：`github-actions[bot]` 不触发事件，防无限循环；`user-rate-limit`（每窗口 1–10 次，默认豁免 admin/maintain/write）；`stop-after: +48h`。
- command-triggers.md：斜杠命令必须是首词；`slash_command` 与 `bots:` 组合会编译告警（bot 评论可能占满并发槽）。

**值得学什么**
- “同一 issue 串行、不同 issue 并行”的并发键设计，对应我们 SQLite 认领的唯一约束（issue 级互斥）。
- 每引擎全局并发：对应我们每个 agent 家族的额度/速率限制。
- 自己产生的事件不能再触发自己：我们改成事件驱动后（RESEARCH_LOG §2），必须过滤机器人自身产生的评论/标签事件，防自激。
- 排队不丢弃（`queue: max`）vs PR 新提交取消旧运行：按事件类型选择语义。

**不学什么**
- 依赖 Actions concurrency 原语；我们用 SQLite 唯一约束 + 认领实现同等语义即可。

**来源**：`reference/concurrency.md`；`reference/rate-limiting-controls.md`；`reference/command-triggers.md`

## G16. 引擎抽象与第三方 agent 接入

**是什么**：统一的 `engine` 配置（id、model、version、env、args、command、harness、durable）覆盖 Copilot/Claude/Codex/Gemini/Pi/Agy；第三方 agent 通过一个 Markdown 引擎定义文件（`engine.behaviors`：安装、配置、执行、日志解析）导入，不改 gh-aw 二进制。

**关键细节**
- engines.md：功能对照表（`max-turns`、web-fetch、MCP、命令白名单、durable 等）；Codex 能禁用 shell 但不能强制命令白名单；Agy 拒绝不支持的工具限制而不是忽略。
- 版本：编译器固定 CLI 版本；**发布冷却期默认 3 天**（`engine.cooldown`），比冷却期新的版本编译失败；npm 装的引擎经 `NPM_CONFIG_MIN_RELEASE_AGE` 强制。
- durable 会话：按引擎保存会话文件（Claude 用 `--resume <id>`，Codex 用 `exec resume <id>`）；原文：恢复的历史只是元数据，不当指令；durable 模式跨运行复用可能被攻击者影响的历史，不可信数据指导只是建议、不是强制隔离。只恢复会话文件，不恢复工作区、凭据、未完成阶段或“恰好一次”的工具执行。
- third-party-agent.md：导入的定义是可执行配置，需审查安装命令、权限、网络、密钥处理、工具限制和解析器；“process exit zero alone does not prove task completion”；Python 依赖必须完整哈希锁定（`pip install --require-hashes --only-binary=:all:`）；密钥保持在 agent 沙箱外，无法满足的凭据/端点/限制要显式失败。
- 检测引擎与主引擎不同则不继承主引擎 env（见 G6）。

**值得学什么**
- 这正是 RESEARCH_LOG §2 结论 2 要的“接 agent 的方式从写死换成适配器”：每个家族一份声明式定义（安装/调用/日志解析/能力矩阵），核心按能力矩阵决定能开哪些限制；不支持的限制要报错而不是静默忽略（Agy 的做法）。
- “退出码 0 不等于任务完成”：完成判定必须看结构化产出（safe outputs/noop）。
- 发布冷却期：自动升级 agent CLI 时等 N 天，防供应链投毒，开销很低。
- 会话恢复的风险声明：跨运行恢复会话 = 跨运行提示注入通道；我们若做会话续用，应把恢复内容标为不可信。

**不学什么**
- 编译到 Actions lock 文件的整套机制。

**来源**：`reference/engines.md`；`reference/third-party-agent.md`

## G17. 模型路由

**是什么**：`model: router` 让每次运行（不是每条消息）按任务选择模型和推理强度；有 `router/economy|balanced|robust` 三档；可给候选清单；运行后用 `gh aw audit` 查看实际选中的模型、强度和成本。

**关键细节**（model-routing.md）
- 原文：Routing chooses a model and reasoning effort for each run, not for each message；实验性，不保证成功也不封顶花费。
- `allowed-models` 候选清单不限制子 agent；要限制所有请求需用模型策略。
- 无合格模型在路由表中时，确定性回落到最高档合格模型。
- 选择结果记录为 `model.resolution` 事件；审计中区分分类器开销、选中模型成本、偏离流量。
- 检测作业保留轻量 `detection` 默认模型，不参与路由，除非显式选 `auto`。

**值得学什么**
- 每次运行选一次模型并**记录选择与成本**，便于后续用实验（G18）比较；我们的 `policy_manifest.json` 写死模型名（RESEARCH_LOG §1），可以改为“按任务风险/规模选档位 + 记录实际模型”。
- 审查/检测作业的模型选择与执行作业解耦。

**不学什么**
- 依赖 AWF 路由表和 Copilot 模型目录的分类器；我们可以先用确定性规则（按改动规模、风险标签选档位），不需要 ML 分类器。

**来源**：`reference/model-routing.md`

## G18. A/B 实验（自我进化的评估框架）

**是什么**：frontmatter 声明实验和变体，每次运行在激活作业选一个变体注入 prompt；`gh aw experiments analyze` 按指标比较变体，输出 `EXTEND`/`PROMOTE`/`REJECT`/`INCONCLUSIVE`，但**不会自动推广**变体或修改工作流。

**关键细节**（experiments.md）
- 富对象字段：`variants`、`description`、`hypothesis`、`metric`（`eval:<id>`、`grader:<id>`、`adoption:accepted`、原生指标）、`secondary_metrics`、`guardrail_metrics`（带阈值）、`weight`、`min_samples`、`start_date`/`end_date`、`issue`。
- 原生指标：`aic`、`token_count_per_run`、`run_duration_ms`、`success_rate`；**缺失用量证据 = 不可用，不是零**；不完整运行不可用。
- 分配：默认选使用最少的变体（平局随机）；有 `weight` 则加权随机；窗口外返回控制组且不计数。状态存于 `experiments/<workflow>` 分支（或 cache、broker）。
- 阶段严格分开：Assignment → Observation → Analysis → Readiness → Decision → Promotion；命令只做到 Decision。
- 决策规则：`PROMOTE` 需统计证据 + 超过 `minimum_effect` + 全部护栏通过；`REJECT` 需护栏失败或有实质退化证据；未证明的候选不自动视为有害；护栏指标优先于主指标（例：主指标 +12%，工具失败护栏 FAIL → `REJECT (guardrail_failed)`）；护栏观测缺失或样本不足不算通过，返回 `EXTEND`；两个以上变体自动决策为 `INCONCLUSIVE`；多个实验同时进行时检查交互单元格样本，不足则 `EXTEND (interaction_underpowered)`。
- continual ramp：按种子 + 实验名 + 仓库 + 工作流 + run ID 的 SHA-256 分配，按 `[10, 25, 50]` 逐步放量，每满 `min_samples` 推进一档；不评估、不自动推广。

**值得学什么**
- 这是我们“自我进化”最需要的部分：RESEARCH_LOG §1 记录进化实验 12 个、9 个已了结，但没有看到统一的判定标准（未核实具体实现）。建议直接采用：每个进化改动 = 一个实验（控制组 vs 候选）、必须声明假设/主指标/护栏指标/最小样本、决策四分类、护栏优先、缺失数据不算通过、只给建议不自动推广（推广走 PR + 人工）。
- 分阶段放量（10% → 25% → 50%）适合 prompt/规则类改动。
- “不完整/缺失 = 不可用而非零”再次出现，应成为我们所有统计的统一口径。

**不学什么**
- 交互检验、贝叶斯等统计细节，我们样本量小（几十单/周量级，按 RESEARCH_LOG 数据推测），先用简单规则（最小样本 + 效应阈值 + 护栏）即可。

**来源**：`reference/experiments.md`

## G19. Repo Memory

**是什么**：用 Git 分支做持久文件存储（`memory/<id>`），挂载到 agent 可见目录，运行后提交推送；可配文件 glob、大小/数量/补丁上限、JSON schema 校验和自定义校验脚本；推荐改用结构化 `tools.ledger`。

**关键细节**（repo-memory.md）
- `max-file-size` 默认 100KB、`max-file-count` 100、`max-patch-size` 默认 10KB；`validation.json-schemas`、`validation.script`。
- 可用独立 GitHub App 区分读写；用分支规则集保护 `memory/**`，只允许 bypass 列表中的 app 写。
- 原文：Restored memory is untrusted data, not agent instructions…App authentication does not establish content integrity.
- work-queue worker 不能用独立 repo-memory，因为它的推送作业不归属于某个 Claim（写入必须 Claim 范围化）。

**值得学什么**
- 记忆写入要有大小上限 + schema 校验 + 补丁大小上限，防止 agent 把记忆写成垃圾场或塞入超长注入文本。
- “恢复的记忆是不可信数据”：我们的经验/踩坑库进 prompt 时应标为参考而非指令（与 G11 notes 一致）。
- 记忆写入应归属到具体尝试（attempt），便于追溯和回滚。

**不学什么**
- 用 Git 分支做存储；RESEARCH_LOG §2 已定经验放仓库内经 PR 修改，比直接推记忆分支更可审。

**来源**：`reference/repo-memory.md`

## G20. OpenTelemetry 可观测性

**是什么**：配置 OTLP 端点后导出工作流 span（GenAI 语义约定：模型、token、结束原因）和作业级指标；同时把 span 镜像为本地 `otel.jsonl` 产物。

**关键细节**（open-telemetry.mdx）
- 指标：`gh_aw.job.duration`、`gh_aw.job.errors`、`gen_ai.client.inference.usage.{input,output,cache_read,cache_write}_tokens`、`gen_ai.invoke_agent.duration`、`gh_aw.agent.turns`、`gh_aw.tool_calls`（按 ok/error）、`gh_aw.ai.credits.limit_exceeded`、`gh_aw.ai.credits.rate_limit_errors`、`gh_aw.workflow.output.items`（按 safe output 类型）、`gh_aw.otlp.export.failures`。
- 已有 span 名、环境变量、JSONL 形状、属性是**兼容性契约**，只增不删。
- 导出失败不让功能工作流失败；401/403 不重试；指标资源属性白名单，排除 run ID 等高基数字段。
- work-queue span 只导出计数和哈希后的 `queue.id`，不导出负载、ID。

**值得学什么**
- RESEARCH_LOG 原则允许采用 OpenTelemetry 开放标准。v2 观测直接用 GenAI 语义约定字段，指标名单可参照上面这份（耗时、错误、token 分类、turn 数、工具调用成败、预算超限、按输出类型计数）。
- 本地 JSONL 镜像 + 可选远端导出：单机先落本地，后续再接后端。
- 观测失败不影响核心（与 Symphony S12 一致）；遥测中不放负载和密钥。

**不学什么**
- Sentry/Azure Monitor 适配细节。

**来源**：`reference/open-telemetry.mdx`；`reference/work-queue.md` §OpenTelemetry

## G21. 命令触发与交互反馈

**是什么**：`slash_command` 触发器在 issue/PR/评论中响应 `/my-bot`；命令必须是首词；默认给触发评论加 👀 反应并发布开始/完成状态评论；可选集中式分发器统一路由所有命令。

**关键细节**（command-triggers.md）
- 首词规则防误触发；可多别名；集中式策略生成一个 `agentic_commands.yml` 分发并带内置 `/help`。
- 默认 `reaction: eyes`、`status-comment: true`（带运行链接）。
- 上下文只用 `steps.sanitized.outputs.text`。
- 命令触发 + bot 列表会编译告警（bot 可能占满并发槽）。

**值得学什么**
- 我们改事件驱动时，人工指令入口可用“首词命令 + 👀 确认 + 单条状态评论”模式，反馈及时且不刷屏；命令解析前先校验评论者权限（gh-aw 在 pre-activation 做角色检查，见 G1）。

**不学什么**
- 集中式分发器是 Actions 工作流拓扑问题，单进程不需要。

**来源**：`reference/command-triggers.md`

---

# 对我们设计的 Top 10 启发（按价值排序）

1. **agent 零写权限，所有外部写都是结构化意图，由可信执行器校验后执行**（gh-aw Safe Outputs，G2/G3）——这是把“被攻陷的 agent 能做什么”压到最小的唯一结构性手段，比在沙箱里给 agent 一个受限 token 更可靠；配额、draft、分支白名单、去重、溯源标记都在执行器里统一实现。
2. **合并/部署门禁绑定评估时的 head SHA，执行前复验，SHA 变了就失败重评；不确定结果只做一次只读对账，绝不重复执行变更；持久化决策证据和策略指纹**（G5）——部署不可撤销，这套“绑定、复验、不盲重试、留证据”是门禁正确性的核心。
3. **跨家族审查的“任务意图”必须取自编排器渲染的原始任务，不取执行 agent 的产物；审查失败或解析失败 = 评估不完整，不是通过；warn 档只放行可人工复核的输出**（G6）——防止注入后的 agent 改写目标骗过审查，也防止审查器故障被当作放行。
4. **受保护文件默认需人工审查：依赖清单、CI 配置、agent 指令文件（`CLAUDE.md`/`AGENTS.md`/`.claude/`）、顶层 dot 目录；`allowed-files` 是排他白名单**（G4）——这是自我进化和提示注入最直接的持久化攻击面，必须由确定性门禁兜住。
5. **单一权威状态 + 每 tick 先对账再派发 + 外部状态变化（关 issue、去标签、改指派）立即停 agent + `claimed` 集合防重复派发**（Symphony S4/S5/S7）——让人工在 GitHub 上的操作成为一等的取消信号，同时消除重复派发。
6. **恢复与接管以运行事实为准（进程/运行是否还在），不以租约年龄为准；每次尝试有 `attempt_id`，迟到的旧 worker 不能结算已释放的单；说明提交点并要求外部写幂等**（G10，配合 S15“副作用后重跑算新尝试”）——直接对应我们“查真实状态而不是旁证”的规则，解决僵尸 worker 和重复副作用。
7. **两类重试分开：continuation 不计熔断，失败按指数退避（有上限），达到 `max_attempts` 在同一事务内终结为 `attempts_exhausted`**（S6 + G10）——Symphony 只有退避没有上限，gh-aw 有上限没有退避，两者合起来才是无人值守下的正确熔断。
8. **成本闸 fail closed：零 token 预检两档（搜索条件 / 脚本写 noop）、每次 + 每日上限、未知用量 ≠ 0、成本统计用 null 表示未知；token 记账用“绝对累计值 + 上次报告值差分”；80/90/95/99% 时向 agent 注入预算提醒**（G14 + S11）——直接修复我们 `cost_known` 全 0 的问题，并让 agent 在预算内主动收尾。
9. **凭据只在 host，子进程 env 白名单化并剥离机密名；沙箱网络默认拒绝 + 域名白名单，同一白名单驱动 URL 净化；沙箱不可用时 fail closed 不降级；输入按作者信任过滤、输出中和 @提及和 `fixes #N`**（S10、G7、G8、G9）——补齐我们 bwrap 之外缺的出站控制和输入来源控制。
10. **自我进化走实验框架：每个改动声明假设/主指标/护栏/最小样本，决策分 `EXTEND`/`PROMOTE`/`REJECT`/`INCONCLUSIVE`，护栏优先、缺数据不算过、只建议不自动推广；经验条目必须带代码引用并由后续运行投票验证，进 prompt 时视为不可信提示；新写能力先 staged 预览**（G18、G11、G12）——让“进化”有可证伪的标准，避免 70 条全 advisory 的经验库无法淘汰。

---

# 未读完 / 未验证

- **github.blog 的安全架构文章未读**；只读了仓库内 `introduction/architecture.mdx`（内容覆盖三层模型、AWF、MCP 网关、检测、净化、脱敏、作业流），推测博客与之重合但未核实。
- **gh-aw 规格文档未读**：`/gh-aw/specs/safe-outputs-specification/`、`work-queue-specification`、`specs/work-queue/README.md`（形式化模型）、`admission-service-specification`、`automatic-model-selection-specification`、`unified-agent-session-specification`。笔记里关于 warn 模式 per-output 规则、合并 schema 的细节只来自 reference 页面。
- **gh-aw `safe-outputs.md`（2657 行）未逐节精读**：精读了总则、CLI 负载、依赖、系统类型、create-issue、标签黑名单、noop、continuation、全局选项、净化、staged、重放；其余 handler（Projects、Discussions、安全公告、check run、dispatch-workflow 细节等）只看了标题。
- `mcp-gateway.md`（2639 行）已下载未读；`sandbox.md` 后半（镜像、BYOK、长构建）、`cost-management.md` 的 admission 与优化后半、`model-routing.md` 模型表、`experiments.md` 的 broker 存储与报告格式均为略读。
- **Symphony Elixir 实现只看了目录结构、README 和 `elixir/WORKFLOW.md`**，未读 `orchestrator.ex` 等源码；“blocked 表只在内存”来自 README 文字；`tracker/memory.ex` 是假 tracker、`specs.check` 校验规格一致性均为按文件名的推测。
- `SPEC.md` 的 §13.7 HTTP API 只读了前半，§17 测试矩阵只读了 §17.8。
- **所有机制均来自文档描述，未在任何环境运行验证实际行为**；两个项目迭代很快（gh-aw 当天仍有提交），以上内容对应文首记录的提交版本。
- 文中对我们系统的现状引用（`cost_known` 全 0、70 条 advisory、12 个进化实验、6 单 paused、Codex 6 次全 REVISE、文件行数）全部转引自 `docs/v2/RESEARCH_LOG.md` 第 1 节，本次未重新核查运行机数据；“进化实验没有统一判定标准”是推测，未读我们的实现。
