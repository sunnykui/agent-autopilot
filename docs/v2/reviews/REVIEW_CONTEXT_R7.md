# 第七轮对抗性审查上下文包（GPT 家族，全新上下文）

> 你所在的目录是 `sunnykui/agent-autopilot` 仓库 `sunnykui/v2-first-principles` 分支的完整副本：v1 的全部代码 + v2 的全部设计文档（`docs/v2/`）。只读，不要修改任何文件，不要联网发送任何内容。
> 你是第一个审查这份规划的 GPT 家族模型。之前 6 轮由 Claude（全新上下文 1 轮）、Gemini（3 轮）和作者自审（2 轮）完成。**先独立形成你自己的判断，再看 `docs/v2/reviews/` 里的旧审查记录**，只用它们避免重复已被正确修复的问题。

## 1. 用户是谁、要什么

用户维护 `agent-autopilot`：在一台云 VPS 上 24 小时运行，自动处理 GitHub issue（分诊 → 写代码 → 跨家族审查 → 合并 → Actions 构建 → 部署 → 线上验证 → 回执 → 复盘进化）。两个目标（用户原话为语音转写，详见 `docs/v2/reviews/REVIEW_CONTEXT.md` 第 1 节）：

1. **达到可以开源、让很多人用的水平**：没问题、又高效又省、质量又高；别人能接入自己的 agent，agent 里能配各种模型。
2. **确定 AI 时代它应该是什么形态**：定时 Python 程序，还是 bot / Orca bot / Hermes agent / Claude Code agent / Codex agent？要能复刻用户整个工作流，包括经验教训和自学习进化。

用户要求从第一性原理出发，先不管现有架构，做完计划再和现有的比；在模型越来越强的背景下，最终形态应是什么；奔着开源应做成什么样。

## 2. 用户拍板的硬约束（审查时以此为准）

- **只学设计，不依赖别人的运行时**（含 GitHub gh-aw、OpenAI Symphony）；可采用开放标准（ACP、OpenTelemetry、Agent Skills）。
- **GitHub 凭据（2026-12-04 / 05 新拍板，文档 v0.7 尚未反映）**：组织**禁用 fine-grained token**；**不要 GitHub App**；**凡是需要组织 owner 审批或用户自己权限做不到的方案一律不做**。用户只有个人 classic token（`repo` + `workflow`，能访问组织全部仓库）。
- 新能力默认关闭、配置开关；不影响现有功能。

## 3. 现状事实

### 3.1 v1（2026-12-03 检查，详见 `docs/v2/RESEARCH_LOG.md` 第 1 节）

- 用户级 systemd 定时器每 3 分钟跑一次 `agent-autopilot dispatch`；业务 Python 约 2.8 万行（含测试约 4.5 万行），26 个子命令，51 个 `extra.*` 配置项；`db.py` 5101 行、`agent_autopilot.py` 4619 行、`sandbox.py` 3788 行。
- 9 天运行数据：原生流水线完成 34 单、暂停 6 单；托管项目 `one2x-video-agent`（`delegated` 模式：仓库自带自治脚本）认领 372 次、Codex 写手 216 轮、约 5.09 亿 token；`cost_known` 全为 0；踩坑记录 70 条全为 `advisory`。
- agent 家族 `claude` / `codex` / `agy` 以字面量写死在多个模块。

### 3.2 真实环境核对（`docs/v2/research/05-real-env-audit.md`，v0.7 已据此修订）

6 个接入仓库全部禁止 fork；组织级有 10 个对所有仓库可见的密钥；有仓库的 `pull_request` workflow 把密钥交给运行 PR 代码的步骤；无 CODEOWNERS、审批数 0；运行机无 docker/podman，bwrap 可用，AppArmor 禁嵌套 userns；运行机 4 vCPU / 15G，CPU 空闲约 98%。

### 3.3 v2 规划之后的最新落地（2026-12-05，v0.7 文档未包含）

为解决“delegated 自治脚本拿着用户全仓 `repo`+`workflow` token 运行”（05 文档现存风险第①条），在 v1 上实现并部署了 **delegated 薄沙箱守卫**（PR sunnykui/agent-autopilot#16，分支 `sunnykui/delegated-thin-guard`，不在你这份副本里），要点：

- 配置 `extra.delegated_isolation: thin`，默认关闭。委派命令在 bwrap 里运行：家目录白名单、`/var` 遮蔽、环境变量白名单；Landlock 限制 TCP 只连配置端口与 broker、只绑定临时端口、隔离抽象 unix socket 与信号。
- **沙箱内没有任何 GitHub 凭据**：`gh` 是垫片，git 走 smart-HTTP 代理，二者都到宿主机 broker；broker 持有 token，按 gh 自身的 flag 表严格解析参数，只允许一个仓库；推送只许 `agent/*` 分支且 `.github` 必须等于当前 base；合并只限经验证的 agent PR 并钉住 `--match-head-commit`；不允许提交 PR review；workflow 只许派发白名单。
- 模型 CLI 家目录每次运行从白名单配置重建（宿主会话记录、shell 快照、状态库、守护进程 socket 不可见；配置脱敏 MCP 与密钥）；模型登录拷入沙箱，运行后只把 token 字段写回宿主（账号字段一致、宿主期间未刷新）。
- 经 4 轮 Gemini 对抗性审查修订；82 个守卫测试；VPS 影子运行与真实 `--dry-run` 通过。
- **当前状态：项目已暂停**。原因：该仓库的流程每个 PR 都要 `claude` + `agy` 双家族审查，而 agy 的登录存在桌面钥匙串（SSH / 沙箱里改读文件令牌）；可用的文件令牌是 Google OAuth，scope 含 `cloud-platform`（等于用户账号的全部 GCP 权限），交进沙箱风险远大于 codex/claude 登录，待用户决定（推荐给沙箱单独用一个无 GCP 权限的 Google 账号）。

这说明 v0.7 里“delegated 宿主过渡模式：专用 bot 账号的单仓库 token”和“开源默认：单仓库最小权限 fine-grained token”**与用户新约束冲突**，现实走的是“宿主 broker 持 token + 薄沙箱”。

## 4. 请你审查什么

阅读：`docs/v2/DESIGN.md`、`docs/v2/PLAN.md`（主审对象，v0.7）；`docs/v2/RESEARCH_LOG.md`、`docs/v2/OSS_LANDSCAPE.md`、`docs/v2/research/01`–`05`；需要时查 v1 代码 `skills/agent-autopilot/scripts/`、`STATUS.md`、`docs/BEST_PRACTICES.md`、`docs/AUTOPILOT_PLAN.md`。

你的角色是**对抗性审查员**：假设这份规划会失败，找出它会怎样失败。不挑措辞，只报会导致目标落空、设计出错、安全事故或开源后没人能用的真实问题。请重点回答：

1. **目标契合度**：这份规划能否同时达成两个目标？“AI 时代该是什么形态”有没有给出站得住的答案（而不是把现有形态换个说法）？在模型越来越强的前提下，哪些设计会很快贬值？
2. **架构与设计**：内核/插件的划分是否合理；模块职责有无缺口或重叠；状态机是否覆盖崩溃、并发、重复认领、v1/v2 并存；是否过度设计（对一个单人维护、开源早期的项目，复杂度是否可承受）。
3. **开源可用性**：别人能否真正接入自己的 agent 和模型、在自己的环境（无 docker、无 GitHub App、无 fine-grained token、组织密钥不可控）里跑起来；首个开源模块选得对不对；上手成本。
4. **与新约束的冲突**：v0.7 中所有依赖 fine-grained token、GitHub App、bot 账号或组织 owner 操作的地方；“宿主 broker + 薄沙箱”是否应成为 v2 的一等设计（而非过渡）；它的边界与残余风险（同 UID、模型登录可外带、per-slot 状态跨运行持久）在 v2 里应如何处理。
5. **计划**：阶段顺序、退出条件是否可验证、18–24 周工作量对单人是否现实、最大执行风险、有没有便宜得多的路径（例如在 v1 上渐进演化 vs. v2 重写）。
6. **安全**：提示注入、供应链、凭据、自我进化被利用的路径。
7. **前 6 轮都没发现的问题**，以及多轮修补后文档是否仍自洽（DESIGN 与 PLAN、各章节之间的残留矛盾）。

## 5. 输出格式

中文，不超过 180 行：

1. **总体判断**（5 行内）：能否达成用户目标；最大的问题；是否可以进入实施；如果只能改一件事，改什么。
2. **新问题清单**：按严重程度（致命 / 严重 / 一般）排序。每条写：问题、依据（文件与章节或代码位置）、为什么会出问题、建议改法。不重复旧审查中已被正确修复的问题。
3. **形态判断**（15 行内）：你认为它在 AI 时代应该是什么形态，与 v0.7 的答案差在哪。
4. **开源路线判断**（10 行内）：先开源什么、怎么让别人 30 分钟内跑起来。
5. **最该砍的 3 件事**、**最该加的 3 件事**（没有就写“无”，不要凑数）。
6. **你没能核实的地方**。
