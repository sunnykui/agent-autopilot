# v2 研究过程日志

> 分支：`sunnykui/v2-first-principles`（基于 `master` `1469144`）
> 原则（2026-12-03 用户拍板）：**只学设计，不依赖别人的运行时**。可以采用开放标准（ACP、OpenTelemetry、Agent Skills 等），因为标准本身不绑定任何一家。
> 时间均为美西时间（America/Los_Angeles）。

## 1. 起点：现状摸底（2026-12-03）

**怎么查的**：从本机经 Mac 跳到运行机 `claude-vps-lightsail`，补上本机 SSH 公钥后直连只读检查。

**查到的事实**（依据见括号）：

- 运行形态：用户级 systemd 定时器 `agent-autopilot-dispatch.timer`，约每 3 分钟执行一次 `~/.local/bin/agent-autopilot dispatch`（`systemctl --user list-timers`）。
- 代码：`sunnykui/agent-autopilot`，公开仓库，0 星，48 个提交，主要集中在约 9 天内（`git log`）。业务代码约 2.8 万行 Python，含测试约 4.5 万行；26 个子命令；51 个 `extra.*` 配置项；最大文件 `db.py` 5101 行、`agent_autopilot.py` 4619 行、`sandbox.py` 3788 行（`wc -l`、`grep`）。
- 测试：干净克隆跑 246 个，2 个失败（`test_round22_all_codex_closures` 为已知旧失败；`TestPreflight.test_usable_means_the_sandbox_would_accept_it_not_that_a_file_exists` 可能依赖本机环境，未细查）。
- 运行数据（`~/.local/state/agent-autopilot/autopilot.db`，2026-11-25 到 12-04）：
  - 原生 issue 流水线 `done` 34 单（videoclaw 24、videoclaw-ops 6、videoclaw-server 4），`paused` 6 单（全部 `non_veto_escalation`）。
  - 认领次数最多的是 `delegated` 托管项目 `one2x-video-agent`（372 次），`delegated_writer`（codex）216 轮，约 5.09 亿 token。
  - `run_history.cost_known` 全为 0，Codex 和 agy 花费没有记录。
  - `run_history` 按状态：`succeeded` 124 次（平均 2.1 分钟）、`failed` 25 次（平均 14.6 分钟）、`published` 24 次（平均 24.9 分钟）、`auto-retry` 4、`waiting_quota` 2、`needs-human` 2（查询：`select status,count(*),avg(duration_ms) from run_history group by status`）。
  - 审查回执：Codex 6 次全 REVISE（平均 3.3 个缺陷）；Claude 4 次 APPROVE、5 次 REVISE。
  - 踩坑记录 70 条，全部 `advisory` 状态；进化实验 12 个，9 个已了结。
- agent 家族写死：`claude`、`codex`、`agy` 字面量散落在 `chef_loop.py`（27 处）、`agent_autopilot.py`（17 处）、`sandbox.py`、`preflight.py`（各 14 处）；模型名在 `policy_manifest.json`。

## 2. 第一轮讨论：形态判断

- 结论 1：核心应保持**确定性程序**（权限、预算、回执、对账），不交给大模型调度。理由：硬不变量必须稳定；轮询判断不该烧 token。
- 结论 2：外面三层要换：触发方式（轮询 → 事件为主、轮询兜底）、接 agent 的方式（写死 → 适配器）、经验存放（主机本地 → 仓库内、经 PR 修改）。
- 结论 3：Orca、Hermes、Claude Code 适合做**入口**（经 MCP 查询和指挥），不适合当核心。

## 3. 第二轮讨论：从第一性原理重新定义目标

- 北极星：**每单人工分钟数**。辅助指标：交付时长（按 P0–P3）、每单花费、漏出缺陷率、周环比改善。
- 六条原理：生成便宜、验证值钱；只写死边界、真相、记忆、度量；安全放进平台；GitHub 即状态与界面；token 换时间；没有考卷的进化就是漂移。
- 与现状对比的最大差距：主线不覆盖“部署 + 线上验证”；安全和状态自造；流程写死；缺账本和考卷。

## 4. 第三轮：开源参考初筛（2026-12-03）

**方法**：WebSearch（extended + standard）初筛 → `gh repo view` 取星数与活跃度 → `gh api` 直读源码文档（Symphony `SPEC.md`、gh-aw `README.md` 与 `docs/src/content/docs/reference/*.md`）。

初筛结果见 [`OSS_LANDSCAPE.md`](OSS_LANDSCAPE.md)。最相关的两个：

- `openai/symphony`：规范（`SPEC.md` 2312 行）+ Elixir 参考实现；与现有 autopilot 架构同构（轮询看板、每单工作区、仓库内 `WORKFLOW.md`、编排器只读）。
- `github/gh-aw`：Markdown 工作流编译成 Actions；safe-outputs、work-queue、ledger、experiments、model-routing、cost（AIC）、OTel、repo-memory、threat-detection。

**用户决定**：只学设计，不依赖运行时（包括 gh-aw 和 Symphony）。

## 5. 第四轮：深读（并行三路）

| 主题 | 范围 | 笔记 |
|---|---|---|
| 编排与安全 | Symphony SPEC 全文、gh-aw safe-outputs / work-queue / ledger / threat-detection / engines / cost / OTel / experiments / model-routing 等 | [`research/01-orchestration-and-safety.md`](research/01-orchestration-and-safety.md) |
| agent 接入、自进化、考卷 | ACP、claude-code-action、OpenHands resolver、Prime Agent、harness-evolve、DGM 等论文、SWE-bench / SWE-rebench / Harbor | [`research/02-agents-evolution-evals.md`](research/02-agents-evolution-evals.md) |
| 部署、验证、可观测 | Argo Rollouts、Kargo、GitHub Environments / OIDC / merge queue / App、Copilot coding agent 安全约束、OTel GenAI、Langfuse、DORA | [`research/03-delivery-verification-observability.md`](research/03-delivery-verification-observability.md) |

## 5.1 补充调研：rust-anything（2026-12-04）

用户问“改用 Rust 性能会不会提升一大截”，并让研究 `erkamyaman/rust-anything`。笔记见 [`research/04-rust-anything.md`](research/04-rust-anything.md)。

- 运行机实测（`journalctl --user -u agent-autopilot-dispatch.service`，24 小时 480 次）：调度单次 CPU 中位数 3.3 秒、P90 4.7 秒，墙钟 6–19 秒，全天 CPU 约 1543 秒（约占 4 核的 0.45%）；`run_history` 成功的运行平均 2.3 分钟、开出 PR 的平均 27.5 分钟；Python 启动 0.23 秒、约 40MB。
- 结论：瓶颈在模型、CI、GitHub 接口，不在语言；v2 维持 Python。rust-anything 自己也写明“Rust is not automatically faster”。
- 学到的主要是**防 agent 作弊的门禁**（测试数和断言数不许减少、录像不许改、不许抄答案）、**门禁自测要求“指定的检查”拦下**、**影子模式迁移**、**开源形态：CLI + MCP + skill，由 agent 驱动**。

## 5.2 真实环境只读核对（2026-12-04）

第六轮的教训是新机制按理想环境写。本次只读核对用户 6 个接入仓库的分支保护、规则集、Actions 密钥（只取名字）、Environment、workflow 触发与密钥引用、云角色 OIDC 信任策略、运行机隔离能力与依赖来源，没有修改任何设置。脱敏结论见 [`research/05-real-env-audit.md`](research/05-real-env-audit.md)；完整报告含密钥名与角色信息，只放本机受限目录 `~/.cache/agent-work/v2-env-audit/REPORT.md`（v2 分支所在仓库公开，不入库）。

- 推翻的假设：影子 fork（仓库全部禁止 fork）；“组织与仓库级零写密钥”（组织级写密钥对所有仓库可见，个人改不了）；生产晋级必须人工（用户日本生产已用证据门控自动晋级）；默认可用容器（运行机没有容器运行时）。
- 新增的硬规则：能推 agent 分支的凭据一律没有 `workflow` 权限；按 workflow 实际引用计算 agent 分支可触达密钥。
- 发现 v1 现存风险：delegated 自治脚本拿主人个人 token（含 `workflow` scope）运行，列入阶段 A 第一步。
- DESIGN、PLAN 改为 v0.7。

## 6. 审查环境准备

- 对抗性审查用 agy 指定 `gemini-4-carbon-high`，在 `claude-vps-lightsail` 上运行（本机 agy 未登录）。
- 踩坑：SSH 会话直接调用 `agy` 报 `authentication required`，即使 token 未过期；改用 `systemd-run --user --pipe --wait` 在用户级 systemd 环境里调用即成功（2026-12-03 21:1x 实测返回 `SUCCESS`）。推测是 SSH 会话缺少登录所需的会话环境，未深究。

## 7. 设计与审查轮次

| 轮次 | 谁 | 结果 | 记录 |
|---|---|---|---|
| 草案 v0.1 | 主控会话 | 写出 `DESIGN.md`、`PLAN.md` | — |
| 第一轮 | 主控会话自审 | 修 8 处 | `DESIGN.md` 修订记录 |
| 第二轮 | 全新上下文 Claude 子代理（只读） | 7 个严重、4 个高、3 个中，全部采纳或逐条处理；改写为 v0.2 | [`reviews/round-2-claude-fresh.md`](reviews/round-2-claude-fresh.md) |
| 第三轮 | agy + `gemini-4-carbon-high`（对抗性，只读） | 3 个致命、5 个严重、1 个一般，全部核实属实并采纳；改写为 v0.3 | [`reviews/round-3-gemini.md`](reviews/round-3-gemini.md) |
| 第四轮 | 主控会话自审 | 6 个严重、4 个一般（多为 v0.3 新引入的矛盾），全部修正；改为 v0.4 | [`reviews/round-4-self.md`](reviews/round-4-self.md) |
| 第五轮 | agy + `gemini-4-carbon-high` 复审 v0.4（只读，747 秒） | 前两轮 19 条修正：4 条已解决、10 条部分解决、5 条引入新问题；新问题 4 个致命、4 个严重、1 个一般。v1 代码事实全部核实属实，全部采纳；改为 v0.5 | [`reviews/round-5-gemini.md`](reviews/round-5-gemini.md) |
| 第六轮 | agy + `gemini-4-carbon-high` 复审 v0.5（只读），并独立判断实现语言 | 新问题 5 个致命、4 个严重、1 个一般；第五轮 25 项处理中多数“部分解决”，4 项引入新问题。v1 代码事实核实属实（只有“8G 内存”不实，实测 15G），全部采纳；同时并入 rust-anything 启发，改为 v0.6 | [`reviews/round-6-gemini.md`](reviews/round-6-gemini.md) |

第五轮最大的四处修正：①线上 E2E 没有安全落点 → 新增第三隔离区“线上验证区”；②同仓分支 PR 在 Actions 里拿得到密钥 → 影子 fork 或零仓库级密钥二选一，`doctor` 机械校验；③只按域名放行模型端点挡不住“带自造 Key 外带” → 所有模型流量走 L7 代理覆写鉴权、拒绝存储型端点，关托管联网工具；④“base 上必须断言失败”误杀所有新增功能 → 测试核验按改动意图三分，`delegated` 走宿主过渡模式。另外：v1/v2 按项目二选一 + 迁移工具；真实项目切流前移到进化之前；砍掉一切自动降级与迁移自动 revert。教训：前几轮“修一处”时引入的新矛盾占了这轮问题的一半，说明每轮修订后都要专门做一次“修正本身的对抗审查”。

第六轮最大的五处修正：①仓库策略可定义执行器命令，主干“审批 0”时等于远程执行 → 命令只放宿主机配置，仓库策略只填数据并需主人确认哈希；②agent 区连包镜像可借 Go 模块代理回源外带 → 不连镜像，新增依赖预取区；③L7 代理不看请求体 → 按供应商白名单校验；④CI 密钥全锁 `main` 会卡死私有依赖和合并队列 → 只禁写与部署密钥，登记只读拉取凭据，合并队列单设 Environment；⑤新功能只许“缺新符号”误杀 TDD → 允许断言失败。实现语言：审查员与主控结论一致，继续用 Python。教训：v0.5 新加的机制都按“理想环境”写，没有对照用户的真实设置（主干“审批 0”、私有依赖、Ubuntu 26.04 的 AppArmor），下一轮修订要先逐条对照真实环境。

第三轮最大的三处修正：①单层隔离漏了模型凭据会和仓库测试代码同处一室 → 双环隔离 + 模型凭据代理；②“只许收紧”会让误报累积锁死流水线 → 门禁可新增、修窄、淘汰，都经人合并，历史回放只用于纯静态规则；③第二轮把 GitOps 设为默认，违背了自己的调研结论，还漏掉了 `delegated` 负载 → 两种交付驱动平级，`delegated` 纳入，加桥接与集群预检。另外：考卷改前向攒题；验收改为独立文字契约 + 机械核验测试有效性；北极星改动作定额加权。

运行踩坑：agy 非交互模式下“执行命令”工具会被自动拒绝，第一次运行没有产出；改用 v1 已验证的只读设置（`read_file` 白名单、禁止 `write_file` 和 `command`）后成功。

第二轮最大的三处修正：①默认宿主模式下“零凭据”不成立 → 强制最小隔离 + 真实探测；②考卷功效不足 → 功效计算、配对比较、进化改用历史回放；③部署路径与真实环境冲突 → 默认 GitOps、生产晋级纳入计划。另外，计划顺序改为“先在 v1 上止血加埋点”，因为 v1 的人工时间大头几天就能改。

## 8. 文档索引

- 设计：[`DESIGN.md`](DESIGN.md)
- 计划：[`PLAN.md`](PLAN.md)
- 参考初筛：[`OSS_LANDSCAPE.md`](OSS_LANDSCAPE.md)
- 深读笔记：[`research/`](research/)
- 审查：[`reviews/`](reviews/)（上下文包 `REVIEW_CONTEXT.md`）
