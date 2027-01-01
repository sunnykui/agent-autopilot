---
name: task-state
description: "换机、跨客户端或工作树接手时核对项目、目标提交与现场，复用项目交接记录。多阶段任务和压缩恢复按需维护，小改动不建记录。"
---

# Task state

Use this Skill only when a task spans multiple phases, clients, sessions, or a context compaction. Keep the durable state in the project, not in global instructions or an opaque chat history.

## Location

First reuse the project-declared equivalent task packet (for example `.project-state/tasks/<task-id>/`); keep one authoritative record, not two manually synchronized summaries. If none exists, create or reuse `.agent/tasks/<task-id>/state.md` in the project. Start from `shared/templates/task-state.md` when this repository is available. Keep `<task-id>` stable for the whole task.

## Lifecycle

1. At start, record the goal, scope, authorization, repository, branch, current SHA, environment, invariants, and next action.
2. At each phase boundary, update facts, decisions, changed files, tests, evidence, blockers, and `next_action`.
3. Before handing off or resuming, read the state file first, then verify Git and runtime facts against the current workspace.
4. A phase report is not a stop: execute the authorized `next_action`, or wait on the recorded run ID without launching it twice. Preserve an explicit user pause. Serial handoff must check the old session and outstanding writes; an owner field is not a concurrency lock.
5. Mark `accepted` only when the requested user-visible result and its evidence are complete. Code modification or a passing test alone is not completion.

## 换机或从另一工作树接手

遇到插件或客户端能力差异，按需查 [客户端能力](../../playbook/references/client-capabilities.md)。链接相对本技能真实源目录。

- 先核对目标项目、原任务状态与最近一次用户指示。用已有任务编号或交付链接找原记录。路径相似、同名仓库、相同分支和客户端自动记忆都不能单独确认对象。
- 在获准且信任的本地 Git 仓库里，可运行 `python3 -I -B <本技能真实目录>/scripts/inspect_checkout.py --cwd <实际工作目录>`。交接时可附上结果中的 `origin_id` 和 `head.commit`。接手方传 `--origin-id <原标识> --target <原提交>`，核对两边对应的子目录。未取得目标时只能描述本机。只接受本地已有提交，不拉取或切换分支。
- `observed` 仅记录现状。`aligned` 表示本地目标提交相符，还要核对实际路径、分支、运行环境、未完成的写入与审批。来源签名只用于比较已识别的 GitHub 远端，不是认证。其他来源或多个远端地址需人工核实。`review-required` 或 `unavailable` 时先核实差异，继续与差异无关的工作。
- `rewritten-origin` 表示配置地址和 Git 实际使用的地址不同，可能是合法账号别名。核对映射和目标所有者，不能按简称放行。`worktree-scan-incomplete` 表示本地状态检查失败或单次超过 5 秒。保留提交证据，不能判为干净、自动换版本或覆盖文件。
- `head.codex_default` 与 `target.codex_default` 只估算提交内从根目录到当前目录的说明字节数。按每层 `AGENTS.override.md`、`AGENTS.md` 的顺序取非空文件。遇到链接或缺对象时可能无法估算。`over_32k` 提醒核对后文和深层目录是否漏读。切换工作目录后按实际改动路径补读，别修改全局上限。自定义文件名、未提交的说明和实际会话按[客户端加载规则](https://developers.openai.com/codex/guides/agents-md/)另查。
- 比较覆盖根目录到指定目录之间的常用规则、技能树和常见项目入口的 Git 对象。计数是该版本的文件数，不代表客户端已经加载。忽略规则中的本地说明、子模块、项目自定义入口和客户端加载上限还要按项目核实。
- 交接只贴目标版本、证据位置、剩余工作和需要的技能。执行计划和评审以当前项目材料为准。没有共享存储时，私有工作区的状态文件不会自行到另一台机器，使用本次已获准的交接渠道。

## Rules

- Keep it short and current; replace stale summaries instead of appending a transcript.
- Put evidence paths, commands, SHAs, and receipts in the state; keep raw client traces in their native session storage.
- Never write secrets, tokens, cookies, or unredacted customer data into the state file.
- Distinguish fact, judgment, unknown, and blocker. Do not promote an unverified guess to a fact.

When a project hook supplies a session ID, bind that ID in the existing record as `session_id`; keep `state`, `next_action` and `paused` current. Do not create another record just for a hook. A hook continuation is a prompt to check existing authorization, not new permission or proof of completion.
