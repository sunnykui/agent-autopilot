## Codex adapter

- This file is the Codex global entrypoint. Project `AGENTS.md` files are more specific and may override it.
- 长规则或跨目录任务先核对实际加载范围。Codex 默认沿工作目录累计读取 32 KiB 项目说明。超限或启动后换目录时，按目录优先级补读遗漏的项目规则和目标子目录入口，保留现有配置。
- Keep client-specific model, MCP, plugin, and runtime settings in user configuration outside this repository; never commit secrets here.

## 任务现场清理（~/.codex/worktrees）

- 任务交付（PR 已合并或用户验收）或中止后，核对本会话在 `~/.codex/worktrees/` 创建的条目。确认无其他会话使用、无待保留的未提交产出且结果可恢复后，真实 worktree 按 `git worktree list` 的归属用 `git worktree remove` 清理；纯目录副本只清理已核实归属本任务的目录。
- 用户明确要求保留或仍被生效配置引用的目录继续保留，并在收尾说明；不得因任务结束删除他人工作。
