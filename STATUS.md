# `agent-autopilot` 交接状态与通用运维手册（`STATUS.md`）

更新时间：2026-12-02（`America/Los_Angeles`）
仓库：`sunnykui/agent-autopilot`

---

## 1. 工程交付与验证状态

1. **双模型对抗性审查全部 `APPROVE`**：
   - 架构规范（[`docs/AUTOPILOT_PLAN.md`](docs/AUTOPILOT_PLAN.md) v7.8）：Claude Fable 5.2 + Codex GPT-6.2 Astra 双 `APPROVE`。
   - 全量代码实现审查（30+ 轮增量对抗挑刺）：Claude Fable 5.2 / Sonnet 5.5 + Codex GPT-6.2 Astra 双 `APPROVE`（0 个 P0/P1 阻塞项）。
   - 通用试点增强（2026-11-25）：新增全项目通用的 `--require-labels` 标签准入过滤、多槽位并行调度（`slot-1..slot-N` 并发派发 + `managed.git` 工作树互斥锁 + `approve-promotion --force --target <N>` 并发调控）、无状态多语言 SDK 自动发现（Node / Go / Rust / Terraform / uv，零版本号硬编码）、`go.sum` 离线 `GOMODCACHE` 预取、`ro_workspace_deps` 受控只读依赖挂载、`AP_TOUCHED_FILES` 干净树改动集注入，以及 `delegated` 模式只读断网 `bwrap` 续做预检。
   - 自动化验证：`python3 -B -m unittest discover -s tests -p "test_*.py"` **45/46 通过**（`test_round22_all_codex_closures` 为基点 `32cb6e1` 起即存在的旧失败），`agent-autopilot selftest --live` **通过**（`schema_version = 16`）。
   - 试点首夜修复（2026-11-26）：①“基线已红”识别——验收失败时用同一命令在未改动的授权基线上复跑，候选的每条失败都已出现在基线上才判为环境问题，挂起等待（不扣改代码轮次），醒来先零 token 复查基线，连续 6 次仍红转人工；②`delegated` 项目仅因续做预检触发时遵守 `schedule_interval_sec`（在调度锁内复核），新 issue 不受影响；③`delegated-exec --cmd` 与子命令名冲突、大仓库索引采样超时、清理单元时限过短等修复。
2. **零个人/业务敏感硬编码**：
   - 仓库内源码与文档已彻底剥离个人邮箱、内部仓库名、宿主机用户路径及任何凭据；
   - 各业务仓库、邮箱地址、忽略发件人列表与专用 Token 路径全部隔离在宿主机本机目录 `~/.config/agent-autopilot/`（`0600`）与 `~/.local/state/agent-autopilot/`（`0700`，本机实例台账见 `~/.local/state/agent-autopilot/HOST_STATUS.md`）。

3. **主机算力护栏（2026-11-26，分支 `sunnykui/fix-cpu`；起因：4 vCPU 突发型主机 CPU 积分耗尽、Steal 约 60%）**：
   - 全机重型 Worker（`issue` / `delegated`）并发上限 `max_global_in_progress`（默认 `1`），在 `claim_and_reserve` 事务内强制；只计 `active` 认领（卡在 `reclaiming` 的不占槽位，避免一个清理失败的单元把所有项目饿死）。`routine` 不受限。
   - 派发前零 Token 闸门：全局槽位已满则直接跳过；否则采样 1 秒 `/proc/stat` steal 占比与 `/proc/loadavg`，steal > 15% 或 1 分钟负载 > 4.0 时本轮记为普通等待（`waiting_host_capacity:*`），下个定时 tick 自动重试；最近一次判定写入 `~/.local/state/agent-autopilot/host_gate.json`。
   - 可调项（可选）：`~/.config/agent-autopilot/global.json` 的 `max_global_in_progress` / `host_max_steal_pct` / `host_max_load1` / `host_sample_sec`，或同名 `AGENT_AUTOPILOT_*` 环境变量。
   - `templates/app-autopilot.slice`（`CPUWeight=10`、`CPUQuota=110%`、`IOWeight=20`、`MemoryHigh=6G`、`MemoryMax=8G`）由 `install.sh --install-systemd-units` 安装；不安装时 `systemd-run --slice` 会生成无配额的空 slice。瞬态单元追加 `Nice=15`；tool/verify 沙箱默认注入 `GOMAXPROCS=2`、`RAYON_NUM_THREADS=2`、`UV_THREADPOOL_SIZE=2`、`PLAYWRIGHT_WORKERS=1`（WORKFLOW `verify_env` 显式值优先）。
   - 已知旧失败：`test_round22_all_codex_closures`（tool_ring 内 `.git` 只读断言）在本分支基点 `32cb6e1` 上同样失败，与本改动无关。
4. **单任务受保护迁移路径人工批准（2026-11-26）**：
   - 新增 `agent-autopilot approve-paths <unit_key> --allow <glob>`：仅允许对 `policy_manifest.json` 的 `approvable_hard_stop_anchored` 子集（`prisma/**`、`migrations/**`、`**/migrations/**`）按单任务授权并自动恢复非否决 `needs-human` 暂停；认领时冻结到 `run_claims.frozen_approved_protected_paths_json`，密钥、控制文件、CI 与锁文件仍无条件阻断。
5. **跨项目通用执行与吞吐准则沉淀（2026-11-27）**：
   - 将多仓库实战沉淀的 6 条通用准则写入 [`skills/agent-autopilot/SKILL.md`](skills/agent-autopilot/SKILL.md) 与 [`skills/codex-dispatch/SKILL.md`](skills/codex-dispatch/SKILL.md)（严格脱敏、零业务硬编码），并修正既有 `resolve-op` 文档示例为有效状态名（`succeeded_verified` / `not_executed`）：在已批准两级并发上限内将可并发阶段与独占物理资源解耦及批量合测列车、推分支建 PR 后即释槽（原生 `issue` 发布后结束，已实现续做预检的 `delegated` 项目在 CI 完且冷却期与调度条件满足后恢复）、独立快审前置到 DoD 之外的昂贵外部/真机 E2E 之前、平台/外部行为先探针证实、安全进程等待（同 shell 用 `wait "$pid"`，跨 shell 读任务回执，禁 `pgrep -f` 自匹配并按主管超时与身份核验回收僵死进程）、合前审 diff 区分阶段性 PR 及远端 5xx 按原 `op_id` 事务对账。
6. **第一性原理“薄认知编排 + 硬物理底座”改造（2026-11-29）**：
   - 沉淀跨项目通用方法论手册 [`docs/BEST_PRACTICES.md`](docs/BEST_PRACTICES.md) 并同步至 [`skills/agent-autopilot/SKILL.md`](skills/agent-autopilot/SKILL.md)（零业务硬编码）。
   - **可选直连薄模式（默认关闭，需 `extra.direct_writer: true` 显式开启）**：当项目已配置确定性 `verify_cmd` 时跳过冗余的冷启动 `Scout` 轮次与僵硬 6 字段填表，`Writer` 在单会话内自主探索、修改并跑本地验证，同时容错非死板 JSON 的纯文本总结（一切真实改动范围、硬停路径、密钥扫描、离线 `verify_ring`、跨家族只读 `Referee` 与 `SendGrant` 发布闸门完全不变）。
   - **风险分层审查轮次上限**：支持 `extra.max_review_rounds`（硬钳制在 `1..POLICY_MANIFEST` 上限内，默认关闭沿用 3 轮）。
   - **防篡改验证 CLI 优先发现**：`onboard` 优先识别仓库专用验证脚本 `scripts/ap-verify.sh` / `scripts/verify.sh` 且自动将 `scripts/**` 移出默认写入白名单，同时在 `policy_manifest.json` 的 `global_hard_stop_anchored` 中硬保护 `scripts/ap-verify.sh`、`scripts/verify.sh`、`scripts/check.sh`，杜绝写手篡改验收脚本。
   - **零新表观察缓冲清单（`OBSERVATIONS.md`）**：`dream` 汇总 `hits >= 2` 重复坑点与近 14 天人工介入/升级记录（`veto` / `needs-human`）写入 `advisory/<project>/OBSERVATIONS.md`（严禁传入 Referee），过期清空后自动删除旧文件。
   - 验证：`python3 -B -m unittest discover -s tests -p "test_*.py"` **67/67 全绿** + `claude-opus-5-5` 两轮对抗性审查 **APPROVE**。
7. **方法论对抗审计 5 项高杠杆修复与加固（2026-11-29）**：
   - **根治反向写反的 `PITFALLS.md` 投毒**：`ScopeViolationError` 区分密钥扫描命中（`is_secret=True`）、硬停/锁文件（先转人工不污染项目级 `PITFALLS.md`）与普通越界路径（精确记录越界路径而非允许白名单 `frozen_scope`），并向写手反馈准确的 `<secret_violation>` 或 `<scope_violation>`。
   - **验证失败尾部真实报错反馈 + 纯主机侧去重**：`_format_verify_failure_excerpt` 按原始时间顺序提取最后 16 条失败行与输出尾部（杜绝截取前 2000 字符或按字母序误选 `0 errors`），同时 `PITFALLS.md` 仅写入主机侧字段（`v_rc`、`dod_cmd`、`touched_area`），防止测试输出耗时破坏去重或跨任务提示注入。
   - **向裁判递交验证回执 Proof-of-Work（防提示注入隔离）**：`verify_ring` 通过后自动写入 `verify_receipt.txt`（主机元数据 `exit_code: 0`、`ui_verified`、`candidate_sha`、`dod_cmd`、`touched_files` + 转义闭合标签的 `<untrusted_test_output>` 尾部），要求裁判按不可信程序输出对待。
   - **防裁判“移动球门”与跨重试缺陷保留**：明确仅报 `HIGH/MED` 缺陷（`LOW`/nit 放 `uncertainties` 并 `APPROVE`），第 2+ 轮传入 `<previous_round_defects>` 并在中间空候选/越界/密钥/验收失败重试中保留未闭环缺陷；同步落库每轮最多前 3 条唯一缺陷（路径级目录聚类 `_area_from_paths`）。
   - **`PITFALLS.md` 30 天 TTL 自然衰退与跨项目签名隔离**：`record_pitfall` 签名纳入 `project_id` 防跨项目主键撞车，`sync_project_pitfalls_markdown` 与 `dream` 统一过滤超 30 天未再触发条目（全部过期时覆写清空旧文件）。
   - 验证：`python3 -B -m unittest discover -s tests -p "test_*.py"` **68/68 全绿** + `claude-opus-5-5` 三轮对抗性审查 **APPROVE**。
8. **`schema_version = 19`：崩溃记账止血 + 不失忆续做 + 零 Token PR 跟进与安全自动合 PR 闭环 + 生产 CD 闸门（2026-11-29）**：
   - **彻底消除 `NULL outcome` 与单裁判单点失败**：`worker-exec` 兜底记录未捕获异常（含 `outcome_recorded` 防覆写守卫），`finish_reclaim_leases_free` 对被 SIGTERM/OOM 强杀的认领回填 `failed:killed`；单裁判偶发异常在共享超时内自动重试 1 次（独立 `turn_id`），仍失败时退还 `review_rounds_used` 不白烧轮次。
   - **不失忆续做与轮次记账分离**：验收失败独立计数（`extra.max_verify_retries`，不挤占审查轮次）且按 `(base_sha, dod_cmd, touched_paths)` 缓存基线验证；收敛轨迹 `[..., 2, 1]` 在低于全局上限时自动授予 +1 收敛加时轮；重认领时自动 `cherry-pick --no-commit` + `reset --mixed` 恢复上次候选树与未闭环缺陷（或带随机 nonce 标签的 PR 反馈），并比对树哈希拦截无改动空提交；新增 PR 体积护栏（`changed_files_count` / `diff_lines_count`，默认可空、超限留 Draft）。
   - **零 Token PR 跟进与安全自动合 PR 闭环（全部默认关闭，按项目 `extra.pr_followup_enabled` / `extra.auto_merge_pr` 显式开启）**：独立于 WIP/日限额的调度巡检循环监听 `published` 单元的真实 CI / 冲突 / 可信评审（仅 `OWNER/MEMBER/COLLABORATOR` 且排除机器人自身）与水位防循环；红 CI/冲突/新返工意见时先将 Ready PR 退回 Draft 再重排入队，且 `probe` 优先认领数据库在途跟进 PR；新增不可重放、受 `veto` 即时作废的 `supervisor_merge` 属主通道，经离线回执校验（取冻结与实时较低档位、禁含受保护路径、验体积与 `merge_paths`）、浸泡期、每 tick 全局至多 1 次自动合并、实时快照复查及 `expectedHeadOid` 原子执行合并；`dream` 成熟度按 `unit_key` 去重并在开启跟进时严格要求真实合并后满 48 小时。
   - **生产发布闸门（合 PR ≠ 上生产）**：新增 `inspect_repo_prod_cd_risk` 扫描 `.github/workflows` 拦截“推主干即无保护部署生产”的工作流，接入 `onboard`（拒授 T3/T4）、`doctor` 透出与自动合 PR 前强制校验（且要求操作者对权威基线 `.github/workflows` 树哈希签注 `extra.prod_cd_gate_workflows_sha`，工作流变更即自动失效）。
   - 验证：`python3 -B -m unittest discover -s tests -p "test_*.py"` **70/70 全绿** + `claude-fable-5-2` 开工前架构挑刺 + 三轮对抗性代码审查 **APPROVE**。
9. **模型自主判断的三方动态裁判 + 两阶段真机验收闭环 + 陌生仓库零 SOP 冷启动合成（2026-12-02）**：
   - **三方动态分级与模型自判升级（`extra.dynamic_multi_referee: true`）**：低风险纯文档/多语言/单测小改动（`<=4` 文件、`<=120` 行）走 `claude-sonnet-5-5` 快速单审；常规业务改动走 `claude-opus-5-5` 主力单审；当写手或首轮裁判发出 `ESCALATE_MULTI_REFEREE:`（兼容 `direct_writer` 散文提取）或命中高危路径/大体积兜底时，自动并行拉起 Claude（`claude-fable-5-2`）+ Codex（`gpt-6.2-astra`）+ AGY（`gemini-4-carbon-high`）三大家族会审（`db.py` 在预留与发版两端强制 `set(frozen_refs).issubset(...)` 绝不降级冻结裁判）。
   - **首轮歧义挂起与零刷屏人工通知**：写手识别需求自相矛盾或高代价不可逆决策时输出 `NEEDS_HUMAN_DECISION:` 首轮即停（不空耗 3 轮），`dispatch` 按项目预埋历史行并按 `(unit_key, sha256(last_error))` 去重触发一次性通知。
   - **严格分支保护跟进（`BEHIND` 自动重排）+ 两阶段真机验收列车（`accept-dev`）+ 自定义例程超时（`extra.routine_timeout_sec`）**：主干推进导致严格分支保护 PR 进入 `BEHIND` 时自动转回跟进重基线；合入后支持 `awaiting_dev_acceptance` 逐单元按 `AP_ACCEPT_SUMMARY_JSON` 结算真机验收并回流 `pitfalls`。
   - **陌生仓库零 SOP 冷启动接入（`onboard --dynamic-multi-referee --bootstrap-repo-sop`）**：自动解剖包管理器、子模块与敏感目录，在无 `AGENTS.md` 的新仓库自动向权威 `WORKFLOW.md` 合成通用工程铁律，并支持可选初始化仓库 `AGENTS.md` 与 `scripts/ap-verify.sh`（未提交进 `HEAD` 前不误指 `verify_cmd`）。
   - **通用安全门禁库 + 全局自学习闭环（`delivery_guards.py` + `GLOBAL_LESSONS.md` + `learned_risk_areas.json`）**：将破坏性 SQL Git 对象扫描器、Python AST 静态防错检查器与崩溃可恢复 WAL/熔断器沉淀为 `ap_core/delivery_guards.py` 及 `templates/{verification-map.template.json,gitops-promote.template.py}`；`dream` 自动把跨 ≥2 项目重复踩坑合成进 `advisory/GLOBAL_LESSONS.md` 回注给所有项目（含冷启动新仓），把单仓 `hits >= 2` 故障目录写入 `learned_risk_areas.json` 自动触发三方顶配审查（30 天无复发自动衰减回单路快审），并自动执行零风险 `prune_stale_cache` 清理。
   - 验证：`python3 -B -m unittest discover -s tests -p "test_*.py"` **79/79 全绿** + `claude-fable-5-2` 独立对抗性审查 **VERDICT: APPROVE**。

---

## 2. 支持的三类工作流模式

| 模式 (`kind`) | 适用场景 | 零 Token 预检机制 | 安全与执行边界 |
| :--- | :--- | :--- | :--- |
| `issue` | GitHub Issue 自动修复与开 Draft PR | `gh issue list --state open --assignee <assignee>` | 四环 `bwrap` + 匿名 `memfd` 凭据 + 跨家族 AI 裁判最多 3 轮 + 干净树离线验收 |
| `routine` | 定时例行巡检（如飞书邮箱巡检、每日 `dream` 复盘） | 先检时间窗口与未读增量，无新事项 `0` Token 秒退 | 外部邮件仅允许创建草稿；仅在有新草稿/新待办时通知指定本人邮箱 |
| `delegated` | 托管既有仓库内自带的自治脚本 | 先检专用 Token 文件与开关，缺失时记为等待资源 | 独立瞬态 `systemd` `cgroup` 隔离与物理 `.flock` 槽位互斥 |

---

## 3. 日常运维常用命令

```bash
# 1. 查看全局实时健康度、物理槽位锁、在途任务与定时器状态
agent-autopilot top

# 2. 手动触发一次全项目零 Token 预检（不消耗大模型额度）
agent-autopilot probe

# 3. 立即对单个已接入项目手动执行一轮
agent-autopilot run-once --project <project_id>

# 4. 紧急叫停某个单据（自动停止对应 Worker，并将关联 PR 退回 Draft / 取消自动合并）
agent-autopilot veto <org/repo#number> --reason "manual review"
agent-autopilot clear-veto <org/repo#number>

# 5. 10 秒将任意新仓库或任意自定义定时任务接入自治体系
agent-autopilot onboard --project-id <project_id> --kind issue \
  --workspace /path/to/repo --repos <org/repo> --base-ref main --tier T1

agent-autopilot onboard --project-id <routine_id> --kind routine \
  --workspace /path/to/repo --interval-sec 1800 \
  --precheck-cmd "test -s queue.txt" --routine-prompt "处理队列并更新状态"

# 6. 满 10 单 48 小时零回滚后，批准并发阶梯从 1 升到 2（最高 3）；或管理员显式设定并发上限
agent-autopilot approve-promotion <project_id>
agent-autopilot approve-promotion <project_id> --force --target 3
```

---

## 4. 开新会话可直接粘贴的开场提示词

```text
请先读取仓库内的 STATUS.md（若在运行宿主机上请同时查看 ~/.local/state/agent-autopilot/HOST_STATUS.md），并运行 `agent-autopilot top` 与 `systemctl --user list-timers agent-autopilot-dispatch.timer --no-pager` 核实真实运行状态后继续协作。
```
