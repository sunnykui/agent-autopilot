# `agent-autopilot` 交接状态与通用运维手册（`STATUS.md`）

更新时间：2026-12-27（`America/Los_Angeles`）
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

10. **“卡死且没有回头路”这一类问题的系统性修复（2026-12-02，已合入 `master`，已 `./install.sh` 上线）**：起因是某业务仓库的一个 issue 连续两次卡死：①issue 里的私有截图附件和需登录的 Dev 会话页被匿名抓取，读不到就整单暂停；②合并后 3 秒验收，GitHub 搜索还没索引到刚合的 PR，被当成真失败暂停；人在 GitHub 上摘掉 `agent:needs-human` 标签、评论、改正文都不会唤醒，且 autopilot 自己贴的提示还写着“改 Issue 描述即可恢复”（与代码不符）。
   - **暂停必有回头路（权威层修，不在展示层补）**：新增暂停类型 `context_unreachable`；人在 GitHub 上**摘掉 `agent:needs-human` 标签**即为通用“我修好了，重试”信号，调度新增零 Token 阶段 `_auto_resume_labeled_pauses`（Phase 1b）自动重新排队，覆盖一切人可解除的暂停（读不到上下文、验收失败、重试用尽……）。**从不自动解除**：`veto`（走 `clear-veto`）与受保护路径暂停（走 `approve-paths`）。护栏：issue 必须仍为 OPEN 且标签已不在、取“该标签最后一次事件=移除”且不早于暂停时刻（摘了又加回=继续停着）、按暂停时刻版本校验（旧信号不放行新暂停）、整阶段 25 秒时限 + 每轮最多 5 个 + 最久未探测优先、项目开关 `extra.auto_resume_on_label_removal`（默认开，`false` 关闭）。手动 `agent-autopilot resume <unit_key>` 同源：先在锁外去标签，失败则零改动可重试；已合并单据回到 `awaiting_dev_acceptance` 而不是 `queued`（防二次实现）。
   - **外部查询暂时失败统一走策略模块 `ap_core/failure_policy.py`**：暂时性失败（超时、5xx、限流、`gh` 取数失败；合并后 15 分钟内 `NO_MERGED_PR_FOUND`）先退避重试（5/10/20 分钟，4 次后才转人工）；内容缺失/无权/配置错误（404、403、内容过短、未配置）仍立即转人工。验收阶段对“合并后查不到 PR”只延后不结算，也不再向 `PITFALLS.md` 写入误导性经验。
   - **机器人读得到人能看到的内容**：私有仓库 `user-attachments` 附件改用本机 GitHub 登录（仅发往 `https://github.com:443`，跳转后的签名地址不带令牌）；`extra.authenticated_fetchers` 让指定 Dev 站用本机凭证文件登录后渲染页面取文字（`ap_core/authenticated_page_text.mjs`）。范围硬限制：必须配置 `path_prefixes` 白名单与 `trusted_authors`（只读可信作者在 issue/评论里贴的链接）、顶层导航被限制在凭证同源、填密码/取正文前反复复核来源、密码不进命令行参数、返回文本包进不可被嵌套标签闭合的 `<untrusted_page_text>`。
   - **机器可执行防复发**：`PAUSE_RESUME_HINTS` 是唯一的恢复提示来源；契约测试用 AST 扫描所有 `mark_unit_needs_human(kind=...)` 与 SQL 写入的暂停类型，要求逐一有恢复路径，且提示里点名的 `agent-autopilot <子命令>` 必须真实存在（反向变异已验证会变红）；通知账本读改写加文件锁并按“本次改动项”合并，防止覆盖。
   - 验证：`python3 -B -m unittest discover -s tests -p "test_*.py"` 152 个里仅 `test_round22_all_codex_closures` 1 个基点旧失败；上线前预演真实 GitHub：8 个历史暂停单只有 `#269`、`#271` 会被恢复，6 个已关闭 issue 的历史单被正确跳过。独立审查：Claude 全新子代理 + Codex 各一轮均 `CHANGES_REQUESTED`，意见（凭据外送、来源绕过、锁内等 GitHub、陈旧信号、受保护路径误恢复、账本竞态、测试薄弱）已逐条修复；第二轮复审也提出修改意见（高危 2、中危 3、低危若干），已全部落实并加测试；落实后未再做第三轮复审。
   - **只有高危才等人：统一策略 `ap_core/human_gate.py`（`extra.human_gate`，2026-12-02 起本机全部 5 个 `issue` 项目已设为 `high_risk_only`；库默认仍为 `strict`，旧行为不变）**：只有 ①数据库迁移（`prisma/**`、`**/migrations/**`）②删库/删数据 ③创建或修改密钥凭证（`.env*`、`*.pem`、`secrets/**`、`.npmrc` 等，含写出疑似密钥字面量）④autopilot 自身状态的完整性异常（veto、租约/OID 不符、已合并 PR 与分支不符……）才停下等人；其余一律 agent 自己判断并继续：审查轮次用尽/验证用尽/空改动/基线持续红/范围越界 → `_park_unit` 先做**最多 2 轮全新恢复周期**（30、60 分钟退避，失败经验已入 `PITFALLS.md`），仍不收敛就**自己决定停止**，类型 `auto_exhausted`，只在 issue 贴一条事实评论、**不再加 `agent:needs-human` 标签**（`resume` 可再给一轮）；写手提出 `NEEDS_HUMAN_DECISION` → 回喂“无人会回答，按你自己推荐的最保守、向后兼容、默认关闭的方案做并写明假设”；锁文件/CI/agent 配置/验收脚本/生产部署路径 → 不再升级，按范围违规反馈丢弃该编辑后继续；读不到的外链 → 标记 `unexpanded` 继续；合并后 Dev 验收失败 → 重试 3 次后记录失败并把单据收尾为 `done`（issue 保持打开，验收门已贴回执）；T2+ 的 PR 体积超限 → 保持 Draft 不标 ready，不叫人。**防绕过契约测试**：AST 扫描 `chef_loop.py`，任何 `mark_unit_needs_human` 调用必须位于 `_park_unit` 或带 `human_gate` 判断的分支内，否则测试变红（上线前它真的抓到了一处漏网的 PR 体积超限点）。
   - **高危清单落地（2026-12-02，`ap_core/risk_scan.py`）**：除迁移/密钥外，把钱（`credits`/`billing`/`payment`/`wallet`/`pricing`/`stripe`；项目专有目录用 `extra.ask_before_paths` 追加）、访问控制（`auth`/`admin-access`/`rbac`/`throttle`/`*.guard.ts`）、隐私（`consent`/`privacy`）、生产（`apps/*prod*`、`production`）、供应链（新增运行时依赖、非注册表来源、安装期脚本、`Dockerfile*`）、删数据（`DROP`/`TRUNCATE`/无条件 `DELETE`/`deleteMany()`/`kubectl delete pvc`）、对外不可撤回（强推、删分支标签、发包、改仓库）都做成**机械检测**：按**目录段**匹配而非关键词（朴素关键词会把 43% 的普通提交误判），内容规则只用于非测试、非文档源码的**新增行**，也可用 `extra.ask_before_paths` 追加目录。命中后 PR 照常产出但**保持 Draft、正文写明风险段、永不自动合并**；合并那一步（`reconcile_published_prs_for_project`）读取 `work_units.risk_classes_json`（NULL=没扫过，`{}`=扫过且干净），没扫过的单据（旧 worker 发布的）**合并前现场扫描**，扫描失败按 `scan_failed` 失败即拦。生产类路径（`apps/*prod*`、argocd）的硬停也从“丢弃编辑”升为“等人”。被丢弃的 CI/agent 配置/验收脚本编辑不再静默，会列在 PR 正文“需要人来做的部分”。端到端测试（真实流水线 + 模拟 GitHub）证明风险 PR 保持 Draft 且不被合并、同批的安全 PR 照常自动合并，并做了反向变异验证。
   - **高危检测的独立审查（全新 Claude 子代理）发现并已修复**：①等人的 Draft PR 会占满 20 行跟进窗口、饿死新单（现按“有风险记录的排最后”）；②非 UTF-8 文件与畸形 `package.json` 会让扫描崩溃（现统一失败即拦为 `scan_failed`，解码容错）；③`scan_failed` 曾被永久存下（现不落库，下个 tick 重扫）；④人标 ready 的风险 PR 24 小时后被升级为 needs-human（现直接 `continue`）；⑤重命名移出受保护目录会漏检（`--no-renames`）；⑥`apps/product/` 等被误判为生产（改为整词匹配，文档不再被覆盖豁免）；⑦`strict` 策略但开了自动合并的项目会跳过扫描（现自动合并必开）；⑧单文件模块 `auth.ts`/`credits.service.ts`、`overrides`/`resolutions`、`++` 开头的新增行、多行 `DELETE FROM` 误报等。修复后未再做下一轮复审；已知未做：跟进轮次后 PR 正文里的风险段不会更新。
   - **每日摘要 + 自动熔断（2026-12-02，`ap_core/circuit_breaker.py`、`ap_core/digest.py`，不依赖 Codex 成本记录）**：①`agent-autopilot digest` 输出一页日报（“需要你”置顶：等你合并的高危 PR、停下等你的单据[只列仍打开且分配给项目负责人的 issue]、熔断状态；其后是 24 小时内发布/合并/验收/自停、效率、熔断指标），每天本地 08:00 后由调度自动生成到 `~/.local/state/agent-autopilot/digests/`，投递只走 `global.json` 的可选 `digest_notify_cmd`（环境变量 `AP_DIGEST_FILE`、`AP_DIGEST_KIND`），默认不对外发送；②熔断器：滚动 7 天内 ≥2 个 autopilot PR 被回滚（读 `This reverts commit <merge sha>`）、≥2 次 Dev 验收最终失败、或无结果运行占比 >20%（≥5 次运行才判定）即**暂停全机自动合并**（PR 照常产出、保持打开等人），窗口恢复干净后**自动解除**；`agent-autopilot breaker status|reset|hold --reason ...`（`hold` 为你主动暂停，窗口不会自动解除，只能 `reset`）；阈值在 `global.json` 的 `circuit_breaker`。**关键细节**：刹车只统计“启用之后”的事件（`armed_at`），上线前用真实数据预演发现 7 天窗口会因 11-26 已修复的旧崩溃（26/43）一上线就误触发；状态文件损坏时失败即拦（不合并）。花费上限未做（没有成本记录，上限无法诚实执行）。③Dev 镜像自动 pin 例程已 `resume`：脚本被重写后可用，恢复后第一轮就自己开出 GitOps PR；脚本内全部 `kubectl` 固定在 Dev 上下文，无任何 prod 引用。
   - **熔断器/摘要/失败策略的独立审查（Claude 全新子代理 + Codex 并行，第三轮）已修复**：①熔断状态文件的读改写加跨进程锁 + 版本号，慢评估期间主人的 `hold`/`reset` 不会被旧结果覆盖，合并前再读一次刹车；②回滚数量未知（`gh` 失败/超时）**永不解除也不触发**刹车，并在摘要里提示；③回滚检测改为“扫描窗口内的回滚提交 → 映射回 autopilot PR（任意年龄）”，并识别 GitHub UI 回滚 PR（标题 `Revert "... (#N)"`、正文 `Reverts org/repo#N`），`since` 用 `Z` 格式、用各项目自己的凭据、整体时限；④`armed_at` 在读取历史之前先落盘；⑤验收最终失败改记不可变事件（`autopilot_events`），收尾状态改为可恢复的 `auto_exhausted`（保留 `merged_at`，`resume` 回到待验收），事件在 resume 后不会消失；⑥配置关闭刹车会释放自动打开的状态、阈值 0 不再导致永远打开；⑦所有时间比较改用 `julianday()`（`Z` 与 `+00:00` 混用不再误判）；⑧上下文重试用独立计数 `intake_retries`，不再吃掉崩溃回收预算；⑨`auto_recover_or_exhaust`/暂时性重试不碰已 veto/隔离/关闭的单据；⑩摘要：手动运行用独立文件不占当天名额、`.sent` 标记保证投递失败会重试、过滤后再截断、解析不出登录名时不隐藏单据、列出具体验收失败单据；⑪`apps/<x>/prod/` 归为生产类；`login` 不再作为永久失败的通用关键词。已知未做：验收被部署延迟拖累时 3 次重试约 30 分钟即用完（Dev 滚动更新更慢会误记失败）；本轮修复尚无第四轮复审。
   - **GitHub 合并队列（进行中，2026-12-02）**：目标是消灭“分支落后要补 Merge main + 重跑 CI”（样本中约 2/3 的 autopilot PR 都是这样）。目标仓库是 internal 仓库、组织为 Enterprise（支持合并队列）；主干经典保护 = 2 个必需检查 + strict + 审批 0 + 管理员也受约束 + 无 ruleset；操作账号是仓库 admin。**第一步已完成并合并**：让两个产出必需检查的 workflow 增加 `merge_group` 触发，`changes` 任务在队列事件里用 `merge_group.base_sha` 算改动范围，文档记一笔；本地 `actionlint`、仓库交付门禁测试、`check-pr` 均通过，无副作用（队列没开之前不改变任何合并行为）。**第二步（开队列）尚未做，且不能单独做**：autopilot 的监督合并（`prepare_supervisor_merge_op` → `merge_pr` → GraphQL `mergePullRequest`）在开了队列的分支上会被 GitHub 拒绝，开队列会让 T4+自动合并的项目自动合并全部失效。传输层已有 `enqueuePullRequest`、Fake 传输也能模拟，但监督合并只会 `merge_pr`，且现有入队归属证明（`is_enqueue_attributable_to_op`/`_expected_enqueuer_for_op`）依赖 worker 认领的 `bound_gh_login`，监督者没有认领，需要重新设计归属语义。**下一步**：让监督合并在检测到目标分支开了队列（GraphQL `repository.mergeQueue(branch)` 非空）时改为 `enqueue_pr`，补入队后的对账（`mergeQueueEntry` 存在时不重复入队、MERGED 后记合并）与测试，经独立审查后，再用 Rulesets API 创建 `merge_queue` 规则（可随时删除规则回退）。
   - **Fable 5.2 独立分析的关键发现（只读，基于真实数据）**：①“每个单子都要我”的最大原因不在流水线：11-28 之后 autopilot 只处理了 3 单，而 101 个 issue 里 85 个分配给同事、接单口径是 `assignee: <负责人>`；②当时 26/26 个 PR 都靠人点 ready 并合并（建到合中位 12 分钟，真正耗时是过夜排队），17/26 个 PR 只是为严格分支保护补了一次 `Merge main`；③Dev 镜像自动 pin 例程曾因 `max_retries_exceeded` 长期停着，期间大量 Dev pin PR 与生产晋级 PR 靠人工开；④合并后质量：158 个提交 0 个 revert，但没有回归归因数据，只能说“未观察到事故”；⑤目标项目当时已是 T4 + 自动合并（autopilot 已在自己合 PR），而钱/鉴权/隐私此前不在等人清单（已由上一条补上）。数据缺口：Codex/agy 成本记录缺失（成本结论目前都是假设）。
   - **Fable 方案尚未落地的阶段**：阶段 0（恢复 Dev 自动 pin、把 `max_retries_exceeded` 接入自动恢复策略、补 Codex 成本记录）；阶段 2（放开接单，见下一条的待决事项）；阶段 3（GitHub 合并队列，消灭“Merge main”）；阶段 4（每日摘要 + 熔断：7 天内 ≥2 次 revert/验收失败、无结果认领率 >20% 或超花费上限自动降回 T1）。
   - **本次未改（仍等人，且有意）**：`veto` 与 `github_flow.py` 的状态一致性异常（属第④类）、崩溃重试 3 次的 `max_retries_exceeded`（`db.py` 内无项目配置，视为基础设施异常，后续可接策略）、`delegated` 类项目（另一个 delegated 项目）走独立流水线，本次未接策略。破坏性 SQL 扫描器 `delivery_guards.py` 此前**没有接入流水线**（只有测试在调用），所以“删库/删数据”目前只靠写手提示词 + 迁移路径硬停；把它真正接进流水线是下一步（见下方残余风险）。
   - **第二轮独立审查（全新 Claude 子代理）的修复**：暂停时间改由数据库触发器在**任何**路径进入 needs-human 时刷新（直写路径此前不更新，会让旧的“摘标签”事件放行新暂停）；`resume` 补齐与 `clear-veto`/`approve-paths` 同级的范围、待处理操作、活跃认领检查，且**先预检再动 GitHub**，提交被拒会把标签放回；附件 `files/<id>/<文件名>` 四段路径；登录脚本报错只保留首行并脱敏账号密码（Playwright 调用日志会回显输入值）；暂时性分类用锚定的 HTTP 状态码正则并补 429；`resume` 对“标签不存在”视为成功。
   - 已知残余风险（需另行决定）：①`delivery_guards.py` 破坏性 SQL/代码扫描未接入流水线（见上），建议下一步接入并保持转人工；②Dev 管理员账号密码按用户要求设为简单密码且公网可登录；认证页文字仍会进入模型提示（已用白名单 + 可信作者限制范围，但内容本身的提示注入无法完全消除）。

---

11. **“解放负责人”的三项改造 + 三档信任规则（2026-12-03，已合入 `master` `6998387`，已 `./install.sh` 上线）**：起因是负责人仍然要盯着、逐个追问“卡在哪”。用数据复盘：停下来等人的单子里，多数是系统自己的毛病（评审永远收敛不到 0 个缺陷、环境不一致），不是需要人判断。
    - **写手接单契约**（`chef_loop.INTAKE_CONTRACT_NOTE`）：调度器已把读不到的链接降级为 `(unexpanded)`，但写手会按仓库里“外链必须读完、读不到就停”的规则在沙箱里重新抓取（沙箱没有登录）并拒绝开工。提示词现在明确：接单已完成，未展开的链接不是阻塞，列为 `UNREAD_LINK` 继续做。**不要靠放宽凭据路径白名单解决这类问题**（管理后台页面含他人隐私，渲染文字会进提示词和 PR）。
    - **评审不收敛改发 Draft**：`human_gate: high_risk_only` 下，评审轮数用完且剩余缺陷 ≤3（`unconverged_publish_max_defects`）时，把**最后被评审的**候选版本发成 Draft，PR 正文写明“未批准”并列出缺陷。数据库发布不变量未削弱：新表 `review_waivers` 只授权 `push_branch` / `create_draft_pr`，标记 ready、入队、合并仍需真正的跨家族批准；单元记 `review_unresolved` 风险类，永不自动合并。
    - **三档信任规则**（`human_gate.py`，单一来源 + 契约测试）：`auto`（自己做完并合并）/ `draft_only`（做完发 Draft，负责人有空再合并，不阻塞别的活）/ `human_first`（只在不可逆地动线上数据时先经批准）。读不到上下文、评审不收敛、环境坏了都**不是**档位理由，由系统自己诊断处理。
    - **人工介入指标**：`mark_unit_needs_human` 每次“叫人”记一条 `needs_human` 事件（同一原因重复停放只记一次）；日报新增“人工介入（过去 7 天）”，按**锚定的原因前缀**分类，并区分“系统毛病”和“真正需要批准/拍板”。放不放权看这个数字。
    - **开工前环境自检**（`ap_core/preflight.py`，接在 `cmd_dispatch` 认领之前）：内置 `gh_auth`（项目有自己的 token 时跳过）和每个写手/评审家族的 `login_<家族>` 检查，外加项目 `extra.preflight` 自定义检查（`check_cmd` / `fix_cmd`，每小时最多修 3 次，次数在执行前记录）。修不好就是普通等待 `waiting_resource:<名字>`，不是需要人；挂起会持久化（原因、起始、最后输出），超过 2 小时进日报。自检永不抛异常进调度 tick，有 240 秒共享时间预算，超时杀整个进程组。
    - **凭据“可用”的定义 = 沙箱真的会接受**（`sandbox.family_credentials_usable`，与沙箱共用读取和脱敏代码，要求剩余有效期 ≥15 分钟）：文件存在不算，环境变量不算（沙箱不传环境变量）。不可用时先在**宿主机**用对应 CLI 发一句话请求刷新（每家族单飞锁、全机一个预算；刷新没能延长一个仍有效的登录，就等它到期再试，不白烧预算）。
    - **agy 登录位置**：agy 1.5.x 把登录存在 `~/.gemini/jetski-standalone-oauth-token`，旧版在 `~/.gemini/antigravity-cli/antigravity-oauth-token`。宿主读取新旧都认（新优先；存在但损坏的文件直接报错，不被旧文件掩盖），沙箱两个文件名都放同一份脱敏令牌。此前“令牌文件不存在”的评审失败是读错位置，不是没登录。
    - **高风险评审降级**：升级评审缺一个额外家族时（凭据不可用且刷新无效），在仍有跨家族基础评审的前提下去掉它，记 `review_degraded` 事件，单元只发 Draft、永不自动合并。项目自己的基础评审家族不会被替换。
    - **测试隔离**：测试套件改用临时状态目录，不再读主机真实的熔断/凭据状态（主机熔断一跳闸，5 条合并测试曾变红）。
    - **未闭环**：①新版 agy 在沙箱里用脱敏令牌的端到端评审尚未在真实高风险评审上验证；②宿主机一句话请求能否把快到期/已到期的 agy 登录续上，正在实测；③第 3 项“失败后先诊断再重试”未做，例行任务失败仍只留下被截断的堆栈；④已知旧失败 `test_round22_all_codex_closures` 未处理。

12. **全链路止血提效 + 真闭环自进化 + 开源通用化就绪（2026-12-03）**：
    - **主机执行模式（`execution_isolation: "host"`）、跨家族共享额度与 Codex 快速档（PR #12 / #13 / #14）**：支持单租户宿主机直跑模式（独立进程组 `killpg` 回收后台子进程、强制 `-c core.hooksPath=/dev/null` 屏蔽恶意 Git Hook）；全机共享写手与高风险附加裁判额度窗口（Claude 5h 限额时自动无损切 `agy` 并在恢复后自动切回）；Codex 默认启用 `-c 'service_tier="fast"'`；PR 跟进支持 `extra.max_followup_review_rounds: 1`。
    - **根治超时/撞额度丢弃工作树与裁判“移动球门”**：
      - 写手超时或撞限额退出时先对工作树执行范围与密钥门禁采样（`writer_partial_salvaged`）：若超时前已完成有效修改且通过本地 `verify_cmd`，当场送审发布；若尚未完成则持久化部分候选供备用家族或下轮断点续写；同时支持 `extra.writer_timeout_sec` 配置。
      - 第 2 轮起自动向裁判包注入 `delta_from_prev_round.diff` 增量补丁，对未改动旧文件提出的非高危挑刺自动降级为备注；单轮 PR 跟进遇到非高危备注不再误打 `review_unresolved` 锁死 Draft；复用已验证候选时保留上轮 `REVISE` 缺陷供复审核验，修绿 `test_v19`。
      - **止住 `BEHIND` 重跑 CI 风暴**：`reconcile_published_prs_for_project` 每 tick 至多同步 1 个队首 `BEHIND` PR，不扣减 `pr_followup_cycles` 预算，且在 `chef_loop` 内走零 LLM Token 的 `cherry-pick + verify_cmd` 快速重基线通道。
    - **真闭环自进化（`dream.py` + `diagnosis.py`）**：记录单回合耗时 `duration_ms` 与远端 `ci_parity_miss` 漏检事件；7 天内写手超时 ≥2 次自动立项并执行 `tune_writer_timeout`（24h 复核回滚）；仅经验证失败、CI 失败或多裁判共识证实的缺陷才升格 `learned_high_risk.json`；`diagnosis` 支持倒序扫描尾部多行错误与多厂商 CLI 诊断。
    - **开源通用化开箱即用**：支持单家订阅降级模式（`allow_single_family_referee` 净室同家族审查并强制保留 Draft PR）、`ANTHROPIC_API_KEY` / `OPENAI_API_KEY` / `GEMINI_API_KEY` 与 macOS 钥匙串登录探测、锁文件精确识别（不再把无锁文件 npm 仓库误判为 pnpm）、macOS `F_GETPATH` / `renameatx_np` / `launchd` 后台调度及中英双语文档（`README.md` + `README.zh-CN.md`）。

13. **审查回路止血：按工单累计的审查上限、agy 宿主机裁判修复、自进化指标按工单统计（2026-12-05，PR #17 已合入 `master` `5945b36`，已 `./install.sh` 上线）**：起因是两个挂着的自进化实验（“审查返工高”“失败或转人工率高”）。只读查了一周真实运行，根因主要在审查回路自身。
    - **按工单累计的审查总次数上限**：`review_rounds_used` 是单周期计数，恢复周期、PR 跟进、失败退还都会把它清零或减一，一个工单因此实际审了 13 次。新增 `db.lifetime_review_attempts`（数已结算的审查，不含零 Token 变基批准）与 `extra.max_total_review_attempts`（默认是单周期上限的 2 倍）。用完经 `_park_unit(no_recovery=True)` 停下，不再开新的恢复周期；只有 `agent-autopilot resume` 或批准受保护路径才重新给额度（写 `review_budget_reset` 事件）。
    - **agy 宿主机裁判**：登录没问题。`execution_isolation: host` 下 agy 会去读审查包以外的文件（本机技能文件、仓库目录），无人值守模式自动拒绝后整轮输出为空，表现为“No valid JSON object”，事件又写死成“login unusable by the sandbox”。现在提示开头写明硬限制并列出审查包文件（过滤带换行或尖括号的文件名）；被拒绝时报真实原因；`review_degraded` 事件写真实原因。
    - **自进化指标**：失败或转人工率按工单算（每个工单最后一次已释放认领的结局，`failed:auto-retry` 与 `waiting_quota` 不算失败）；“审了 3 轮以上”按 7 天窗口内真实审查次数算。
    - **验证**：`python3 -B -m unittest discover -s tests -p "test_*.py"` 257 个里仅 `test_round22_all_codex_closures` 1 个旧失败；新增 `tests/test_review_loop_fixes.py` 10 个测试。agy 加提示后在一份真实审查包上手动实跑两次，都给出完整结论、读取全部在包内。独立对抗性审查一轮提 4 条，修 3 条，修后未再复审。上线后第一轮调度正常；只读重跑 `audit`，“失败或转人工率高”不再触发，“审查返工高”仍触发（17 次审查 16 次打回）。
    - **线上代码与 `master`（2026-12-27 更新）**：当时线上是 PR #16 旧版分支加 `master` 的本地合并（本地分支 `local/install-16-plus-17`，未推送）。#16 现已合入 `master`，从 `master` 重装不再回滚它；重装步骤见第 14 条。重装前仍先 `diff -rq -x __pycache__ ~/.claude/skills/agent-autopilot <源>/skills/agent-autopilot`。更早的线上代码备份在 `~/.cache/agent-work/review-loop-fixes/live-backup-before-17`。
    - **未闭环**：①agy 裁判上线后还没有在真实高风险工单上跑过；②codex 裁判近 7 天 18 次审查 18 次打回，是严格还是吹毛求疵没有核过；③额外裁判出错仍让整轮作废重跑，应就地降级继续；④“第二轮起只核对上轮缺陷和增量”仍只是提示加低级别意见降级，功能性缺陷换文件挑不会被拦；⑤移除 `agent:needs-human` 标签会自动恢复并重置审查额度（按人的操作处理）。

14. **`delegated` 薄护栏与审查回路修复合入 `master`（2026-12-27，PR #16 `b3bc517`、PR #21 `d08f84d`；截至本条尚未在实际主机安装）**：两者都来自一轮对抗性审查，修复后未再做独立复审。
    - **PR #16：`extra.delegated_isolation: thin`（默认关闭）**：`delegated_cmd` 在 bwrap、Landlock 与 seccomp 内运行，里面没有 GitHub 凭据；`gh` 与 git 只能经宿主机 broker 访问本仓库。配置键与限制见 `skills/agent-autopilot/SKILL.md` 的 “Delegated Thin Guard”。
    - **PR #16 合并前修的 8 处**：①GitHub token 不再出现在进程命令行，broker 拒绝本机其他用户；②禁掉 MPTCP、SCTP、vsock、io_uring 等绕过端口限制的旁路；③收到 SIGTERM 先回写刷新过的模型登录，被 SIGKILL 则由下次运行补写；④不再挂入 shell profile，`.gitconfig` 与 cargo 配置按白名单重建；⑤默认只开 22 与 443（80 可连到云主机元数据服务）；⑥`gh` 等待 CI 不再 20 分钟误报；⑦同名前缀仓库（如 `widget-lib`）转回 GitHub 直连且不带 token；⑧领取任务前先检查 bwrap 与内核版本。
    - **PR #21 修的 7 处**：①修复建议里的路径换种写法（括号、`./`、裸文件名、新文件）也能识别，不再把能修的缺陷判为超出范围而提前停止；②PR 正文写明批准的是哪个提交，后续提交结论不同时在 PR 上发评论；③PR 分支被别人改过时，在调用模型前就停下，停止提示也不再让人去改 PR 分支；④锁文件与 PR 过大的暂停会发审批邮件；⑤增量 diff 出错时改审完整改动，截断时列出未完整显示的文件；⑥宿主机模式下超长提示词不再绕过回合超时；⑦裁判列表混入写手自己的模型家族时，加载配置即拒绝。
    - **验证**：在云端容器里把两者合在一起跑全量测试，367 个里 26 个失败，与改动前的 `master` 完全相同（该容器没有 systemd 用户会话，也没有 codex 与 agy；未逐个归因）。新增 22 个回归测试。没有用真实 GitHub token 或模型登录实跑，aarch64 未实跑。仓库没有配置 GitHub CI。
    - **上线前要做**：①用薄护栏的主机需 bubblewrap 0.11 以上、Linux 6.12 以上（Landlock ABI 6），否则护栏任务拒绝启动；②检查各 `WORKFLOW.md` 的裁判列表没有混用写手自己的家族；③在实际主机跑全量测试；④`./install.sh`；⑤试跑一个护栏任务，留意依赖 `.bashrc` 自定义变量或 80 端口的命令（后者在 `delegated_tcp_ports` 加回 80）。
    - **未闭环**：①护栏内 UDP 不受限制（DNS 需要）；②缺陷位置在可写范围外、修复建议又只写函数名时，仍会被判为超出范围。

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
