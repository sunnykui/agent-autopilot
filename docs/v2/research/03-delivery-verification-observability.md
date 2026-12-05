# 03 部署、验证阶梯、可观测与记账、GitHub 平台原生能力

调研日期：2026-12-03。性质：只读调研笔记，只学设计，不依赖这些系统的运行时。
读法：每节固定五段（是什么 / 关键细节 / 值得学什么 / 不学什么 / 来源）。标“推测”的是我的推断，没有原文依据。
本文“我们系统”的术语约定：

- **交付件（Freight 对应物）**：一次要上线的不可变组合 = `commit SHA + 镜像 digest + 部署清单版本 + 关联 issue 编号`。
- **阶段（Stage 对应物）**：一个部署目标，对应一个 GitHub Environment（如 `dev`、`staging`、`prod-jp`）。
- **验证记录（AnalysisRun 对应物）**：某个交付件在某个阶段的一次验证执行，带三值结论。
- **账本**：每轮 agent 运行的 token、美元、耗时、人工介入次数、漏出缺陷。

---

## A. 部署与验证阶梯

### A1. Argo Rollouts：canary steps 与中止/回滚

**是什么**
`Rollout` 是 `Deployment` 的替代品，多了 canary / blueGreen 策略。canary 用一串有序 `steps`（`setWeight`、`pause`、`analysis` 等）逐步放量；任何分析失败就 abort，流量权重回到 0，Rollout 进入 `Degraded`。

**关键细节**
- steps 示例：`setWeight: 20 → pause: {duration: 10m} → setWeight: 40 → ...`；`pause: {}` 表示无限暂停，等人工 promote（`docs/features/canary/index.md`）。
- 后台分析：`strategy.canary.analysis.templates` + `startingStep: 2`（放量到第 3 步才开始分析）；分析失败导致 abort，“setting the canary weight back to zero, and the Rollout would be considered in a `Degraded`”（`docs/features/analysis.md`）。
- abort 时可用 `abortScaleDownDelaySeconds` 让 canary 副本延迟缩容，方便取证。
- **回滚窗口**：`spec.rollbackWindow.revisions: 3`。回到窗口内的旧版本时跳过所有 steps 和分析，直接快速回滚；默认情况下“重新 apply 旧清单”会被当成新变更，完整跑一遍 steps 和分析（`docs/features/rollback.md`）。
- 新指标集成只接受插件（metric / traffic / step plugin），核心保持最小。

**值得学什么**
- **回滚走快车道**：我们的回滚动作不应再跑一遍完整验证阶梯（否则线上故障时还要等 30 分钟 soak）。部署器要区分“前进”和“回到最近 N 个已验证版本”，后者跳过验证、只做健康检查。
- **失败的默认动作是回退而不是停住**：canary 失败直接权重归零，比“暂停等人”更快止血。我们的 prod 阶段默认策略也应是“失败即回退到上一个已验证交付件”。
- **失败时保留现场**：`abortScaleDownDelaySeconds` 的思路——回退流量但延迟删除失败版本，让 agent 能拉日志做根因分析（自我进化需要证据）。

**不学什么 / 不适合我们**
- 不引入 Rollout CRD 和流量网格（Istio/SMI）本身：要求集群装控制器、改资源类型，用户现有 Deployment 不一定能迁。我们用 `kubectl` / Helm 做“分批放量”的简化版即可（例如先改 1 个副本的镜像，或靠两个 Deployment + Service 选择器）——推测足够覆盖大多数中小团队。
- 不做细粒度流量百分比：没有服务网格就做不到准确权重，强行做只会给出假的安全感。

**来源**
- https://github.com/argoproj/argo-rollouts/blob/master/docs/features/canary/index.md
- https://github.com/argoproj/argo-rollouts/blob/master/docs/features/analysis.md
- https://github.com/argoproj/argo-rollouts/blob/master/docs/features/rollback.md

---

### A2. Argo Rollouts：AnalysisTemplate / AnalysisRun

**是什么**
`AnalysisTemplate` 定义“怎么判断这个版本健康”（一组指标、采样频率、成功/失败条件），可参数化；`AnalysisRun` 是它的一次实例化，像 Job 一样最终结束，结论是 `Successful` / `Failed` / `Inconclusive`，分别驱动 Rollout 继续 / 中止 / 暂停。

**关键细节**（全部出自 `docs/features/analysis.md`）
- 每个 metric：`interval`、`count`、`initialDelay`、`successCondition`、`failureCondition`、`provider`（prometheus / datadog / web / job / 插件）。
- **三值结论**：`Inconclusive` = 既不满足成功也不满足失败条件，或两个条件都没写。“Inconclusive runs causes a rollout to become paused at its current step. Manual intervention is then needed”。官方明确把它当作“自动采集数据、由人判断”的通道。
- **四个限额**：
  - `failureLimit`（默认 0 = 一次失败都不容忍；设 `-1` 关闭）。
  - `consecutiveSuccessLimit`（默认 0 = 关闭；>0 表示要连续 N 次成功才算过）。
  - `inconclusiveLimit`（默认 0）。
  - `consecutiveErrorLimit`（默认 4；`Error` = 指标源查询失败，计数器遇到非 Error 结果即清零，所以偶发的查询失败不会判失败）。
- `count` 跑满时的判定表：failureLimit 违反 → Failure（优先）；未违反且 consecutiveSuccessLimit 满足 → Success；都未触发 → Inconclusive。
- 提前终止（例如后台分析在 rollout 结束时被停）**默认算成功**，除非 failureLimit 已被违反。
- `dryRun: [{metricName: regex}]`：指标照常执行但不影响结论，结果汇总到 `Dry Run Summary`。用于新指标试运行。
- **NaN / 空数组**要在条件里显式处理（`isNaN(result) || result >= 0.95`），否则会落入意料之外的分支。
- `ttlStrategy`、`successfulRunHistoryLimit` 控制保留；`measurementRetention` 控制每个指标保留多少条测量。
- `job` provider：起一个 K8s Job，Job 成功即测量成功（Kargo 验证文档的例子就是用 Job 跑集成测试）。
- **Error 与 Failed 区分**：Error = 无法得出结论（网络、凭据），Failed = 明确的负面结果。

**值得学什么**
- **验证结论必须是三值（成功 / 失败 / 无法判断），且“无法判断”默认转人工，绝不当成功**。这直接对应我们的原则“没有真实环境证据不能关单”：E2E 没跑起来、监控查不到数据 = Inconclusive，不能关单。
- **把“指标源出错”和“版本有问题”分开计数**（`consecutiveErrorLimit` vs `failureLimit`）。我们的验证器经常因为 kubectl 桥接断开、Prometheus 超时而失败——这类应该重试并计入“基础设施错误”账目，而不是让 agent 去“修代码”。这也是记账里“漏出缺陷”与“环境噪声”分开统计的基础。
- **dryRun 指标**：自我进化阶段新增的验证规则先以 dryRun 上线，观察一段时间误报率再转正，避免一条新规则把整条流水线卡死。
- **提前终止的语义要写死**：我们的验证器被取消（新交付件来了、人工中止）时结论是什么，要在契约里定义，不能留空。Argo 的选择（默认成功，除非已违反失败上限）对我们太宽松——我们应选“取消 = Inconclusive，不能关单”。
- **验证模板参数化 + 模板与执行分离**：模板放仓库（被审查），执行记录放账本（不可变），每条记录带模板版本号。

**不学什么 / 不适合我们**
- 不照搬“提前终止默认成功”（理由见上）。
- 不做 CRD 形态：我们的验证器是 GitHub Actions job 或我们自己的进程，结论写进 Deployment status + 账本，不需要 K8s 控制器。
- 不依赖 Prometheus 查询语言作为唯一表达：很多用户只有日志和 HTTP 健康检查；指标源应插件化（HTTP 探测、日志关键词、浏览器 E2E、Prometheus）。

**来源**
- https://github.com/argoproj/argo-rollouts/blob/master/docs/features/analysis.md
- https://argo-rollouts.readthedocs.io/en/stable/features/analysis/

---

### A3. Argo Rollouts：Experiment

**是什么**
`Experiment` 临时拉起一个或多个 ReplicaSet（典型是 baseline + canary 各一份），跑固定时长，同时挂 AnalysisRun 做对比，结束后自动缩容。也可以只拉起新版本、不接入线上流量，先对它跑测试。

**关键细节**
- `spec.duration`（从所有 ReplicaSet 健康起算）、`progressDeadlineSeconds`（超时未就绪即失败）、`templates[]`（每个一份 PodSpec，可选 `service`）、`analyses[]`（可标 `requiredForCompletion`）。
- 用例：Kayenta 式 baseline/canary 对比；A/B/C；“用不同 label 启动新版本，避免接到 Service 流量，先对它跑测试”。

**值得学什么**
- **“影子实例 + 对照组”**用于验证阶梯的中间层：在 prod 集群里起一个不接流量的新版本 Pod，对它跑冒烟/E2E，同时起一个旧版本 baseline 跑同样的测试，比较两者差异。这样能区分“新版本坏了”和“测试本身/环境本身坏了”（两边都失败 = 环境问题 = Inconclusive）。这对减少 agent 误判很有价值。
- `progressDeadlineSeconds`：每个阶段都要有“未就绪超时”，超时即失败并记账，不能无限等。

**不学什么 / 不适合我们**
- 不做长期 A/B 实验：那是产品实验平台的事，不是交付系统的事。
- 第一版不必做 baseline 对比（成本翻倍）；先做“影子实例 + 冒烟”，baseline 对比作为 P0/P1 变更的可选项（推测这样性价比更高）。

**来源**
- https://github.com/argoproj/argo-rollouts/blob/master/docs/features/experiment.md

---

### A4. Kargo：Warehouse / Freight / Stage / Promotion

**是什么**
Kargo 是“晋级（promotion）”编排器：`Warehouse` 监视镜像/Git/Helm 仓库，发现新版本就打包成一个 `Freight`（多个制品的固定组合，“一个箱子”）；`Stage` 是晋级目标（通常 = 环境）；`Promotion` 是把某个 Freight 写进某个 Stage 期望状态的一次执行。实际让集群对齐期望状态的“部署”交给 Argo CD。

**关键细节**
- “Promotions are different from deployments”：Kargo 只改期望状态，部署由 GitOps agent 完成（`10-core-concepts`）。
- Freight 是 meta-artifact，引用镜像 digest、Git commit、chart 版本等多个制品的特定版本，保证它们一起走完整条流水线。
- `Stage.spec.requestedFreight[]`：每一项是一个“槽位”，声明 `origin`（来自哪个 Warehouse）和 `sources`（`direct: true` 直接从 Warehouse 取，或 `stages: [...]` 只接受上游已验证的）。
- `sources.availabilityStrategy`：`OneOf`（默认，任一上游验证过即可）或 `All`（全部上游都验证过）。
- 晋级步骤是声明式步骤库：`git-clone`、`kustomize-set-image`、`git-commit`、`git-push`、`git-open-pr`、`git-wait-for-pr`、`argocd-update`、`http`、`gha-dispatch-workflow`、`gha-wait-for-workflow`、`gh-create-issue`、`gh-issue-add-comment`、`jira` 等（`60-reference-docs/30-promotion-steps/`）。
- Project = 一个 K8s namespace，作为租户和 RBAC 边界。
- Verification 进行中时，该 Stage 的其他 Promotion 排队，等验证结束再跑下一个。

**值得学什么**
- **交付件是不可变的多制品组合**，而不是“某个分支的最新代码”。我们的晋级单位应该是 `(commit SHA, 镜像 digest, 清单版本)`，staging 验证过的必须是 prod 部署的同一个 digest，绝不在 prod 阶段重新构建。
- **晋级 ≠ 部署**：晋级是“改期望状态 + 留审计”，部署是“让集群对齐”。我们可以把“晋级”做成 GitHub Deployment 对象 + Environment 审批，把“部署”做成 Actions job 里的 `kubectl apply` / `helm upgrade`。两者分开后，审批、记账、回滚都挂在晋级记录上。
- **下游只接受上游验证过的交付件**（`sources.stages`）：这正是我们的“验证阶梯”的数据模型——prod 阶段的输入集合 = staging 上验证成功的交付件集合，而不是“main 分支最新”。
- **同一阶段验证中不并发晋级**：避免验证结果被下一次部署污染（验证的到底是哪个版本？）。用 GitHub `concurrency: <env>` 即可实现。
- **步骤库里有 GitHub issue / PR / Actions 步骤**：说明“晋级过程中回写 issue”是业界认可的模式。我们的“部署后在 issue 上贴证据”就是晋级的最后一步，不是额外的 hook。

**不学什么 / 不适合我们**
- 不引入 Kargo + Argo CD 运行时：用户要求用云 CLI 直接部署，且“自己写”。GitOps 仓库作为强制前提会把很多用户挡在外面。
- 不做“Warehouse 轮询制品仓库”：我们的交付件来源是自己的 CI（merge 后构建），事件驱动即可，不需要轮询发现。
- 不做多 origin 的复杂槽位：第一版每个服务一个 origin 足够。

**来源**
- https://github.com/akuity/kargo/blob/main/docs/docs/50-user-guide/10-core-concepts/index.md
- https://github.com/akuity/kargo/blob/main/docs/docs/50-user-guide/20-how-to-guides/40-working-with-stages.md
- https://github.com/akuity/kargo/tree/main/docs/docs/50-user-guide/60-reference-docs/30-promotion-steps

---

### A5. Kargo：Verification、Soak Time、Manual Approval

**是什么**
晋级成功后 Stage 进入 `Verifying`，用 Argo Rollouts 的 `AnalysisTemplate` 生成 `AnalysisRun`；成功后 Freight 被标记为“在该 Stage 已验证”，才能晋级到下游。`requiredSoakTime` 要求 Freight 在上游连续待够一段时间；手动批准可以让 Freight 跳过验证直接对某个 Stage 可用（hotfix）。

**关键细节**
- `Stage.spec.verification.analysisTemplates[]` + `args`（支持表达式，如 `commitFrom(...)` 取被验证的 commit）+ `analysisRunMetadata`（labels/annotations）。
- AnalysisRun 上的标签：`kargo.akuity.io/stage`、`kargo.akuity.io/freight-collection`，注解 `kargo.akuity.io/promotion`，ownerReference 指向 Freight——验证记录可追溯到“哪个交付件、哪个阶段、哪次晋级”。
- **隐式 Argo CD 健康验证**：晋级完成 ≠ 应用就绪；Kargo 会等 Argo CD `Application` 达到 `Healthy` 才开始验证；若未定义验证，验证成功 = 应用 Healthy。
- `requiredSoakTime`（如 `30m`、`48h`）：Freight 在上游 Stage “continuously occupied” 满这段时间才对下游可用，“Both automated and manual promotions are blocked until the soak time requirement is met”。
- 手动批准：`kargo approve --freight <id> --stage prod`；需要与执行晋级相同的权限；**只跳过验证要求**，不自动创建 Promotion；Freight 的 `status` 会记录这次批准。
- 已有 Freight 可以“重新验证”（Reverifying a Stage's Current Freight）。

**值得学什么**
- **“部署完成”和“开始验证”之间要有就绪门**：先等 rollout status / Pod Ready / 健康检查通过，再跑 E2E。否则验证会测到旧版本或半启动状态，得出错误结论。我们的验证器第一步应断言“线上版本号 == 交付件版本号”（例如 `/version` 接口返回的 SHA）。
- **Soak 是一级概念**：P0 hotfix soak 可以是 0，普通变更在 staging soak 30 分钟，涉及数据迁移的 soak 更久。按 issue 优先级（P0-P3）配置 soak 时长，比固定值合理。
- **跳过验证必须是显式、留痕、需同等权限的动作**，而且只跳过验证、不跳过其他门（如 Environment 审批）。我们的“人工放行”应写入账本的“人工介入”计数。
- **验证记录带完整血统**（交付件、阶段、晋级 ID）：这是“关单证据”的数据结构——issue 关单时引用的必须是一条“交付件 X 在 prod 上验证成功”的记录 ID。
- **可重新验证**：环境恢复后对同一交付件再跑一次验证，而不是重新部署。对“Inconclusive → 修环境 → 重验”的流程很重要。

**不学什么 / 不适合我们**
- 不学“未定义验证时，健康即验证成功”的隐式默认：违反我们“没有真实证据不能关单”的原则。我们的默认应是“未定义验证 = 无法关单”，强制每个服务至少有一条线上冒烟验证。
- 不做 UI 上的 Freight 时间线：第一版用 GitHub Deployments 页面 + issue 评论即可。

**来源**
- https://github.com/akuity/kargo/blob/main/docs/docs/50-user-guide/20-how-to-guides/60-verification.md
- https://github.com/akuity/kargo/blob/main/docs/docs/50-user-guide/20-how-to-guides/50-working-with-freight.md

---

### A6. Kargo：Auto-Promotion、Hold、Auto-Rollback

**是什么**
自动晋级只能在 Project 级配置里开（不能在 Stage 上开）；人工晋级一个“非候选”的旧版本时会自动建立 hold，暂停该槽位的自动晋级，防止自动化马上覆盖人的决定。Auto-rollback（企业版、Beta）在验证失败时自动晋级回该 Stage 的 stable Freight（最近一次验证成功的版本）。

**关键细节**
- **自动晋级只能 Project 级开启的理由**（原文）：如果允许在 Stage 级开，有权改 Stage 但无权晋级的人可以通过开自动晋级间接晋级。这是一个越权路径的封堵。
- `selectionPolicy`：`NewestFreight`（默认）或 `MatchUpstream`（跟随直接上游当前版本）。
- **Hold**：人工晋级非候选 Freight → 记录到 `status.autoPromotionHolds`；人工晋级当前候选 → 解除 hold；只有成功的、人发起的 Promotion 能建立/解除 hold；自动晋级自己发起的不会。
- **stableFreight**：每次验证成功就记录 `status.metadata.stableFreight: {Warehouse/x: <id>}`。
- `autoRollback.onVerification`：默认 `[Failed]`，可加 `Error`；`autoRollback.onPromotion`：默认 `[]`，因为“promotions can fail for infrastructure reasons entirely unrelated to the Freight — for example, an expired credential”。
- 回滚 Promotion 带注解 `kargo.akuity.io/rollback: "true"`，步骤可用 `ctx.meta.promotion.rollback` 走不同分支（例如跳过人工审批、发高优先级告警）。
- 回滚后会建立 hold：不会自动再晋级那个导致失败的版本，防止“好版本 ↔ 坏版本”来回抖动。
- **只在 settled 状态回滚**（没有 Running/Pending 的 Promotion）。
- **防护三条**：只看 20 分钟内的失败（防止刚开启时对历史失败回滚）；回滚本身失败不再回滚（防无限循环）；没有 stable Freight 就不回滚。
- 多 origin 时按偏离顺序逐个回滚，直到验证恢复。

**值得学什么**
- **“谁能开自动化”本身是权限**：我们系统里“让 agent 自动部署 prod”这个开关，必须放在比“部署 prod”更高权限的位置（例如仓库管理员才能改的配置文件 + CODEOWNERS），而不是 agent 能改的地方。否则 agent 可以通过改配置给自己提权。
- **Hold 机制直接解决“人和 agent 打架”**：人回滚或钉住某个版本后，agent 不能马上又部署新版本。我们需要一个“阶段被人工钉住”的状态，agent 看到就停，直到人解除。
- **stable 版本 = 最后一次验证成功的交付件**，是回滚目标的唯一定义。不要用“上一次部署”（上一次可能也是坏的）。
- **默认只对“明确失败”自动回滚，对“基础设施错误”不回滚**：这与 A2 的 Error/Failed 区分一致。凭据过期、桥接断开时自动回滚只会制造第二次变更。
- **防回滚风暴三条规则**照抄：时间窗口、回滚不回滚、无基线不回滚。
- **回滚是一种带标记的普通晋级**：同一条路径、同一套记账，只是带 `rollback=true`，可以跳过某些人工门。这让 DORA 的“变更失败率 / 恢复时间”可以直接从晋级记录里算出来。

**不学什么 / 不适合我们**
- 不做多 origin 逐个回滚的复杂逻辑（第一版单 origin）。
- 不学“回滚跳过人工审批”作为默认：在 GitHub Environments 下，required reviewers 无法按“是否回滚”条件跳过（推测，未见官方条件跳过能力）；我们可以给回滚单独一个 environment（如 `prod-rollback`，审批规则更宽），而不是在同一个 environment 里做例外。

**来源**
- https://github.com/akuity/kargo/blob/main/docs/docs/50-user-guide/20-how-to-guides/40-working-with-stages.md （Auto-Promotion）
- https://github.com/akuity/kargo/blob/main/docs/docs/50-user-guide/20-how-to-guides/20-working-with-projects.md （Auto-Rollback）

---

### A7. Kargo：Promotion Windows、get-user-input、record-audit-event

**是什么**
Promotion Window（企业版）按日程允许/禁止晋级（如年底封版、只在工作时间发布）；关闭期间所有晋级（自动、手动、自动回滚）一律被拒。`get-user-input` 让晋级暂停、用 JSON Schema 渲染表单收集人的输入；`record-audit-event` 把人的决定写进审计日志。

**关键细节**
- 窗口关闭时手动创建 Promotion 在准入阶段直接 `Forbidden`，错误信息带窗口名和恢复时间；“Nothing is persisted — there is no `Pending` object to clean up”。
- 自动晋级在窗口关闭时不创建 Promotion，只打 DEBUG 日志；要查 `status.promotionWindowStatus` 才知道为什么“卡住”（官方承认这是可观测性缺口）。
- 窗口关闭时，清扫器删除仍 `Pending` 的 Promotion 并记 `PromotionDiscarded` 事件。
- 窗口不分类别：回滚和 hotfix 也被挡，要放行只能管理员改窗口。
- `get-user-input.responders`：按 OIDC claim（如 `groups`）或角色限定谁能回答；`schema` 必须是 `type: object` 的 JSON Schema；警告不要在配置里引用 secret（会被渲染进记录展示出来）。
- `record-audit-event`：字段 `message`、`type`、`actor`、`data`；事件名由 Promotion + 步骤别名派生，**重试幂等**。

**值得学什么**
- **发布窗口作为零 token 预检的一部分**：窗口关闭时不唤起 agent 做部署（对应全局规则里“零 token 预检要探测独占资源，不可用就不唤起”）。且必须把“因窗口等待”写成带唤醒时间的等待状态，不能像 Kargo 一样只打 DEBUG 日志——这是 Kargo 自己承认的坑。
- **人类拍板点结构化**：需要人决定时用结构化表单（JSON Schema）而不是自由文本评论，这样决定可以被机器读取、写入账本、统计人工介入次数。对应到 GitHub 可以是 issue 表单 / 带固定选项的评论命令 / Environment 审批。
- **审计事件幂等键 = 晋级 ID + 步骤名**：我们的账本写入和 issue 证据评论都要用这种确定性 ID，重试不重复。

**不学什么 / 不适合我们**
- 不做“窗口关闭时连回滚也挡住”：止血优先。推测我们应让回滚绕过发布窗口（但仍需审批）。
- 不做日历 UI。

**来源**
- https://github.com/akuity/kargo/blob/main/docs/docs/50-user-guide/20-how-to-guides/45-promotion-windows.md
- https://github.com/akuity/kargo/blob/main/docs/docs/50-user-guide/60-reference-docs/30-promotion-steps/get-user-input.md
- https://github.com/akuity/kargo/blob/main/docs/docs/50-user-guide/60-reference-docs/30-promotion-steps/record-audit-event.md

---

## B. GitHub 平台原生能力

### B1. Environments 保护规则

**是什么**
Environment 是 Actions 里的部署目标，job 用 `environment: <name>` 引用。可配置 required reviewers、wait timer、可部署分支/标签策略、自定义保护规则；环境 secret 只有在所有保护规则通过后才对 job 可见。

**关键细节**
- Required reviewers：最多 6 个用户或团队，**任一人**批准即可；可开 **Prevent self-review**（发起部署的人不能批准自己的部署）。
- Wait timer：1–43,200 分钟（30 天），不计费。
- 分支/标签策略：不限制 / 仅受保护分支 / 指定名称模式（匹配 `GITHUB_REF`，通配符不跨 `/`）。
- 自定义保护规则：公开预览；每个环境最多同时启用 6 个。
- 管理员默认可绕过，可按环境关闭绕过。
- “a job cannot access environment secrets until one of the required reviewers approves it”；“A job also cannot access secrets that are defined in an environment until all the deployment protection rules pass”。
- 自托管 runner 上 job 不隔离，环境 secret 应与仓库 secret 同等看待。
- `environment: {name: staging, deployment: false}`：不创建 Deployment 对象但仍能拿环境 secret；wait timer 和 required reviewers 仍生效；**自定义保护规则会直接让 job 失败**（规则依赖 Deployment 对象）。
- `concurrency` 与 `environment` 无关联，需自己设 `concurrency: production` 保证同一环境一次只跑一个部署。
- 套餐限制：Free/Pro/Team 的私有仓库**用不了** required reviewers、wait timer、自定义规则、禁止管理员绕过；这些只在公开仓库或 Enterprise 可用。

**值得学什么**
- **生产凭据挂在环境上，审批通过前 job 物理上拿不到**——这就是“agent 不直接持有生产凭据”的平台实现。agent 只能推代码和开 PR，部署 job 由 workflow 定义，凭据在 prod environment 里，审批人是人。
- **Prevent self-review 封堵“agent 发起部署再自己批准”**：如果 agent 用某个人的身份触发部署，那个人不能批准；用 App 身份触发时，审批人只能是人。
- **用 wait timer 实现 soak**（staging 部署后 30 分钟才能进 prod 的 job）——但它是“job 级延迟”而非“版本在上游待满 N 分钟”，语义比 Kargo soak 弱（推测：中间若有新版本部署到 staging，timer 不会重置）。严格 soak 需要我们自己的自定义保护规则来判断。
- **分支策略只允许 `main` 部署 prod**：agent 分支即使改了 workflow 文件，也无法从自己的分支跑 prod 部署 job。
- **必须设 `concurrency`**，否则两个部署可以同时跑。

**不学什么 / 不适合我们**
- 不依赖管理员可绕过的默认值：所有 prod 环境要显式关闭管理员绕过，并在安装器里检查。
- **私有仓库套餐限制是硬约束**：开源用户很多是私有仓库 + Team 套餐，拿不到 required reviewers。我们的设计必须在“平台审批可用”与“不可用”两种情况下都安全——不可用时退化到我们自己的审批服务（自定义保护规则同样受限），或者要求部署 job 在我们控制的入口里发起。这一点要在设计里写成显式分支，不能假设所有用户都有。

**来源**
- https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments
- https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/control-deployments

---

### B2. 自定义部署保护规则（Custom Deployment Protection Rules）

**是什么**
一个 GitHub App 订阅 `deployment_protection_rule` 事件；job 引用该环境时 GitHub 把请求发给 App，App 调 API 回 `approved` / `rejected`，job 才继续或失败。用于接入外部系统（监控、变更管理、我们自己的验证账本）做部署门禁。

**关键细节**
- App 权限：Actions 只读、Deployments 读写；订阅 “Deployment protection rule”。
- payload 字段：`environment`、`event`、`sha`、`ref`、`deployment_callback_url`、`deployment`（可为 null）、`pull_requests`。
- 回复：`POST /repos/OWNER/REPO/actions/runs/RUN_ID/deployment_protection_rule`，`state: approved | rejected`；省略 `state` = 发状态报告（每个部署最多 10 次，Markdown，≤1024 字符）。
- 查询：`GET /repos/OWNER/REPO/actions/runs/RUN_ID/approvals`。
- 公开预览；与 `deployment: false` 不兼容；文档未写超时（未验证）。

**值得学什么**
- **这是我们“验证阶梯”接入 GitHub 的标准插座**：prod 环境挂一条我们的规则，规则检查“这个 SHA 对应的交付件在 staging 上是否有一条成功的验证记录、soak 是否满、发布窗口是否开、本周错误预算是否还有、是否被人钉住”。全部满足才 approve。这样门禁逻辑在我们的服务里，执行强制力在 GitHub 平台里，agent 改不了。
- **状态报告（10 次 × 1024 字符）**可以把“为什么还没放行”直接展示在 Actions 页面上，解决 Kargo 窗口“只打 DEBUG 日志”的可观测性问题。
- 规则服务本身只需要 Deployments 写权限，不需要任何云凭据——权限面很小。

**不学什么 / 不适合我们**
- 不把它当唯一门禁：公开预览、私有仓库套餐受限、最多 6 条；需要有降级路径（部署 job 第一步自己调我们的服务校验，失败即退出——但这一步 agent 可以通过改 workflow 绕开，所以安全性更弱，需要配合 CODEOWNERS 保护 `.github/workflows/`）。

**来源**
- https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/create-custom-protection-rules
- https://docs.github.com/en/webhooks/webhook-events-and-payloads#deployment_protection_rule

---

### B3. Deployments API 与 Deployment Status

**是什么**
`Deployment` 是“请求部署某个 ref 到某个环境”的记录，`DeploymentStatus` 是它的进度报告。GitHub 从不触碰你的服务器，真正部署的是外部系统或 Actions job；Actions 里引用 environment 的 job 会自动创建 Deployment。

**关键细节**
- 创建字段：`ref`（必填）、`task`（默认 `deploy`，可 `deploy:migrations`）、`auto_merge`（默认 true，落后默认分支时会先合并默认分支——返回 202 而不是创建部署）、`required_contexts`（默认检查所有状态上下文；空数组跳过）、`payload`（任意 JSON）、`environment`、`description`、`transient_environment`、`production_environment`。
- 返回：201 创建；202 自动合并了基础分支；409 合并冲突或必需状态未成功。
- Status `state`：`error | failure | inactive | in_progress | queued | pending | success`；字段 `log_url`（取代 `target_url`）、`environment_url`、`description`（≤140 字符）、`auto_inactive`（默认 true：新的 success 会把同环境旧的 success 部署标成 inactive，仅对非临时、非生产环境）。
- `inactive` 状态不触发 webhook。
- 调用者需要仓库 push 权限。

**值得学什么**
- **用 Deployment 对象作为“晋级记录”的平台载体**：`payload` 里放交付件信息（镜像 digest、issue 编号、验证模板版本），`log_url` 指向验证证据，`environment_url` 指向线上地址。这样 GitHub UI、PR 页面、issue 时间线都能看到“哪个版本在哪个环境、验证结论是什么”，我们不用自建 UI。
- **error vs failure 两种失败状态**，正好映射 A2 的 Error（基础设施问题）与 Failed（版本问题）。
- **DORA 指标可直接从 Deployments API 算**：部署频率 = prod 环境 success 数；变更失败率 = 后续被回滚的比例；恢复时间 = failure 到下一次 success 的间隔。
- **关单证据 = prod 环境上某个 Deployment 的 success status + 其 `log_url` 指向的验证报告**。

**不学什么 / 不适合我们**
- **关闭 `auto_merge`**：手动创建 Deployment 时默认会偷偷合并默认分支到你的 ref，破坏“部署的就是验证过的那个 SHA”这个不变量。我们创建时必须显式 `auto_merge: false`。
- 不依赖 `required_contexts` 的默认行为（检查所有上下文）——不稳定的第三方检查会随机挡住部署；显式列出。
- prod 环境 `auto_inactive` 不生效（只对非生产环境），所以“当前线上是哪个版本”要以我们自己的记录或 `/version` 探测为准，不能只看 GitHub 最新 success。

**来源**
- https://docs.github.com/en/rest/deployments/deployments
- https://docs.github.com/en/rest/deployments/statuses

---

### B4. Merge Queue（merge_group 事件）

**是什么**
开启“Require merge queue”后，PR 不直接合并，而是进入队列；队列把 PR 和它前面的 PR 及最新目标分支组合成临时分支（`gh-readonly-queue/{base_branch}/...`），在上面跑必需检查，通过才真正合并。

**关键细节**
- Actions workflow 必须同时监听 `pull_request` 和 `merge_group`，否则必需检查永远不报告，合并失败。
- `merge_group` 事件：`checks_requested`（要在 head SHA 上跑检查并回报 check run / commit status）和 `destroyed`（`reason`：`merged` / `dequeued` / `invalidated`）。
- 配置：合并方式；构建并发 1–100；最小/最大组大小 1–100 + 等待时间；“只合并未失败的 PR”；状态检查超时。
- 失败：该 PR 被移出队列，后面的组重建；插队会导致所有在途组全量重建。
- 可用性：组织拥有的公开仓库，或 Enterprise Cloud 组织的私有仓库。

**值得学什么**
- **多个 agent 并行出 PR 时最大的问题是“各自 CI 绿，合起来坏”**。merge queue 用“在真实合并结果上再测一遍”根治这个问题，是平台原生的语义冲突检测。
- **`merge_group` 是一个独立的验证阶梯层**：PR 级跑快测，merge_group 级跑慢测（集成测试、构建镜像试跑），可以用 `github.event_name` 区分，节约 CI 成本。
- `destroyed.reason` 可直接进账本：被 `invalidated`/`dequeued` 的次数 = agent 产出“在主干上不成立的改动”的频率，是一个自我进化信号。

**不学什么 / 不适合我们**
- 不能作为必选项：私有仓库非 Enterprise 用不了。需要降级方案：我们自己串行化合并（一次只合一个 agent PR，合前 rebase 并重跑必需检查，即 strict status checks），慢但安全。
- 不在 merge_group 上做部署：临时分支会被销毁，部署必须从合并后的 `main` SHA 出发。

**来源**
- https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/configuring-pull-request-merges/managing-a-merge-queue
- https://docs.github.com/en/webhooks/webhook-events-and-payloads#merge_group
- https://docs.github.com/en/pull-requests/how-tos/merge-and-close-pull-requests/merging-a-pull-request-with-a-merge-queue

---

### B5. Rulesets

**是什么**
Rulesets 是分支保护的新形态：一个分支可同时被多个 ruleset 覆盖，规则聚合时“最严格的版本生效”；可给特定角色、团队或 GitHub App 授予绕过权。

**关键细节**
- PR 规则子项：required approvals、dismiss stale approvals、**Require approval of the most recent reviewable push**（需要最后一次推送者以外的人批准）、code owners 审查、对话必须解决、允许的合并方式、按文件路径要求特定团队审批（每团队 0–10 个）。
- **Additional approval for unattributed Copilot pull requests**（公开预览，默认开）：Copilot 以自己身份开的 PR，需比配置多一个批准。
- 其他：Require deployments to succeed before merging（要求先成功部署到指定环境才能合并）、Require status checks（可限定只接受某个 GitHub App 上报的状态）、Require signed commits、Restrict file paths（`fnmatch`）、Block force pushes、Require code scanning results、Require secret scanning alerts resolved（预览）。
- 套餐：Team 和 Enterprise；跨仓库的组织级 ruleset 需要 Enterprise。任何有读权限的人都能看到生效的 ruleset。

**值得学什么**
- **“最后推送者不能是唯一批准者”** = 平台级的“写代码的 agent 不能批准自己的代码”。跨模型审查可以作为额外检查，但最终的合并门必须有一个非推送身份的批准。
- **限定状态检查来源为某个 App**：我们的“跨模型审查结论”作为 check run 由我们的 App 上报，ruleset 只认这个 App 的结果——agent 用自己的 token 伪造一个同名 check 不会生效。这一点很关键。
- **Restrict file paths**：禁止 agent PR 修改 `.github/workflows/**`、部署清单的 prod overlay、`CODEOWNERS`、我们的配置文件——或者给这些路径配专门团队审批。防止 agent 通过改 CI 绕过门禁。
- **Require deployments to succeed before merging**：可以要求 PR 先成功部署到一个预览/dev 环境才能合并，把“线上验证”前移一级。
- **可叠加**：我们的安装器可以创建一个独立 ruleset（名字固定，如 `autopilot-guardrails`），不改用户已有的分支保护，卸载时删掉即可。符合“不影响现有功能”的原则。

**不学什么 / 不适合我们**
- 不给 agent 的身份加入绕过列表——即使为了“方便自动合并”。自动合并应通过满足规则实现，而不是绕过规则。
- Evaluate（只评估不强制）模式本次未确认可用性，不作为设计前提。

**来源**
- https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets
- https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets

---

### B6. GitHub App 权限模型与 Webhook

**是什么**
GitHub App 有细粒度权限（按资源分 read/write），安装到仓库后通过“JWT → installation access token”获得短期令牌；订阅 webhook 接收事件。用户访问令牌则代表某个用户行事，权限是 App 与用户权限的交集。

**关键细节**
- Installation access token **1 小时过期**；可在申请时进一步缩小到指定仓库和权限（`POST /app/installations/{id}/access_tokens` 带 `repositories` / `permissions`——字段名据我已有知识，本次未逐字核对文档）。
- 私钥能访问所有安装处，应放密钥库，绝不硬编码。
- Webhook：必须 10 秒内回 2XX，否则算失败；建议先入队再异步处理；用 webhook secret 校验签名；`X-GitHub-Delivery` 每次投递唯一，用于防重放/幂等（重投保持原值）；文档未说 GitHub 会自动重投失败的投递，需要自己补投。
- **`GITHUB_TOKEN` 触发的事件不会创建新的 workflow run**（`workflow_dispatch` 和 `repository_dispatch` 例外）。

**值得学什么**
- **我们的系统拆成多个最小权限 App**（推测的合理拆法）：
  - “写代码 App”：contents write（仅非保护分支，靠 ruleset 保证）、pull requests write、issues write；**没有** deployments、administration、actions write。
  - “审查/门禁 App”：checks write、deployments write（用于保护规则）、pull requests write（审查评论）；没有 contents write。
  - 两个 App 身份不同，ruleset 的“最后推送者不能批准”自然成立。
- **每次 agent 运行申请一个缩小到单仓库、单权限集的令牌**，1 小时自然过期，泄漏影响有限。
- **webhook 接收器：先落盘入队、用 `X-GitHub-Delivery` 去重、10 秒内回 200**；定期调“列出失败投递”接口补投（推测存在相应 API，需核实）。这是控制面可靠性的基础。
- **`GITHUB_TOKEN` 不触发 workflow**：agent 若在 Actions 里用 `GITHUB_TOKEN` 推代码，CI 不会跑，PR 永远没有检查结果。必须用 App installation token 推送。这是一个很容易踩的坑。

**不学什么 / 不适合我们**
- 不用 PAT（个人令牌）作为 agent 身份：生命周期长、权限粗、绑定个人，人离职即断。
- 不订阅全部事件：只订阅 issues、issue_comment、pull_request、pull_request_review、check_suite/check_run、workflow_run、deployment_status、merge_group、deployment_protection_rule。

**来源**
- https://docs.github.com/en/apps/creating-github-apps/about-creating-github-apps/best-practices-for-creating-a-github-app
- https://docs.github.com/en/webhooks/using-webhooks/best-practices-for-using-webhooks
- https://docs.github.com/en/actions/concepts/security/github_token

---

### B7. Actions OIDC → AWS（IAM role trust、sub 限定 environment）

**是什么**
Actions job 申请 `id-token: write` 后可拿到 GitHub 签发的 OIDC JWT，用 `sts:AssumeRoleWithWebIdentity` 换 AWS 临时凭据；IAM 角色的信任策略按 `sub` / `aud` 等 claim 限定哪些仓库、分支、环境可以扮演该角色。仓库里不存任何长期云密钥。

**关键细节**
- issuer：`https://token.actions.githubusercontent.com`；AWS 官方 action 的 audience：`sts.amazonaws.com`。
- `sub` 格式：
  - 环境：`repo:ORG/REPO:environment:NAME`
  - PR：`repo:ORG/REPO:pull_request`
  - 分支：`repo:ORG/REPO:ref:refs/heads/BRANCH`
  - 标签：`repo:ORG/REPO:ref:refs/tags/TAG`
  - **job 引用了 environment 时，sub 用环境格式，覆盖 ref 格式。**
- **2026-07-15 之后创建的仓库默认使用不可变 sub 格式**，含 owner ID 和 repo ID：`repo:OWNER@OWNER-ID/REPO@REPO-ID:ref:refs/heads/BRANCH`；之前的仓库保持旧格式除非主动切换。值中的 `:` 会转成 `%3A`。
- 可用 `include_claim_keys` 自定义 sub 模板（会改变整个 sub 格式；先改云端条件再改模板）。
- 其他 claim：`environment`、`ref`、`job_workflow_ref`、`repository_id`、`repository_owner_id`、`run_id`、`runner_environment`（`github-hosted`/`self-hosted`）。
- 信任策略：`Effect: Allow`、`Action: sts:AssumeRoleWithWebIdentity`、`Principal.Federated: .../oidc-provider/token.actions.githubusercontent.com`；`StringEquals` 匹配 `:aud` 和 `:sub`。文档的通配示例 `StringLike "repo:octo-org/octo-repo:*"` 会允许任何分支、PR、环境扮演——**危险**。
- `id-token: write` 本身不授予任何资源写权限。

**值得学什么**
- **prod 角色的 sub 精确等于 `...:environment:prod`**（`StringEquals`，不用通配）。结合 B1：只有通过了 prod 环境审批与分支策略的 job 才能拿到这个 sub，进而拿到 AWS 凭据。agent 的分支、PR job 拿到的 sub 是 `pull_request` 或 `ref:...`，换不到 prod 角色。这是“agent 不持有生产凭据”的完整链路：**平台审批 → 环境 sub → 云端信任策略**。
- **按环境分角色**：`dev` 角色可宽（agent PR 预览可用），`prod` 角色只给 `kubectl` 所需的 EKS 访问（配合 EKS access entry 绑定到某个 namespace 的 RBAC）。
- **新仓库默认不可变 sub**：我们的安装器生成信任策略时必须检测仓库格式（看创建时间或实际 token），否则模板写死旧格式会导致“明明配置了却 AssumeRole 失败”。这是一个具体的安装坑。
- **加 `job_workflow_ref` 或 `runner_environment` 约束**（推测需配合自定义 sub 或在 AWS 侧用额外条件键，需核实 AWS 是否支持非 sub/aud 的 GitHub claim 作为条件键）：限定只有特定 workflow 文件、只在 GitHub 托管 runner 上才能扮演 prod 角色。

**不学什么 / 不适合我们**
- 不用 `StringLike` + `repo:...:*` 通配。
- 不在 workflow 里用长期 AK/SK 作为降级方案。

**来源**
- https://docs.github.com/en/actions/reference/security/oidc
- https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-aws

---

### B8. Actions OIDC → 阿里云（RAM OIDC 身份提供商）

**是什么**
在 RAM 里创建 OIDC 身份提供商（Issuer URL + Client ID + 证书指纹），创建信任该 IdP 的 RAM 角色；Actions 拿到 OIDC token 后调 STS `AssumeRoleWithOIDC` 换临时凭据。阿里云官方有 `aliyun/configure-aliyun-credentials-action`。

**关键细节**
- IdP 字段：Issuer URL（= token 的 `iss`）、Client ID（= `aud`，STS 校验）、Thumbprint（根 CA 指纹，最多 5 个；轮换时先加新再删旧）、“Earliest Issuance Time Allowed”（默认 12 小时，1–168 小时，控制 token 最老可多久前签发）。
- 配额：每账号 100 个 OIDC IdP、每 IdP 50 个 Client ID。
- RAM 角色信任策略：`Version: "1"`、`Principal.Federated: acs:ram::<uid>:oidc-provider/<name>`、`Action: sts:AssumeRole`；`Condition.StringEquals`：`oidc:iss`（必填，必须 StringEquals）、`oidc:aud`（必填）、`oidc:sub`（可选，可任意字符串比较运算符，最多 10 个 subject）。
- Action 输入：`oidc-provider-arn`、`role-to-assume`、`role-session-name`、`role-session-expiration`（默认 1800 秒）、`audience`（默认 `sts.aliyuncs.com`，示例中用 `github-actions`）、`role-chaining`。
- `AssumeRoleWithOIDC` 允许匿名调用（靠 token 鉴权）。

**值得学什么**
- 与 AWS 同构：**IdP 的 Client ID = workflow 里的 audience；信任策略 `oidc:sub` 精确匹配 `repo:ORG/REPO:environment:prod`**。我们的部署器可以抽象出统一的“环境 → 云角色”映射配置，生成 AWS 和阿里云两份信任策略。
- `oidc:sub` 在阿里云是**可选**的——安装器必须强制填写，否则任何持有该 audience token 的 GitHub 仓库都可能扮演（推测：iss 是 GitHub 公共 issuer，若只校验 iss+aud 而 aud 又是默认值，风险极大）。
- 会话时长默认 1800 秒：部署 job 要在 30 分钟内完成或显式延长；长时间 soak 的验证 job 不应持有部署凭据（验证用只读角色）。

**不学什么 / 不适合我们**
- 不用 ECS RAM 角色 / 自托管 runner 上的实例角色作为默认（runner 上所有 job 共享实例身份，打破环境隔离）。
- 未找到阿里云官方“GitHub Actions 专用”的端到端文档，以上 GitHub 侧 issuer 的指纹配置未实测——见末尾未验证。

**来源**
- https://www.alibabacloud.com/help/en/ram/user-guide/overview-of-oidc-based-sso
- https://www.alibabacloud.com/help/en/ram/implement-oidc-based-sso-from-okta
- https://alibabacloud.com/help/en/ram/api-assumerolewithoidc
- https://github.com/aliyun/configure-aliyun-credentials-action

---

### B9. GitHub Copilot coding agent（cloud agent）的安全设计

**是什么**
GitHub 自己的“issue 指派给 agent → agent 写代码开 PR”产品。它的安全约束是一份现成的“agent 在 GitHub 上该被怎样关住”的参考清单：只能推自己的分支、不能批准/合并自己的 PR、发起人不能批准、Actions 需要人点批准才跑、有出网防火墙。

**关键细节**（出自 risks-and-mitigations 及相关页面）
- 只有对仓库有写权限的用户能触发；无写权限者的评论从不展示给 agent。
- 只能推送到一个分支：新建的 `copilot/` 分支，或在 PR 上被 @ 时的该 PR 分支；分支保护和必需检查照常适用；只能做简单推送，不能直接执行 `git push` 等 Git 命令。
- 不能把 PR 标为 Ready for review，不能批准或合并 PR。
- **请求 agent 开 PR 的那个用户不能批准该 PR**，使“required approvals”规则仍然有意义。
- Agent 以自己的 App 身份开 PR 时，若仓库要求 ≥1 个批准，则额外多要求 1 个批准。
- **Actions workflow 在写权限用户点击 “Approve and run workflows” 之前不运行**（管理员可选择允许自动运行）——防止 agent 改了 workflow 文件后直接执行。
- 防火墙：默认允许 GitHub 自身所需主机 + 推荐白名单（包管理、镜像仓库、CA、Playwright 浏览器下载）；可加自定义域名/URL；被拦截时在 PR 里写警告（被拦地址 + 触发命令）。**防火墙只管 agent 通过 Bash 工具启动的进程**，不管其他 MCP 服务器、不管 `copilot-setup-steps` 里的步骤；官方说明不能当作完整安全方案。
- 隐藏字符过滤：issue/评论里 HTML 注释等隐藏文本不传给 agent（防提示注入）。
- 可追溯：commit 作者是 Copilot，指派人为 co-author；commit 签名；每个 commit 消息链接会话日志；审计日志事件。
- 引入新依赖时对照 Advisory Database 检查恶意软件和高危 CVE；用 CodeQL、secret scanning、Copilot code review 自检。
- Actions 会话 59 分钟硬上限；`copilot-setup-steps.yml` 中 job 必须叫 `copilot-setup-steps`，只认 `steps/permissions/runs-on/services/snapshot/timeout-minutes`，`timeout-minutes` ≤ 59；必须在默认分支上才生效；setup 失败则跳过剩余步骤继续。
- 自托管 runner：建议一次性 runner（ARC），自己封网，必须关闭内置防火墙。

**值得学什么**（几乎全部可直接变成我们的硬约束）
- **分支命名空间隔离**：agent 只能推 `autopilot/*` 分支，用 ruleset 的 Restrict updates 把其他分支对 agent App 关闭。
- **agent 不能合并、不能批准；发起人不能批准；无署名 PR 额外 +1 批准**——直接写进我们的合并策略。
- **agent 修改后的 workflow 不自动运行**：这是我们最容易忽视的越权路径——agent 改 `.github/workflows/deploy.yml` 加一行 `env` 打印，下一次运行就泄漏凭据。对策：Restrict file paths + CODEOWNERS + 来自 agent 分支的 workflow 需要人批准运行（或只在 `pull_request` 而非 `pull_request_target` 下跑，拿不到 secret）。
- **出网白名单 + 被拦截时写回 PR**：沙箱出网拦截要“可见”，否则 agent 会无限重试或误判为代码问题。拦截事件进账本。
- **隐藏字符过滤**：我们从 issue 读需求时也要剥掉 HTML 注释、零宽字符，防提示注入。
- **co-author + 会话日志链接写进 commit**：每个 commit trailer 里带运行 ID，能从 commit 反查到账本里那一轮的 token/美元/日志。
- **会话硬时长上限**：每轮 agent 运行有墙钟上限，到点即停并记账，不可延长。

**不学什么 / 不适合我们**
- 不学“管理员可选择允许 agent 的 workflow 自动运行”作为默认值。
- 不依赖它的防火墙实现（只管 Bash 子进程、不管 MCP）；我们的沙箱应在网络层（容器/网络策略）做出网控制，覆盖所有进程。
- 不用它的 59 分钟固定值：我们按任务类型配置墙钟上限更合适（推测）。

**来源**
- https://docs.github.com/en/copilot/concepts/security-governance-and-network-settings/risks-and-mitigations
- https://docs.github.com/en/copilot/concepts/agents/coding-agent/about-coding-agent
- https://docs.github.com/en/copilot/how-tos/use-copilot-agents/coding-agent/customize-the-agent-firewall
- https://docs.github.com/en/copilot/how-tos/use-copilot-agents/coding-agent/customize-the-agent-environment

---

## C. 可观测与记账

### C1. OpenTelemetry GenAI 语义约定（及迁仓状态）

**是什么**
OTel 为生成式 AI 定义的 span / metric / event 命名规范：推理调用、agent 调用、工具执行、规划、检索、MCP、A2A 等。**2026 年已从主仓库 `semantic-conventions` 迁出到独立仓库 `open-telemetry/semantic-conventions-genai`**，主仓库对应页面只剩“Moved”提示。

**关键细节**
- 迁仓状态（本次用 `gh api` 实查）：新仓库创建于 2026-05-05；首个独立版本 **v0.1.0 发布于 2026-11-21**，依赖主仓 `semantic-conventions v1.45.0`（2026-11-02 发布）；变更基线是主仓 v1.41.0（迁出前最后一版）。文档状态全部为 **Development**（不稳定），v0.1.0 有大量破坏性变更。
- v0.1.0 中与我们相关的破坏性变更：
  - `gen_ai.client.token.usage` 直方图 + `gen_ai.token.type` 被**移除**，改为 `gen_ai.client.inference.operation.input_tokens` / `.output_tokens` 两个直方图；失败操作也要记录（带 `error.type`），无用量记 0。
  - `gen_ai.usage.cache_creation.input_tokens` 改名为 `gen_ai.usage.cache_write.input_tokens`。
  - `invoke_workflow` span 并入 `gen_ai.invoke_agent.internal`；`gen_ai.workflow.name` 改为 `gen_ai.agent.name`。
  - 推理不再上报到 `gen_ai.client.operation.duration`，改用 `gen_ai.client.inference.duration`；工具执行用 `gen_ai.execute_tool.duration`；agent 调用用 `gen_ai.invoke_agent.duration` / `gen_ai.client.invoke_agent.duration`。
  - `invoke_agent` internal span 上移除了 cache read/write 用量（要从 `gen_ai.client.inference` span 读）。
- 新增：`plan` 操作（规划/任务分解 span）、memory 操作 span、`gen_ai.request.reasoning.level`、`gen_ai.conversation.compacted`、`gen_ai.prompt.version`、A2A 约定。
- 用量属性：`gen_ai.usage.input_tokens`（**应包含缓存 token 和所有模态**；有计费口径时报计费口径）、`gen_ai.usage.output_tokens`（**应包含 reasoning token**）、`gen_ai.usage.cache_read.input_tokens`、`gen_ai.usage.cache_write.input_tokens`、`gen_ai.usage.reasoning.output_tokens`，以及按模态的 `text.* / image.* / audio.*` 子集。明细是总数的**子集**。
- **聚合警告**：“Don't sum `gen_ai.usage.*` over all spans without filtering by operation name”——同一批 token 会在 agent span 和 inference span 上重复出现。推荐用推理 token 指标聚合（不受采样影响）。
- 属性：`gen_ai.operation.name`（`invoke_agent` / `invoke_workflow` / `execute_tool` / `plan` / `chat` ...）、`gen_ai.agent.name`、`gen_ai.agent.id`、`gen_ai.conversation.id`、`gen_ai.provider.name`、`gen_ai.request.model`、`gen_ai.response.finish_reasons`。`gen_ai.input.messages_ref` / `output.messages_ref`（Opt-In）：消息内容可存外部（如 S3 URI），span 只放引用。
- **没有美元成本属性**：规范里不定义 cost（Langfuse 用非标准的 `gen_ai.usage.cost`）。

**值得学什么**
- **账本字段名直接用 OTel 名**（`gen_ai.usage.input_tokens` 等），把美元作为我们自定义属性（如 `autopilot.cost.usd`）。这样以后用户把数据导到任何 OTel 后端都能用。
- **span 结构建议**：一轮交付 = 一个 trace；`invoke_workflow autopilot`（根）→ `plan` → `invoke_agent coder` / `invoke_agent reviewer-<model>` → `chat <model>`（推理）/ `execute_tool <tool>`；部署、验证作为普通 span 挂在同一 trace 下（属性带环境、交付件、Deployment ID）。
- **token 汇总只在推理层求和**：账本的 token/美元只从推理调用层累加，agent 层只做展示，避免重复计数。这是一个很容易出错、需要契约测试锁住的规则。
- **`input_tokens` 含缓存、`output_tokens` 含 reasoning**：算美元时要拆成“非缓存输入 / 缓存读 / 缓存写 / 普通输出 / reasoning 输出”分别计价，不能用总数乘单价。
- **消息内容外置（`*_ref`）**：prompt/输出很大且可能含敏感代码，span 只放引用，原文放对象存储并设保留期。
- **规范仍在 Development 且刚破坏性变更**：我们要在内部做一层“字段映射”，把对外导出的版本号（semconv-genai v0.1.0）写进 schema，升级时只改映射层。

**不学什么 / 不适合我们**
- 不把 OTel 后端作为账本的唯一存储：trace 会被采样、有保留期，而记账需要 100% 完整且可审计。账本是我们自己的持久化表；OTel 是导出视图。
- 不追 v0.1.0 之前的旧名（`gen_ai.client.token.usage`、`gen_ai.system`），也不使用已删除的 `cache_creation` 名。

**来源**
- https://github.com/open-telemetry/semantic-conventions-genai （README、CHANGELOG v0.1.0、`docs/gen-ai/gen-ai-agent-spans.md`、`client-inference.md`、`gen-ai-token-metrics.md`）
- https://github.com/open-telemetry/semantic-conventions/blob/main/docs/gen-ai/README.md （Moved 提示）
- https://github.com/open-telemetry/semantic-conventions-genai/releases/tag/v0.1.0

---

### C2. Langfuse 数据模型（trace / observation / score / dataset / experiment）

**是什么**
Langfuse 是开源 LLM 可观测与评估平台：`Trace` 是一次请求，内含嵌套的 `Observation`（span、generation、event、agent、tool、chain、retriever、evaluator、embedding、guardrail）；`Session` 把多个 trace 归组；`Score` 给 trace/observation/session/dataset run 打分；`Dataset` + `DatasetRun` 做离线实验。

**关键细节**
- 存储：一张 observations 表，每行复制 trace 级属性（`user_id`、`session_id`、`tags`、`metadata`），查询快；SDK 自动传播。
- 有 environment（production/staging）、release/version 概念。短进程退出前必须 `flush()`。
- **Score**：`name`、`value`（数值）、`stringValue`、`dataType`（`NUMERIC` / `CATEGORICAL` / `BOOLEAN` / `TEXT`）、`source`（`API` / `EVAL` / `ANNOTATION`）、`comment`、`configId`；**只挂在一个对象上**（traceId / observationId / sessionId / datasetRunId 之一）；`id` 可作幂等键。
- **ScoreConfig**：`name`、`dataType`、`minValue`/`maxValue`、`categories`；不可变，只能归档。
- **Dataset / DatasetItem**：item 有 `input`、`expectedOutput`、`metadata`、`sourceTraceId`、`sourceObservationId`、`status`（`ACTIVE`/`ARCHIVED`）；按 id upsert。
- **DatasetRun（Experiment）/ DatasetRunItem**：run item 把 `datasetItemId` 连到 `traceId`（必填），每个 item 在一次实验里只出现一次。

**值得学什么**
- **Score 的 `source` 三分法**直接对应我们的三类评价：`EVAL`（跨模型审查结论）、`API`（自动验证结论，如 E2E、AnalysisRun）、`ANNOTATION`（人工评审/人工介入）。“人工介入次数”= ANNOTATION 分数条数，“跨模型审查与人工结论的一致率”可直接算。
- **ScoreConfig 不可变只归档**：评分口径变了就新建一个 config，旧数据不被污染。我们的“验证规则版本”“审查标准版本”应同样不可变。
- **从生产 trace 生成数据集条目（`sourceTraceId`）**：漏出缺陷 → 回溯到当时那轮 agent trace → 收进“回归数据集” → 以后每次改 prompt/换模型先在数据集上跑实验。这就是“自我进化”的闭环数据结构，Langfuse 已经验证过这个模型可用。
- **DatasetRunItem 必须指向 trace**：每次离线实验的每条结果都可追溯到完整执行过程，不只是一个分数。

**不学什么 / 不适合我们**
- 不依赖 Langfuse 运行时（原则：只学设计）。可作为可选导出目标（它接 OTLP）。
- 它的 Session 是“同一用户对话”，我们的对应物是“同一个 issue 的多轮尝试”——概念可借用，但我们的主键是 issue + 交付件，不是用户。

**来源**
- https://langfuse.com/docs/observability/data-model
- https://langfuse.com/docs/evaluation/evaluation-methods/data-model
- https://langfuse.com/docs/evaluation/experiments/data-model

---

### C3. Langfuse 成本记账与 OTel 接入

**是什么**
Langfuse 在每个 generation 上记录 `usage_details`（用量，按类型分桶）和 `cost_details`（美元，按类型分桶）；成本可以“直接上报”或“按模型定价推算”，直接上报优先。通过 `/api/public/otel` 接收 OTLP，并把 `gen_ai.*` 等属性映射到自己的字段。

**关键细节**
- **分桶互斥**：“Langfuse treats every key in `usage_details` as a separate, non-overlapping bucket”；`input` 不包含 `input_*`；`total` 是各桶之和，不是一个桶。包含式计数（如 OpenAI 的 input 含缓存）必须先拆成互斥桶再存。reasoning token 单独一个桶（如 `output_reasoning_tokens`）。
- **上报成本优先于推算成本**；没有用量就无法推算。
- 模型定价：`model` 名按 Postgres 正则匹配；优先级 项目 → 组织 → 默认；同级取最新生效日期；**不跨级回退缺失的用量类型**。
- 定价档位（tier）：按上下文长度、`service_tier` 等条件，按优先级取第一个满足的档。
- **已停止用分词器估算 token**：“Text-based token estimates can produce incorrect costs for thinking models and cached-token pricing.”
- OTel 接入：OTLP/HTTP（JSON 或 protobuf），**不支持 gRPC**；Basic Auth（公钥:私钥）；属性映射：`langfuse.observation.type`（显式类型优先）、`langfuse.session.id` / `session.id` / `gen_ai.conversation.id`、`langfuse.user.id`、`gen_ai.usage.*` 或 `langfuse.observation.usage_details`、`langfuse.observation.cost_details` 或 `gen_ai.usage.cost`（作为 `total`）、模型名 `gen_ai.request.model` / `gen_ai.response.model`。trace 级属性要传播到每个 span 才能过滤。

**值得学什么**
- **注意两套口径相反**：OTel 的 `input_tokens` 是**包含式**（含缓存），Langfuse 的 `input` 桶是**互斥式**。我们的账本内部统一用互斥桶（便于逐桶计价），导出 OTel 时再合成包含式总数。这条转换要有契约单测。
- **记录“供应商返回的用量和费用”优先，自算价格只做兜底**，且账本里标明每条成本是 `reported` 还是 `inferred`。
- **价格表是带生效日期的版本化数据**（模型正则 + 生效时间 + 档位），历史账单按当时价格算，不因调价被改写。
- **不估算 token**：拿不到供应商用量时记“未知”而不是用分词器估——这与我们“没有证据不下结论”一致。
- 同时记录 CLI 型 agent（如通过订阅计费、无逐次美元）的情况：推测需要 `cost_source = subscription` 一类标记，美元记 0 但 token 照记。

**不学什么 / 不适合我们**
- 不使用 `gen_ai.usage.cost` 这种非标准属性作为内部字段名，用我们自己的命名空间。

**来源**
- https://langfuse.com/docs/observability/features/token-and-cost-tracking
- https://langfuse.com/docs/opentelemetry/get-started

---

### C4. DORA 指标

**是什么**
DORA 用一组指标衡量软件交付表现，现行版本是**五个指标**，分为吞吐（throughput）和不稳定性（instability）两组。原来的 “MTTR” 已更名为 “Failed deployment recovery time”。

**关键细节**（dora.dev 原文定义）
- 吞吐：
  - **Change lead time**：变更从提交到版本控制到部署到生产的时间。
  - **Deployment frequency**：一段时间内的部署次数，或部署间隔。
  - **Failed deployment recovery time**：从“需要立即干预的失败部署”中恢复所需时间。
- 不稳定性：
  - **Change fail rate**：需要部署后立即干预的部署占比（通常导致回滚或 hotfix）。
  - **Deployment rework rate**：因生产事故而发生的计划外部署占比。
- 注意事项：按应用/服务级别度量；跨团队比较会误导；作为目标会被刷（古德哈特定律）；要组合使用、保持相互制衡；目标是自己随时间改进。

**值得学什么**
- **五个指标都能从我们的数据自动算出**，零额外采集：
  - Change lead time：issue 对应 PR 的首个 commit 时间 → 该交付件 prod Deployment `success` 时间。（我们还可以多算一个“issue 创建 → prod 验证成功”的端到端时间，更贴合自治系统的价值。）
  - Deployment frequency：prod 环境 Deployment success 次数。
  - Change fail rate：prod 部署后被回滚（带 rollback 标记的晋级）或 N 小时内出现 hotfix 的比例。
  - Failed deployment recovery time：失败部署 → 下一个验证成功的 prod 部署的时间间隔。
  - Deployment rework rate：由 P0/P1 事故 issue 触发的部署占比。
- **把 DORA 与 agent 账本并列**：每个交付件同时有“交付质量”（DORA）和“交付成本”（token、美元、人工介入）。自我进化的目标函数应是二者联合（例如“每个成功上线变更的美元成本”与“变更失败率”一起看），避免只优化成本把质量刷坏——正好是 DORA 说的“指标相互制衡”。
- **按服务算、不跨仓库排名**：我们的看板默认按仓库/服务展示。

**不学什么 / 不适合我们**
- 不把 DORA 当 agent 的直接奖励信号：会被刷（例如 agent 把一个改动拆成十个部署来提高部署频率）。只作为观测和人工复盘依据。
- 不追求 DORA 年度报告的分档（elite/high...）：对单个开源用户意义不大。

**来源**
- https://dora.dev/guides/dora-metrics/

---

## D. 对我们设计的 Top 10 启发（按价值排序）

1. **关单证据 = 一条“交付件 X 在 prod 上验证成功”的不可变记录**（Deployment success + 验证报告 `log_url` + 线上版本号断言），验证结论三值（成功/失败/无法判断），“无法判断”和“被取消”都不能关单。——直接落实“没有真实环境证据不能关单”，Argo 的 Inconclusive 和 Kargo 的验证血统证明这个模型可行。
2. **凭据链只走“Environment 审批 → OIDC sub 精确等于 `environment:prod` → 云角色信任策略”**，agent 的分支/PR job 拿到的 sub 根本换不到 prod 角色。——安全完全交给平台，agent 无法通过任何代码改动拿到生产凭据。
3. **用我们自己的 GitHub App 做 Custom Deployment Protection Rule**，把验证阶梯（上游已验证、soak、发布窗口、人工钉住、预算）集中在一个门里判断，并用状态报告解释“为什么还没放行”。——门禁逻辑我们写，强制力 GitHub 给，agent 改不了。
4. **把 agent 修改 CI 当成头号越权路径来防**：Restrict file paths / CODEOWNERS 保护 `.github/workflows/**` 和部署配置，agent 分支的 workflow 需要人批准才运行，用 App token（不是 `GITHUB_TOKEN`）推送。——Copilot agent 的“Approve and run workflows”说明这是 GitHub 自己认定的风险。
5. **晋级单位是不可变交付件（SHA + 镜像 digest + 清单版本），下游只接受上游已验证的交付件，prod 绝不重新构建**；创建 Deployment 时必须 `auto_merge: false`。——否则“验证过的”和“上线的”不是同一个东西，所有证据都失效。
6. **严格区分 Error（环境/凭据/桥接故障）与 Failed（版本确实有问题）**：前者重试并计入“基础设施噪声”，不触发回滚、不让 agent 改代码；后者才触发回滚和修复。——Argo 的 `consecutiveErrorLimit` 与 Kargo `onPromotion: []` 的默认都在防这个误判，我们的桥接环境尤其需要。
7. **回滚 = 带标记的普通晋级，目标是“最后一次验证成功的交付件”，回滚走快车道且有防风暴三规则**（只看近期失败、回滚不再回滚、无基线不回滚），回滚后自动 hold 不再自动前进。——同一路径保证可审计和 DORA 可算，hold 防止好坏版本抖动。
8. **“开启自动部署”的权限必须高于“部署”本身**，且人工钉住/回滚后 agent 必须停手直到人解除。——Kargo 把自动晋级限定在 Project 级正是为了堵这个提权路径。
9. **账本内部用互斥分桶记 token 和美元，只在推理调用层汇总，字段名对齐 OTel GenAI v0.1.0 并保留映射层**；成本标明 reported/inferred，拿不到用量记“未知”不估算。——OTel 明确警告跨 span 求和会重复计数，且规范仍在破坏性变更中。
10. **评价数据用 Score 三分法（EVAL 跨模型审查 / API 自动验证 / ANNOTATION 人工），漏出缺陷回溯成回归数据集，DORA 与成本并列作为进化目标但不直接当奖励**。——这是“自我进化”可计算、可回放、不被刷分的数据基础。

---

## E. 未读完 / 未验证

- **GitHub 套餐差异未实测**：私有仓库 + Free/Pro/Team 拿不到 required reviewers / wait timer / 自定义保护规则 / merge queue（文档原文如此），降级方案是推测设计，需要在真实私有仓库上验证哪些能力实际可用。
- **自定义保护规则的超时时间**：文档未写，未验证（流传的“30 天”无出处）。
- **自定义保护规则不兼容 `deployment: false`**：只读到文档描述，未实测。
- **Environment wait timer 能否作为严格 soak**：我推测中途有新部署时 timer 不会重置，未验证。
- **GitHub App 缩小权限令牌的字段名**（`repositories` / `permissions`）与“列出失败 webhook 投递并重投”的 API：凭已有知识，本次未逐字核对文档。
- **AWS 信任策略能否用 `job_workflow_ref` 等非 sub/aud claim 作条件键**：未验证；可靠做法是自定义 sub 模板，但会改变整个 sub 格式。
- **不可变 sub 格式（2026-07-15 后新仓库）在 AWS / 阿里云侧的实际匹配**：只读到 GitHub 文档，未用真实 token 测试。
- **阿里云 RAM 配 GitHub issuer 的指纹与端到端流程**：未找到阿里云官方 GitHub Actions 专页；信任策略结构来自 Okta 示例页，`oidc:sub` 对 GitHub sub 格式的匹配未实测；AssumeRoleWithOIDC API 页面未逐字读完（会话时长上限未确认）。
- **Ruleset 的 Evaluate 模式**及其套餐可用性：本次读到的页面未提及，未确认。
- **merge queue 临时分支确切命名**：文档中 `gh-readonly-queue/{base_branch}` 与示例名不一致，未核实。
- **Copilot agent 的 secret/变量作用域**（是否用名为 `copilot` 的 environment）：本次读到的页面未提及，未确认。
- **Argo Rollouts `web` metric provider、`measurementRetention` 细节**：只看了目录与 analysis.md 主体，`docs/analysis/*.md` 各 provider 页面未读。
- **Kargo**：`15-promotion-templates.md`（步骤重试 `retry.errorThreshold`）、`wait-for-approval` 步骤、`30-patterns` 未读；auto-rollback / promotion windows / get-user-input / record-audit-event 是企业版或 Akuity 平台专属功能，仅读文档。
- **Langfuse**：observation types 专页、评估器（LLM-as-judge）配置、价格表 API 未读；OTel 映射只读了 get-started 页。
- **OTel GenAI**：只读了 agent spans、client-inference、token-metrics 与 CHANGELOG；`execute-tool.md`、`gen-ai-metrics.md`、`mcp.md`、非规范示例未读；Schema URL 在 README 中仍为 TODO。
- **DORA**：MTTR 更名的研究依据（history 页面）未读。
