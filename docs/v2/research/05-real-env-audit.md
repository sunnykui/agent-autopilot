# 调研 05：真实环境只读核对（2026-12-04）

- 目的：第六轮审查的教训是“v0.5 的新机制按理想环境写，没对照真实设置”。本次逐条对照用户真实的 GitHub 仓库设置、workflow、云角色信任策略和运行机能力，检查 v0.6 的假设。
- 方法：只读 GitHub REST / GraphQL、只读 `aws iam` 查询、运行机只读命令。**没有修改任何设置。**
- 脱敏：v2 分支所在仓库是公开的，本文不写密钥名、角色名、账号 ID；完整报告与原始输出在本机受限目录 `~/.cache/agent-work/v2-env-audit/`（不入库）。
- 引用格式：`[05:#N]` 指下表第 N 条。

## 核对结果与对设计的影响

| # | v0.6 的假设 | 真实情况 | 对设计的影响 |
|---|---|---|---|
| 1 | 影子 fork 可作为可选模式 | 6 个接入仓库全部禁止 fork | 在用户环境不可用；只保留为开源时的通用可选项 |
| 2 | `doctor` 要求“仓库与组织级没有写权限和部署密钥” | 组织级有 10 个密钥对所有仓库可见，其中有 GitHub App 私钥、两个 GitOps 写 token、镜像仓库密码；3 个仓库有仓库级云 AK/SK | 按 v0.6 规则，6 个仓库全部不过，且这是组织级设置，用户一个人改不了。规则改为**按“agent 分支实际能触达的密钥”判定**（见 #3、#4），组织级写密钥降为剩余风险并给出整改建议 |
| 3 | agent 分支的 CI 不碰密钥 | videoclaw 系列三个仓库的 PR CI 确实不引用密钥；但有 2 个仓库的 `pull_request` workflow 把密钥交给运行 PR 代码的步骤（一个是模型 API key，一个是 Apple 签名凭据，后者所在仓库正是 v1 delegated 自治脚本开 PR 的仓库） | `doctor` 解析 workflow，计算“agent 分支可触达密钥集合”：`pull_request`、`merge_group`、按分支名触发且分支过滤命中 agent 前缀的 `push` / `workflow_run`，并且该 job 会运行仓库代码。集合必须为空或只含已登记的只读凭据 |
| 4 | 组织级写密钥只能靠“禁止 agent 改 workflow”挡住 | 同仓分支 PR 的 `pull_request` 事件使用分支上的 workflow 定义，改 workflow 就能拿到全部组织级密钥；v1 推送用的 token **带 `workflow` scope**，只靠 `git_gate.py` 路径门拦截 `.github/**`；delegated 脚本直接拿这个 token，路径门管不到 | **新硬规则：凡是能推 agent 分支的凭据都不得有 `workflow` 权限**（GitHub App 不申请、fine-grained token 不勾选、经典 token 不带 `workflow` scope），`doctor` 检查；做不到时（例如组织禁用 fine-grained、装 App 需他人审批），凭据只留在沙箱外，由执行器代为推送并拒绝任何改动 `.github` 的分支（见文末补充核对）。这把“改 workflow 偷组织密钥”从靠路径门挡变成靠凭据挡 |
| 5 | agent 分支前缀不会触发部署 | 有 workflow 按分支名（`feature/**`、`fix/**` 等，或某个特定分支）带云凭据构建并发布分支代码；有云角色信任某个非 main 分支 | 执行器只推固定前缀（`agent/`）的分支；`doctor` 检查该前缀不命中任何带密钥 workflow 的分支过滤，也不命中任何云角色信任的分支 |
| 6 | OIDC `sub` 绑定 Environment 或 `main` | 日本 Dev 镜像推送角色绑定 `main` + 一个特定分支（较好）；另一个组织共用角色信任“组织内任意仓库、任意分支、任意事件”，可推镜像、发包、读写编译缓存桶 | `doctor` 读取被 workflow 引用的角色信任策略，标出通配 `sub`；编译缓存可写意味着可投毒之后的 main 构建，列为剩余风险与整改建议 |
| 7 | 生产晋级必须人工审批 | 中国区生产发布走带 2 名必需审批人的 Environment（符合）；**日本生产已由 v1 例程做“证据门控的自动晋级”**：要求区间内每个已合并单都通过 Dev 真机验收并有签名回执、无破坏性迁移、生产验证通过，否则立即自动回滚，不经人工审批 | 设计改为晋级两种模式：**人工审批（开源默认）**与**证据门控自动晋级**（用户已在用）；由宿主机配置选择，红线（破坏性迁移、验证无法判断）仍强制人工 |
| 8 | 合并队列在用 | 6 个仓库都还没开；videoclaw 的 workflow 已加 `merge_group` 触发 | 与阶段 A 计划一致 |
| 9 | 用 CODEOWNERS 保护策略与验收入口 | 6 个仓库都没有 CODEOWNERS，审批数全为 0，有 1 个仓库主干完全无保护 | “仓库策略哈希需主人确认”是唯一可靠的防线，必须保留；CODEOWNERS 只作建议。验收入口的保护改为同样走宿主机哈希确认 |
| 10 | 默认隔离后端可选容器 | 运行机**没有 docker / podman**；bwrap 可用（AppArmor 有专门的 bwrap 配置）；普通 `unshare` 被 AppArmor 拒绝；已有 `app-autopilot.slice` | 用户环境默认用 bwrap 后端；容器后端在开源与其他机器上用。共用 slice 做宿主机算力锁可行 |
| 11 | 跨仓交付例子是 `videoclaw → videoclaw-ops` | 日本：`videoclaw` 构建镜像 → `videoclaw-kyrios`（GitOps）；中国区：`videoclaw-server` → `videoclaw-ops` | 文档例子改为日本链路 |
| 12 | Go 模块代理外带问题可能不适用 | videoclaw 含 Go 模块；PR CI 不需要私有依赖 | 依赖预取区的必要性得到确认；第一版不需要“只读拉取凭据登记”给 videoclaw 系列用 |
| 13 | 运行机是瓶颈 | 4 vCPU、15G 内存，CPU 空闲约 98%，steal 0 | 与语言判断一致 |

## 现存风险（v1 当前就有，交给用户决定，不在本次修改）

按严重度：①delegated 项目用个人 token（`repo` + `workflow`，可访问全部仓库）运行自治脚本；②该仓库的 PR 构建步骤拿得到 Apple 签名凭据；③组织共用云角色信任任意仓库任意分支；④组织级写密钥对所有仓库可见；⑤一个仓库主干无保护且把模型 key 暴露给 PR 代码；⑥全部仓库无 CODEOWNERS、审批 0。其中①可以在 v1 侧单独修，列入阶段 A。补充核对（同日）：delegated 命令以普通 `bash -lc` 运行、不在 bwrap 里，个人 token 存在系统钥匙串，同用户进程去掉 `GH_TOKEN` 后执行 `gh auth token` 即可取到——所以**只换 token 不隔离等于没换**，必须同时把 delegated 放进隔离（屏蔽钥匙串、`~/.config/gh`、会话总线）。组织已禁用 fine-grained token；经典 token 去掉 `workflow` 仍不够（可推其他仓库按分支名触发、带云凭据的部署分支，或直接推无保护主干）；只装该仓库的 GitHub App 需要组织 owner 批准，用户决定不走需要他人审批的路。**采用的解法：凭据根本不进沙箱**——delegated 命令跑在 bwrap 薄沙箱里（home 白名单、模型 CLI 目录写时复制、Landlock 只放行少数出网端口），沙箱里的 `gh` 和 git 只能经宿主机上的“代办点”进程访问 GitHub：代办点持有 token，只服务这一个仓库、只放行白名单命令，推送前在宿主机镜像里检查“只推 `agent/` 分支、且 `.github` 与当前基线分支（推送时的 base 头）完全相同”（2026-12-05 按 PR #16 实现更正：不是与分叉点比较；base 更新后以新 base 为准，更严），合并前核对 PR 并钉住头提交。这样即使 token 带 `workflow` scope，沙箱内也用不到它。v2 的 #4 规则相应补充：凭据要么不带 workflow 权限，要么只留在沙箱外、由执行器按同样规则代为推送。
