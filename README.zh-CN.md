# codex-dispatch & agent-autopilot（中文文档）

[English README](README.md) | [架构规范](docs/AUTOPILOT_PLAN.md) | [跨项目最佳实践](docs/BEST_PRACTICES.md)

**双模型按需协作（`codex-dispatch`） + 24×7 全自动自进化 Issue/例行巡检自治引擎（`agent-autopilot`）。**

支持 **Linux 与 macOS**，零第三方 Python 依赖；既支持 **双/三家族跨厂商对抗审查**（`Claude` + `Codex` + `AGY`，支持受控自动合并），也支持 **单家订阅开箱即用**（仅登录 `claude` 或 `codex`、或配置 `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` 时，自动切换同家族净室审查并安全发布 Draft PR）。

---

## 核心特性

1. **先写失败测试（`Red -> Green`）+ 权威验证门禁（`verify_cmd`）**：任何候选在送审和推送前，必须先通过路径白名单、密钥扫描（强制屏蔽仓库级 `core.hooksPath`）与干净工作树验证命令。
2. **零算力浪费与防 CI 挤压**：
   - **超时 / 撞限额工作树抢救**：写手超时或撞 5h 额度时自动取样保存进度——已通过本地验证的改动直接送审发布，半成品自动留给备用家族或下轮断点续写，绝不白扔 40 分钟进度。
   - **第 2 轮起增量复审（防裁判“移动球门”）**：复审轮自动生成 `delta_from_prev_round.diff`，仅核验上轮缺陷修复与增量回归；对未改动旧代码的非高危挑刺自动降级为备注；`pr_followup` 单轮跟进不会被轻微备注永久锁死在 Draft。
   - **落后主干零 Token 队首同步**：`main` 前进时每次只同步队首 **1 个** 待合 PR，且走零模型开销的 `cherry-pick + 本地验证` 快速通道，不扣减跟进预算，彻底消除 `O(N^2)` CI 与镜像构建排队风暴。
3. **真闭环自进化（`dream`）**：
   - 自动记录回合耗时、超时频次与“本地绿、远端 CI 红”漏检检查名；
   - 连续超时自动调优 `extra.writer_timeout_sec`（24 小时复核，未改善自动回滚）；
   - 仅经验证失败、CI 失败或多裁判附议证实的问题才升格为高风险目录，切断单裁判口头挑刺自激膨胀死循环。
4. **交互式 `codex-dispatch` 按需委派**：支持 `explore` / `critique` / `implement` / `review` / `resume`，默认开启 `service_tier="fast"` 提速。

---

## 快速安装

```bash
git clone https://github.com/sunnykui/agent-autopilot.git
cd agent-autopilot

# Linux（安装 CLI + systemd 定时单元）
bash ./install.sh --install-systemd-units --allow-claude-permissions

# macOS（安装 CLI + launchd 后台代理）
bash ./install.sh --install-launchd-agent --allow-claude-permissions
```

### 一键接入新仓库

```bash
agent-autopilot onboard \
  --project my-service \
  --kind issue \
  --workspace /path/to/my-service \
  --repo your-org/my-service \
  --writer claude
```

### 离线回归测试

```bash
python3 -B -m unittest discover -s tests -p "test_*.py"
```

## License

[MIT](LICENSE)
