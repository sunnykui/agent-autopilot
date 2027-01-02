# agent-autopilot

[English](README.md)

把分配给主人的 GitHub issue 变成已上线并验证过的功能，只在必要处打扰主人。Python 3.12+，只用标准库，Linux。

可选的 [Steward 个人只读入口](docs/STEWARD.md) 独立打包、运行和记账，默认关闭。

| 路径 | 内容 |
| :--- | :--- |
| `autopilot/` | 闸门（调度器）、内核、插件及可选只读 `coordinator/` 模块 |
| `config/` | [可移植 MIT Agent 配置](config/README.md)、通用规则、技能与同步工具（不被 `install/app.sh` 部署） |
| `install/` | 主机安装：用户、启动器、登录、服务与探测脚本 |
| `tests/`、`tools/`、`check.sh` | 自动检查（`mypy`、`ruff`、卫生、隐私、文档断链、`config/` 校验与单测） |
| [`AGENTS.md`](AGENTS.md) | Agent 协作契约、硬不变量与按需指针 |
| [`docs/README.md`](docs/README.md) | 文档地图、冲突裁决顺序、路线图、ADR 与变更日志 |
| [`docs/SPEC.md`](docs/SPEC.md) | 规格（唯一规范） |
| [`docs/STATUS.md`](docs/STATUS.md) | 当前活状态与运维交接 |
| [`docs/METRICS.md`](docs/METRICS.md) | 指标公式 |

```bash
./check.sh                                       # 全量检查：类型、lint、卫生、隐私、文档、config、测试
python3 config/scripts/validate_source.py        # 离线校验 portable config/
sudo install/app.sh install /opt/ap2/app         # 部署，从已合入 master 的检出运行
python3 -m autopilot config show|check|describe  # 配置
```

## License

[MIT](LICENSE)
