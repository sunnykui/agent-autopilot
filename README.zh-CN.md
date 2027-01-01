# agent-autopilot

[English](README.md)

把分配给主人的 GitHub issue 变成已上线并验证过的功能，只在必要处打扰主人。Python 3.12+，只用标准库，Linux。

可选的 [Steward 个人只读入口](docs/STEWARD.md) 独立打包、运行和记账，默认关闭。

| 路径 | 内容 |
| :--- | :--- |
| `autopilot/` | 闸门（调度器）、内核和插件 |
| `install/` | 主机安装：用户、启动器、登录、服务 |
| `tests/`、`tools/`、`check.sh` | 检查（需要 `mypy` 和 `ruff`） |
| [`docs/SPEC.md`](docs/SPEC.md) | 规格（唯一规范） |
| [`docs/STATUS.md`](docs/STATUS.md) | 当前状态与运维交接 |
| [`docs/METRICS.md`](docs/METRICS.md) | 指标公式 |

```bash
./check.sh                                       # 类型检查、lint、卫生检查、测试
sudo install/app.sh install /opt/ap2/app         # 部署，从已合入 master 的检出运行
python3 -m autopilot config show|check|describe  # 配置
```

## License

[MIT](LICENSE)
