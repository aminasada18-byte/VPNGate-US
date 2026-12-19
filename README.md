# VPNGate-US

Windows 上的美国节点管理器。面板从公开订阅获取候选节点，检查实际出口，再用多轮下载的中位数选线。默认只为指定应用提供本地代理，可单独启动全机 IPv4 模式。

## 首次安装

使用 Windows x64，安装带有 Python Launcher、Tk 和 pip 的 Python 3.14。系统需提供 curl.exe，专用浏览器功能需要 Microsoft Edge。

[下载源码 ZIP](https://github.com/aminasada18-byte/VPNGate-US/archive/refs/heads/main.zip) 后解压，或运行 `git clone https://github.com/aminasada18-byte/VPNGate-US.git`。在包含 `requirements.txt` 的项目文件夹中打开 PowerShell，依次运行以下命令。

```powershell
py -3.14 -m pip install -r requirements.txt
py -3.14 -X utf8 install_core.py
```

安装脚本从 [Mihomo v1.19.35 官方发布页](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.35) 下载 Windows amd64 版本，依次校验压缩包和程序的 SHA-256，再写入 `bin/mihomo.exe`。已有文件只做校验。安装不会开启代理或虚拟网卡。

## 使用

双击 **快速连接.cmd**，等待界面显示“美国出口和网页已验证”，再点 **打开专用浏览器**。如果面板已经打开，直接点 **快速连接**。其他程序可自行设置代理 `127.0.0.1:17890`。普通浏览器仍使用原有网络设置。双击 **停止 VPN.cmd** 可关闭面板。

也可用 **启动 VPN.cmd** 打开面板，先选择策略再连接。

- **快速连接** 在当前策略下使用首个通过美国出口与 HTTPS 网页检查的入口，不等待下载测速。
- **测速选最快** 对通过检查的线路进行限时下载，优先比较前三次完整样本的中位数。测速站不可用时会复核网页，保留能正常浏览的线路并提示测速未完成。
- **近 24 小时网页可用** 只显示近期通过网页验证的入口。历史结果不保证现在仍在线，每次连接都要重新检查。

面板约每分钟检查实际连接。自动选线后，如果内核退出或连续两次检查失败，会尝试其他节点。手动指定节点和仅住宅模式不会自动切换到其他线路。

| 策略 | 全机输入 | 自动选线 |
| --- | --- | --- |
| 住宅优先 | `US` | 先检查住宅候选，没有合格出口时使用备用线路 |
| 仅住宅候选 | `HOME` | 没有通过复核的出口就停止 |
| 速度优先 | `FAST` | 按实测下载速度选择，不限网络类型 |

住宅属性根据运营商和 IP 数据库推断，不能证明实际住址。公共节点可能记录流量，请勿用于敏感业务。首次刷新依赖外部订阅可达，节点数量和速度会变化。

如需全机模式，先退出面板和其他代理，再以管理员身份运行 **全机 VPN（可选）.cmd**。按 Ctrl+C 结束。全机模式接管公网 IPv4，不覆盖 IPv6、内网和全部 DNS 场景。断线后系统可能恢复直连。详见[使用说明](使用说明.txt)。

## 测试与反馈

安装 Python 依赖后可运行 `py -3.14 dev/test_selector.py`，离线检查选线、回退和严格模式。订阅、浏览器配置、测速历史及其他运行数据保存在本机，未纳入版本控制。

欢迎通过 [Issues](https://github.com/aminasada18-byte/VPNGate-US/issues) 反馈问题，或提交 Pull Request。请提供 Windows 和 Python 版本、复现步骤及脱敏后的报错。请勿上传 `data/`、完整日志、订阅凭据、个人 IP 或浏览器资料。

## 开源许可与来源

本项目的原创代码和文档采用 [MIT 许可证](LICENSE)。VPN Gate 解析逻辑改编自 [ZJH233-tech/vpngate-clean-mihomo](https://github.com/ZJH233-tech/vpngate-clean-mihomo/tree/0feaaae45a3b0fc6287d75dffd25de8ea58f571e)，保留[上游版权声明和许可](LICENSE.upstream)。

仓库不包含 Mihomo 内核、PyYAML 安装包或节点订阅数据。单独下载的 [Mihomo](https://github.com/MetaCubeX/mihomo/blob/v1.19.35/LICENSE) 和 [PyYAML](https://github.com/yaml/pyyaml/blob/main/LICENSE) 各自沿用原项目许可。公开节点和外部查询服务由第三方提供，来源见[使用说明](使用说明.txt)。
