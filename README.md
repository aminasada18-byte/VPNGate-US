# VPNGate-US

Windows 上的美国节点管理器。面板从公开订阅获取候选节点，检查实际出口，再用多轮下载的中位数选线。默认只为指定应用提供本地代理，可单独启动全机 IPv4 模式。

## 首次安装

使用 Windows x64，安装带有 Python Launcher、Tk 和 pip 的 Python 3.14。系统需提供 curl.exe，专用浏览器功能需要 Microsoft Edge。在项目文件夹中打开 PowerShell，依次运行以下命令。

```powershell
py -3.14 -m pip install -r requirements.txt
py -3.14 -X utf8 install_core.py
```

安装脚本从 [Mihomo v1.19.35 官方发布页](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.35) 下载 Windows amd64 版本，依次校验压缩包和程序的 SHA-256，再写入 `bin/mihomo.exe`。已有文件只做校验。安装不会开启代理或虚拟网卡。

## 使用

双击 **启动 VPN.cmd**，等待首次刷新完成后点 **测速选最快**，再点 **打开专用浏览器**。面板提供的本地代理地址为 `127.0.0.1:17890`。双击 **停止 VPN.cmd** 可关闭面板。

| 策略 | 全机输入 | 自动选线 |
| --- | --- | --- |
| 住宅优先 | `US` | 先按速度选择通过复核的住宅候选，没有时使用备用线路 |
| 仅住宅候选 | `HOME` | 没有通过复核的出口就停止 |
| 速度优先 | `FAST` | 按实测下载速度选择，不限网络类型 |

住宅属性根据运营商和 IP 数据库推断，不能证明实际住址。公共节点可能记录流量，请勿用于敏感业务。首次刷新依赖外部订阅可达，节点数量和速度会变化。

如需全机模式，先退出面板和其他代理，再以管理员身份运行 **全机 VPN（可选）.cmd**。按 Ctrl+C 结束。全机模式接管公网 IPv4，不覆盖 IPv6、内网和全部 DNS 场景。断线后系统可能恢复直连。详见[使用说明](使用说明.txt)。

## 测试与来源

安装 Python 依赖后可运行 `py -3.14 dev/test_selector.py`，离线检查选线、回退和严格模式。订阅、浏览器配置、测速历史及其他运行数据保存在本机，未纳入版本控制。

VPN Gate 解析逻辑改编自 [ZJH233-tech/vpngate-clean-mihomo](https://github.com/ZJH233-tech/vpngate-clean-mihomo/tree/0feaaae45a3b0fc6287d75dffd25de8ea58f571e)，保留[原项目 MIT 许可](LICENSE.upstream)。Mihomo 单独下载，遵循[内核项目许可](https://github.com/MetaCubeX/mihomo/blob/v1.19.35/LICENSE)。
