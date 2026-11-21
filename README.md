# Latchport

Latchport 是 Windows x64 双栏文件传输工具。每个账号拥有独立的文件空间，支持本机和局域网传输、并行任务和断点续传。传输使用 TLS 1.3，文件使用 SHA-256 校验。

## 快速开始

1. 在安装了 .NET Framework 4.8 或更高版本的 Windows x64 上，双击项目根目录的 `Latchport.exe`。将 `lib` 目录保存在程序旁。
2. 首次使用时输入账号和密码，选择「注册并登录」。账号可包含字母、数字、下划线和连字符，长度为 1–32 个字符。密码长度为 8–128 个字符。
3. 左栏默认打开桌面。双击文件夹可进入目录，点击路径栏旁的「刷新」可重新读取当前目录。选择左栏文件后点击「上传」，选择右栏文件后点击「下载」即可保存到当前本地目录。底部队列支持暂停、继续和重试。

设置、账号、服务端文件和传输进度保存在 `%LOCALAPPDATA%\Latchport`。

## 局域网连接

1. 在服务电脑的「连接设置」中选择「提供局域网服务」，填写局域网地址和端口。保存后关闭所有本机窗口、断开已有远端会话，再启动程序。防火墙应允许客户端访问所选 TCP 端口。
2. 在服务电脑的「连接设置」中导出公开 CA 证书，通过可信渠道交给客户端。在客户端选择「连接远端」，填写相同地址和端口，选择该证书后保存并重启。

## 构建与测试

在 Windows x64 上安装 Python 3.12，然后在项目根目录用 PowerShell 构建并运行测试。

```powershell
python -m venv "$env:TEMP\latchport-dev"
$py = "$env:TEMP\latchport-dev\Scripts\python.exe"
& $py -m pip install -r .\scripts\build-requirements.txt
.\scripts\build.ps1 -Python $py
.\scripts\test.ps1 -Python $py -Desktop
```

桌面测试需要交互式 Windows 会话。省略 `-Desktop` 可单独运行 Python 测试。

## 许可证

项目采用 [MIT 许可证](LICENSE)。随附依赖的许可见[第三方组件许可](lib/licenses/README.md)。
