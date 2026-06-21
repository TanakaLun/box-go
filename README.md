# Box-Go

Go 重写的 [Box](https://github.com/taamarin/box_for_magisk) Android 代理服务管理模块的业务逻辑
- 推荐将binary放在`/data/adb/box/bin/box`使用
- 仅作娱乐学习，不建议日常使用

## 功能

- 管理 mihomo / sing-box / xray / v2fly / hysteria 内核的生命周期
- 自动配置 iptables 透明代理（TPROXY / REDIRECT / mixed / enhance / TUN）
- 内核能力探测与自动降级
- ipset 大陆 IP 分流
- DNS 劫持（NAT redirect / TPROXY / mark）
- 性能模式子链优化
- 订阅 / GeoIP / GeoSite 一键更新
- WiFi SSID/BSSID 策略控制
- cgroup 资源限制（memcg / cpuset / blkio）
- WebUI 面板管理

## 编译

### 环境要求

- Go 1.21+

### Windows

```cmd
cd box-go
build.bat
```

### Linux / macOS / Termux

```bash
cd box-go
chmod +x build.sh
./build.sh
```

默认编译 `android/arm64`。如需指定架构：

```bash
./build.sh arm64      # aarch64（默认）
./build.sh arm        # armv7
./build.sh amd64      # x86_64
./build.sh 386        # x86
```

产出文件：`box-go/box`

## 安装

### 推送到设备

```bash
adb push box-go/box /data/adb/box/bin/box
adb shell chmod 755 /data/adb/box/bin/box
```

### Termux 中直接编译安装

```bash
pkg install golang
cd box-go
./build.sh
chmod 755 box
cp box /data/adb/box/bin/box
```

## 使用

所有命令需要 root 权限：

```bash
su -c "/data/adb/box/bin/box <command>"
```

### 服务管理

| 命令 | 说明 |
|---|---|
| `boot` | 开机初始化（等待系统就绪 → 启动服务 → 启用 iptables → 启动 inotify 监控） |
| `start` | 启动代理服务，前台阻塞并监控配置变化 |
| `stop` | 停止服务并清理 iptables 规则 |
| `restart` | 重启服务 |
| `status` | 查看运行状态（PID、模式、DNS） |

### iptables 规则

| 命令 | 说明 |
|---|---|
| `enable` | 根据 settings.ini 下发 iptables 规则 |
| `disable` | 清理所有 iptables 规则 |
| `renew` | 清理后重新下发规则 |

### 工具

| 命令 | 说明 |
|---|---|
| `upkernel <name>` | 更新内核（mihomo / sing-box / xray） |
| `upgeox` | 更新 GeoIP / GeoSite 数据库 |
| `upsubs` | 更新订阅链接 |
| `check` | 检查配置文件语法 |
| `reload` | 热重载配置（无需重启内核） |
| `webroot` | 生成 WebUI 跳转页面 |

### cgroup

| 命令 | 说明 |
|---|---|
| `memcg` | 设置内存限制 |
| `cpuset` | 绑定 CPU 核心 |
| `blkio` | 设置 IO 权重 |

### 其他

| 命令 | 说明 |
|---|---|
| `version` | 显示版本号 |
| `help` | 显示帮助信息 |

## 配置

Go 版本读取与 Shell 版本相同的配置文件：

```
/data/adb/box/settings.ini
```

## 与 Shell 版本对比

| | Shell 版本 | Go 版本 |
|---|---|---|
| 文件数量 | 7 个脚本 | 1 个二进制 |
| 总代码量 | ~5000 行 shell | ~1300 行 Go |
| 产物大小 | ~200KB 脚本 | ~6.5MB 二进制 |
| 运行时依赖 | busybox（强依赖） | 无 |
| 启动速度(理论) | ~2-5s | <1s |
| 错误处理 | 吞错误 | 结构化日志 |

## 已知限制

你告诉我

## 清理

```bash
# 删除编译产物
rm -f box-go/box

# 清理 Go 模块缓存
go clean -modcache

# 删除整个项目
rm -rf box-go/
```

## License

[MIT](https://github.com/TanakaLun/box-go/blob/main/LICENSE)