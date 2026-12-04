# Capstan 网易云音乐插件（独立仓库示例）

这是一个**完全独立于 Capstan 主程序**的 WASM Component Model 流媒体参考插件（`community.netease`）。

## 支持的功能

- **原生扫码登录**：在 Capstan 侧栏打开「网易云 · 扫码登录」，使用网易云音乐 App 扫码并在手机确认后，自动将 `MUSIC_U` 凭据写入系统凭据库（Windows Credential Manager / macOS Keychain / Linux Secret Service），不落明文。
- **发现、日推、个人歌单与页内搜索**：侧栏「网易云音乐」页面提供页内搜索、每日推荐歌曲与我的歌单浏览，点击歌单卡片即可展开并播放。
- **全局多源搜索**：在 Capstan 顶栏搜索框直接聚合网易云歌曲结果，支持点击播放与右键同步红心。
- **原生无损流媒体播放**：WASM 沙箱仅负责 WEAPI 控制面签名与流地址解析，音频拉流、Range Seek、磁盘缓存、403 短链自动续签、无损解码与 WASAPI 独占输出全部由 Capstan 宿主原生 Rust 引擎完成。
- **红心同步与歌词提供方**：支持右键同步/取消红心，并注册为 Capstan 动态歌词提供方。

## 安装方式

1. **GitHub 仓库链接一键安装**：将本仓库推至 GitHub 并打 `v0.1.0` tag 触发 Release 后，在 Capstan「设置 → 插件」粘贴本仓库链接点击「解析安装」。
2. **本地打包导入**：在仓库目录执行以下命令生成 `dist/capstan-plugin-netease-v0.1.0.capstan-pkg`，然后在 Capstan「设置 → 插件 → 选择本地包」导入即可：

```bash
rustup target add wasm32-unknown-unknown
cargo build --release --target wasm32-unknown-unknown
cargo run --release -p capstan-plugin-netease-packer -- --out dist
```

## 权限说明

- `network = ["music.163.com", "*.music.163.com"]`：仅限访问网易云官方 API 域名。
- `media_cdn = true`：允许宿主音频/封面引擎拉取公开 CDN 媒体流（强制防内网 SSRF）。
- `secrets = true`：将登录凭据安全存入操作系统凭据保险箱。
- `storage = true`：保存歌单与曲目元数据缓存，避免重复请求。
- `audio.source` / `lyrics.provider` / `ui.nav` / `ui.settings` / `events`：提供音源、歌词、侧栏页面、设置项与播放事件日志。

> 本插件仅用于示范 Capstan WASM Component Model 流媒体插件开发与自用接入，不内置任何付费绕过或 DRM 破解逻辑；无损/VIP 曲目权益完全取决于用户自身登录账号。
