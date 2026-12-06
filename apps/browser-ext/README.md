# KeyVault 2.0 Chrome & Edge 浏览器扩展 (Manifest V3)

## 功能说明
- **零端口本地通信**：基于 Chromium 官方 `Native Messaging` 协议连接本机 `keyvault-nm-host`，不监听任何本地或局域网端口。
- **点击图标即自动填充**：
  - 会话已解锁时，点击工具栏扩展图标打开面板，若当前网页匹配到唯一账号且页面存在可见密码输入框，立即自动填入用户名与密码并自动收起面板（点击「留在此面板」可保留窗口）；若存在多个同站账号或页面无密码框则停留在列表供点选或管理。
  - 会话锁定时，点击图标自动聚焦主密码输入框，输入主密码后按 `Enter` 回车（或点击「解锁并填充」）即可当场解锁并自动填入网页。
  - 在设定的自动锁定时长（`autoLockMinutes`）内，后台通过轻量心跳维持内存会话不因 MV3 30 秒空闲而提前掉线（主密码全程零落盘）。
- **网页端直接新建**：点击右上角 `+ 新建此站`，自动提取当前网页标题、域名与图标，保存至云盘 `.keyvault.db` 并当场生成密码填入注册框。

## 本地加载说明（Chrome / Edge 通用）
1. 打开 `chrome://extensions` 或 `edge://extensions`，开启右上角**开发者模式**。
2. 点击**加载已解压的扩展程序**，选择本目录 `apps/browser-ext`。
3. `manifest.json` 中的 `key` 字段为非保密的公开 SPKI 标识符（无私钥），用于使 Chrome 与 Edge 在任意设备上生成恒定一致的扩展 ID：`lkkanaepajcemhmephaladphkjpdblle`。
4. 在 KeyVault 2.0 桌面端点击「一键绑定 Chrome / Edge」（或执行 `keyvault-nm-host --register`）即可完成自动配对。
