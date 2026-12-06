# KeyVault 2.0 Chrome & Edge 浏览器扩展 (Manifest V3)

## 功能说明
- **零端口本地通信**：基于 Chromium 官方 `Native Messaging` 协议连接本机 `keyvault-nm-host`，不监听任何本地或局域网端口。
- **灵活会话解锁**：
  - 桌面端或宿主会话处于解锁期内时，点击 `⚡ 填充` 直接填入当前网页用户名与密码；
  - 会话锁定时，可直接在扩展弹窗顶部输入主密码当场计算并填入网页。
- **网页端直接新建**：点击右上角 `+ 新建此站`，自动提取当前网页标题、域名与图标，保存至云盘 `.keyvault.db` 并当场生成密码填入注册框。

## 本地加载说明（Chrome / Edge 通用）
1. 打开 `chrome://extensions` 或 `edge://extensions`，开启右上角**开发者模式**。
2. 点击**加载已解压的扩展程序**，选择本目录 `apps/browser-ext`。
3. `manifest.json` 中的 `key` 字段为非保密的公开 SPKI 标识符（无私钥），用于使 Chrome 与 Edge 在任意设备上生成恒定一致的扩展 ID：`lkkanaepajcemhmephaladphkjpdblle`。
4. 在 KeyVault 2.0 桌面端点击「一键绑定 Chrome / Edge」（或执行 `keyvault-nm-host --register`）即可完成自动配对。
