# KeyVault 2.0

**KeyVault 2.0** 是 `KeyMaster` 的跨平台安全密码管理器，基于 **Tauri v2 (Rust) + Vue 3 + TypeScript** 重构，实现**「单文件云盘同步保险库 + 本机系统密钥环托管 + 日常单主密码解锁」**架构。

## 核心特性

1. **跨平台独立程序（Windows / macOS / Linux）**
   - 原生 Rust 核心引擎（`keyvault-core`），安装包轻量，锁屏或退出时使用 `Zeroize` 物理擦除内存中的主密码与派生密钥。
   - **双视图 UI**：现代密码管理器三栏详情视图 + 顶栏一键切换高密度表格视图；内置 `KeyMaster`（如 `811` / `1222`）规则可视化调节控件、密码代数 `+1` 一键轮换、系统托盘常驻、空闲自动锁屏及剪贴板倒计时自动清空。
2. **认证简化与双层安全隔离**
   - **彻底取消注册与用户名**：采用云盘友好的单文件自包含保险库（`*.keyvault.db`，`DELETE` 事务日志模式防云同步冲突）。
   - **日常仅输 1 个主密码**：每台设备首次绑定云盘库文件时将「保险库密钥」加密存入操作系统安全密钥环（Windows 凭据管理器 / macOS Keychain / Linux Secret Service）；日常打开仅需输入主密码（纯内存态，永不落盘），并内置主密码防输错校验指纹。
   - **双密码模式**：默认沿用 `KeyMaster` 算法动态实时派生密码（100% 兼容旧版生成的网站密码，数据库零密码落盘）；同时支持特殊账号切换为「自定义固定密码」（使用主密码经 `Argon2id` 独立派生的密钥进行 `AES-256-GCM` 加密）。
   - **旧版平滑迁移**：支持只读平滑迁移旧版 `users.db + vaults/*.db`（兼容解密旧 `CryptoJS` 密文，原文件完好保留）以及导入/导出兼容 `demo.json` 的 JSON 文件。
3. **Chrome & Edge 自动填充扩展（Manifest V3）**
   - 位于 `apps/browser-ext`，通过浏览器官方 `Native Messaging` 连接本机 `keyvault-nm-host`（零本地网络端口暴露）。
   - 支持当前域名自动匹配填充、未解锁时弹窗当场输入主密码计算填充，以及注册新网站时一键保存至云盘库并生成密码填入网页。
4. **密码零暴露的独立 MCP 服务（`keyvault-mcp`）**
   - 独立单文件 `stdio` MCP Server，自动通过本机系统密钥环对站点元数据与规则执行增删改查、搜索、轮换代数，**严格保证真实密码明文零暴露给 AI 模型**。
   - 内置 `item_history` 变更快照与软删除回收站，支持一键回滚防 AI 误操作。

## 仓库目录结构

```text
KeyVault/
├── crates/
│   ├── keyvault-core/       # Rust 核心库（KeyMaster 算法、Argon2id+AES-256-GCM、SQLite、密钥环、旧库迁移）
│   ├── keyvault-mcp/        # 独立单文件 MCP Server (stdio)
│   └── keyvault-nm-host/    # Chrome / Edge Native Messaging 原生宿主程序
├── apps/
│   ├── desktop/             # Tauri v2 + Vue 3 + TypeScript 桌面主程序
│   └── browser-ext/         # Chrome / Edge Manifest V3 自动填充浏览器扩展
└── .github/workflows/       # Windows / macOS / Linux 三端自动化构建与发版流水线
```

## 本地构建与测试

```bash
# 1. 运行全工作区单元与集成测试
cargo test --workspace

# 2. 构建前端与编译全套 Release 可执行文件
npm ci --prefix apps/desktop
npm run build --prefix apps/desktop
cargo build --release --workspace
```

## macOS 安装说明（Apple Silicon）

GitHub Release 为 macOS（Apple Silicon / `aarch64`）提供三种安装包，均完整内置桌面端、`keyvault-nm-host`、`keyvault-mcp` 与 `browser-ext`：

1. **`KeyVault_<version>_aarch64.pkg`（推荐，向导式安装包）**
   - 双击后按提示点击「继续 / 安装」，会自动将 `KeyVault.app` 安装到「应用程序」（`/Applications/KeyVault.app`），并将扩展目录部署到 `/Library/Application Support/KeyVault/browser-ext`，同时创建 `/usr/local/bin/keyvault-mcp` 与 `/usr/local/bin/keyvault-nm-host` 软链。
2. **`KeyVault_<version>_aarch64.dmg`（拖拽安装包）**
   - 双击打开镜像后，将 `KeyVault.app` 拖入右侧 `Applications` 快捷方式即可完成安装；`keyvault-nm-host`、`keyvault-mcp` 与 `browser-ext` 已完整内置于 `KeyVault.app` 包内。
3. **`KeyVault-v2-macos-arm64-suite.tar.gz`（便携解压包）**
   - 解压后即可直接运行 `KeyVault.app`，适合免安装或便携场景。

### 首次运行放行（未签名构建说明）

当前 macOS 发布包未配置 Apple Developer ID 签名与公证，首次打开时可能被系统 Gatekeeper 拦截：

- **图形界面放行**：若提示「无法打开，因为无法验证开发者」，请打开 **系统设置 → 隐私与安全性**，在页面底部点击 **仍要打开** 并确认一次即可。
- **`.dmg` / `.tar.gz` 若提示「已损坏，无法打开」**：可先拖入 `/Applications`，再在终端执行一次隔离属性清理后打开：
  ```bash
  xattr -dr com.apple.quarantine /Applications/KeyVault.app
  ```

### Chrome / Edge 扩展与 MCP 路径（macOS `.pkg` 安装后）

- **浏览器扩展目录**：在 `chrome://extensions` 或 `edge://extensions` 开启「开发者模式」→「加载已解压的扩展程序」，选择 `/Library/Application Support/KeyVault/browser-ext`；随后在 KeyVault 桌面端点击「一键绑定 Chrome / Edge」即可。
- **MCP 服务路径**：在 MCP 客户端中可将 `command` 直接配置为 `/usr/local/bin/keyvault-mcp`。

## MCP 配置示例

```json
{
  "mcpServers": {
    "keyvault": {
      "command": "/path/to/keyvault-mcp"
    }
  }
}
```
