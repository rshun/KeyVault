#!/usr/bin/env bash
set -euo pipefail

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "Error: scripts/macos/package-macos.sh must be run on macOS (Darwin)." >&2
  exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
APP_SRC="${ROOT_DIR}/target/release/bundle/macos/KeyVault.app"
MCP_BIN="${ROOT_DIR}/target/release/keyvault-mcp"
NM_HOST_BIN="${ROOT_DIR}/target/release/keyvault-nm-host"
BROWSER_EXT_SRC="${ROOT_DIR}/apps/browser-ext"
README_SRC="${ROOT_DIR}/README.md"
POSTINSTALL_SRC="${ROOT_DIR}/scripts/macos/pkg-scripts/postinstall"
OUTPUT_DIR="${ROOT_DIR}/release-artifacts"

for required_dir in "${APP_SRC}" "${BROWSER_EXT_SRC}"; do
  if [[ ! -d "${required_dir}" ]]; then
    echo "Error: missing required directory: ${required_dir}" >&2
    exit 1
  fi
done

for required_file in "${APP_SRC}/Contents/Info.plist" "${MCP_BIN}" "${NM_HOST_BIN}" "${README_SRC}" "${POSTINSTALL_SRC}"; do
  if [[ ! -f "${required_file}" ]]; then
    echo "Error: missing required file: ${required_file}" >&2
    exit 1
  fi
done

VERSION="$(/usr/libexec/PlistBuddy -c "Print :CFBundleShortVersionString" "${APP_SRC}/Contents/Info.plist")"
if [[ -z "${VERSION}" ]]; then
  echo "Error: failed to read CFBundleShortVersionString from ${APP_SRC}/Contents/Info.plist" >&2
  exit 1
fi

STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/keyvault-macos-pkg.XXXXXX")"
cleanup() {
  rm -rf "${STAGE_DIR}"
}
trap cleanup EXIT

mkdir -p "${OUTPUT_DIR}"

# 1. 组装完整版 KeyVault.app 并进行 Ad-hoc 重签名
STAGED_APP="${STAGE_DIR}/KeyVault.app"
ditto "${APP_SRC}" "${STAGED_APP}"
cp -f "${NM_HOST_BIN}" "${STAGED_APP}/Contents/MacOS/keyvault-nm-host"
cp -f "${MCP_BIN}" "${STAGED_APP}/Contents/MacOS/keyvault-mcp"
chmod 755 "${STAGED_APP}/Contents/MacOS/keyvault-desktop" \
          "${STAGED_APP}/Contents/MacOS/keyvault-nm-host" \
          "${STAGED_APP}/Contents/MacOS/keyvault-mcp"

rm -rf "${STAGED_APP}/Contents/Resources/browser-ext"
ditto "${BROWSER_EXT_SRC}" "${STAGED_APP}/Contents/Resources/browser-ext"

codesign --force --sign - "${STAGED_APP}/Contents/MacOS/keyvault-nm-host"
codesign --force --sign - "${STAGED_APP}/Contents/MacOS/keyvault-mcp"
codesign --force --deep --sign - "${STAGED_APP}"
codesign --verify --deep --strict --verbose=2 "${STAGED_APP}"

# 2. 构建完善版 .dmg 拖拽安装包
DMG_ROOT="${STAGE_DIR}/dmg-root"
DMG_OUT="${OUTPUT_DIR}/KeyVault_${VERSION}_aarch64.dmg"
mkdir -p "${DMG_ROOT}"
ditto "${STAGED_APP}" "${DMG_ROOT}/KeyVault.app"
ln -s /Applications "${DMG_ROOT}/Applications"
cp -f "${README_SRC}" "${DMG_ROOT}/README.md"
rm -f "${DMG_OUT}"

dmg_attempt=1
dmg_max_attempts=3
until hdiutil create -volname "KeyVault ${VERSION}" -srcfolder "${DMG_ROOT}" -ov -format UDZO "${DMG_OUT}"; do
  if [[ "${dmg_attempt}" -ge "${dmg_max_attempts}" ]]; then
    echo "Error: hdiutil create failed after ${dmg_max_attempts} attempts." >&2
    exit 1
  fi
  echo "hdiutil create failed (attempt ${dmg_attempt}/${dmg_max_attempts}), retrying in 3s..." >&2
  dmg_attempt=$((dmg_attempt + 1))
  sleep 3
done
hdiutil verify "${DMG_OUT}"

# 3. 构建向导式 .pkg 安装包
PKG_ROOT="${STAGE_DIR}/pkg-root"
PKG_SCRIPTS="${STAGE_DIR}/pkg-scripts"
PKG_RESOURCES="${STAGE_DIR}/pkg-resources"
COMPONENT_PLIST="${STAGE_DIR}/component.plist"
COMPONENT_PKG="${STAGE_DIR}/KeyVaultComponent.pkg"
DISTRIBUTION_XML="${STAGE_DIR}/distribution.xml"
PKG_OUT="${OUTPUT_DIR}/KeyVault_${VERSION}_aarch64.pkg"

mkdir -p "${PKG_ROOT}/Applications" \
         "${PKG_ROOT}/Library/Application Support/KeyVault" \
         "${PKG_SCRIPTS}" \
         "${PKG_RESOURCES}"

ditto "${STAGED_APP}" "${PKG_ROOT}/Applications/KeyVault.app"
ditto "${BROWSER_EXT_SRC}" "${PKG_ROOT}/Library/Application Support/KeyVault/browser-ext"
cp -f "${POSTINSTALL_SRC}" "${PKG_SCRIPTS}/postinstall"
chmod 755 "${PKG_SCRIPTS}/postinstall"

pkgbuild --analyze --root "${PKG_ROOT}" "${COMPONENT_PLIST}"

bundle_count=0
while /usr/libexec/PlistBuddy -c "Print :${bundle_count}" "${COMPONENT_PLIST}" >/dev/null 2>&1; do
  /usr/libexec/PlistBuddy -c "Set :${bundle_count}:BundleIsRelocatable false" "${COMPONENT_PLIST}"
  bundle_count=$((bundle_count + 1))
done

if [[ "${bundle_count}" -eq 0 ]]; then
  echo "Error: pkgbuild --analyze found no bundles in ${PKG_ROOT}" >&2
  exit 1
fi

pkgbuild \
  --root "${PKG_ROOT}" \
  --component-plist "${COMPONENT_PLIST}" \
  --scripts "${PKG_SCRIPTS}" \
  --identifier "com.keyvault.v2.desktop.pkg" \
  --version "${VERSION}" \
  --install-location "/" \
  "${COMPONENT_PKG}"

payload_listing="$(pkgutil --payload-files "${COMPONENT_PKG}")"
for expected_entry in \
  "Applications/KeyVault.app/Contents/MacOS/keyvault-desktop" \
  "Applications/KeyVault.app/Contents/MacOS/keyvault-nm-host" \
  "Applications/KeyVault.app/Contents/MacOS/keyvault-mcp" \
  "Library/Application Support/KeyVault/browser-ext/manifest.json"
do
  if ! printf '%s\n' "${payload_listing}" | grep -Fq "${expected_entry}"; then
    echo "Error: expected payload entry missing from component pkg: ${expected_entry}" >&2
    exit 1
  fi
done

cat > "${PKG_RESOURCES}/welcome.html" <<EOF
<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "PingFang SC", sans-serif; font-size: 13px; line-height: 1.6; color: #1d1d1f; }
    h1 { font-size: 18px; margin-bottom: 10px; }
    ul { padding-left: 18px; }
  </style>
</head>
<body>
  <h1>欢迎安装 KeyVault 2.0 (${VERSION})</h1>
  <p>本安装程序将为您的 Mac (Apple Silicon) 部署完整版 KeyVault 2.0 密码管理器，包含以下组件：</p>
  <ul>
    <li><strong>KeyVault.app</strong>：安装至 <code>/Applications/KeyVault.app</code></li>
    <li><strong>浏览器扩展目录</strong>：安装至 <code>/Library/Application Support/KeyVault/browser-ext</code></li>
    <li><strong>命令行与宿主软链</strong>：自动创建 <code>/usr/local/bin/keyvault-mcp</code> 与 <code>/usr/local/bin/keyvault-nm-host</code></li>
  </ul>
  <p>请点击「继续」完成安装。</p>
</body>
</html>
EOF

cat > "${PKG_RESOURCES}/conclusion.html" <<EOF
<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "PingFang SC", sans-serif; font-size: 13px; line-height: 1.6; color: #1d1d1f; }
    h1 { font-size: 18px; margin-bottom: 10px; }
    code { background: #f2f2f7; padding: 1px 5px; border-radius: 4px; }
  </style>
</head>
<body>
  <h1>KeyVault 2.0 (${VERSION}) 安装完成</h1>
  <p>您现在可以从「应用程序」或启动台打开 <strong>KeyVault</strong>。</p>
  <p><strong>后续配置提示：</strong></p>
  <ul>
    <li><strong>Chrome / Edge 自动填充扩展</strong>：在浏览器扩展页开启「开发者模式」→「加载已解压的扩展程序」，选择 <code>/Library/Application Support/KeyVault/browser-ext</code>，并在 KeyVault 桌面端点击「一键绑定 Chrome / Edge」。</li>
    <li><strong>MCP 服务</strong>：在 MCP 客户端将命令配置为 <code>/usr/local/bin/keyvault-mcp</code>（或直接填 <code>keyvault-mcp</code>）。</li>
    <li><strong>首次打开提醒</strong>：若系统提示无法验证开发者，请在「系统设置 → 隐私与安全性」中点击「仍要打开」。</li>
  </ul>
</body>
</html>
EOF

cat > "${DISTRIBUTION_XML}" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<installer-gui-script minSpecVersion="2">
  <title>KeyVault ${VERSION}</title>
  <options customize="never" require-scripts="false" hostArchitectures="arm64"/>
  <domains enable_anywhere="false" enable_currentUserHome="false" enable_localSystem="true"/>
  <welcome file="welcome.html" mime-type="text/html"/>
  <conclusion file="conclusion.html" mime-type="text/html"/>
  <pkg-ref id="com.keyvault.v2.desktop.pkg"/>
  <choices-outline>
    <line choice="default">
      <line choice="com.keyvault.v2.desktop.pkg"/>
    </line>
  </choices-outline>
  <choice id="default"/>
  <choice id="com.keyvault.v2.desktop.pkg" visible="false">
    <pkg-ref id="com.keyvault.v2.desktop.pkg"/>
  </choice>
  <pkg-ref id="com.keyvault.v2.desktop.pkg" version="${VERSION}" onConclusion="none">KeyVaultComponent.pkg</pkg-ref>
</installer-gui-script>
EOF

rm -f "${PKG_OUT}"
productbuild \
  --distribution "${DISTRIBUTION_XML}" \
  --resources "${PKG_RESOURCES}" \
  --package-path "${STAGE_DIR}" \
  "${PKG_OUT}"

installer -pkginfo -pkg "${PKG_OUT}"

# 4. 保留兼容的 .tar.gz 套件包
SUITE_ROOT="${STAGE_DIR}/suite-root"
SUITE_DIR="${SUITE_ROOT}/KeyVault-macos-arm64"
SUITE_OUT="${OUTPUT_DIR}/KeyVault-v2-macos-arm64-suite.tar.gz"
mkdir -p "${SUITE_DIR}"
ditto "${STAGED_APP}" "${SUITE_DIR}/KeyVault.app"
cp -f "${MCP_BIN}" "${SUITE_DIR}/keyvault-mcp"
cp -f "${NM_HOST_BIN}" "${SUITE_DIR}/keyvault-nm-host"
chmod 755 "${SUITE_DIR}/keyvault-mcp" "${SUITE_DIR}/keyvault-nm-host"
ditto "${BROWSER_EXT_SRC}" "${SUITE_DIR}/browser-ext"
cp -f "${README_SRC}" "${SUITE_DIR}/README.md"
rm -f "${SUITE_OUT}"
tar -czf "${SUITE_OUT}" -C "${SUITE_ROOT}" KeyVault-macos-arm64

echo "Generated macOS release artifacts in ${OUTPUT_DIR}:"
ls -lh "${OUTPUT_DIR}"
