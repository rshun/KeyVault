import {
  detectPageInputState,
  fillCredentialsIntoPage,
  fillTotpIntoPage,
} from './content.js';

let activeTab = null;
let isUnlocked = false;
let currentMatchedItems = [];
let autoCloseTimer = null;
let userInteracted = false;

const elSubtitle = document.getElementById('vault-subtitle');
const elAlert = document.getElementById('alert-box');
const elUnlockBar = document.getElementById('unlock-bar');
const elUnlockedBar = document.getElementById('unlocked-bar');
const elMasterInput = document.getElementById('master-pwd-input');
const elUnlockBtn = document.getElementById('btn-unlock-only');
const elSearchInput = document.getElementById('search-input');
const elMatchHint = document.getElementById('match-hint');
const elItemList = document.getElementById('item-list');

const tabFill = document.getElementById('tab-fill');
const tabCreate = document.getElementById('tab-create');
const paneFill = document.getElementById('pane-fill');
const paneCreate = document.getElementById('pane-create');
const elNewTotpSecret = document.getElementById('new-totp-secret');
const elTotpQrHint = document.getElementById('totp-qr-hint');
const btnScanPageQr = document.getElementById('btn-scan-page-qr');
const btnPasteTotpQr = document.getElementById('btn-paste-totp-qr');

function sendBg(action, payload = {}) {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage(
      { target: 'keyvault-bg', action, payload },
      (resp) => {
        if (chrome.runtime.lastError) {
          resolve({ ok: false, error: chrome.runtime.lastError.message });
        } else {
          resolve(resp || { ok: false, error: '空响应' });
        }
      }
    );
  });
}

function cancelAutoClose(showStayNotice = false) {
  if (autoCloseTimer !== null) {
    clearTimeout(autoCloseTimer);
    autoCloseTimer = null;
    if (showStayNotice) {
      showAlert('✓ 已自动填入网页（已保留此面板）', 'success');
    }
  }
}

function showAlert(msg, type = 'error') {
  elAlert.textContent = msg;
  elAlert.className = `kv-alert ${type}`;
}

function scheduleAutoClose(msg) {
  cancelAutoClose();
  elAlert.innerHTML = '';
  elAlert.className = 'kv-alert success kv-alert-row';

  const span = document.createElement('span');
  span.textContent = msg;

  const stayBtn = document.createElement('button');
  stayBtn.type = 'button';
  stayBtn.className = 'kv-alert-action';
  stayBtn.textContent = '留在此面板';
  stayBtn.addEventListener('click', (e) => {
    e.stopPropagation();
    userInteracted = true;
    cancelAutoClose(true);
  });

  elAlert.appendChild(span);
  elAlert.appendChild(stayBtn);

  autoCloseTimer = setTimeout(() => {
    window.close();
  }, 550);
}

function hideAlert() {
  cancelAutoClose();
  elAlert.className = 'kv-alert hidden';
}

function updateUnlockActionUi() {
  const isSingleUrlMatch = !elSearchInput.value.trim() && currentMatchedItems.length === 1;
  elUnlockBtn.textContent = isSingleUrlMatch ? '解锁并填充' : '解锁';
}

function updateLockUi(unlocked) {
  isUnlocked = Boolean(unlocked);
  elUnlockBar.classList.toggle('hidden', isUnlocked);
  elUnlockedBar.classList.toggle('hidden', !isUnlocked);
  updateUnlockActionUi();
  if (!isUnlocked) {
    setTimeout(() => elMasterInput.focus(), 40);
  }
}

async function getCurrentTab() {
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  return tabs[0] || null;
}

function canScriptActiveTab() {
  return Boolean(activeTab?.id && activeTab?.url && /^(https?|file):/i.test(activeTab.url));
}

async function getPageInputState() {
  if (!canScriptActiveTab()) {
    return { hasPasswordInput: false, hasTotpInput: false };
  }
  try {
    const results = await chrome.scripting.executeScript({
      target: { tabId: activeTab.id },
      func: detectPageInputState,
    });
    const state = results?.[0]?.result;
    return {
      hasPasswordInput: Boolean(state?.hasPasswordInput),
      hasTotpInput: Boolean(state?.hasTotpInput),
    };
  } catch (_) {
    return { hasPasswordInput: false, hasTotpInput: false };
  }
}

async function refreshMatches({ tryAutoFill = false } = {}) {
  const query = elSearchInput.value.trim();
  const url = activeTab?.url || '';
  const resp = await sendBg('match_url', { url, query });
  if (!resp.ok) {
    showAlert(resp.error);
    return;
  }
  const items = resp.data.items || [];
  currentMatchedItems = query ? [] : items;
  updateLockUi(resp.data.unlocked);

  elMatchHint.textContent = query
    ? `关键词「${query}」找到 ${items.length} 条记录`
    : `当前网页匹配到 ${items.length} 条记录`;

  elItemList.innerHTML = '';
  if (items.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'kv-hint';
    empty.textContent = '暂无匹配账号，可输入关键词搜索或点击右上角「+ 新建此站」。';
    elItemList.appendChild(empty);
    return;
  }

  for (const item of items) {
    const card = document.createElement('div');
    card.className = 'kv-item';

    const info = document.createElement('div');
    info.className = 'kv-item-info';

    const titleRow = document.createElement('div');
    titleRow.className = 'kv-item-title-row';

    const title = document.createElement('div');
    title.className = 'kv-item-name';
    title.textContent = item.meta.webName;
    titleRow.appendChild(title);

    if (item.hasTotp) {
      const badge2fa = document.createElement('span');
      badge2fa.className = 'kv-badge-2fa';
      badge2fa.textContent = '2FA';
      titleRow.appendChild(badge2fa);
    }

    const sub = document.createElement('div');
    sub.className = 'kv-item-sub';
    const modeTag =
      item.mode === 'custom'
        ? '固定密码'
        : `${item.meta.passwordLength}·第${item.meta.updateTime}代`;
    const aliasCount = item.meta.aliasAddrs?.length || 0;
    const aliasHint = aliasCount > 0 ? ` (+${aliasCount}别名)` : '';
    sub.textContent = `${item.meta.loginName} · ${item.meta.webAddr}${aliasHint} · ${modeTag}`;

    info.appendChild(titleRow);
    info.appendChild(sub);

    const actions = document.createElement('div');
    actions.className = 'kv-item-actions';

    if (item.hasTotp) {
      const totpBtn = document.createElement('button');
      totpBtn.type = 'button';
      totpBtn.className = 'kv-btn kv-btn-secondary';
      totpBtn.title = '计算并复制当前 2FA 验证码';
      totpBtn.textContent = '2FA';
      totpBtn.addEventListener('click', () => handleCopyTotp(item.id));
      actions.appendChild(totpBtn);
    }

    // 当用户通过关键词搜出主库（如 192.168.19.3），可在当前页面（如 openwrt.lan）一键绑定为同站别名并填充
    if (query && activeTab?.url && /^https?:\/\//i.test(activeTab.url)) {
      const bindBtn = document.createElement('button');
      bindBtn.type = 'button';
      bindBtn.className = 'kv-btn kv-btn-secondary';
      bindBtn.title = '将当前网页域名绑定为此账号的关联别名并自动填充（不改变原密码）';
      bindBtn.textContent = '🔗 绑别名';
      bindBtn.addEventListener('click', () => handleBindAliasAndFill(item.id));
      actions.appendChild(bindBtn);
    } else {
      const copyBtn = document.createElement('button');
      copyBtn.type = 'button';
      copyBtn.className = 'kv-btn kv-btn-secondary';
      copyBtn.textContent = '复制';
      copyBtn.addEventListener('click', () => handleAutofill(item.id, true));
      actions.appendChild(copyBtn);
    }

    const fillBtn = document.createElement('button');
    fillBtn.type = 'button';
    fillBtn.className = 'kv-btn kv-btn-primary';
    fillBtn.textContent = '⚡ 填充';
    fillBtn.addEventListener('click', () => handleAutofill(item.id, false));

    actions.appendChild(fillBtn);

    card.appendChild(info);
    card.appendChild(actions);
    elItemList.appendChild(card);
  }

  // 点击扩展图标打开面板时：已解锁且唯一匹配
  // - 阶段一（存在可见密码框）：填充账号密码（含 2FA 时自动复制验证码）并收起
  // - 阶段二（无密码框但有 OTP 输入框，且账号启用了 2FA）：自动填充 2FA 验证码并收起
  if (tryAutoFill && !userInteracted && !query && isUnlocked && items.length === 1) {
    const pageState = await getPageInputState();
    if (userInteracted) {
      return;
    }
    if (pageState.hasPasswordInput) {
      await handleAutofill(items[0].id, false, { isAuto: true });
    } else if (pageState.hasTotpInput && items[0].hasTotp) {
      await handleTotpAutofill(items[0].id, { isAuto: true });
    } else if (canScriptActiveTab()) {
      elMatchHint.textContent = '当前网页匹配到 1 条记录（页面无可见密码或验证码框，未自动填入）';
    }
  }
}

async function handleAutofill(itemId, copyOnly, options = {}) {
  hideAlert();
  const inlineMaster = options.inlineMasterOverride ?? elMasterInput.value;
  if (!isUnlocked && !inlineMaster) {
    showAlert('请先在上方输入框填写主密码，即可当场计算并填入网页');
    elMasterInput.focus();
    return;
  }

  const resp = await sendBg('autofill', {
    id: itemId,
    masterPassword: inlineMaster || undefined,
  });

  if (!resp.ok) {
    showAlert(resp.error);
    if (!isUnlocked) {
      elMasterInput.focus();
      elMasterInput.select();
    }
    return;
  }

  elMasterInput.value = '';
  if (typeof resp.data.unlocked === 'boolean') {
    updateLockUi(resp.data.unlocked);
  }
  const { loginName, password, totpCode } = resp.data;

  if (copyOnly) {
    await navigator.clipboard.writeText(password);
    showAlert('密码已复制到剪贴板！', 'success');
    await refreshStatusAndMatches();
    return;
  }

  await injectFillToActiveTab(loginName, password, {
    isAuto: Boolean(options.isAuto),
    totpCode,
  });
}

async function handleCopyTotp(itemId) {
  userInteracted = true;
  cancelAutoClose();
  hideAlert();
  const inlineMaster = elMasterInput.value;
  if (!isUnlocked && !inlineMaster) {
    showAlert('请先在上方输入框填写主密码，即可计算并复制 2FA 验证码');
    elMasterInput.focus();
    return;
  }

  const resp = await sendBg('totp', {
    id: itemId,
    masterPassword: inlineMaster || undefined,
  });

  if (!resp.ok) {
    showAlert(resp.error);
    if (!isUnlocked) {
      elMasterInput.focus();
      elMasterInput.select();
    }
    return;
  }

  elMasterInput.value = '';
  if (typeof resp.data.unlocked === 'boolean') {
    updateLockUi(resp.data.unlocked);
  }
  await navigator.clipboard.writeText(resp.data.totpCode);
  showAlert(`✓ 已复制 2FA 验证码（剩余 ${resp.data.totpRemainingSeconds}s）`, 'success');
}

async function handleTotpAutofill(itemId, options = {}) {
  hideAlert();
  const inlineMaster = options.inlineMasterOverride ?? elMasterInput.value;
  if (!isUnlocked && !inlineMaster) {
    showAlert('请先在上方输入框填写主密码，即可填入 2FA 验证码');
    elMasterInput.focus();
    return;
  }

  const resp = await sendBg('totp', {
    id: itemId,
    masterPassword: inlineMaster || undefined,
  });

  if (!resp.ok) {
    showAlert(resp.error);
    if (!isUnlocked) {
      elMasterInput.focus();
      elMasterInput.select();
    }
    return;
  }

  elMasterInput.value = '';
  if (typeof resp.data.unlocked === 'boolean') {
    updateLockUi(resp.data.unlocked);
  }
  await injectTotpToActiveTab(resp.data.totpCode, {
    isAuto: Boolean(options.isAuto),
  });
}

async function handleBindAliasAndFill(itemId) {
  hideAlert();
  if (!activeTab?.url) {
    showAlert('无法读取当前网页地址');
    return;
  }
  const inlineMaster = elMasterInput.value;
  if (!isUnlocked && !inlineMaster) {
    showAlert('请先在上方输入框填写主密码，即可绑定当前域名并填充');
    elMasterInput.focus();
    return;
  }

  const resp = await sendBg('bind_alias_and_fill', {
    id: itemId,
    aliasUrl: activeTab.url,
    masterPassword: inlineMaster || undefined,
  });

  if (!resp.ok) {
    showAlert(resp.error);
    return;
  }

  elMasterInput.value = '';
  if (typeof resp.data.unlocked === 'boolean') {
    updateLockUi(resp.data.unlocked);
  }
  await injectFillToActiveTab(resp.data.loginName, resp.data.password, {
    totpCode: resp.data.totpCode,
  });
}

async function injectTotpToActiveTab(totpCode, { isAuto = false } = {}) {
  if (!activeTab?.id) {
    showAlert('无法访问当前浏览器标签页');
    return;
  }

  try {
    const results = await chrome.scripting.executeScript({
      target: { tabId: activeTab.id },
      func: fillTotpIntoPage,
      args: [totpCode],
    });
    const outcome = results?.[0]?.result;
    if (outcome?.filled) {
      scheduleAutoClose('✓ 已自动填入 2FA 验证码');
    } else if (!isAuto) {
      await navigator.clipboard.writeText(totpCode);
      showAlert(
        `${outcome?.reason || '未找到验证码框'}，已自动将 2FA 验证码复制到剪贴板`,
        'success'
      );
    }
  } catch (_) {
    if (!isAuto) {
      await navigator.clipboard.writeText(totpCode);
      showAlert('当前特殊页面限制脚本注入，2FA 验证码已自动复制到剪贴板！', 'success');
    }
  }
}

async function injectFillToActiveTab(
  loginName,
  password,
  { isAuto = false, totpCode = null } = {}
) {
  if (!activeTab?.id) {
    showAlert('无法访问当前浏览器标签页');
    return;
  }

  try {
    const results = await chrome.scripting.executeScript({
      target: { tabId: activeTab.id },
      func: fillCredentialsIntoPage,
      args: [loginName, password],
    });
    const outcome = results?.[0]?.result;
    if (outcome?.filled) {
      if (totpCode) {
        let totpCopied = false;
        try {
          await navigator.clipboard.writeText(totpCode);
          totpCopied = true;
        } catch (_) {
          totpCopied = false;
        }
        if (totpCopied) {
          scheduleAutoClose('✓ 已自动填入网页，2FA 验证码已复制');
          return;
        }
      }
      const accountLabel = loginName ? `（${loginName}）` : '';
      scheduleAutoClose(
        isAuto ? `✓ 已自动填入网页${accountLabel}` : `✓ 已成功自动填入网页${accountLabel}`
      );
    } else if (!isAuto) {
      if (totpCode) {
        const otpResults = await chrome.scripting.executeScript({
          target: { tabId: activeTab.id },
          func: fillTotpIntoPage,
          args: [totpCode],
        });
        if (otpResults?.[0]?.result?.filled) {
          scheduleAutoClose('✓ 已自动填入 2FA 验证码');
          return;
        }
      }
      await navigator.clipboard.writeText(password);
      showAlert(
        `${outcome?.reason || '未找到密码框'}，已自动将密码复制到剪贴板供直接粘贴`,
        'success'
      );
    }
  } catch (_) {
    if (!isAuto) {
      await navigator.clipboard.writeText(password);
      showAlert('当前特殊页面限制脚本注入，密码已自动复制到剪贴板！', 'success');
    }
  }
}

async function refreshStatusAndMatches({ tryAutoFill = false } = {}) {
  const statusResp = await sendBg('status');
  if (!statusResp.ok) {
    elSubtitle.textContent = '未连接本机宿主';
    showAlert(statusResp.error);
    return;
  }
  if (!statusResp.data.configured) {
    elSubtitle.textContent = '待绑定保险库';
    showAlert('请先打开 KeyVault 桌面端创建或绑定云盘保险库文件');
    return;
  }

  elSubtitle.textContent = statusResp.data.vaultName || '已就绪';
  updateLockUi(statusResp.data.unlocked);
  await refreshMatches({ tryAutoFill });
}

function switchTab(mode) {
  userInteracted = true;
  cancelAutoClose();
  const isFill = mode === 'fill';
  tabFill.classList.toggle('active', isFill);
  tabCreate.classList.toggle('active', !isFill);
  paneFill.classList.toggle('hidden', !isFill);
  paneCreate.classList.toggle('hidden', isFill);

  if (!isFill && activeTab) {
    setTotpQrHint('', false);
    try {
      const u = new URL(activeTab.url || '');
      document.getElementById('new-web-name').value =
        activeTab.title?.split(/[-|—]/)[0]?.trim() || u.hostname;
      document.getElementById('new-web-addr').value = u.origin;
    } catch (_) {
      document.getElementById('new-web-name').value = activeTab.title || '';
      document.getElementById('new-web-addr').value = activeTab.url || '';
    }
  }
}

async function handleUnlockSubmit() {
  hideAlert();
  const pwd = elMasterInput.value;
  if (!pwd) {
    showAlert('请输入主密码');
    elMasterInput.focus();
    return;
  }

  const query = elSearchInput.value.trim();
  if (!query && currentMatchedItems.length === 1) {
    const pageState = await getPageInputState();
    if (pageState.hasPasswordInput) {
      await handleAutofill(currentMatchedItems[0].id, false, {
        inlineMasterOverride: pwd,
        isAuto: true,
      });
      return;
    }
    if (pageState.hasTotpInput && currentMatchedItems[0].hasTotp) {
      await handleTotpAutofill(currentMatchedItems[0].id, {
        inlineMasterOverride: pwd,
        isAuto: true,
      });
      return;
    }
  }

  const resp = await sendBg('unlock', { masterPassword: pwd });
  if (!resp.ok) {
    showAlert(resp.error);
    elMasterInput.focus();
    elMasterInput.select();
    return;
  }
  elMasterInput.value = '';
  showAlert(
    currentMatchedItems.length > 1
      ? '主密码验证通过，请点选下方要填充的账号'
      : '主密码验证通过，会话已解锁',
    'success'
  );
  await refreshStatusAndMatches({ tryAutoFill: false });
}

tabFill.addEventListener('click', () => switchTab('fill'));
tabCreate.addEventListener('click', () => switchTab('create'));

function setTotpQrHint(text, isOk = true) {
  if (!elTotpQrHint) return;
  if (!text) {
    elTotpQrHint.textContent = '';
    elTotpQrHint.className = 'kv-qr-hint hidden';
    return;
  }
  elTotpQrHint.textContent = text;
  elTotpQrHint.className = `kv-qr-hint ${isOk ? 'ok' : 'err'}`;
}

function readBlobAsDataUrl(blob) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result || ''));
    reader.onerror = () => reject(new Error('读取图片数据失败'));
    reader.readAsDataURL(blob);
  });
}

async function decodeTotpQrDataUrl(dataUrl) {
  hideAlert();
  setTotpQrHint('正在本机离线识别二维码...', true);
  const resp = await sendBg('decode_totp_qr', { imageBase64: dataUrl });
  if (!resp.ok) {
    setTotpQrHint(resp.error, false);
    return;
  }
  const { totpInput, issuer, account, digits, period } = resp.data;
  if (elNewTotpSecret) {
    elNewTotpSecret.value = totpInput;
  }
  const loginEl = document.getElementById('new-login-name');
  if (loginEl && !loginEl.value.trim() && account) {
    loginEl.value = account;
  }
  const webNameEl = document.getElementById('new-web-name');
  if (webNameEl && !webNameEl.value.trim() && issuer) {
    webNameEl.value = issuer;
  }
  const label = [issuer, account].filter(Boolean).join(' : ');
  const suffix = `${digits}位/${period}s`;
  setTotpQrHint(
    `✓ 已离线识别二维码（${label ? `${label} · ${suffix}` : suffix}）`,
    true
  );
}

if (elNewTotpSecret) {
  elNewTotpSecret.addEventListener('input', () => setTotpQrHint(''));
}

if (btnScanPageQr) {
  btnScanPageQr.addEventListener('click', async () => {
    userInteracted = true;
    cancelAutoClose();
    if (!canScriptActiveTab()) {
      setTotpQrHint('当前特殊页面不支持截图扫描，请使用截图后粘贴', false);
      return;
    }
    try {
      const capturedUrl = await chrome.tabs.captureVisibleTab(
        activeTab?.windowId ?? undefined,
        { format: 'png' }
      );
      if (!capturedUrl) {
        setTotpQrHint('未获取到当前网页画面，请截图后按 Ctrl+V 粘贴', false);
        return;
      }
      await decodeTotpQrDataUrl(capturedUrl);
    } catch (_) {
      setTotpQrHint('无法读取当前网页画面，请用截图工具框选二维码后按 Ctrl+V', false);
    }
  });
}

if (btnPasteTotpQr) {
  btnPasteTotpQr.addEventListener('click', async () => {
    userInteracted = true;
    cancelAutoClose();
    if (!navigator.clipboard?.read) {
      setTotpQrHint('请直接在面板内按 Ctrl+V 粘贴二维码截图', false);
      return;
    }
    try {
      const clipItems = await navigator.clipboard.read();
      for (const item of clipItems) {
        const imgType = item.types.find((t) => t.startsWith('image/'));
        if (imgType) {
          const blob = await item.getType(imgType);
          const dataUrl = await readBlobAsDataUrl(blob);
          await decodeTotpQrDataUrl(dataUrl);
          return;
        }
      }
      setTotpQrHint('剪贴板中未检测到图片，请先截图二维码再粘贴', false);
    } catch (_) {
      setTotpQrHint('请直接在面板内按 Ctrl+V 粘贴二维码截图', false);
    }
  });
}

window.addEventListener('paste', async (e) => {
  if (paneCreate.classList.contains('hidden')) {
    return;
  }
  const itemsList = e.clipboardData?.items;
  if (!itemsList) return;
  for (let i = 0; i < itemsList.length; i++) {
    const item = itemsList[i];
    if (item.type.startsWith('image/')) {
      const file = item.getAsFile();
      if (file) {
        e.preventDefault();
        userInteracted = true;
        cancelAutoClose();
        try {
          const dataUrl = await readBlobAsDataUrl(file);
          await decodeTotpQrDataUrl(dataUrl);
        } catch (err) {
          setTotpQrHint(String(err), false);
        }
        return;
      }
    }
  }
});

elUnlockBtn.addEventListener('click', handleUnlockSubmit);
elMasterInput.addEventListener('keydown', (e) => {
  if (e.key === 'Enter') {
    e.preventDefault();
    handleUnlockSubmit();
  }
});

document.getElementById('btn-lock').addEventListener('click', async () => {
  userInteracted = true;
  cancelAutoClose();
  await sendBg('lock');
  hideAlert();
  await refreshStatusAndMatches({ tryAutoFill: false });
});

elSearchInput.addEventListener('focus', () => {
  userInteracted = true;
  cancelAutoClose();
});

elSearchInput.addEventListener('input', () => {
  userInteracted = true;
  cancelAutoClose();
  refreshMatches({ tryAutoFill: false });
});

document.getElementById('create-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  userInteracted = true;
  hideAlert();
  const inlineMaster = elMasterInput.value;
  if (!isUnlocked && !inlineMaster) {
    showAlert('请先在上方输入主密码，以便保存后立即为您生成并填充密码');
    elMasterInput.focus();
    return;
  }

  const rawAliases = document.getElementById('new-alias-addrs')?.value || '';
  const aliasAddrs = rawAliases
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  const totpInputEl = document.getElementById('new-totp-secret');
  const totpSecret = totpInputEl?.value.trim() || undefined;

  const payload = {
    webName: document.getElementById('new-web-name').value.trim(),
    webAddr: document.getElementById('new-web-addr').value.trim(),
    aliasAddrs,
    loginName: document.getElementById('new-login-name').value.trim(),
    passwordLength: document.getElementById('new-pwd-len').value.trim() || '811',
    allowSpec: document.getElementById('new-allow-spec').value.trim(),
    totpSecret,
    memo: document.getElementById('new-memo').value.trim(),
    webIcon: activeTab?.favIconUrl || '',
    masterPassword: inlineMaster || undefined,
  };

  const resp = await sendBg('create_and_fill', payload);
  if (!resp.ok) {
    showAlert(resp.error);
    return;
  }

  elMasterInput.value = '';
  if (totpInputEl) {
    totpInputEl.value = '';
  }
  setTotpQrHint('');
  if (typeof resp.data.unlocked === 'boolean') {
    updateLockUi(resp.data.unlocked);
  }
  await injectFillToActiveTab(resp.data.loginName, resp.data.password, {
    totpCode: resp.data.totpCode,
  });
});

(async () => {
  activeTab = await getCurrentTab();
  await refreshStatusAndMatches({ tryAutoFill: true });
})();
