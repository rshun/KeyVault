import { fillCredentialsIntoPage } from './content.js';

let activeTab = null;
let isUnlocked = false;

const elSubtitle = document.getElementById('vault-subtitle');
const elAlert = document.getElementById('alert-box');
const elUnlockBar = document.getElementById('unlock-bar');
const elUnlockedBar = document.getElementById('unlocked-bar');
const elMasterInput = document.getElementById('master-pwd-input');
const elSearchInput = document.getElementById('search-input');
const elMatchHint = document.getElementById('match-hint');
const elItemList = document.getElementById('item-list');

const tabFill = document.getElementById('tab-fill');
const tabCreate = document.getElementById('tab-create');
const paneFill = document.getElementById('pane-fill');
const paneCreate = document.getElementById('pane-create');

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

function showAlert(msg, type = 'error') {
  elAlert.textContent = msg;
  elAlert.className = `kv-alert ${type}`;
}

function hideAlert() {
  elAlert.className = 'kv-alert hidden';
}

function updateLockUi(unlocked) {
  isUnlocked = Boolean(unlocked);
  elUnlockBar.classList.toggle('hidden', isUnlocked);
  elUnlockedBar.classList.toggle('hidden', !isUnlocked);
  if (!isUnlocked) {
    setTimeout(() => elMasterInput.focus(), 40);
  }
}

async function getCurrentTab() {
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  return tabs[0] || null;
}

async function refreshMatches() {
  const query = elSearchInput.value.trim();
  const url = activeTab?.url || '';
  const resp = await sendBg('match_url', { url, query });
  if (!resp.ok) {
    showAlert(resp.error);
    return;
  }
  updateLockUi(resp.data.unlocked);
  const items = resp.data.items || [];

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

    const title = document.createElement('div');
    title.className = 'kv-item-name';
    title.textContent = item.meta.webName;

    const sub = document.createElement('div');
    sub.className = 'kv-item-sub';
    const modeTag =
      item.mode === 'custom'
        ? '固定密码'
        : `${item.meta.passwordLength}·第${item.meta.updateTime}代`;
    const aliasCount = item.meta.aliasAddrs?.length || 0;
    const aliasHint = aliasCount > 0 ? ` (+${aliasCount}别名)` : '';
    sub.textContent = `${item.meta.loginName} · ${item.meta.webAddr}${aliasHint} · ${modeTag}`;

    info.appendChild(title);
    info.appendChild(sub);

    const actions = document.createElement('div');
    actions.className = 'kv-item-actions';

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
}

async function handleAutofill(itemId, copyOnly) {
  hideAlert();
  const inlineMaster = elMasterInput.value;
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
    return;
  }

  elMasterInput.value = '';
  const { loginName, password } = resp.data;

  if (copyOnly) {
    await navigator.clipboard.writeText(password);
    showAlert('密码已复制到剪贴板！', 'success');
    await refreshStatusAndMatches();
    return;
  }

  await injectFillToActiveTab(loginName, password);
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
  await injectFillToActiveTab(resp.data.loginName, resp.data.password);
}

async function injectFillToActiveTab(loginName, password) {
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
      showAlert('✓ 已成功自动填入网页！', 'success');
      setTimeout(() => window.close(), 650);
    } else {
      await navigator.clipboard.writeText(password);
      showAlert(
        `${outcome?.reason || '未找到密码框'}，已自动将密码复制到剪贴板供直接粘贴`,
        'success'
      );
    }
  } catch (err) {
    await navigator.clipboard.writeText(password);
    showAlert('当前特殊页面限制脚本注入，密码已自动复制到剪贴板！', 'success');
  }
}

async function refreshStatusAndMatches() {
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
  await refreshMatches();
}

function switchTab(mode) {
  const isFill = mode === 'fill';
  tabFill.classList.toggle('active', isFill);
  tabCreate.classList.toggle('active', !isFill);
  paneFill.classList.toggle('hidden', !isFill);
  paneCreate.classList.toggle('hidden', isFill);

  if (!isFill && activeTab) {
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

tabFill.addEventListener('click', () => switchTab('fill'));
tabCreate.addEventListener('click', () => switchTab('create'));

document.getElementById('btn-unlock-only').addEventListener('click', async () => {
  hideAlert();
  const pwd = elMasterInput.value;
  if (!pwd) {
    showAlert('请输入主密码');
    return;
  }
  const resp = await sendBg('unlock', { masterPassword: pwd });
  if (!resp.ok) {
    showAlert(resp.error);
    return;
  }
  elMasterInput.value = '';
  showAlert('主密码验证通过，会话已解锁', 'success');
  await refreshStatusAndMatches();
});

document.getElementById('btn-lock').addEventListener('click', async () => {
  await sendBg('lock');
  hideAlert();
  await refreshStatusAndMatches();
});

elSearchInput.addEventListener('input', () => {
  refreshMatches();
});

document.getElementById('create-form').addEventListener('submit', async (e) => {
  e.preventDefault();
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

  const payload = {
    webName: document.getElementById('new-web-name').value.trim(),
    webAddr: document.getElementById('new-web-addr').value.trim(),
    aliasAddrs,
    loginName: document.getElementById('new-login-name').value.trim(),
    passwordLength: document.getElementById('new-pwd-len').value.trim() || '811',
    allowSpec: document.getElementById('new-allow-spec').value.trim(),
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
  await injectFillToActiveTab(resp.data.loginName, resp.data.password);
});

(async () => {
  activeTab = await getCurrentTab();
  await refreshStatusAndMatches();
})();
