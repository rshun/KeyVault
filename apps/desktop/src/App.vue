<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref, watch } from 'vue';
import { listen, type UnlistenFn } from '@tauri-apps/api/event';
import { open as openDialog, save as saveDialog } from '@tauri-apps/plugin-dialog';
import {
  kvApi,
  type AppLocalConfig,
  type AppRuntimeInfo,
  type BootstrapPayload,
  type DecodedTotpQr,
  type DownloadedUpdateInfo,
  type HistoryEntry,
  type ItemMeta,
  type KnownVaultEntry,
  type LegacyUserEntry,
  type PasswordMode,
  type TotpCode,
  type UpdateCheckResult,
  type VaultItemSummary,
} from './api';

type NavFilter = 'all' | 'fav' | 'derived' | 'custom' | 'trash' | 'history';
type ViewMode = 'split' | 'table';
type OnboardTab = 'create' | 'bind' | 'migrate';

const stage = ref<'loading' | 'onboarding' | 'unlock' | 'main'>('loading');
const isUnlocked = ref(false);
const onboardTab = ref<OnboardTab>('create');
const viewMode = ref<ViewMode>('split');
const navFilter = ref<NavFilter>('all');

const activeVault = ref<KnownVaultEntry | null>(null);
const knownVaults = ref<KnownVaultEntry[]>([]);
const appConfig = ref<AppLocalConfig>({
  activeVaultId: null,
  knownVaults: [],
  autoLockMinutes: 15,
  clipboardClearSeconds: 30,
  minimizeToTray: true,
  allowedExtensionIds: [],
  autoCheckUpdates: true,
  skippedUpdateVersion: null,
});

const appRuntimeInfo = ref<AppRuntimeInfo | null>(null);
const updateInfo = ref<UpdateCheckResult | null>(null);
const checkingUpdate = ref(false);
const showUpdateModal = ref(false);
const downloadingUpdate = ref(false);
const updateDownloadResult = ref<DownloadedUpdateInfo | null>(null);
const updateError = ref('');
let startupUpdateTimer: ReturnType<typeof setTimeout> | null = null;

const items = ref<VaultItemSummary[]>([]);
const historyList = ref<HistoryEntry[]>([]);
const selectedId = ref<string | null>(null);
const searchQuery = ref('');

const unlockMasterPwd = ref('');
const unlockError = ref('');
const onboardError = ref('');

const revealedPassword = ref<string | null>(null);
const activeTotp = ref<TotpCode | null>(null);
const totpError = ref('');
let totpTimer: ReturnType<typeof setInterval> | null = null;
let totpFetchSeq = 0;
const quickAliasInput = ref('');
const showEditModal = ref(false);
const totpQrBusy = ref(false);
const totpQrDragOver = ref(false);
const totpQrStatus = ref<{ ok: boolean; text: string } | null>(null);
const showSettingsModal = ref(false);
const showVaultSwitcherModal = ref(false);

const toastText = ref('');
let toastTimer: ReturnType<typeof setTimeout> | null = null;
const unlistenFns: UnlistenFn[] = [];

// 引导向导表单状态
const createForm = reactive({
  vaultPath: '',
  name: '个人密码库',
  vaultSecret: '',
  masterPassword: '',
});

const bindForm = reactive({
  vaultPath: '',
  name: '',
  vaultSecret: '',
});

const migrateForm = reactive({
  legacyPath: '',
  legacyUsers: [] as LegacyUserEntry[],
  username: '',
  legacyConfigPassword: '',
  masterPassword: '',
  targetVaultPath: '',
  vaultName: '',
});

// 新建/编辑弹窗表单状态
const editForm = reactive<{
  id: string | null;
  mode: PasswordMode;
  customPassword: string;
  hasTotp: boolean;
  totpInput: string;
  clearTotp: boolean;
  aliasText: string;
  alpha: number;
  digit: number;
  spec: number;
  meta: ItemMeta;
}>({
  id: null,
  mode: 'derived',
  customPassword: '',
  hasTotp: false,
  totpInput: '',
  clearTotp: false,
  aliasText: '',
  alpha: 8,
  digit: 1,
  spec: 1,
  meta: {
    webName: '',
    webAddr: '',
    aliasAddrs: [],
    loginName: '',
    passwordLength: '811',
    allowSpec: '',
    keyType: '',
    updateTime: 1,
    memo: '',
    webIcon: '',
    category: '',
    favorite: false,
  },
});

const settingsForm = reactive({
  autoLockMinutes: 15,
  clipboardClearSeconds: 30,
  minimizeToTray: true,
  extensionIdsText: '',
  autoCheckUpdates: true,
});

const showChangeMasterModal = ref(false);
const showResetMasterModal = ref(false);

const changeMasterForm = reactive({
  currentPassword: '',
  newPassword: '',
  confirmPassword: '',
  error: '',
});

const resetMasterForm = reactive({
  vaultSecret: '',
  newPassword: '',
  confirmPassword: '',
  error: '',
});

function notify(msg: string, ms = 2800) {
  toastText.value = msg;
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    toastText.value = '';
  }, ms);
}

// 严格对齐原版 _splitKeyLen，保留 0（如 "080" 纯数字密码），绝不误改写为 8
function parseRuleToParts(code: string): { alpha: number; digit: number; spec: number } {
  const s = code || '';
  const ch2num = (ch: string) => {
    const n = parseInt(ch, 10);
    return Number.isNaN(n) || n < 1 || n > 9 ? 0 : n;
  };
  let alpha = 8;
  let digit = 1;
  let spec = 1;
  if (s.length === 3) {
    alpha = ch2num(s[0]);
    digit = ch2num(s[1]);
    spec = ch2num(s[2]);
  } else if (s.length === 4) {
    alpha = ch2num(s[0]) * 10 + ch2num(s[1]);
    digit = ch2num(s[2]);
    spec = ch2num(s[3]);
    if (alpha > 52) alpha = 8;
  }
  if (alpha === 0 && digit === 0) {
    return { alpha: 8, digit: 1, spec: 1 };
  }
  if (alpha + digit + spec < 6) {
    return { alpha: 8, digit: 1, spec: 1 };
  }
  return { alpha, digit, spec };
}

function formatPartsToRuleCode(alpha: number, digit: number, spec: number): string {
  const a = Math.max(0, Math.min(52, Math.floor(alpha || 0)));
  const d = Math.max(0, Math.min(9, Math.floor(digit || 0)));
  const s = Math.max(0, Math.min(9, Math.floor(spec || 0)));
  return `${a}${d}${s}`;
}

function applyBootstrap(boot: BootstrapPayload) {
  stage.value = boot.stage;
  isUnlocked.value = boot.unlocked;
  activeVault.value = boot.activeVault;
  knownVaults.value = boot.knownVaults;
  appConfig.value = boot.config;
  if (!boot.unlocked || boot.stage !== 'main') {
    stopTotpRefresh();
  }
  if (boot.notice) {
    notify(boot.notice);
  }
}

function formatTotpCode(code: string): string {
  if (code.length === 6) return `${code.slice(0, 3)} ${code.slice(3)}`;
  if (code.length === 8) return `${code.slice(0, 4)} ${code.slice(4)}`;
  if (code.length === 7) return `${code.slice(0, 3)} ${code.slice(3)}`;
  return code;
}

function stopTotpRefresh() {
  totpFetchSeq += 1;
  if (totpTimer !== null) {
    clearInterval(totpTimer);
    totpTimer = null;
  }
  activeTotp.value = null;
  totpError.value = '';
}

async function fetchActiveTotp(itemId: string) {
  const seq = ++totpFetchSeq;
  try {
    const res = await kvApi.getItemTotp(itemId);
    if (seq !== totpFetchSeq || selectedItem.value?.id !== itemId || !isUnlocked.value) {
      return;
    }
    activeTotp.value = res;
    totpError.value = '';
  } catch (err) {
    if (seq !== totpFetchSeq) return;
    activeTotp.value = null;
    totpError.value = String(err);
  }
}

function syncTotpWatcher() {
  stopTotpRefresh();
  const item = selectedItem.value;
  if (stage.value !== 'main' || !isUnlocked.value || !item || !item.hasTotp || item.isDeleted) {
    return;
  }
  const targetId = item.id;
  void fetchActiveTotp(targetId);
  totpTimer = setInterval(() => {
    if (
      stage.value !== 'main' ||
      !isUnlocked.value ||
      selectedItem.value?.id !== targetId ||
      !selectedItem.value?.hasTotp ||
      selectedItem.value?.isDeleted
    ) {
      stopTotpRefresh();
      return;
    }
    if (!activeTotp.value || activeTotp.value.remainingSeconds <= 1) {
      void fetchActiveTotp(targetId);
    } else {
      activeTotp.value = {
        ...activeTotp.value,
        remainingSeconds: activeTotp.value.remainingSeconds - 1,
      };
    }
  }, 1000);
}

async function refreshVaultData() {
  const all = await kvApi.listItems(true);
  items.value = all;
  if (!selectedId.value || !all.some((i) => i.id === selectedId.value)) {
    const firstActive = all.find((i) => !i.isDeleted);
    selectedId.value = firstActive?.id ?? null;
  }
  revealedPassword.value = null;
  if (navFilter.value === 'history') {
    historyList.value = await kvApi.getHistory(null, 50);
  }
}

const activeItems = computed(() => items.value.filter((i) => !i.isDeleted));
const trashItems = computed(() => items.value.filter((i) => i.isDeleted));

const filteredItems = computed(() => {
  const pool = navFilter.value === 'trash' ? trashItems.value : activeItems.value;
  const q = searchQuery.value.trim().toLowerCase();
  return pool.filter((it) => {
    if (navFilter.value === 'fav' && !it.meta.favorite) return false;
    if (navFilter.value === 'derived' && it.mode !== 'derived') return false;
    if (navFilter.value === 'custom' && it.mode !== 'custom') return false;
    if (!q) return true;
    const aliasMatched = (it.meta.aliasAddrs || []).some((a) => a.toLowerCase().includes(q));
    return (
      it.meta.webName.toLowerCase().includes(q) ||
      it.meta.webAddr.toLowerCase().includes(q) ||
      aliasMatched ||
      it.meta.loginName.toLowerCase().includes(q) ||
      it.meta.memo.toLowerCase().includes(q) ||
      it.meta.category.toLowerCase().includes(q)
    );
  });
});

const selectedItem = computed(
  () => items.value.find((i) => i.id === selectedId.value) || filteredItems.value[0] || null
);

const selectedRuleParts = computed(() =>
  parseRuleToParts(selectedItem.value?.meta.passwordLength || '811')
);

watch(
  [
    stage,
    isUnlocked,
    () => selectedItem.value?.id,
    () => selectedItem.value?.hasTotp,
    () => selectedItem.value?.isDeleted,
    () => selectedItem.value?.updatedAt,
  ],
  () => {
    syncTotpWatcher();
  }
);

async function selectNav(filter: NavFilter) {
  navFilter.value = filter;
  revealedPassword.value = null;
  if (filter === 'history') {
    historyList.value = await kvApi.getHistory(null, 60);
  }
}

function selectRow(item: VaultItemSummary) {
  selectedId.value = item.id;
  revealedPassword.value = null;
}

// --- 文件对话框辅助 ---
async function pickSaveVaultPath(target: 'create' | 'migrate') {
  const path = await saveDialog({
    title: '选择云盘同步目录保存单文件保险库 (.keyvault.db)',
    defaultPath: 'personal.keyvault.db',
    filters: [{ name: 'KeyVault 2.0 保险库', extensions: ['db'] }],
  });
  if (typeof path === 'string') {
    if (target === 'create') createForm.vaultPath = path;
    else migrateForm.targetVaultPath = path;
  }
}

async function pickOpenVaultPath() {
  const path = await openDialog({
    title: '选择已有的 KeyVault 2.0 保险库文件 (.keyvault.db)',
    multiple: false,
    filters: [{ name: 'KeyVault 数据库', extensions: ['db'] }],
  });
  if (typeof path === 'string') {
    bindForm.vaultPath = path;
  }
}

async function pickLegacyDbPath() {
  const path = await openDialog({
    title: '选择旧版 users.db 或旧版个人库 .db 文件（只读不修改原文件）',
    multiple: false,
    filters: [{ name: '旧版 SQLite 数据库', extensions: ['db'] }],
  });
  if (typeof path === 'string') {
    migrateForm.legacyPath = path;
    try {
      const users = await kvApi.scanLegacyUsers(path);
      migrateForm.legacyUsers = users;
      if (users.length > 0) {
        migrateForm.username = users[0].username;
      }
    } catch {
      migrateForm.legacyUsers = [];
    }
  }
}

function selectOnboardTab(tab: OnboardTab) {
  onboardTab.value = tab;
  onboardError.value = '';
}

async function returnFromOnboarding() {
  onboardError.value = '';
  try {
    const boot = await kvApi.bootstrap();
    applyBootstrap(boot);
    if (boot.stage === 'main') {
      await refreshVaultData();
    }
  } catch (err) {
    onboardError.value = String(err);
  }
}

// --- 创建 / 绑定 / 迁移 / 解锁 ---
async function submitCreateVault() {
  onboardError.value = '';
  try {
    const boot = await kvApi.createNewVault(
      createForm.vaultPath,
      createForm.name,
      createForm.vaultSecret,
      createForm.masterPassword
    );
    createForm.vaultSecret = '';
    createForm.masterPassword = '';
    showVaultSwitcherModal.value = false;
    applyBootstrap(boot);
    if (boot.stage === 'main') await refreshVaultData();
  } catch (err) {
    const msg = String(err);
    onboardError.value = msg;
    notify(msg, 4500);
  }
}

async function submitBindVault() {
  onboardError.value = '';
  try {
    const boot = await kvApi.bindExistingVault(
      bindForm.vaultPath,
      bindForm.name || undefined,
      bindForm.vaultSecret || undefined
    );
    bindForm.vaultSecret = '';
    showVaultSwitcherModal.value = false;
    applyBootstrap(boot);
    if (boot.stage === 'main') await refreshVaultData();
  } catch (err) {
    const msg = String(err);
    onboardError.value = msg;
    notify(msg, 4500);
  }
}

async function submitMigrateLegacy() {
  onboardError.value = '';
  try {
    const [boot] = await kvApi.migrateLegacyDb({
      legacyPath: migrateForm.legacyPath,
      username: migrateForm.username || undefined,
      legacyConfigPassword: migrateForm.legacyConfigPassword,
      masterPassword: migrateForm.masterPassword,
      targetVaultPath: migrateForm.targetVaultPath,
      vaultName: migrateForm.vaultName || undefined,
    });
    migrateForm.legacyConfigPassword = '';
    migrateForm.masterPassword = '';
    showVaultSwitcherModal.value = false;
    applyBootstrap(boot);
    if (boot.stage === 'main') await refreshVaultData();
  } catch (err) {
    const msg = String(err);
    onboardError.value = msg;
    notify(msg, 4500);
  }
}

async function submitUnlock() {
  unlockError.value = '';
  try {
    const boot = await kvApi.unlockVault(unlockMasterPwd.value);
    unlockMasterPwd.value = '';
    applyBootstrap(boot);
    await refreshVaultData();
  } catch (err) {
    unlockError.value = String(err);
  }
}

async function handleLock() {
  revealedPassword.value = null;
  stopTotpRefresh();
  const boot = await kvApi.lockVault();
  applyBootstrap(boot);
}

async function handleSwitchKnownVault(vaultId: string) {
  try {
    const boot = await kvApi.switchKnownVault(vaultId);
    showVaultSwitcherModal.value = false;
    applyBootstrap(boot);
    if (boot.stage === 'main') await refreshVaultData();
  } catch (err) {
    notify(String(err));
  }
}

// --- 密码查看、复制、别名管理、参数微调、轮换 ---
async function toggleRevealPassword(item: VaultItemSummary) {
  if (revealedPassword.value !== null) {
    revealedPassword.value = null;
    return;
  }
  try {
    revealedPassword.value = await kvApi.revealItemPassword(item.id);
  } catch (err) {
    notify(String(err));
  }
}

async function handleCopyPassword(item: VaultItemSummary) {
  try {
    const clearSecs = await kvApi.copyItemPassword(item.id);
    notify(
      clearSecs > 0
        ? `已复制「${item.meta.webName}」密码 · ${clearSecs}秒后自动清空剪贴板`
        : `已复制「${item.meta.webName}」密码`
    );
  } catch (err) {
    notify(String(err));
  }
}

async function handleCopyTotp(item: VaultItemSummary) {
  try {
    const clearSecs = await kvApi.copyItemTotp(item.id);
    notify(
      clearSecs > 0
        ? `已复制「${item.meta.webName}」2FA 验证码 · ${clearSecs}秒后自动清空剪贴板`
        : `已复制「${item.meta.webName}」2FA 验证码`
    );
  } catch (err) {
    notify(String(err));
  }
}

async function handleCopyLoginName(loginName: string) {
  await kvApi.copyPlainText(loginName);
  notify(`已复制账号：${loginName}`);
}

async function handleQuickAddAlias(item: VaultItemSummary) {
  const val = quickAliasInput.value.trim();
  if (!val) return;
  try {
    const saved = await kvApi.addAliasToItem(item.id, val);
    quickAliasInput.value = '';
    await refreshVaultData();
    selectedId.value = saved.id;
    notify(`已添加关联别名「${val}」（不影响原密码计算）`);
  } catch (err) {
    notify(String(err));
  }
}

async function handleRemoveAlias(item: VaultItemSummary, aliasToRemove: string) {
  const nextAliases = (item.meta.aliasAddrs || []).filter((a) => a !== aliasToRemove);
  const nextMeta: ItemMeta = { ...item.meta, aliasAddrs: nextAliases };
  try {
    if (item.mode === 'derived') {
      await kvApi.saveDerivedItem(item.id, nextMeta);
    } else {
      await kvApi.saveCustomItem(item.id, nextMeta);
    }
    await refreshVaultData();
    notify(`已移除关联别名「${aliasToRemove}」`);
  } catch (err) {
    notify(String(err));
  }
}

async function toggleFavorite(item: VaultItemSummary) {
  try {
    const nextMeta = { ...item.meta, favorite: !item.meta.favorite };
    if (item.mode === 'derived') {
      await kvApi.saveDerivedItem(item.id, nextMeta);
    } else {
      await kvApi.saveCustomItem(item.id, nextMeta);
    }
    await refreshVaultData();
  } catch (err) {
    notify(String(err));
  }
}

function bumpEditUpdateTime() {
  const cur = Number(editForm.meta.updateTime);
  editForm.meta.updateTime = Number.isFinite(cur) && cur >= 1 ? Math.floor(cur) + 1 : 2;
}

async function handleDelete(item: VaultItemSummary) {
  try {
    await kvApi.deleteItem(item.id);
    await refreshVaultData();
    notify(`「${item.meta.webName}」已移入回收站`);
  } catch (err) {
    notify(String(err));
  }
}

async function handleRestore(item: VaultItemSummary) {
  try {
    const restored = await kvApi.restoreItem(item.id);
    await refreshVaultData();
    selectedId.value = restored.id;
    notify(`「${restored.meta.webName}」已从回收站恢复`);
  } catch (err) {
    notify(String(err));
  }
}

async function handleRollback(entry: HistoryEntry) {
  try {
    const rolled = await kvApi.rollbackHistory(entry.historyId);
    await refreshVaultData();
    navFilter.value = 'all';
    selectedId.value = rolled.id;
    notify(`已回滚恢复「${rolled.meta.webName}」至历史快照状态`);
  } catch (err) {
    notify(String(err));
  }
}

// --- 新建 / 编辑弹窗 ---
function resetTotpQrUiState() {
  totpQrBusy.value = false;
  totpQrDragOver.value = false;
  totpQrStatus.value = null;
}

function readBlobAsDataUrl(blob: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result || ''));
    reader.onerror = () => reject(new Error('读取图片数据失败'));
    reader.readAsDataURL(blob);
  });
}

function applyDecodedTotpQr(decoded: DecodedTotpQr) {
  editForm.clearTotp = false;
  editForm.totpInput = decoded.totpInput;
  if (!editForm.id) {
    if (!editForm.meta.webName.trim() && decoded.issuer) {
      editForm.meta.webName = decoded.issuer;
    }
    if (!editForm.meta.loginName.trim() && decoded.account) {
      editForm.meta.loginName = decoded.account;
    }
  }
  const labelParts = [decoded.issuer, decoded.account].filter(Boolean);
  const metaSuffix = `${decoded.digits}位/${decoded.period}s`;
  const detail =
    labelParts.length > 0 ? `${labelParts.join(' : ')} · ${metaSuffix}` : metaSuffix;
  totpQrStatus.value = {
    ok: true,
    text: `✓ 已离线识别二维码（${detail}），保存记录后生效`,
  };
  notify('✓ 二维码离线识别成功，2FA 密钥已自动填入');
}

async function decodeTotpQrBlob(blob: Blob) {
  totpQrBusy.value = true;
  totpQrStatus.value = null;
  try {
    const dataUrl = await readBlobAsDataUrl(blob);
    const decoded = await kvApi.decodeTotpQrFromBase64(dataUrl);
    applyDecodedTotpQr(decoded);
  } catch (err) {
    const msg = String(err);
    totpQrStatus.value = { ok: false, text: msg };
    notify(msg, 4000);
  } finally {
    totpQrBusy.value = false;
  }
}

async function pickTotpQrFile() {
  const file = await openDialog({
    title: '选择 2FA / TOTP 二维码图片（全程本机离线识别）',
    multiple: false,
    filters: [{ name: '二维码图片', extensions: ['png', 'jpg', 'jpeg', 'webp', 'bmp'] }],
  });
  if (typeof file !== 'string') {
    return;
  }
  totpQrBusy.value = true;
  totpQrStatus.value = null;
  try {
    const decoded = await kvApi.decodeTotpQrFromPath(file);
    applyDecodedTotpQr(decoded);
  } catch (err) {
    const msg = String(err);
    totpQrStatus.value = { ok: false, text: msg };
    notify(msg, 4000);
  } finally {
    totpQrBusy.value = false;
  }
}

async function pasteTotpQrFromClipboard() {
  if (!navigator.clipboard?.read) {
    const msg = '当前环境不支持按钮直接读图，请直接在弹窗内按 Ctrl+V 粘贴截图';
    totpQrStatus.value = { ok: false, text: msg };
    notify(msg, 3500);
    return;
  }
  try {
    const clipItems = await navigator.clipboard.read();
    for (const item of clipItems) {
      const imgType = item.types.find((t) => t.startsWith('image/'));
      if (imgType) {
        const blob = await item.getType(imgType);
        await decodeTotpQrBlob(blob);
        return;
      }
    }
    const msg = '剪贴板中未检测到二维码截图（可先用 Win+Shift+S 截图后再粘贴）';
    totpQrStatus.value = { ok: false, text: msg };
    notify(msg, 3500);
  } catch (_) {
    const msg = '请直接在当前弹窗内按 Ctrl+V 粘贴二维码截图';
    totpQrStatus.value = { ok: false, text: msg };
    notify(msg, 3500);
  }
}

function handleTotpQrDrop(e: DragEvent) {
  totpQrDragOver.value = false;
  const files = e.dataTransfer?.files;
  if (!files || files.length === 0) {
    return;
  }
  const imgFile = Array.from(files).find(
    (f) => f.type.startsWith('image/') || /\.(png|jpe?g|webp|bmp)$/i.test(f.name)
  );
  if (!imgFile) {
    const msg = '请拖入 PNG / JPG / WebP / BMP 格式的二维码图片';
    totpQrStatus.value = { ok: false, text: msg };
    notify(msg, 3500);
    return;
  }
  void decodeTotpQrBlob(imgFile);
}

function handleWindowPasteForQr(e: ClipboardEvent) {
  if (!showEditModal.value || totpQrBusy.value) {
    return;
  }
  const itemsList = e.clipboardData?.items;
  if (!itemsList) {
    return;
  }
  for (let i = 0; i < itemsList.length; i += 1) {
    const item = itemsList[i];
    if (item.type.startsWith('image/')) {
      const file = item.getAsFile();
      if (file) {
        e.preventDefault();
        void decodeTotpQrBlob(file);
        return;
      }
    }
  }
}

function openCreateItemModal() {
  resetTotpQrUiState();
  editForm.id = null;
  editForm.mode = 'derived';
  editForm.customPassword = '';
  editForm.hasTotp = false;
  editForm.totpInput = '';
  editForm.clearTotp = false;
  editForm.aliasText = '';
  editForm.alpha = 8;
  editForm.digit = 1;
  editForm.spec = 1;
  editForm.meta = {
    webName: '',
    webAddr: '',
    aliasAddrs: [],
    loginName: '',
    passwordLength: '811',
    allowSpec: '',
    keyType: '',
    updateTime: 1,
    memo: '',
    webIcon: '',
    category: '',
    favorite: false,
  };
  showEditModal.value = true;
}

function openEditItemModal(item: VaultItemSummary) {
  resetTotpQrUiState();
  const parts = parseRuleToParts(item.meta.passwordLength);
  editForm.id = item.id;
  editForm.mode = item.mode;
  editForm.customPassword = '';
  editForm.hasTotp = Boolean(item.hasTotp);
  editForm.totpInput = '';
  editForm.clearTotp = false;
  editForm.aliasText = (item.meta.aliasAddrs || []).join(', ');
  editForm.alpha = parts.alpha;
  editForm.digit = parts.digit;
  editForm.spec = parts.spec;
  editForm.meta = {
    ...item.meta,
    aliasAddrs: [...(item.meta.aliasAddrs || [])],
  };
  showEditModal.value = true;
}

function onEditPartsChange() {
  editForm.meta.passwordLength = formatPartsToRuleCode(
    editForm.alpha,
    editForm.digit,
    editForm.spec
  );
}

function onEditRawCodeChange() {
  const p = parseRuleToParts(editForm.meta.passwordLength);
  editForm.alpha = p.alpha;
  editForm.digit = p.digit;
  editForm.spec = p.spec;
}

async function submitSaveItem() {
  editForm.meta.aliasAddrs = editForm.aliasText
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean);

  try {
    const totpSecret = editForm.clearTotp ? undefined : editForm.totpInput.trim() || undefined;
    const clearTotp = editForm.clearTotp || undefined;
    let saved: VaultItemSummary;
    if (editForm.mode === 'derived') {
      saved = await kvApi.saveDerivedItem(editForm.id, editForm.meta, totpSecret, clearTotp);
    } else {
      saved = await kvApi.saveCustomItem(
        editForm.id,
        editForm.meta,
        editForm.customPassword || undefined,
        totpSecret,
        clearTotp
      );
    }
    editForm.customPassword = '';
    editForm.totpInput = '';
    editForm.clearTotp = false;
    resetTotpQrUiState();
    showEditModal.value = false;
    await refreshVaultData();
    selectedId.value = saved.id;
    syncTotpWatcher();
    notify('保存成功');
  } catch (err) {
    notify(String(err), 4000);
  }
}

// --- JSON 导入导出、浏览器绑定、设置 ---
async function handleImportJson() {
  const file = await openDialog({
    title: '选择兼容 demo.json 的 JSON 文件导入',
    multiple: false,
    filters: [{ name: 'JSON 文件', extensions: ['json'] }],
  });
  if (typeof file === 'string') {
    try {
      const count = await kvApi.importJsonFile(file);
      await refreshVaultData();
      notify(`成功导入 ${count} 条记录`);
    } catch (err) {
      notify(String(err), 4000);
    }
  }
}

async function handleExportJson() {
  const file = await saveDialog({
    title: '导出脱敏站点元数据 JSON（不含任何密码明文）',
    defaultPath: `keyvault_export_${new Date().toISOString().slice(0, 10)}.json`,
    filters: [{ name: 'JSON 文件', extensions: ['json'] }],
  });
  if (typeof file === 'string') {
    try {
      const count = await kvApi.exportJsonFile(file);
      notify(`成功导出 ${count} 条记录`);
    } catch (err) {
      notify(String(err), 4000);
    }
  }
}

async function handleBindBrowsers() {
  try {
    await kvApi.bindBrowserExtensions();
    notify('✓ 已成功向当前用户 Chrome 与 Edge 注册自动填充宿主！');
  } catch (err) {
    notify(String(err), 4500);
  }
}

function openSettings() {
  settingsForm.autoLockMinutes = appConfig.value.autoLockMinutes;
  settingsForm.clipboardClearSeconds = appConfig.value.clipboardClearSeconds;
  settingsForm.minimizeToTray = appConfig.value.minimizeToTray;
  settingsForm.extensionIdsText = appConfig.value.allowedExtensionIds.join('\n');
  settingsForm.autoCheckUpdates = appConfig.value.autoCheckUpdates;
  showSettingsModal.value = true;
}

async function submitSettings() {
  try {
    const ids = settingsForm.extensionIdsText
      .split(/[\n,]/)
      .map((s) => s.trim())
      .filter(Boolean);
    appConfig.value = await kvApi.updateSettings({
      autoLockMinutes: Number(settingsForm.autoLockMinutes) || 0,
      clipboardClearSeconds: Number(settingsForm.clipboardClearSeconds) || 0,
      minimizeToTray: settingsForm.minimizeToTray,
      allowedExtensionIds: ids,
      autoCheckUpdates: settingsForm.autoCheckUpdates,
    });
    showSettingsModal.value = false;
    notify('安全设置已保存');
  } catch (err) {
    notify(String(err));
  }
}

const hasActiveUpdateBanner = computed(() => {
  if (!updateInfo.value?.hasUpdate) return false;
  return updateInfo.value.latestVersion !== appConfig.value.skippedUpdateVersion;
});

function formatBytesToMb(bytes: number | null | undefined): string {
  if (!bytes || bytes <= 0) return '未知大小';
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function openUpdateModal() {
  updateError.value = '';
  showUpdateModal.value = true;
}

async function checkForUpdates(options: { silent?: boolean; openModalIfAvailable?: boolean } = {}) {
  const silent = Boolean(options.silent);
  if (checkingUpdate.value) return;

  checkingUpdate.value = true;
  if (!silent) {
    updateError.value = '';
    updateDownloadResult.value = null;
  }

  try {
    const runtime = appRuntimeInfo.value ?? (await kvApi.getAppRuntimeInfo());
    appRuntimeInfo.value = runtime;

    let result: UpdateCheckResult;
    try {
      const resp = await fetch(runtime.latestReleaseApiUrl, {
        headers: { Accept: 'application/vnd.github+json' },
      });
      if (!resp.ok) {
        throw new Error(`HTTP ${resp.status}`);
      }
      const rawJson = await resp.text();
      result = await kvApi.parseReleaseUpdate(rawJson);
    } catch {
      result = await kvApi.checkForUpdatesNative();
    }

    updateInfo.value = result;

    if (!silent) {
      if (result.hasUpdate) {
        showSettingsModal.value = false;
        showUpdateModal.value = true;
      } else {
        notify(`当前已是最新版本 v${result.currentVersion}`);
      }
    } else if (
      options.openModalIfAvailable &&
      result.hasUpdate &&
      result.latestVersion !== appConfig.value.skippedUpdateVersion
    ) {
      showUpdateModal.value = true;
    }
  } catch (err) {
    if (!silent) {
      const msg = `检查更新失败：${String(err)}`;
      updateError.value = msg;
      notify(msg, 4000);
    }
  } finally {
    checkingUpdate.value = false;
  }
}

async function handleDownloadAndInstallUpdate() {
  if (!updateInfo.value?.assetDownloadUrl || !updateInfo.value?.assetName) {
    return;
  }
  downloadingUpdate.value = true;
  updateError.value = '';
  updateDownloadResult.value = null;
  try {
    const res = await kvApi.downloadAndLaunchUpdate({
      downloadUrl: updateInfo.value.assetDownloadUrl,
      assetName: updateInfo.value.assetName,
      checksumUrl: updateInfo.value.checksumAssetUrl,
    });
    updateDownloadResult.value = res;
    notify(res.message, 5000);
    // 后端在拉起安装程序前会清零主密码状态，同步刷新解锁态
    const boot = await kvApi.bootstrap();
    applyBootstrap(boot);
  } catch (err) {
    const msg = String(err);
    updateError.value = msg;
    notify(msg, 4500);
  } finally {
    downloadingUpdate.value = false;
  }
}

async function handleSkipUpdateVersion() {
  const target = updateInfo.value?.latestVersion;
  if (!target) return;
  try {
    appConfig.value = await kvApi.skipUpdateVersion(target);
    showUpdateModal.value = false;
    notify(`已跳过 v${target} 的更新提醒（可在设置中恢复）`);
  } catch (err) {
    notify(String(err));
  }
}

async function handleClearSkippedUpdate() {
  try {
    appConfig.value = await kvApi.skipUpdateVersion(null);
    notify('已恢复新版本更新提醒');
  } catch (err) {
    notify(String(err));
  }
}

async function openReleasePageInBrowser() {
  const url =
    updateInfo.value?.releaseUrl ||
    appRuntimeInfo.value?.releasesUrl ||
    'https://github.com/rshun/KeyVault/releases';
  try {
    await kvApi.openExternalUrl(url);
  } catch (err) {
    notify(String(err));
  }
}

async function handleClearClipboard() {
  await kvApi.clearClipboardNow();
  notify('剪贴板已立即清空');
}

function openChangeMasterModal() {
  changeMasterForm.currentPassword = '';
  changeMasterForm.newPassword = '';
  changeMasterForm.confirmPassword = '';
  changeMasterForm.error = '';
  showSettingsModal.value = false;
  showChangeMasterModal.value = true;
}

async function submitChangeMaster() {
  changeMasterForm.error = '';
  if (changeMasterForm.newPassword !== changeMasterForm.confirmPassword) {
    changeMasterForm.error = '两次输入的新主密码不一致，请核对';
    return;
  }
  try {
    const boot = await kvApi.changeMasterPassword(
      changeMasterForm.currentPassword,
      changeMasterForm.newPassword
    );
    changeMasterForm.currentPassword = '';
    changeMasterForm.newPassword = '';
    changeMasterForm.confirmPassword = '';
    showChangeMasterModal.value = false;
    revealedPassword.value = null;
    applyBootstrap(boot);
    await refreshVaultData();
  } catch (err) {
    changeMasterForm.error = String(err);
  }
}

function openResetMasterModal() {
  resetMasterForm.vaultSecret = '';
  resetMasterForm.newPassword = '';
  resetMasterForm.confirmPassword = '';
  resetMasterForm.error = '';
  showResetMasterModal.value = true;
}

async function submitResetMaster() {
  resetMasterForm.error = '';
  if (resetMasterForm.newPassword !== resetMasterForm.confirmPassword) {
    resetMasterForm.error = '两次输入的新主密码不一致，请核对';
    return;
  }
  try {
    const boot = await kvApi.resetMasterPassword(
      resetMasterForm.vaultSecret,
      resetMasterForm.newPassword
    );
    resetMasterForm.vaultSecret = '';
    resetMasterForm.newPassword = '';
    resetMasterForm.confirmPassword = '';
    showResetMasterModal.value = false;
    unlockMasterPwd.value = '';
    unlockError.value = '';
    revealedPassword.value = null;
    applyBootstrap(boot);
    await refreshVaultData();
  } catch (err) {
    resetMasterForm.error = String(err);
  }
}

onMounted(async () => {
  window.addEventListener('paste', handleWindowPasteForQr);
  try {
    appRuntimeInfo.value = await kvApi.getAppRuntimeInfo();
  } catch {
    // 忽略非致命运行时元信息读取失败
  }
  try {
    const boot = await kvApi.bootstrap();
    applyBootstrap(boot);
    if (boot.stage === 'main') {
      await refreshVaultData();
    }
  } catch (err) {
    stage.value = 'onboarding';
    notify(String(err));
  }

  if (appConfig.value.autoCheckUpdates) {
    startupUpdateTimer = setTimeout(() => {
      void checkForUpdates({ silent: true });
    }, 1500);
  }

  unlistenFns.push(
    await listen('vault://auto-locked', async () => {
      revealedPassword.value = null;
      stopTotpRefresh();
      const boot = await kvApi.bootstrap();
      applyBootstrap(boot);
      notify('保险库已自动锁定并擦除内存中的主密码');
    })
  );

  unlistenFns.push(
    await listen('vault://clipboard-cleared', () => {
      notify('⏱️ 剪贴板中的密码已到期自动清空');
    })
  );
});

onUnmounted(() => {
  window.removeEventListener('paste', handleWindowPasteForQr);
  if (startupUpdateTimer !== null) {
    clearTimeout(startupUpdateTimer);
    startupUpdateTimer = null;
  }
  stopTotpRefresh();
  for (const fn of unlistenFns) fn();
});
</script>

<template>
  <div v-if="toastText" class="kv-toast">{{ toastText }}</div>

  <!-- 0. 启动初始化占位 -->
  <div v-if="stage === 'loading'" class="kv-center-screen">
    <div class="kv-card-modal" style="max-width: 420px; text-align: center">
      <div
        style="
          width: 44px;
          height: 44px;
          border-radius: 12px;
          background: var(--primary);
          color: #fff;
          margin: 0 auto 12px;
          display: flex;
          align-items: center;
          justify-content: center;
          font-weight: 700;
          font-size: 16px;
        "
      >
        KV
      </div>
      <h2 style="font-size: 17px; font-weight: 700">正在启动 KeyVault 2.0</h2>
      <p style="font-size: 12px; color: var(--muted); margin-top: 6px; line-height: 1.5">
        正在读取本地配置与系统密钥环（macOS 如弹出钥匙串授权请点“始终允许”）...
      </p>
    </div>
  </div>

  <!-- 1. 首次使用 / 绑定或旧库迁移向导 -->
  <div v-else-if="stage === 'onboarding'" class="kv-center-screen">
    <div v-if="hasActiveUpdateBanner && updateInfo" class="kv-update-banner">
      <div style="font-size: 12px">
        <strong>发现新版本 v{{ updateInfo.latestVersion }}</strong>
        <span style="color: var(--muted); margin-left: 8px">
          当前 v{{ updateInfo.currentVersion }} · {{ updateInfo.platformLabel }}
        </span>
      </div>
      <div style="display: flex; gap: 8px">
        <button type="button" class="kv-btn kv-btn-primary" @click="openUpdateModal">
          查看并更新
        </button>
      </div>
    </div>
    <div class="kv-onboard-shell">
      <aside class="kv-onboard-aside">
        <div style="display: flex; flex-direction: column; gap: 16px">
          <div style="display: flex; align-items: center; gap: 12px">
            <div
              style="
                width: 42px;
                height: 42px;
                border-radius: 11px;
                background: var(--primary);
                color: #fff;
                display: flex;
                align-items: center;
                justify-content: center;
                font-weight: 700;
                font-size: 15px;
                flex-shrink: 0;
              "
            >
              KV
            </div>
            <div>
              <h2 style="font-size: 18px; font-weight: 700">KeyVault 2.0</h2>
              <p style="color: var(--muted); font-size: 12px; margin-top: 2px">
                单文件云盘同步保险库 · 跨端一致体验
              </p>
            </div>
          </div>

          <div style="display: flex; flex-direction: column; gap: 10px">
            <div class="kv-onboard-guide-item">
              <div class="kv-onboard-guide-title">1. 保险库密钥（原配置文件密码）</div>
              <div class="kv-onboard-guide-desc">
                用于加密云盘 `.keyvault.db` 站点列表；新设备首次绑定输入 1 次，自动加密托管至本机系统密钥环。
              </div>
            </div>
            <div class="kv-onboard-guide-item">
              <div class="kv-onboard-guide-title">2. 主密码（Master Password）</div>
              <div class="kv-onboard-guide-desc">
                绑定完成后日常解锁唯一需要输入的密码，纯内存态计算各站密码、永不落盘。
              </div>
            </div>
            <div class="kv-onboard-guide-item">
              <div class="kv-onboard-guide-title">3. 单文件云盘跨端同步</div>
              <div class="kv-onboard-guide-desc">
                Windows / macOS / Linux 直接在「打开云盘已有库」绑定同一个 `.keyvault.db` 文件即可同步使用。
              </div>
            </div>
          </div>
        </div>

        <div style="font-size: 11px; color: var(--muted); line-height: 1.5">
          AES-256-GCM · Argon2id · 本地离线加密
        </div>
      </aside>

      <div class="kv-onboard-main">
        <div style="display: flex; align-items: center; justify-content: space-between; gap: 10px">
          <div>
            <h3 style="font-size: 16px; font-weight: 700">选择保险库接入方式</h3>
            <p style="font-size: 12px; color: var(--muted); margin-top: 2px">
              创建全新保险库、绑定云盘已有库，或无损迁移旧版数据库
            </p>
          </div>
          <button
            v-if="activeVault"
            type="button"
            class="kv-btn"
            @click="returnFromOnboarding"
          >
            ← 返回
          </button>
        </div>

        <div class="kv-seg" style="width: 100%">
          <button
            type="button"
            :class="{ active: onboardTab === 'create' }"
            style="flex: 1"
            @click="selectOnboardTab('create')"
          >
            创建新保险库
          </button>
          <button
            type="button"
            :class="{ active: onboardTab === 'bind' }"
            style="flex: 1"
            @click="selectOnboardTab('bind')"
          >
            打开云盘已有库
          </button>
          <button
            type="button"
            :class="{ active: onboardTab === 'migrate' }"
            style="flex: 1"
            @click="selectOnboardTab('migrate')"
          >
            迁移旧版数据库
          </button>
        </div>

        <div v-if="onboardError" class="kv-alert-error">
          {{ onboardError }}
        </div>

        <form
          v-if="onboardTab === 'create'"
          style="display: flex; flex-direction: column; gap: 12px"
          @submit.prevent="submitCreateVault"
        >
          <div>
            <label style="font-size: 12px; color: var(--muted)">云盘保存路径 (.keyvault.db)</label>
            <div class="kv-input-row">
              <input
                v-model="createForm.vaultPath"
                class="kv-input"
                placeholder="选择云盘同步目录路径..."
                required
              />
              <button type="button" class="kv-btn" @click="pickSaveVaultPath('create')">浏览</button>
            </div>
          </div>
          <div>
            <label style="font-size: 12px; color: var(--muted)">显示名称</label>
            <input v-model="createForm.name" class="kv-input" style="margin-top: 4px" required />
          </div>
          <div>
            <label style="font-size: 12px; color: var(--muted)">
              保险库密钥（自动加密托管至本机系统密钥环，日常免输）
            </label>
            <input
              v-model="createForm.vaultSecret"
              type="password"
              class="kv-input"
              style="margin-top: 4px"
              placeholder="用于加密云盘数据库站点列表"
              required
            />
          </div>
          <div>
            <label style="font-size: 12px; color: var(--muted)">
              主密码 Master Password（永不落盘，实时计算各站密码）
            </label>
            <input
              v-model="createForm.masterPassword"
              type="password"
              class="kv-input"
              style="margin-top: 4px"
              placeholder="日常解锁唯一需要输入的密码"
              required
            />
          </div>
          <button type="submit" class="kv-btn kv-btn-primary" style="padding: 10px; margin-top: 4px">
            创建并进入保险库
          </button>
        </form>

        <form
          v-else-if="onboardTab === 'bind'"
          style="display: flex; flex-direction: column; gap: 12px"
          @submit.prevent="submitBindVault"
        >
          <div>
            <label style="font-size: 12px; color: var(--muted)">选择云盘中的 .keyvault.db 文件</label>
            <div class="kv-input-row">
              <input
                v-model="bindForm.vaultPath"
                class="kv-input kv-mono"
                placeholder="选择同步目录中的 *.keyvault.db..."
                required
              />
              <button type="button" class="kv-btn" @click="pickOpenVaultPath">浏览</button>
            </div>
          </div>
          <div>
            <label style="font-size: 12px; color: var(--muted)">
              该库的保险库密钥（旧版升级库请填「原配置文件密码」，非主密码；新设备仅首次绑定输入 1 次）
            </label>
            <input
              v-model="bindForm.vaultSecret"
              type="password"
              class="kv-input"
              style="margin-top: 4px"
              placeholder="输入保险库密钥 / 原配置文件密码（若本机密钥环已存有可留空）"
            />
            <div style="font-size: 11px; color: var(--muted); margin-top: 5px">
              绑定成功后，下一步才会要求输入日常解锁用的「主密码」。
            </div>
          </div>
          <button type="submit" class="kv-btn kv-btn-primary" style="padding: 10px; margin-top: 4px">
            绑定此保险库
          </button>
        </form>

        <form
          v-else
          style="display: flex; flex-direction: column; gap: 11px"
          @submit.prevent="submitMigrateLegacy"
        >
          <div>
            <label style="font-size: 12px; color: var(--muted)">
              旧版 users.db 或旧版个人库 .db（全程只读，绝不修改原文件）
            </label>
            <div class="kv-input-row">
              <input v-model="migrateForm.legacyPath" class="kv-input kv-mono" required />
              <button type="button" class="kv-btn" @click="pickLegacyDbPath">选择旧库</button>
            </div>
          </div>
          <div v-if="migrateForm.legacyUsers.length > 0">
            <label style="font-size: 12px; color: var(--muted)">选择要迁移的旧版用户名</label>
            <select v-model="migrateForm.username" class="kv-input" style="margin-top: 4px">
              <option v-for="u in migrateForm.legacyUsers" :key="u.id" :value="u.username">
                {{ u.username }} ({{ u.dbPath }})
              </option>
            </select>
          </div>
          <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px">
            <div>
              <label style="font-size: 12px; color: var(--muted)">原配置文件密码（将成为新库保险库密钥）</label>
              <input
                v-model="migrateForm.legacyConfigPassword"
                type="password"
                class="kv-input"
                style="margin-top: 4px"
                required
              />
            </div>
            <div>
              <label style="font-size: 12px; color: var(--muted)">原主密码（保持各站密码不变）</label>
              <input
                v-model="migrateForm.masterPassword"
                type="password"
                class="kv-input"
                style="margin-top: 4px"
                required
              />
            </div>
          </div>
          <div>
            <label style="font-size: 12px; color: var(--muted)">迁移生成的新单文件库保存路径</label>
            <div class="kv-input-row">
              <input v-model="migrateForm.targetVaultPath" class="kv-input kv-mono" required />
              <button type="button" class="kv-btn" @click="pickSaveVaultPath('migrate')">浏览</button>
            </div>
          </div>
          <button type="submit" class="kv-btn kv-btn-primary" style="padding: 10px; margin-top: 4px">
            一键平滑升级并托管至系统密钥环
          </button>
        </form>
      </div>
    </div>
  </div>

  <!-- 2. 日常极简「单主密码」解锁页 -->
  <div v-else-if="stage === 'unlock'" class="kv-center-screen">
    <div
      v-if="hasActiveUpdateBanner && updateInfo"
      class="kv-update-banner"
      style="max-width: 440px"
    >
      <div style="font-size: 12px">
        <strong>发现新版本 v{{ updateInfo.latestVersion }}</strong>
        <span style="color: var(--muted); margin-left: 6px">当前 v{{ updateInfo.currentVersion }}</span>
      </div>
      <button type="button" class="kv-btn kv-btn-primary" @click="openUpdateModal">
        查看更新
      </button>
    </div>
    <div class="kv-card-modal" style="max-width: 440px">
      <div style="text-align: center; margin-bottom: 20px">
        <div
          style="
            width: 46px;
            height: 46px;
            border-radius: 12px;
            background: var(--primary);
            color: #fff;
            margin: 0 auto 10px;
            display: flex;
            align-items: center;
            justify-content: center;
            font-weight: 700;
            font-size: 16px;
          "
        >
          KV
        </div>
        <h2 style="font-size: 18px; font-weight: 700">解锁 KeyVault</h2>
        <p style="font-size: 12px; color: var(--muted); margin-top: 4px">
          系统密钥环已就绪 · 仅需输入主密码
        </p>
      </div>

      <div
        style="
          padding: 10px 12px;
          border-radius: 10px;
          background: var(--bg);
          border: 1px solid var(--border);
          display: flex;
          align-items: center;
          justify-content: space-between;
          margin-bottom: 16px;
        "
      >
        <div style="min-width: 0">
          <div style="font-weight: 600; font-size: 13px">
            ☁️ {{ activeVault?.name || '默认保险库' }}
          </div>
          <div
            class="kv-mono"
            style="
              font-size: 11px;
              color: var(--muted);
              white-space: nowrap;
              overflow: hidden;
              text-overflow: ellipsis;
              max-width: 260px;
            "
          >
            {{ activeVault?.path }}
          </div>
        </div>
        <button class="kv-btn" type="button" @click="stage = 'onboarding'">切换/添加库</button>
      </div>

      <form style="display: flex; flex-direction: column; gap: 12px" @submit.prevent="submitUnlock">
        <div v-if="unlockError" class="kv-alert-error">
          {{ unlockError }}
        </div>
        <div>
          <div style="display: flex; justify-content: space-between; font-size: 12px; margin-bottom: 5px">
            <span style="font-weight: 600">主密码 (Master Password)</span>
            <span style="color: var(--muted)">纯内存态 · 永不落盘</span>
          </div>
          <input
            v-model="unlockMasterPwd"
            type="password"
            class="kv-input"
            placeholder="输入主密码以验证指纹并解锁..."
            autofocus
            required
          />
        </div>
        <button type="submit" class="kv-btn kv-btn-primary" style="padding: 10px">
          解锁进入保险库
        </button>
        <div style="text-align: center; margin-top: 2px">
          <a
            href="#"
            style="font-size: 12px; color: var(--muted)"
            @click.prevent="openResetMasterModal"
          >
            建库手滑输错或忘记主密码？凭保险库密钥重置
          </a>
        </div>
      </form>
    </div>
  </div>

  <!-- 3. 已解锁主界面（现代三栏视图 + 高密度表格双视图） -->
  <div v-else-if="stage === 'main'" class="kv-shell">
    <header class="kv-topbar">
      <div class="kv-topbar-left">
        <button class="kv-btn" type="button" @click="showVaultSwitcherModal = true">
          🟢 {{ activeVault?.name || '当前保险库' }} ▾
        </button>
      </div>

      <div class="kv-topbar-right">
        <div class="kv-seg">
          <button :class="{ active: viewMode === 'split' }" @click="viewMode = 'split'">
            三栏详情视图
          </button>
          <button :class="{ active: viewMode === 'table' }" @click="viewMode = 'table'">
            高密度表格视图
          </button>
        </div>
        <button
          v-if="hasActiveUpdateBanner && updateInfo"
          class="kv-btn kv-btn-update"
          type="button"
          @click="openUpdateModal"
        >
          ⬆ 新版本 v{{ updateInfo.latestVersion }}
        </button>
        <button class="kv-btn kv-btn-primary" type="button" @click="openCreateItemModal">
          + 新建记录
        </button>
        <button class="kv-btn" type="button" @click="openSettings">⚙️ 设置</button>
        <button class="kv-btn" type="button" @click="handleLock">🔒 锁定</button>
      </div>
    </header>

    <div class="kv-workspace">
      <aside class="kv-sidebar">
        <div>
          <div class="kv-nav-group-title">密码分类视图</div>
          <button
            class="kv-nav-btn"
            :class="{ active: navFilter === 'all' }"
            @click="selectNav('all')"
          >
            <span>🗂️ 全部有效记录</span>
            <span class="kv-mono">{{ activeItems.length }}</span>
          </button>
          <button
            class="kv-nav-btn"
            :class="{ active: navFilter === 'fav' }"
            @click="selectNav('fav')"
          >
            <span>⭐ 常用星标</span>
            <span class="kv-mono">{{ activeItems.filter((i) => i.meta.favorite).length }}</span>
          </button>
          <button
            class="kv-nav-btn"
            :class="{ active: navFilter === 'derived' }"
            @click="selectNav('derived')"
          >
            <span>⚡ KeyMaster 派生</span>
            <span class="kv-mono">{{ activeItems.filter((i) => i.mode === 'derived').length }}</span>
          </button>
          <button
            class="kv-nav-btn"
            :class="{ active: navFilter === 'custom' }"
            @click="selectNav('custom')"
          >
            <span>🔐 自定义固定密码</span>
            <span class="kv-mono">{{ activeItems.filter((i) => i.mode === 'custom').length }}</span>
          </button>

          <div class="kv-nav-group-title" style="margin-top: 14px">安全防护与同步</div>
          <button
            class="kv-nav-btn"
            :class="{ active: navFilter === 'history' }"
            @click="selectNav('history')"
          >
            <span>🕒 历史变更快照</span>
          </button>
          <button
            class="kv-nav-btn"
            :class="{ active: navFilter === 'trash' }"
            @click="selectNav('trash')"
          >
            <span>🗑️ 回收站</span>
            <span class="kv-mono">{{ trashItems.length }}</span>
          </button>
          <button class="kv-nav-btn" @click="handleImportJson">
            <span>📥 导入 JSON (demo.json)</span>
          </button>
          <button class="kv-nav-btn" @click="handleExportJson">
            <span>📤 导出元数据 JSON</span>
          </button>
          <button class="kv-nav-btn" @click="handleBindBrowsers">
            <span>🌐 一键绑定 Chrome/Edge</span>
          </button>
          <button class="kv-nav-btn" @click="handleClearClipboard">
            <span>🧹 立即清空剪贴板</span>
          </button>
        </div>

        <div
          style="
            padding: 10px;
            border-radius: 10px;
            background: var(--bg);
            border: 1px solid var(--border);
            font-size: 11px;
            color: var(--muted);
          "
        >
          <div>自动锁定：{{ appConfig.autoLockMinutes }} 分钟空闲</div>
          <div style="margin-top: 3px">剪贴板清理：{{ appConfig.clipboardClearSeconds }} 秒</div>
          <div style="margin-top: 3px">MCP 状态：密码零暴露已启用</div>
        </div>
      </aside>

      <!-- 历史变更回滚专页 -->
      <div v-if="navFilter === 'history'" class="kv-table-main">
        <div style="padding: 14px 18px; border-bottom: 1px solid var(--border)">
          <h3 style="font-size: 15px; font-weight: 700">历史变更快照（含桌面端、扩展与 MCP 修改记录）</h3>
          <p style="font-size: 12px; color: var(--muted); margin-top: 2px">
            每次修改规则、添加别名、轮换代数或删除记录前均会自动备份快照，可随时一键回滚恢复。
          </p>
        </div>
        <div class="kv-table-scroll">
          <table class="kv-table">
            <thead>
              <tr>
                <th>时间</th>
                <th>来源</th>
                <th>动作</th>
                <th>网站名称</th>
                <th>快照登录名</th>
                <th>快照规则 / 代数</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="h in historyList" :key="h.historyId">
                <td class="kv-mono">{{ h.recordedAt.slice(0, 19).replace('T', ' ') }}</td>
                <td><span class="kv-badge">{{ h.source }}</span></td>
                <td>{{ h.action }}</td>
                <td style="font-weight: 600">{{ h.meta.webName }}</td>
                <td class="kv-mono">{{ h.meta.loginName }}</td>
                <td class="kv-mono">
                  {{ h.mode === 'derived' ? `${h.meta.passwordLength} · 第${h.meta.updateTime}代` : '固定密码' }}
                </td>
                <td>
                  <button class="kv-btn" @click="handleRollback(h)">↩ 回滚到此版本</button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <!-- 主视图 A：现代三栏详情布局 -->
      <div v-else-if="viewMode === 'split'" class="kv-split-main">
        <div class="kv-list-col">
          <div class="kv-list-search">
            <input
              v-model="searchQuery"
              class="kv-input"
              type="search"
              placeholder="搜索网站名、主网址、别名(如 openwrt.lan)..."
            />
          </div>
          <div class="kv-list-scroll">
            <div
              v-for="it in filteredItems"
              :key="it.id"
              class="kv-list-row"
              :class="{ active: selectedItem?.id === it.id }"
              @click="selectRow(it)"
            >
              <div style="min-width: 0">
                <div style="font-weight: 600; display: flex; align-items: center; gap: 6px">
                  <span
                    style="
                      white-space: nowrap;
                      overflow: hidden;
                      text-overflow: ellipsis;
                      max-width: 175px;
                    "
                  >
                    {{ it.meta.webName }}
                  </span>
                  <span v-if="it.meta.favorite">⭐</span>
                  <span v-if="it.hasTotp" class="kv-badge">2FA</span>
                  <span v-if="it.meta.aliasAddrs?.length" class="kv-badge">
                    +{{ it.meta.aliasAddrs.length }}别名
                  </span>
                </div>
                <div
                  class="kv-mono"
                  style="
                    font-size: 11px;
                    color: var(--muted);
                    margin-top: 2px;
                    white-space: nowrap;
                    overflow: hidden;
                    text-overflow: ellipsis;
                  "
                >
                  {{ it.meta.loginName }} · {{ it.meta.webAddr }}
                </div>
              </div>
              <div style="display: flex; align-items: center; gap: 6px; flex-shrink: 0">
                <button
                  v-if="!it.isDeleted"
                  class="kv-btn"
                  style="padding: 4px 8px"
                  @click.stop="handleCopyPassword(it)"
                >
                  复制
                </button>
              </div>
            </div>
            <div
              v-if="filteredItems.length === 0"
              style="padding: 32px 16px; text-align: center; color: var(--muted)"
            >
              当前筛选条件下暂无记录
            </div>
          </div>
        </div>

        <div class="kv-detail-col">
          <div v-if="selectedItem" style="display: flex; flex-direction: column; gap: 16px">
            <div
              style="
                display: flex;
                align-items: flex-start;
                justify-content: space-between;
                gap: 12px;
                padding-bottom: 14px;
                border-bottom: 1px solid var(--border);
              "
            >
              <div>
                <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap">
                  <h2 style="font-size: 18px; font-weight: 700">{{ selectedItem.meta.webName }}</h2>
                  <span class="kv-badge">
                    {{
                      selectedItem.mode === 'derived'
                        ? '⚡ KeyMaster 算法派生 (零落盘)'
                        : '🔐 自定义固定密码 (主密码独立加密)'
                    }}
                  </span>
                  <span v-if="selectedItem.hasTotp" class="kv-badge">🛡️ 已启用 2FA</span>
                </div>
                <div style="margin-top: 5px; display: flex; align-items: center; gap: 6px; flex-wrap: wrap">
                  <span style="font-size: 11px; color: var(--muted)">主网址(派生基准):</span>
                  <a
                    href="#"
                    class="kv-mono"
                    style="color: var(--primary); font-size: 12px"
                    @click.prevent="kvApi.openExternalUrl(selectedItem.meta.webAddr)"
                  >
                    {{ selectedItem.meta.webAddr }} ↗
                  </a>
                </div>
              </div>

              <div style="display: flex; gap: 6px; flex-shrink: 0">
                <template v-if="!selectedItem.isDeleted">
                  <button class="kv-btn" @click="toggleFavorite(selectedItem)">
                    {{ selectedItem.meta.favorite ? '★ 已星标' : '☆ 星标' }}
                  </button>
                  <button class="kv-btn" @click="openEditItemModal(selectedItem)">修改</button>
                  <button class="kv-btn kv-btn-danger" @click="handleDelete(selectedItem)">
                    删除
                  </button>
                </template>
                <template v-else>
                  <button class="kv-btn kv-btn-primary" @click="handleRestore(selectedItem)">
                    从回收站恢复
                  </button>
                </template>
              </div>
            </div>

            <!-- 多网址 / 关联别名管理栏（解决 openwrt.lan 与 192.168.19.3 同密码问题） -->
            <div
              v-if="!selectedItem.isDeleted"
              style="
                padding: 11px 14px;
                border-radius: 11px;
                background: var(--bg);
                border: 1px solid var(--border);
                display: flex;
                flex-direction: column;
                gap: 8px;
              "
            >
              <div style="display: flex; align-items: center; justify-content: space-between; gap: 8px">
                <span style="font-size: 12px; font-weight: 600">
                  🔗 关联别名网址（多网址共用上方主网址密码，例如 openwrt.lan）
                </span>
              </div>
              <div
                v-if="selectedItem.meta.aliasAddrs?.length"
                style="display: flex; flex-wrap: wrap; gap: 6px"
              >
                <span
                  v-for="alias in selectedItem.meta.aliasAddrs"
                  :key="alias"
                  class="kv-badge kv-mono"
                  style="padding: 4px 8px; gap: 6px; background: var(--card)"
                >
                  <a
                    href="#"
                    style="color: var(--primary); text-decoration: none"
                    @click.prevent="kvApi.openExternalUrl(alias)"
                  >
                    {{ alias }} ↗
                  </a>
                  <button
                    type="button"
                    style="border: none; background: transparent; cursor: pointer; color: var(--muted)"
                    title="移除此别名"
                    @click="handleRemoveAlias(selectedItem, alias)"
                  >
                    ×
                  </button>
                </span>
              </div>
              <form
                style="display: flex; gap: 8px"
                @submit.prevent="handleQuickAddAlias(selectedItem)"
              >
                <input
                  v-model="quickAliasInput"
                  class="kv-input kv-mono"
                  style="padding: 5px 9px; font-size: 12px; background: var(--card)"
                  placeholder="添加同账号关联域名或 IP（如 openwrt.lan），回车即可绑定..."
                />
                <button type="submit" class="kv-btn" style="flex-shrink: 0">+ 绑定别名</button>
              </form>
            </div>

            <!-- 账号与密码复制卡片 -->
            <div
              style="
                border: 1px solid var(--border);
                border-radius: 12px;
                background: var(--bg);
                overflow: hidden;
              "
            >
              <div
                style="
                  padding: 12px 14px;
                  border-bottom: 1px solid var(--border);
                  display: flex;
                  align-items: center;
                  justify-content: space-between;
                "
              >
                <div>
                  <div style="font-size: 11px; color: var(--muted)">登录名 / 用户名</div>
                  <div class="kv-mono" style="font-size: 13px; font-weight: 600; margin-top: 3px">
                    {{ selectedItem.meta.loginName }}
                  </div>
                </div>
                <button class="kv-btn" @click="handleCopyLoginName(selectedItem.meta.loginName)">
                  复制账号
                </button>
              </div>

              <div
                v-if="!selectedItem.isDeleted"
                style="
                  padding: 12px 14px;
                  display: flex;
                  align-items: center;
                  justify-content: space-between;
                "
              >
                <div>
                  <div style="font-size: 11px; color: var(--muted)">
                    {{
                      selectedItem.mode === 'derived'
                        ? `实时派生密码（共 ${selectedRuleParts.alpha + selectedRuleParts.digit + selectedRuleParts.spec} 位 · 第 ${selectedItem.meta.updateTime} 代）`
                        : '主密码解密后的固定密码'
                    }}
                  </div>
                  <div
                    class="kv-mono"
                    style="font-size: 15px; font-weight: 700; margin-top: 3px; letter-spacing: 0.6px"
                  >
                    {{ revealedPassword ?? '••••••••••••' }}
                  </div>
                </div>
                <div style="display: flex; gap: 6px">
                  <button class="kv-btn" @click="toggleRevealPassword(selectedItem)">
                    {{ revealedPassword !== null ? '隐藏' : '显示' }}
                  </button>
                  <button class="kv-btn kv-btn-primary" @click="handleCopyPassword(selectedItem)">
                    复制密码
                  </button>
                </div>
              </div>
            </div>

            <!-- 两步验证（2FA / TOTP）只读实时卡片 -->
            <div
              v-if="selectedItem.hasTotp && !selectedItem.isDeleted"
              style="
                border: 1px solid var(--border);
                border-radius: 12px;
                background: var(--bg);
                padding: 12px 14px;
                display: flex;
                align-items: center;
                justify-content: space-between;
                gap: 12px;
              "
            >
              <div>
                <div style="font-size: 11px; color: var(--muted); display: flex; align-items: center; gap: 8px">
                  <span>两步验证（2FA / TOTP）</span>
                  <span v-if="isUnlocked && activeTotp" class="kv-badge kv-mono">
                    剩余 {{ activeTotp.remainingSeconds }}s / {{ activeTotp.period }}s
                  </span>
                </div>
                <div
                  v-if="!isUnlocked"
                  style="font-size: 13px; color: var(--muted); margin-top: 4px"
                >
                  🔒 解锁主密码后显示实时动态验证码
                </div>
                <div
                  v-else-if="totpError"
                  style="font-size: 12px; color: var(--danger); margin-top: 4px"
                >
                  {{ totpError }}
                </div>
                <div
                  v-else
                  class="kv-mono"
                  style="font-size: 20px; font-weight: 700; margin-top: 3px; letter-spacing: 1.5px; color: var(--primary)"
                >
                  {{ activeTotp ? formatTotpCode(activeTotp.code) : '计算中...' }}
                </div>
              </div>
              <button
                v-if="isUnlocked && !totpError"
                type="button"
                class="kv-btn kv-btn-primary"
                @click="handleCopyTotp(selectedItem)"
              >
                复制验证码
              </button>
            </div>

            <!-- KeyMaster 派生规则只读面板 -->
            <div
              v-if="selectedItem.mode === 'derived' && !selectedItem.isDeleted"
              style="
                border: 1px solid var(--border);
                border-radius: 12px;
                padding: 14px 16px;
                display: flex;
                flex-direction: column;
                gap: 10px;
              "
            >
              <div style="display: flex; align-items: center; justify-content: space-between">
                <span style="font-weight: 700; font-size: 12px">KeyMaster 派生参数（只读）</span>
                <div style="display: flex; align-items: center; gap: 6px; font-size: 12px">
                  <span style="color: var(--muted)">快捷规则码:</span>
                  <span class="kv-badge kv-mono">{{ selectedItem.meta.passwordLength }}</span>
                </div>
              </div>

              <div style="display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; font-size: 12px">
                <div
                  style="
                    padding: 8px 10px;
                    border-radius: 8px;
                    background: var(--bg);
                    border: 1px solid var(--border);
                  "
                >
                  字母: <strong class="kv-mono">{{ selectedRuleParts.alpha }}</strong>
                </div>
                <div
                  style="
                    padding: 8px 10px;
                    border-radius: 8px;
                    background: var(--bg);
                    border: 1px solid var(--border);
                  "
                >
                  数字: <strong class="kv-mono">{{ selectedRuleParts.digit }}</strong>
                </div>
                <div
                  style="
                    padding: 8px 10px;
                    border-radius: 8px;
                    background: var(--bg);
                    border: 1px solid var(--border);
                  "
                >
                  符号: <strong class="kv-mono">{{ selectedRuleParts.spec }}</strong>
                </div>
              </div>

              <div style="display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; font-size: 12px">
                <div
                  style="
                    padding: 8px 10px;
                    border-radius: 8px;
                    background: var(--bg);
                    border: 1px solid var(--border);
                  "
                >
                  代数: <strong class="kv-mono">{{ selectedItem.meta.updateTime }}</strong>
                </div>
                <div
                  style="
                    padding: 8px 10px;
                    border-radius: 8px;
                    background: var(--bg);
                    border: 1px solid var(--border);
                  "
                >
                  限定符号: <span class="kv-mono">{{ selectedItem.meta.allowSpec || '默认全集' }}</span>
                </div>
                <div
                  style="
                    padding: 8px 10px;
                    border-radius: 8px;
                    background: var(--bg);
                    border: 1px solid var(--border);
                  "
                >
                  密钥类型: <span class="kv-mono">{{ selectedItem.meta.keyType || '无' }}</span>
                </div>
              </div>
            </div>

            <div>
              <div style="font-size: 12px; color: var(--muted); margin-bottom: 6px">备注 (Memo)</div>
              <div
                style="
                  padding: 12px;
                  border-radius: 10px;
                  background: var(--bg);
                  border: 1px solid var(--border);
                  min-height: 44px;
                "
              >
                {{ selectedItem.meta.memo || '无备注' }}
              </div>
            </div>
          </div>

          <div v-else style="color: var(--muted); text-align: center; padding-top: 80px">
            请从左侧选择或新建一条网站记录
          </div>
        </div>
      </div>

      <!-- 主视图 B：高密度现代表格布局 -->
      <div v-else class="kv-table-main">
        <div
          style="
            padding: 10px 14px;
            border-bottom: 1px solid var(--border);
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 12px;
          "
        >
          <input
            v-model="searchQuery"
            class="kv-input"
            style="max-width: 340px"
            type="search"
            placeholder="快速筛选网站名称、主网址、关联别名或账号..."
          />
          <span style="font-size: 12px; color: var(--muted)">
            共 {{ filteredItems.length }} 条记录 · 点击密码列直接复制
          </span>
        </div>
        <div class="kv-table-scroll">
          <table class="kv-table">
            <thead>
              <tr>
                <th>网站名称</th>
                <th>主网址 & 别名</th>
                <th>登录名</th>
                <th>密码 (点击复制)</th>
                <th>模式 / 规则</th>
                <th>代数</th>
                <th>备注</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="it in filteredItems"
                :key="it.id"
                @click="
                  selectRow(it);
                  viewMode = 'split';
                "
              >
                <td style="font-weight: 600">
                  {{ it.meta.webName }}
                  <span v-if="it.meta.favorite">⭐</span>
                  <span v-if="it.hasTotp" class="kv-badge" style="margin-left: 4px">2FA</span>
                </td>
                <td class="kv-mono" style="color: var(--muted)">
                  {{ it.meta.webAddr }}
                  <span v-if="it.meta.aliasAddrs?.length" class="kv-badge" style="margin-left: 4px">
                    +{{ it.meta.aliasAddrs.join(', ') }}
                  </span>
                </td>
                <td class="kv-mono">{{ it.meta.loginName }}</td>
                <td
                  class="kv-mono"
                  style="color: var(--primary); font-weight: 600"
                  @click.stop="handleCopyPassword(it)"
                >
                  •••••• 点击复制
                </td>
                <td class="kv-mono">
                  {{ it.mode === 'derived' ? `KeyMaster (${it.meta.passwordLength})` : '固定密码' }}
                </td>
                <td class="kv-mono">{{ it.meta.updateTime }}</td>
                <td style="color: var(--muted)">{{ it.meta.memo }}</td>
                <td @click.stop>
                  <div style="display: flex; gap: 6px">
                    <button
                      v-if="!it.isDeleted"
                      class="kv-btn"
                      style="padding: 3px 8px"
                      @click="openEditItemModal(it)"
                    >
                      修改
                    </button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>
  </div>

  <!-- 新建 / 修改记录弹窗 -->
  <div v-if="showEditModal" class="kv-overlay" @click.self="showEditModal = false">
    <div class="kv-card-modal" style="max-width: 560px">
      <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px">
        <h3 style="font-size: 16px; font-weight: 700">
          {{ editForm.id ? '修改记录' : '新建密码记录' }}
        </h3>
        <div class="kv-seg">
          <button
            type="button"
            :class="{ active: editForm.mode === 'derived' }"
            @click="editForm.mode = 'derived'"
          >
            ⚡ KeyMaster 算法派生
          </button>
          <button
            type="button"
            :class="{ active: editForm.mode === 'custom' }"
            @click="editForm.mode = 'custom'"
          >
            🔐 自定义固定密码
          </button>
        </div>
      </div>

      <form style="display: flex; flex-direction: column; gap: 10px" @submit.prevent="submitSaveItem">
        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px">
          <div>
            <label style="font-size: 12px; color: var(--muted)">网站名称 *</label>
            <input v-model="editForm.meta.webName" class="kv-input" style="margin-top: 4px" required />
          </div>
          <div>
            <label style="font-size: 12px; color: var(--muted)">主网址（参与密码计算）*</label>
            <input
              v-model="editForm.meta.webAddr"
              class="kv-input kv-mono"
              style="margin-top: 4px"
              placeholder="如 192.168.19.3 或 https://evernote.com/"
              required
            />
          </div>
        </div>

        <div>
          <label style="font-size: 12px; color: var(--muted)">
            关联别名网址（可选，逗号分隔，如 openwrt.lan — 仅用于匹配填充，不改变密码计算）
          </label>
          <input
            v-model="editForm.aliasText"
            class="kv-input kv-mono"
            style="margin-top: 4px"
            placeholder="例如 openwrt.lan, router.home.arpa"
          />
        </div>

        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px">
          <div>
            <label style="font-size: 12px; color: var(--muted)">登录名 / 邮箱 *</label>
            <input
              v-model="editForm.meta.loginName"
              class="kv-input kv-mono"
              style="margin-top: 4px"
              required
            />
          </div>
          <div>
            <label style="font-size: 12px; color: var(--muted)">分类标签 (可选)</label>
            <input v-model="editForm.meta.category" class="kv-input" style="margin-top: 4px" />
          </div>
        </div>

        <template v-if="editForm.mode === 'derived'">
          <div
            style="display: grid; gap: 8px"
            :style="{
              gridTemplateColumns: editForm.id
                ? '0.9fr 0.85fr 0.85fr 0.85fr 1.65fr'
                : 'repeat(5, 1fr)',
            }"
          >
            <div>
              <label style="font-size: 12px; color: var(--muted)">快捷规则码</label>
              <input
                v-model="editForm.meta.passwordLength"
                class="kv-input kv-mono"
                style="margin-top: 4px"
                placeholder="811"
                @change="onEditRawCodeChange"
              />
            </div>
            <div>
              <label style="font-size: 12px; color: var(--muted)">字母位数</label>
              <input
                v-model.number="editForm.alpha"
                type="number"
                min="0"
                max="52"
                class="kv-input"
                style="margin-top: 4px"
                @change="onEditPartsChange"
              />
            </div>
            <div>
              <label style="font-size: 12px; color: var(--muted)">数字位数</label>
              <input
                v-model.number="editForm.digit"
                type="number"
                min="0"
                max="9"
                class="kv-input"
                style="margin-top: 4px"
                @change="onEditPartsChange"
              />
            </div>
            <div>
              <label style="font-size: 12px; color: var(--muted)">符号位数</label>
              <input
                v-model.number="editForm.spec"
                type="number"
                min="0"
                max="9"
                class="kv-input"
                style="margin-top: 4px"
                @change="onEditPartsChange"
              />
            </div>
            <div>
              <label style="font-size: 12px; color: var(--muted)">代数</label>
              <div v-if="editForm.id" style="display: flex; gap: 6px; margin-top: 4px">
                <input
                  v-model.number="editForm.meta.updateTime"
                  type="number"
                  min="1"
                  class="kv-input kv-mono"
                  style="min-width: 0; flex: 1"
                />
                <button
                  type="button"
                  class="kv-btn kv-btn-primary"
                  style="padding: 6px 8px; flex-shrink: 0"
                  @click="bumpEditUpdateTime"
                >
                  +1 轮换
                </button>
              </div>
              <input
                v-else
                :value="editForm.meta.updateTime"
                class="kv-input kv-mono"
                style="margin-top: 4px; color: var(--muted)"
                readonly
              />
            </div>
          </div>
          <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px">
            <div>
              <div style="display: flex; justify-content: space-between; font-size: 12px; color: var(--muted)">
                <span>限定特殊字符集</span>
                <span style="display: flex; gap: 6px">
                  <a href="#" style="color: var(--primary)" @click.prevent="editForm.meta.allowSpec = ''">默认全集</a>
                  <a href="#" style="color: var(--primary)" @click.prevent="editForm.meta.allowSpec = 'Y'" title="旧版 v1 点击添加记录时默认填入 Y">旧版Y</a>
                </span>
              </div>
              <input
                v-model="editForm.meta.allowSpec"
                class="kv-input kv-mono"
                style="margin-top: 4px"
                placeholder="留空为标准符号集；若旧版新建行对不上可点右上“旧版Y”"
              />
            </div>
            <div>
              <label style="font-size: 12px; color: var(--muted)">密钥类型后缀 (可选)</label>
              <input v-model="editForm.meta.keyType" class="kv-input kv-mono" style="margin-top: 4px" />
            </div>
          </div>
        </template>

        <template v-else>
          <div>
            <label style="font-size: 12px; color: var(--muted)">
              自定义固定密码（使用主密码 AES-256-GCM 独立加密，{{ editForm.id ? '不修改密码可留空' : '必填' }}）
            </label>
            <input
              v-model="editForm.customPassword"
              type="password"
              class="kv-input kv-mono"
              style="margin-top: 4px"
              :required="!editForm.id"
            />
          </div>
        </template>

        <div
          style="
            padding: 8px 10px;
            border-radius: 10px;
            border: 1px dashed var(--border);
            transition: border-color 0.15s, background 0.15s;
          "
          :style="
            totpQrDragOver
              ? { borderColor: 'var(--primary)', background: 'rgba(37, 99, 235, 0.06)' }
              : {}
          "
          @dragover.prevent="totpQrDragOver = true"
          @dragleave.prevent="totpQrDragOver = false"
          @drop.prevent="handleTotpQrDrop"
        >
          <div
            style="
              display: flex;
              align-items: center;
              justify-content: space-between;
              gap: 8px;
              flex-wrap: wrap;
            "
          >
            <label style="font-size: 12px; color: var(--muted)">
              两步验证 2FA / TOTP（可选，{{
                editForm.hasTotp ? '已配置，留空保持不变' : '支持二维码图片、Ctrl+V 粘贴截图或密钥'
              }}）
            </label>
            <div style="display: flex; align-items: center; gap: 6px; flex-shrink: 0">
              <button
                type="button"
                class="kv-btn"
                style="padding: 3px 8px; font-size: 11px"
                :disabled="totpQrBusy"
                title="选择本地二维码图片（PNG / JPG / WebP / BMP），全程本机离线识别"
                @click="pickTotpQrFile"
              >
                {{ totpQrBusy ? '识别中...' : '📷 识别二维码图片' }}
              </button>
              <button
                type="button"
                class="kv-btn"
                style="padding: 3px 8px; font-size: 11px"
                :disabled="totpQrBusy"
                title="读取剪贴板中的二维码截图（也可直接在弹窗内按 Ctrl+V）"
                @click="pasteTotpQrFromClipboard"
              >
                📋 粘贴截图
              </button>
              <button
                v-if="editForm.hasTotp"
                type="button"
                class="kv-btn"
                :class="{ 'kv-btn-danger': !editForm.clearTotp }"
                style="padding: 3px 8px; font-size: 11px"
                @click="
                  editForm.clearTotp = !editForm.clearTotp;
                  totpQrStatus = null;
                  if (editForm.clearTotp) editForm.totpInput = '';
                "
              >
                {{ editForm.clearTotp ? '撤销清除' : '清除 2FA' }}
              </button>
            </div>
          </div>
          <input
            v-model="editForm.totpInput"
            type="password"
            class="kv-input kv-mono"
            style="margin-top: 6px"
            :disabled="editForm.clearTotp"
            :placeholder="
              editForm.clearTotp
                ? '保存时将清除当前记录的 2FA 密钥'
                : editForm.hasTotp
                  ? '已绑定 2FA（可点上方识图、按 Ctrl+V 粘贴截图或输入新密钥覆盖，留空不变）'
                  : '点上方「📷 识别二维码图片」、拖入图片、按 Ctrl+V 粘贴截图，或输入 Base32 密钥'
            "
            @input="totpQrStatus = null"
          />
          <div
            v-if="totpQrStatus"
            style="font-size: 11px; margin-top: 5px"
            :style="{ color: totpQrStatus.ok ? '#16a34a' : '#dc2626' }"
          >
            {{ totpQrStatus.text }}
          </div>
        </div>

        <div>
          <label style="font-size: 12px; color: var(--muted)">备注 (Memo)</label>
          <input v-model="editForm.meta.memo" class="kv-input" style="margin-top: 4px" />
        </div>

        <div style="display: flex; justify-content: flex-end; gap: 8px; margin-top: 8px">
          <button type="button" class="kv-btn" @click="showEditModal = false">取消</button>
          <button type="submit" class="kv-btn kv-btn-primary">保存记录</button>
        </div>
      </form>
    </div>
  </div>

  <!-- 多保险库切换弹窗 -->
  <div
    v-if="showVaultSwitcherModal"
    class="kv-overlay"
    @click.self="showVaultSwitcherModal = false"
  >
    <div class="kv-card-modal" style="max-width: 460px">
      <h3 style="font-size: 16px; font-weight: 700; margin-bottom: 12px">切换或添加云盘保险库</h3>
      <div style="display: flex; flex-direction: column; gap: 8px; margin-bottom: 16px">
        <div
          v-for="v in knownVaults"
          :key="v.vaultId"
          style="
            padding: 10px 12px;
            border-radius: 10px;
            border: 1px solid var(--border);
            background: var(--bg);
            display: flex;
            align-items: center;
            justify-content: space-between;
          "
        >
          <div style="min-width: 0">
            <div style="font-weight: 600">{{ v.name }}</div>
            <div
              class="kv-mono"
              style="
                font-size: 11px;
                color: var(--muted);
                white-space: nowrap;
                overflow: hidden;
                text-overflow: ellipsis;
                max-width: 270px;
              "
            >
              {{ v.path }}
            </div>
          </div>
          <button
            class="kv-btn"
            :class="{ 'kv-btn-primary': v.vaultId === activeVault?.vaultId }"
            @click="handleSwitchKnownVault(v.vaultId)"
          >
            {{ v.vaultId === activeVault?.vaultId ? '当前使用' : '切换' }}
          </button>
        </div>
      </div>
      <div style="display: flex; justify-content: space-between">
        <button
          class="kv-btn kv-btn-primary"
          @click="
            showVaultSwitcherModal = false;
            stage = 'onboarding';
          "
        >
          + 新建 / 绑定 / 迁移其他库
        </button>
        <button class="kv-btn" @click="showVaultSwitcherModal = false">关闭</button>
      </div>
    </div>
  </div>

  <!-- 安全设置弹窗 -->
  <div v-if="showSettingsModal" class="kv-overlay" @click.self="showSettingsModal = false">
    <div class="kv-card-modal" style="max-width: 460px">
      <h3 style="font-size: 16px; font-weight: 700; margin-bottom: 14px">安全与联动设置</h3>
      <form style="display: flex; flex-direction: column; gap: 12px" @submit.prevent="submitSettings">
        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px">
          <div>
            <label style="font-size: 12px; color: var(--muted)">空闲自动锁定 (分钟, 0=每次即锁)</label>
            <input
              v-model.number="settingsForm.autoLockMinutes"
              type="number"
              min="0"
              class="kv-input"
              style="margin-top: 4px"
            />
          </div>
          <div>
            <label style="font-size: 12px; color: var(--muted)">剪贴板自动清空 (秒, 0=不清空)</label>
            <input
              v-model.number="settingsForm.clipboardClearSeconds"
              type="number"
              min="0"
              class="kv-input"
              style="margin-top: 4px"
            />
          </div>
        </div>

        <label style="display: flex; align-items: center; gap: 8px; font-size: 13px; cursor: pointer">
          <input v-model="settingsForm.minimizeToTray" type="checkbox" />
          <span>点击窗口关闭按钮时最小化到系统托盘常驻（保障浏览器秒级联动）</span>
        </label>

        <label style="display: flex; align-items: center; gap: 8px; font-size: 13px; cursor: pointer">
          <input v-model="settingsForm.autoCheckUpdates" type="checkbox" />
          <span>启动时自动检查更新（GitHub Releases）</span>
        </label>

        <div
          style="
            padding: 11px 12px;
            border-radius: 10px;
            background: var(--bg);
            border: 1px solid var(--border);
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 10px;
          "
        >
          <div style="font-size: 12px; min-width: 0">
            <div style="font-weight: 600">
              🔄 软件更新（当前 v{{ appRuntimeInfo?.version || '2.3.0' }}）
            </div>
            <div style="color: var(--muted); font-size: 11px; margin-top: 2px">
              {{ appRuntimeInfo?.platformLabel || '桌面端' }}
              <template v-if="appConfig.skippedUpdateVersion">
                · 已跳过 v{{ appConfig.skippedUpdateVersion }}
                <a
                  href="#"
                  style="color: var(--primary); margin-left: 4px"
                  @click.prevent="handleClearSkippedUpdate"
                >
                  恢复提醒
                </a>
              </template>
            </div>
          </div>
          <button
            type="button"
            class="kv-btn"
            :disabled="checkingUpdate"
            @click="checkForUpdates({ silent: false })"
          >
            {{ checkingUpdate ? '检查中...' : '检查更新' }}
          </button>
        </div>

        <div>
          <label style="font-size: 12px; color: var(--muted)">
            允许连接的 Chrome / Edge 扩展 ID（每行一个，已内置默认自用扩展 ID）
          </label>
          <textarea
            v-model="settingsForm.extensionIdsText"
            rows="3"
            class="kv-input kv-mono"
            style="margin-top: 4px"
          ></textarea>
        </div>

        <div
          style="
            padding: 11px 12px;
            border-radius: 10px;
            background: var(--bg);
            border: 1px solid var(--border);
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 10px;
          "
        >
          <div style="font-size: 12px">
            <div style="font-weight: 600">🔑 主密码管理</div>
            <div style="color: var(--muted); font-size: 11px; margin-top: 2px">
              修改主密码并自动重新加密所有自定义固定密码与 2FA 密钥
            </div>
          </div>
          <button type="button" class="kv-btn" @click="openChangeMasterModal">
            修改主密码
          </button>
        </div>

        <div style="display: flex; justify-content: flex-end; gap: 8px; margin-top: 6px">
          <button type="button" class="kv-btn" @click="showSettingsModal = false">取消</button>
          <button type="submit" class="kv-btn kv-btn-primary">保存设置</button>
        </div>
      </form>
    </div>
  </div>

  <!-- 软件更新弹窗 -->
  <div v-if="showUpdateModal && updateInfo" class="kv-overlay" @click.self="showUpdateModal = false">
    <div class="kv-card-modal" style="max-width: 540px">
      <div style="display: flex; align-items: center; justify-content: space-between; gap: 10px; margin-bottom: 10px">
        <div>
          <h3 style="font-size: 16px; font-weight: 700">发现新版本 {{ updateInfo.releaseName }}</h3>
          <p style="font-size: 12px; color: var(--muted); margin-top: 3px">
            当前版本 <span class="kv-mono">v{{ updateInfo.currentVersion }}</span> → 最新版本
            <span class="kv-mono" style="color: var(--primary); font-weight: 700">
              v{{ updateInfo.latestVersion }}
            </span>
            · {{ updateInfo.platformLabel }}
          </p>
        </div>
        <span v-if="updateInfo.publishedAt" class="kv-badge kv-mono">
          {{ updateInfo.publishedAt.slice(0, 10) }}
        </span>
      </div>

      <div
        v-if="updateInfo.assetName"
        style="
          padding: 9px 11px;
          border-radius: 9px;
          background: var(--bg);
          border: 1px solid var(--border);
          font-size: 12px;
          margin-bottom: 10px;
          display: flex;
          align-items: center;
          justify-content: space-between;
          gap: 8px;
        "
      >
        <span class="kv-mono" style="overflow: hidden; text-overflow: ellipsis; white-space: nowrap">
          📦 {{ updateInfo.assetName }}
        </span>
        <span class="kv-badge kv-mono">{{ formatBytesToMb(updateInfo.assetSize) }}</span>
      </div>

      <div v-if="updateError" class="kv-alert-error" style="margin-bottom: 10px">
        {{ updateError }}
      </div>

      <div v-if="updateDownloadResult" class="kv-alert-success" style="margin-bottom: 10px">
        <div>{{ updateDownloadResult.message }}</div>
        <div class="kv-mono" style="font-size: 11px; margin-top: 4px; word-break: break-all">
          SHA-256: {{ updateDownloadResult.sha256 }}
          {{ updateDownloadResult.checksumVerified ? '（✓ 已通过 SHA256SUMS 校验）' : '' }}
        </div>
      </div>

      <div style="margin-bottom: 12px">
        <div style="font-size: 12px; color: var(--muted); margin-bottom: 5px">更新说明</div>
        <pre class="kv-release-notes">{{ updateInfo.releaseNotes || '暂无详细更新日志，可点击下方在浏览器中查看 Release 详情。' }}</pre>
      </div>

      <div style="display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap">
        <div style="display: flex; gap: 8px">
          <button type="button" class="kv-btn" :disabled="downloadingUpdate" @click="handleSkipUpdateVersion">
            跳过此版本
          </button>
          <button type="button" class="kv-btn" :disabled="downloadingUpdate" @click="openReleasePageInBrowser">
            🌐 浏览器打开
          </button>
        </div>
        <div style="display: flex; gap: 8px">
          <button type="button" class="kv-btn" :disabled="downloadingUpdate" @click="showUpdateModal = false">
            稍后提醒
          </button>
          <button
            v-if="updateInfo.assetDownloadUrl && updateInfo.assetName"
            type="button"
            class="kv-btn kv-btn-primary"
            :disabled="downloadingUpdate"
            @click="handleDownloadAndInstallUpdate"
          >
            {{ downloadingUpdate ? '正在下载并校验...' : '⬇️ 一键下载并安装' }}
          </button>
        </div>
      </div>
    </div>
  </div>

  <!-- 常规修改主密码弹窗 -->
  <div
    v-if="showChangeMasterModal"
    class="kv-overlay"
    @click.self="showChangeMasterModal = false"
  >
    <div class="kv-card-modal" style="max-width: 460px">
      <h3 style="font-size: 16px; font-weight: 700; margin-bottom: 8px">修改主密码</h3>
      <p style="font-size: 12px; color: var(--muted); margin-bottom: 14px; line-height: 1.5">
        • <strong>自定义固定密码与 2FA 密钥</strong>：将在单个数据库事务内自动用新主密码重新加密；<br />
        • <strong>KeyMaster 算法派生记录</strong>：修改后将立即基于新主密码实时计算各网站密码。
      </p>

      <form style="display: flex; flex-direction: column; gap: 11px" @submit.prevent="submitChangeMaster">
        <div
          v-if="changeMasterForm.error"
          style="
            padding: 8px 10px;
            border-radius: 8px;
            background: rgba(217, 45, 32, 0.12);
            color: var(--danger);
            font-size: 12px;
          "
        >
          {{ changeMasterForm.error }}
        </div>
        <div>
          <label style="font-size: 12px; color: var(--muted)">当前主密码 *</label>
          <input
            v-model="changeMasterForm.currentPassword"
            type="password"
            class="kv-input"
            style="margin-top: 4px"
            required
          />
        </div>
        <div>
          <label style="font-size: 12px; color: var(--muted)">新主密码 *</label>
          <input
            v-model="changeMasterForm.newPassword"
            type="password"
            class="kv-input"
            style="margin-top: 4px"
            required
          />
        </div>
        <div>
          <label style="font-size: 12px; color: var(--muted)">确认新主密码 *</label>
          <input
            v-model="changeMasterForm.confirmPassword"
            type="password"
            class="kv-input"
            style="margin-top: 4px"
            required
          />
        </div>
        <div style="display: flex; justify-content: flex-end; gap: 8px; margin-top: 6px">
          <button type="button" class="kv-btn" @click="showChangeMasterModal = false">取消</button>
          <button type="submit" class="kv-btn kv-btn-primary">确认修改主密码</button>
        </div>
      </form>
    </div>
  </div>

  <!-- 凭保险库密钥紧急重置主密码弹窗 -->
  <div
    v-if="showResetMasterModal"
    class="kv-overlay"
    @click.self="showResetMasterModal = false"
  >
    <div class="kv-card-modal" style="max-width: 460px">
      <h3 style="font-size: 16px; font-weight: 700; margin-bottom: 8px">
        凭保险库密钥重置主密码
      </h3>
      <p style="font-size: 12px; color: var(--muted); margin-bottom: 14px; line-height: 1.5">
        适用于建库/迁移时手滑输错主密码的场景。需验证您的<strong>保险库密钥（原配置文件密码）</strong>：<br />
        • 所有 <strong>KeyMaster 算法派生记录</strong> 100% 无损保留；<br />
        • 若有使用旧主密码加密的自定义固定密码或 2FA 密钥，其旧密文将被清空，重置后需重新填写。
      </p>

      <form style="display: flex; flex-direction: column; gap: 11px" @submit.prevent="submitResetMaster">
        <div
          v-if="resetMasterForm.error"
          style="
            padding: 8px 10px;
            border-radius: 8px;
            background: rgba(217, 45, 32, 0.12);
            color: var(--danger);
            font-size: 12px;
          "
        >
          {{ resetMasterForm.error }}
        </div>
        <div>
          <label style="font-size: 12px; color: var(--muted)">
            保险库密钥（建库时设置的库密钥 / 旧版配置文件密码）*
          </label>
          <input
            v-model="resetMasterForm.vaultSecret"
            type="password"
            class="kv-input"
            style="margin-top: 4px"
            required
          />
        </div>
        <div>
          <label style="font-size: 12px; color: var(--muted)">设置新主密码 *</label>
          <input
            v-model="resetMasterForm.newPassword"
            type="password"
            class="kv-input"
            style="margin-top: 4px"
            required
          />
        </div>
        <div>
          <label style="font-size: 12px; color: var(--muted)">确认新主密码 *</label>
          <input
            v-model="resetMasterForm.confirmPassword"
            type="password"
            class="kv-input"
            style="margin-top: 4px"
            required
          />
        </div>
        <div style="display: flex; justify-content: flex-end; gap: 8px; margin-top: 6px">
          <button type="button" class="kv-btn" @click="showResetMasterModal = false">取消</button>
          <button type="submit" class="kv-btn kv-btn-primary">验证并重置主密码</button>
        </div>
      </form>
    </div>
  </div>
</template>
