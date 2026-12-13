import { invoke } from '@tauri-apps/api/core';

export type PasswordMode = 'derived' | 'custom';

export interface ItemMeta {
  webName: string;
  webAddr: string;
  aliasAddrs: string[];
  loginName: string;
  passwordLength: string;
  allowSpec: string;
  keyType: string;
  updateTime: number;
  memo: string;
  webIcon: string;
  category: string;
  favorite: boolean;
}

export interface VaultItemSummary {
  id: string;
  mode: PasswordMode;
  meta: ItemMeta;
  hasCustomPassword: boolean;
  hasTotp: boolean;
  isDeleted: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface HistoryEntry {
  historyId: string;
  itemId: string;
  action: string;
  source: string;
  mode: PasswordMode;
  meta: ItemMeta;
  hasCustomPassword: boolean;
  hasTotp: boolean;
  recordedAt: string;
}

export interface TotpCode {
  code: string;
  remainingSeconds: number;
  period: number;
  digits: number;
}

export interface DecodedTotpQr {
  totpInput: string;
  issuer: string | null;
  account: string | null;
  digits: number;
  period: number;
  algorithm: 'SHA1' | 'SHA256' | 'SHA512';
}

export interface KnownVaultEntry {
  vaultId: string;
  name: string;
  path: string;
}

export interface AppLocalConfig {
  activeVaultId: string | null;
  knownVaults: KnownVaultEntry[];
  autoLockMinutes: number;
  clipboardClearSeconds: number;
  minimizeToTray: boolean;
  allowedExtensionIds: string[];
  autoCheckUpdates: boolean;
  skippedUpdateVersion: string | null;
}

export interface AppRuntimeInfo {
  version: string;
  os: string;
  arch: string;
  platformLabel: string;
  releasesUrl: string;
  latestReleaseApiUrl: string;
}

export interface UpdateCheckResult {
  currentVersion: string;
  latestVersion: string;
  hasUpdate: boolean;
  releaseName: string;
  releaseNotes: string;
  releaseUrl: string;
  publishedAt: string;
  assetName: string | null;
  assetDownloadUrl: string | null;
  assetSize: number | null;
  checksumAssetUrl: string | null;
  platformLabel: string;
}

export interface DownloadedUpdateInfo {
  filePath: string;
  fileName: string;
  bytesWritten: number;
  sha256: string;
  checksumVerified: boolean;
  launched: boolean;
  message: string;
}

export interface BootstrapPayload {
  stage: 'onboarding' | 'unlock' | 'main';
  activeVault: KnownVaultEntry | null;
  knownVaults: KnownVaultEntry[];
  unlocked: boolean;
  config: AppLocalConfig;
  notice: string | null;
}

export interface LegacyUserEntry {
  id: number;
  username: string;
  dbPath: string;
}

export interface MigrationReport {
  legacyUsername: string;
  sourceVaultFile: string;
  targetVaultFile: string;
  vaultId: string;
  migratedCount: number;
}

export interface KeyLenInfo {
  alpha_len: number;
  upper_len: number;
  digit_len: number;
  spec_len: number;
  total_len: number;
}

export const kvApi = {
  bootstrap: () => invoke<BootstrapPayload>('app_bootstrap'),
  createNewVault: (vaultPath: string, name: string, vaultSecret: string, masterPassword: string) =>
    invoke<BootstrapPayload>('create_new_vault', { vaultPath, name, vaultSecret, masterPassword }),
  bindExistingVault: (vaultPath: string, name?: string, vaultSecret?: string) =>
    invoke<BootstrapPayload>('bind_existing_vault', { vaultPath, name, vaultSecret }),
  switchKnownVault: (vaultId: string) =>
    invoke<BootstrapPayload>('switch_known_vault', { vaultId }),
  scanLegacyUsers: (usersDbPath: string) =>
    invoke<LegacyUserEntry[]>('scan_legacy_users', { usersDbPath }),
  migrateLegacyDb: (params: {
    legacyPath: string;
    username?: string;
    legacyConfigPassword: string;
    masterPassword: string;
    targetVaultPath: string;
    vaultName?: string;
  }) => invoke<[BootstrapPayload, MigrationReport]>('migrate_legacy_db', params),
  unlockVault: (masterPassword: string) =>
    invoke<BootstrapPayload>('unlock_vault', { masterPassword }),
  lockVault: () => invoke<BootstrapPayload>('lock_vault'),
  changeMasterPassword: (currentMasterPassword: string, newMasterPassword: string) =>
    invoke<BootstrapPayload>('change_master_password', {
      currentMasterPassword,
      newMasterPassword,
    }),
  resetMasterPassword: (vaultSecret: string, newMasterPassword: string) =>
    invoke<BootstrapPayload>('reset_master_password', {
      vaultSecret,
      newMasterPassword,
    }),
  listItems: (includeDeleted = false) =>
    invoke<VaultItemSummary[]>('list_vault_items', { includeDeleted }),
  parseRuleCode: (code: string) => invoke<KeyLenInfo>('parse_rule_code', { code }),
  extractSeedHostname: (webAddr: string) =>
    invoke<string>('extract_seed_hostname', { webAddr }),
  addAliasToItem: (id: string, aliasAddr: string) =>
    invoke<VaultItemSummary>('add_alias_to_item', { id, aliasAddr }),
  revealItemPassword: (id: string) => invoke<string>('reveal_item_password', { id }),
  getItemTotp: (id: string) => invoke<TotpCode>('get_item_totp', { id }),
  decodeTotpQrFromPath: (filePath: string) =>
    invoke<DecodedTotpQr>('decode_totp_qr_from_path', { filePath }),
  decodeTotpQrFromBase64: (imageBase64: string) =>
    invoke<DecodedTotpQr>('decode_totp_qr_from_base64', { imageBase64 }),
  copyItemTotp: (id: string) => invoke<number>('copy_item_totp', { id }),
  copyItemPassword: (id: string) => invoke<number>('copy_item_password', { id }),
  copyPlainText: (text: string) => invoke<void>('copy_plain_text', { text }),
  clearClipboardNow: () => invoke<void>('clear_clipboard_now'),
  saveDerivedItem: (
    id: string | null,
    meta: ItemMeta,
    totpSecret?: string,
    clearTotp?: boolean
  ) => invoke<VaultItemSummary>('save_derived_item', { id, meta, totpSecret, clearTotp }),
  saveCustomItem: (
    id: string | null,
    meta: ItemMeta,
    customPassword?: string,
    totpSecret?: string,
    clearTotp?: boolean
  ) =>
    invoke<VaultItemSummary>('save_custom_item', {
      id,
      meta,
      customPassword,
      totpSecret,
      clearTotp,
    }),
  rotateItem: (id: string) => invoke<VaultItemSummary>('rotate_item', { id }),
  deleteItem: (id: string) => invoke<void>('delete_item', { id }),
  restoreItem: (id: string) => invoke<VaultItemSummary>('restore_item', { id }),
  getHistory: (itemId: string | null, limit = 30) =>
    invoke<HistoryEntry[]>('get_history', { itemId, limit }),
  rollbackHistory: (historyId: string) =>
    invoke<VaultItemSummary>('rollback_history', { historyId }),
  importJsonFile: (filePath: string) => invoke<number>('import_json_file', { filePath }),
  exportJsonFile: (filePath: string) => invoke<number>('export_json_file', { filePath }),
  updateSettings: (params: {
    autoLockMinutes: number;
    clipboardClearSeconds: number;
    minimizeToTray: boolean;
    allowedExtensionIds: string[];
    autoCheckUpdates?: boolean;
  }) => invoke<AppLocalConfig>('update_settings', params),
  getAppRuntimeInfo: () => invoke<AppRuntimeInfo>('get_app_runtime_info'),
  parseReleaseUpdate: (rawJson: string) =>
    invoke<UpdateCheckResult>('parse_release_update', { rawJson }),
  checkForUpdatesNative: () => invoke<UpdateCheckResult>('check_for_updates_native'),
  skipUpdateVersion: (version: string | null) =>
    invoke<AppLocalConfig>('skip_update_version', { version }),
  downloadAndLaunchUpdate: (params: {
    downloadUrl: string;
    assetName: string;
    checksumUrl?: string | null;
  }) => invoke<DownloadedUpdateInfo>('download_and_launch_update', params),
  bindBrowserExtensions: () => invoke<string[]>('bind_browser_extensions'),
  openExternalUrl: (webAddr: string) => invoke<void>('open_external_url', { webAddr }),
};
