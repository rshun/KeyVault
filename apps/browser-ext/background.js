const NATIVE_HOST_NAME = 'com.keyvault.v2.nm';
// Chromium MV3 Service Worker 空闲约 30 秒会被挂起；仅在主密码解锁有效期内每 20 秒发送轻量心跳维持内存连接（主密码零落盘）
const KEEPALIVE_INTERVAL_MS = 20 * 1000;

let nativePort = null;
let nextRequestId = 1;
const pendingRequests = new Map();

let keepAliveTimer = null;
let keepAliveUntil = 0;
let autoLockMinutes = 15;

function stopKeepAlive() {
  if (keepAliveTimer !== null) {
    clearInterval(keepAliveTimer);
    keepAliveTimer = null;
  }
  keepAliveUntil = 0;
}

function startKeepAliveWindow(minutes) {
  const mins = Number(minutes);
  if (!Number.isFinite(mins) || mins <= 0) {
    stopKeepAlive();
    return;
  }

  autoLockMinutes = mins;
  keepAliveUntil = Date.now() + mins * 60 * 1000;

  if (keepAliveTimer !== null) {
    return;
  }

  keepAliveTimer = setInterval(async () => {
    if (!nativePort) {
      stopKeepAlive();
      return;
    }

    if (Date.now() >= keepAliveUntil) {
      stopKeepAlive();
      await callNativeHost('lock');
      return;
    }

    const resp = await callNativeHost('ping');
    if (!nativePort) {
      stopKeepAlive();
      return;
    }

    if (resp?.ok) {
      if (typeof resp.data?.autoLockMinutes === 'number' && resp.data.autoLockMinutes <= 0) {
        stopKeepAlive();
        await callNativeHost('lock');
        return;
      }
      if (resp.data?.unlocked === false) {
        stopKeepAlive();
      }
    }
  }, KEEPALIVE_INTERVAL_MS);
}

function syncKeepAliveState(action, resp) {
  if (action === 'lock') {
    stopKeepAlive();
    return;
  }

  if (!resp?.ok || !resp.data) {
    return;
  }

  if (typeof resp.data.autoLockMinutes === 'number') {
    autoLockMinutes = resp.data.autoLockMinutes;
  }

  if (resp.data.unlocked === false) {
    stopKeepAlive();
    return;
  }

  if (action !== 'ping' && resp.data.unlocked === true) {
    startKeepAliveWindow(autoLockMinutes);
  }
}

function ensureNativePort() {
  if (nativePort) {
    return nativePort;
  }

  nativePort = chrome.runtime.connectNative(NATIVE_HOST_NAME);

  nativePort.onMessage.addListener((msg) => {
    const reqId = msg?.requestId;
    if (reqId && pendingRequests.has(reqId)) {
      const { resolve } = pendingRequests.get(reqId);
      pendingRequests.delete(reqId);
      resolve(msg);
    }
  });

  nativePort.onDisconnect.addListener(() => {
    const errMsg =
      chrome.runtime.lastError?.message ||
      '未连接到本机 KeyVault Native Messaging 宿主，请先在桌面端点击「一键绑定 Chrome / Edge」。';
    nativePort = null;
    stopKeepAlive();
    for (const [, { resolve }] of pendingRequests.entries()) {
      resolve({ ok: false, error: errMsg });
    }
    pendingRequests.clear();
  });

  return nativePort;
}

function callNativeHost(action, payload = {}) {
  return new Promise((resolve) => {
    try {
      const port = ensureNativePort();
      const requestId = nextRequestId++;
      pendingRequests.set(requestId, { resolve });
      port.postMessage({
        request_id: requestId,
        action,
        payload,
      });
    } catch (err) {
      resolve({ ok: false, error: err?.message || String(err) });
    }
  });
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.target !== 'keyvault-bg') {
    return false;
  }

  const action = message.action;
  callNativeHost(action, message.payload || {}).then((resp) => {
    syncKeepAliveState(action, resp);
    sendResponse(resp);
  });

  return true;
});
