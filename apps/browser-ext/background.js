const NATIVE_HOST_NAME = 'com.keyvault.v2.nm';

let nativePort = null;
let nextRequestId = 1;
const pendingRequests = new Map();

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

  callNativeHost(message.action, message.payload || {}).then((resp) => {
    sendResponse(resp);
  });

  return true;
});
