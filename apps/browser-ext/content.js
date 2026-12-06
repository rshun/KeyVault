// 探测当前活动页面是否存在可见、可编辑的密码输入框（避免在已登录页误触发剪贴板写入或自动关闭）
export function detectVisiblePasswordInput() {
  function isVisible(el) {
    if (!el || el.disabled || el.readOnly) return false;
    const rect = el.getBoundingClientRect();
    const style = window.getComputedStyle(el);
    return (
      rect.width > 0 &&
      rect.height > 0 &&
      style.visibility !== 'hidden' &&
      style.display !== 'none'
    );
  }

  const pwdInputs = Array.from(document.querySelectorAll('input[type="password"]')).filter(
    isVisible
  );
  return { hasPasswordInput: pwdInputs.length > 0 };
}

// 同时探测当前页面是否存在可见密码框，或独立的 2FA / OTP 验证码输入框（供 chrome.scripting 注入，需完全自包含）
export function detectPageInputState() {
  function isVisible(el) {
    if (!el || el.disabled || el.readOnly) return false;
    const rect = el.getBoundingClientRect();
    const style = window.getComputedStyle(el);
    return (
      rect.width > 0 &&
      rect.height > 0 &&
      style.visibility !== 'hidden' &&
      style.display !== 'none'
    );
  }

  function isOtpInput(el) {
    if (!el) return false;
    const ac = (el.getAttribute('autocomplete') || '').toLowerCase();
    if (ac.includes('one-time-code')) return true;
    const hint = [
      el.name || '',
      el.id || '',
      el.placeholder || '',
      el.getAttribute('aria-label') || '',
      el.getAttribute('data-testid') || '',
    ].join(' ');
    return /(?:^|[^a-z0-9])(otp|totp|2fa|mfa)(?:[^a-z0-9]|$)|verification|auth.*code|one[-_ ]?time|验证码|动态码|双重验证|两步验证/i.test(
      hint
    );
  }

  const pwdInputs = Array.from(document.querySelectorAll('input[type="password"]')).filter(
    isVisible
  );
  const otpSelector =
    'input[autocomplete="one-time-code"], input[type="text"], input[type="tel"], input[type="number"], input:not([type])';
  const otpInputs = Array.from(document.querySelectorAll(otpSelector)).filter(
    (el) => isVisible(el) && isOtpInput(el)
  );

  return {
    hasPasswordInput: pwdInputs.length > 0,
    hasTotpInput: otpInputs.length > 0,
  };
}

// 注入独立 2FA / TOTP 验证码填充（支持单个输入框及分段式逐位 OTP 输入框，需完全自包含）
export function fillTotpIntoPage(totpCode) {
  function setNativeInputValue(el, val) {
    if (!el) return false;
    el.focus();
    const proto = Object.getPrototypeOf(el);
    const descriptor =
      Object.getOwnPropertyDescriptor(proto, 'value') ||
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
    if (descriptor && descriptor.set) {
      descriptor.set.call(el, val);
    } else {
      el.value = val;
    }
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
    el.dispatchEvent(new Event('blur', { bubbles: true }));
    return true;
  }

  function isVisible(el) {
    if (!el || el.disabled || el.readOnly) return false;
    const rect = el.getBoundingClientRect();
    const style = window.getComputedStyle(el);
    return (
      rect.width > 0 &&
      rect.height > 0 &&
      style.visibility !== 'hidden' &&
      style.display !== 'none'
    );
  }

  function isOtpInput(el) {
    if (!el) return false;
    const ac = (el.getAttribute('autocomplete') || '').toLowerCase();
    if (ac.includes('one-time-code')) return true;
    const hint = [
      el.name || '',
      el.id || '',
      el.placeholder || '',
      el.getAttribute('aria-label') || '',
      el.getAttribute('data-testid') || '',
    ].join(' ');
    return /(?:^|[^a-z0-9])(otp|totp|2fa|mfa)(?:[^a-z0-9]|$)|verification|auth.*code|one[-_ ]?time|验证码|动态码|双重验证|两步验证/i.test(
      hint
    );
  }

  const code = String(totpCode || '').trim();
  if (!code) {
    return { filled: false, reason: '验证码为空' };
  }

  const otpSelector =
    'input[autocomplete="one-time-code"], input[type="text"], input[type="tel"], input[type="number"], input:not([type])';
  const visibleCandidates = Array.from(document.querySelectorAll(otpSelector)).filter(isVisible);
  const otpInputs = visibleCandidates.filter(isOtpInput);

  if (otpInputs.length === 0) {
    return { filled: false, reason: '当前页面未检测到 2FA / OTP 验证码输入框' };
  }

  const target = otpInputs[0];
  if (target.maxLength === 1) {
    const scopeRoot = target.closest('form') || target.parentElement || document;
    const splitBoxes = Array.from(scopeRoot.querySelectorAll(otpSelector)).filter(
      (el) => isVisible(el) && el.maxLength === 1
    );
    if (splitBoxes.length >= code.length) {
      for (let i = 0; i < code.length; i++) {
        setNativeInputValue(splitBoxes[i], code[i]);
      }
      return { filled: true, splitCount: code.length };
    }
  }

  setNativeInputValue(target, code);
  return { filled: true, splitCount: 1 };
}

// 注入当前活动标签页执行表单智能识别与自动填充（兼容 React / Vue / 原生表单受控输入）
export function fillCredentialsIntoPage(loginName, password) {
  function setNativeInputValue(el, val) {
    if (!el) return false;
    el.focus();
    const proto = Object.getPrototypeOf(el);
    const descriptor =
      Object.getOwnPropertyDescriptor(proto, 'value') ||
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
    if (descriptor && descriptor.set) {
      descriptor.set.call(el, val);
    } else {
      el.value = val;
    }
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
    el.dispatchEvent(new Event('blur', { bubbles: true }));
    return true;
  }

  function isVisible(el) {
    if (!el || el.disabled || el.readOnly) return false;
    const rect = el.getBoundingClientRect();
    const style = window.getComputedStyle(el);
    return (
      rect.width > 0 &&
      rect.height > 0 &&
      style.visibility !== 'hidden' &&
      style.display !== 'none'
    );
  }

  const pwdInputs = Array.from(document.querySelectorAll('input[type="password"]')).filter(
    isVisible
  );

  if (pwdInputs.length === 0) {
    return { filled: false, reason: '当前页面未检测到可见的密码输入框' };
  }

  const targetPwd = pwdInputs[0];
  let targetUser = null;

  // 优先在密码框所属 form 内查找前面的用户名/邮箱输入框，否则在全页密码框之前逆序查找
  const scopeRoot = targetPwd.closest('form') || document;
  const candidates = Array.from(
    scopeRoot.querySelectorAll(
      'input[type="text"], input[type="email"], input[type="tel"], input:not([type])'
    )
  ).filter(isVisible);

  for (let i = candidates.length - 1; i >= 0; i--) {
    const candidate = candidates[i];
    const pos = candidate.compareDocumentPosition(targetPwd);
    if (pos & Node.DOCUMENT_POSITION_FOLLOWING) {
      targetUser = candidate;
      break;
    }
  }
  if (!targetUser && candidates.length > 0) {
    targetUser = candidates[0];
  }

  if (targetUser && loginName) {
    setNativeInputValue(targetUser, loginName);
  }
  setNativeInputValue(targetPwd, password);

  return {
    filled: true,
    filledUsername: Boolean(targetUser && loginName),
  };
}
