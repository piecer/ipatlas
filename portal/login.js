(() => {
  'use strict';

  const $ = id => document.getElementById(id);
  const login = $('login-form');
  const change = $('change-form');
  const status = $('login-status');
  const retry = $('login-retry');
  const throttled = '요청이 너무 많습니다. 잠시 후 다시 시도하세요.';
  let ready = null;
  let csrf = '';
  let expiry, deadline = 0;
  let invalidated = false;
  const bus = typeof BroadcastChannel === 'function' ? new BroadcastChannel('ipatlas-session') : null;

  function announce(message, error = false) {
    status.textContent = message || (ready === change
      ? '첫 로그인 시 비밀번호를 변경해 주세요.'
      : '관리자가 발급한 계정으로 로그인하세요.');
    status.classList.toggle('error', error);
  }

  function invalid(field, message) {
    field.setAttribute('aria-invalid', 'true');
    announce(message, true);
    field.focus();
  }

  function controls(form, message = '', error = false) {
    ready = form;
    for (const field of document.querySelectorAll('[aria-invalid]')) field.removeAttribute('aria-invalid');
    for (const owner of [login, change]) {
      owner.querySelector('fieldset').disabled = owner !== form;
      for (const button of owner.querySelectorAll('button')) button.disabled = owner !== form;
    }
    announce(message, error);
  }

  async function request(action, body) {
    const controller = new AbortController();
    const options = {
      mode: 'same-origin', credentials: 'same-origin', cache: 'no-store', redirect: 'error',
      signal: controller.signal,
      headers: {Accept: 'application/json'}
    };
    if (body) {
      options.method = 'POST';
      options.headers['Content-Type'] = 'application/json';
      options.headers['X-CSRF-Token'] = csrf;
      options.body = JSON.stringify(body);
    }
    async function send() {
      const response = await fetch(`/api/v2/auth/${action}`, options);
      if (action === 'me' && response.status === 401) return null;
      const data = await response.json().catch(() => null);
      controller.signal.throwIfAborted();
      if (response.status !== 200) throw Object.assign(new Error(), {status: response.status, code: data?.code});
      if (!data || typeof data !== 'object' || Array.isArray(data)) throw new Error();
      return data;
    }
    const timeout = setTimeout(() => controller.abort(), 12000);
    try {
      // Let the first tab install the challenge cookie before another GET.
      // One deadline covers lock acquisition, fetch and body consumption.
      if (action === 'csrf' && !body && window.isSecureContext && navigator.locks?.request) {
        return await navigator.locks.request('ipatlas-login-csrf', {signal: controller.signal}, send);
      }
      return await send();
    } finally {
      clearTimeout(timeout);
    }
  }

  function token(data) {
    if (typeof data?.csrf_token !== 'string' || !/^[!-~]+$/.test(data.csrf_token)) throw new Error();
    return data.csrf_token;
  }

  function present(form) {
    login.reset();
    change.reset();
    login.hidden = form !== login;
    change.hidden = form !== change;
    $('heading').textContent = form === login ? '로그인' : '비밀번호 변경';
    document.title = `${$('heading').textContent} · IPAtlas`;
  }

  function signedIn(data, message = '', previous = '') {
    if (typeof data?.must_change !== 'boolean') throw new Error();
    csrf = token(data);
    if (!data.must_change) {
      change.reset();
      return location.reload();
    }
    const remaining = Math.min(Date.parse(data.idle_at), Date.parse(data.expires_at)) - Date.parse(data.as_of);
    if (!(remaining > 0)) throw new Error();
    if (previous !== csrf) present(change);
    deadline = performance.now() + remaining;
    clearTimeout(expiry);
    expiry = setTimeout(invalidate, remaining);
    controls(change, message);
    if (previous !== csrf) $('change-current').focus();
  }

  function invalidate() {
    change.reset();
    invalidated = true;
    recheck();
  }

  async function session() {
    // A notice while controls are disabled supersedes even a failed probe.
    // Coalesce notices and repeat only the read, never a submission.
    for (;;) {
      invalidated = false;
      try {
        const user = await request('me');
        if (!invalidated) return user;
      } catch (error) {
        if (!invalidated) throw error;
      }
    }
  }

  async function recheck() {
    if (ready !== change) return;
    const previous = csrf;
    if (performance.now() >= deadline) change.reset();
    controls(null, '로그인 상태를 확인하고 있습니다.');
    try {
      const user = await session();
      if (!user) return start('세션이 종료되었습니다. 다시 로그인하세요.', true);
      signedIn(user, '', previous);
    } catch (error) {
      unavailable(error);
    }
  }

  function unavailable(error, notice = '') {
    clearTimeout(expiry);
    change.reset();
    csrf = '';
    let reason = '인증 상태를 확인할 수 없습니다. 잠시 후 다시 시도하세요.';
    if (error.name === 'AbortError') reason = '응답 시간이 초과되었습니다. 다시 시도하세요.';
    if (error.status === 429) reason = throttled;
    controls(null, notice ? `${notice} ${reason}` : reason, true);
    retry.hidden = retry.disabled = false;
  }

  async function start(message = '', signedOut = false) {
    clearTimeout(expiry);
    change.reset();
    csrf = '';
    retry.hidden = retry.disabled = true;
    controls(null, message || '로그인 상태를 확인하고 있습니다.');
    try {
      const user = signedOut ? null : await session();
      if (user !== null) return signedIn(user, message);
      present(login);
      csrf = token(await request('csrf'));
      controls(login, message);
      if (message) $('login-username').focus();
    } catch (error) {
      unavailable(error, signedOut ? message : '');
    }
  }

  async function submit(form, action, body) {
    const pending = {login: '로그인 중입니다.', password: '비밀번호를 변경하고 있습니다.', logout: '로그아웃 중입니다.'};
    controls(null, pending[action]);
    try {
      const result = await request(action, body);
      if (form === login) return signedIn(result);
      if (result?.ok !== true) throw new Error();
      const message = action === 'logout' ? '로그아웃했습니다.' : '비밀번호를 변경했습니다. 새 비밀번호로 다시 로그인하세요.';
      await start(message, true);
      bus?.postMessage('recheck');
    } catch (error) {
      // Refresh authority only. Never replay a credential-bearing POST.
      if ((form === change && (error.status === 401 || performance.now() >= deadline)) ||
          error.code === 'ALREADY_SIGNED_IN' || (error.status === 403 && error.code === 'INVALID_CSRF')) {
        return start('인증 정보가 만료되었습니다. 다시 입력하세요.');
      }
      let message;
      if (error.status === 401 && form === login) message = '아이디 또는 비밀번호가 올바르지 않습니다.';
      else if (error.status === 403 && error.code === 'WRONG_PASSWORD') message = '현재 비밀번호를 확인하세요.';
      else if (error.status === 422 && error.code === 'PASSWORD_POLICY') message = $('policy').textContent;
      else if (error.status === 429) message = throttled;
      else return unavailable(error);
      controls(form, message, true);
      $(form === login ? 'login-password' : 'change-current').focus();
    } finally {
      for (const field of form.querySelectorAll('input[type=password]')) field.value = '';
    }
  }

  login.addEventListener('submit', event => {
    event.preventDefault();
    if (ready !== login) return;
    const username = $('login-username');
    const password = $('login-password');
    if (!username.validity.valid) {
      return invalid(username, '아이디는 영문 소문자로 시작하고 소문자, 숫자, 밑줄(_), 하이픈(-)만 사용해 32자 이내로 입력하세요.');
    }
    if (!password.value) return invalid(password, '비밀번호를 입력하세요.');
    submit(login, 'login', {username: username.value, password: password.value});
  });

  change.addEventListener('submit', event => {
    event.preventDefault();
    if (ready !== change) return;
    const current = $('change-current');
    const next = $('change-new');
    const confirm = $('change-confirm');
    if (!current.value) return invalid(current, '현재 비밀번호를 입력하세요.');
    const value = next.value;
    // HTML maxlength counts UTF-16 units, not Unicode code points.
    const length = value.length > 256 ? Infinity : Array.from(value).length;
    if (length < 12 || length > 128 || new TextEncoder().encode(value).length > 512 ||
        /^[\p{White_Space}\u001c-\u001f]+$/u.test(value) || current.value === value) {
      return invalid(next, $('policy').textContent);
    }
    if (confirm.value !== value) return invalid(confirm, '새 비밀번호가 일치하지 않습니다.');
    submit(change, 'password', {current_password: current.value, new_password: value});
  });

  document.addEventListener('input', event => {
    if (event.target.hasAttribute('aria-invalid')) {
      event.target.removeAttribute('aria-invalid');
      announce('');
    }
  });

  $('change-logout').addEventListener('click', () => {
    if (ready === change) submit(change, 'logout', {});
  });
  retry.addEventListener('click', () => {
    if (!retry.disabled) start();
  });

  if (bus) bus.onmessage = invalidate;
  document.addEventListener('visibilitychange', () => { if (!document.hidden) recheck(); });
  window.addEventListener('pagehide', () => { login.reset(); change.reset(); });
  window.addEventListener('pageshow', event => { if (event.persisted) location.reload(); });
  start();
})();
