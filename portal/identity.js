// Bound to one signed-in document. Neither cookie nor proof is persisted in browser storage.
import {mountAccount} from './account.js';

export async function identify(clear) {
  let retired = false, timer, deadline = 0, lastTouch = -Infinity, touching = false;
  const lifetime = new AbortController();
  const bus = typeof BroadcastChannel === 'function' ? new BroadcastChannel('ipatlas-session') : null;
  const me = {};
  const account = {me, request, end, writes: false, ending: false};
  const headers = () => {
    if (retired || !me.csrf_token) throw new Error('세션 종료');
    return {'X-CSRF-Token': me.csrf_token};
  };
  function end(notify = true) {
    if (retired) return;
    retired = true;
    clearTimeout(timer);
    lifetime.abort();
    // A concurrent read or activity update can observe expiry before logout returns.
    if (notify || account.ending) bus?.postMessage('recheck');
    bus?.close();
    clear();
    document.body.replaceChildren();
    location.replace('/');
  }
  function refused(status, code) {
    if (status === 401 || code === 'INVALID_CSRF' || code === 'PASSWORD_CHANGE_REQUIRED') {
      end(false);
      return true;
    }
    return retired;
  }
  async function request(path, payload) {
    const options = {headers: path === 'me' && !me.subject ? {} : headers(), credentials: 'same-origin',
      cache: 'no-store', redirect: 'error', signal: AbortSignal.any([lifetime.signal, AbortSignal.timeout(20000)])};
    if (payload !== undefined) {
      options.headers['Content-Type'] = 'application/json';
      options.method = 'POST';
      options.body = JSON.stringify(payload);
    }
    const response = await fetch('/api/v2/auth/' + path, options);
    const value = await response.json();
    if (refused(response.status, value.code) || !response.ok) {
      throw Object.assign(new Error('계정 요청 실패'), {status: response.status, code: value.code});
    }
    return value;
  }
  function update(data) {
    const remaining = Math.min(Date.parse(data.idle_at), Date.parse(data.expires_at)) - Date.parse(data.as_of);
    if (retired || data.must_change !== false || !/^[a-z][a-z0-9_-]{0,31}$/.test(data.subject) ||
        !/^[a-f0-9]{64}$/.test(data.csrf_token) || !(remaining > 0) ||
        (me.subject && (data.subject !== me.subject || data.csrf_token !== me.csrf_token))) {
      end(false);
      throw new Error('세션 변경');
    }
    if (me.idle_at && Date.parse(me.idle_at) > Date.parse(data.idle_at)) return;
    Object.assign(me, data);
    clearTimeout(timer);
    deadline = performance.now() + remaining;
    timer = setTimeout(recheck, remaining + 100);
  }
  async function recheck() {
    if (retired) return;
    try { update(await request('me')); }
    catch { if (performance.now() >= deadline) end(false); }
  }
  async function activity(event) {
    if (!event.isTrusted || document.hidden || retired || touching || performance.now() - lastTouch < 30000) return;
    touching = true;
    lastTouch = performance.now();
    try { update(await request('touch', {})); }
    catch { /* A failed activity update never extends the deadline. */ }
    finally { touching = false; }
  }
  update(await request('me'));
  if (bus) bus.onmessage = recheck;
  for (const event of ['pointerdown', 'keydown', 'wheel']) {
    window.addEventListener(event, activity, {passive: true, signal: lifetime.signal});
  }
  window.addEventListener('pageshow', e => { if (e.persisted) end(false); });
  window.addEventListener('pagehide', () => { document.body.hidden = true; });
  document.addEventListener('visibilitychange', () => { if (!document.hidden) recheck(); });
  // Logout and self-service must work even if the grants endpoint is unavailable.
  const manage = mountAccount(document.getElementById('account-menu'), account);
  return {subject: me.subject, headers, refused, setWritable(writes) {
    account.writes = writes === true;
    return account.writes ? manage : null;
  }};
}
