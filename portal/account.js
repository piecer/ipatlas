// The parent owns authentication, CSRF and navigation. This mount owns one identity.
function el(tag, props, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children);
  return node;
}

function button(id, label, click, className = '') {
  const control = el('button', {type: 'button', className}, label);
  if (id) control.id = id;
  control.onclick = () => { if (control.isConnected && !control.matches(':disabled')) click(); };
  return control;
}

const policy = '공백만으로는 설정할 수 없습니다. 12~128자(UTF-8 최대 512바이트)를 입력하세요.';
const stamp = iso => new Date(Date.parse(iso) + 9 * 3600000).toISOString().slice(0, 19).replace('T', ' ') + ' KST';
const time = dateTime => el('time', {dateTime}, stamp(dateTime));
const actions = {
  login: '로그인', logout: '로그아웃', password: '비밀번호 변경', reset: '비밀번호 재설정',
  revoke: '세션 종료', revoke_all: '모든 세션 종료', bootstrap: '초기 관리자 등록', access: '접근 권한 변경', denied: '접근 거부',
};
const outcomes = {success: '성공', denied: '거부', limited: '제한'};

function eventRow({at, actor, target, action, outcome, request_id}) {
  const label = Object.hasOwn(actions, action) ? actions[action] : '기타';
  const result = Object.hasOwn(outcomes, outcome) ? outcomes[outcome] : '확인 불가';
  const badge = el('span', {className: outcome === 'success' ? 'account-ok' : 'account-warn'}, result);
  return el('li', {className: 'account-event'},
    el('div', {className: 'head'}, el('strong', {}, label), badge, time(at)),
    el('p', {}, '요청자 ', el('bdi', {}, actor ?? '—'), ' · 대상 ', el('bdi', {}, target ?? '—')),
    el('small', {}, '요청 ID ', el('code', {}, request_id)));
}

function problem(error) {
  if (error?.code === 'WRONG_PASSWORD') return '현재 비밀번호가 올바르지 않습니다.';
  if (error?.code === 'PASSWORD_POLICY' || error?.status === 422) return `비밀번호 정책에 맞지 않습니다. ${policy}`;
  if (error?.status === 403) return '이 작업을 수행할 권한이 없습니다.';
  if (error?.status === 404) return '대상을 찾을 수 없습니다. 목록을 새로고침하세요.';
  if (error?.status === 409) return '대상 상태가 변경되었습니다. 새로고침 후 다시 확인하세요.';
  if (error?.status === 429) return '요청이 너무 많습니다. 잠시 후 다시 시도하세요.';
  if (error?.status === 503) return '서비스를 이용할 수 없습니다. 잠시 후 상태를 확인하세요.';
  return '요청 결과를 확인할 수 없습니다. 새로고침하여 상태를 확인하세요.';
}

export function mountAccount(container, options) {
  const {me, request, end} = options;
  const ready = typeof request === 'function' && typeof end === 'function';
  const canManage = subject => options.writes === true && me.admin === true && typeof subject === 'string' &&
    subject.length > 0 && subject === subject.trim() && subject !== me.subject;
  const open = button('account-open', me.name, () => show());
  const logout = button('account-logout', '로그아웃', () => mutate(logout, 'logout', {}));
  const feedback = el('span', {role: 'status'});
  const dialog = el('dialog', {id: 'account-dialog'});
  const status = el('p', {id: 'account-status', role: 'status'});
  const controls = el('fieldset', {});
  const close = button('account-close', '닫기', dismiss);
  open.disabled = logout.disabled = !ready;
  open.setAttribute('aria-label', `${me.name} · 내 계정`);
  open.setAttribute('aria-haspopup', 'dialog');
  open.setAttribute('aria-controls', dialog.id);
  dialog.setAttribute('aria-labelledby', 'account-title');
  dialog.setAttribute('aria-describedby', 'account-identity');
  container.classList.add('account-tools');
  container.replaceChildren(open, logout, feedback);
  document.body.append(dialog);

  let busy = false;
  const mounted = () => ready && container.contains(open) && open.isConnected && dialog.isConnected;
  const current = node => mounted() && dialog.open && dialog.contains(node);
  function notice(text, error = false) {
    status.classList.toggle('account-error', error);
    status.textContent = text;
    if (text) dialog.scrollTop = 0;
  }
  function clear() {
    dialog.querySelectorAll('input').forEach(input => { input.value = ''; });
    controls.replaceChildren();
    status.textContent = '';
  }
  function dismiss() {
    clear();
    dialog.close();
  }
  dialog.oncancel = event => { event.preventDefault(); dismiss(); };
  dialog.onclose = () => { if (!dialog.open) clear(); };

  // A write holds the whole mount until settlement, even if the dialog closes.
  async function mutate(owner, path, data, complete, changed) {
    if (busy || !mounted() || (owner === logout ? dialog.open : !current(owner))) return;
    if (path.startsWith('admin/') && !canManage(data.subject)) return dismiss();
    busy = controls.disabled = logout.disabled = true;
    controls.querySelector('form')?.reset();
    if (owner === logout) feedback.textContent = '로그아웃 중입니다…';
    else notice('처리 중입니다…');
    // Logout, password change and revoking this session finish by retiring the document.
    options.ending = !complete;
    try {
      const result = await request(path, data);
      if (result?.ok !== true) throw Error();
    } catch (error) {
      options.ending = false;
      busy = controls.disabled = logout.disabled = false;
      if (current(owner)) notice(problem(error), true);
      else if (owner === logout && mounted()) feedback.textContent = problem(error);
      return;
    }
    if (!mounted()) return;
    if (!complete) {
      dismiss();
      end();
      return;
    }
    busy = controls.disabled = logout.disabled = false;
    if (current(owner)) complete();
    changed?.();
  }

  function credentials(subject, changed) {
    const form = el('form', {method: 'post'});
    function field(id, label, autocomplete = 'new-password') {
      const input = el('input', {id, type: 'password', autocomplete, required: true, disabled: true});
      form.append(el('label', {}, label, input));
      return input;
    }
    const old = subject ? null : field('account-current', '현재 비밀번호', 'current-password');
    const label = subject ? '임시 비밀번호' : '새 비밀번호';
    const next = field(subject ? 'account-reset-password' : 'account-new', label);
    next.setAttribute('aria-describedby', 'account-policy');
    form.append(el('small', {id: 'account-policy'}, policy));
    const confirm = field(subject ? 'account-reset-confirm' : 'account-confirm', `${label} 확인`);
    form.append(el('p', {}, subject ? '사용자는 임시 비밀번호로 첫 로그인 시 반드시 비밀번호를 변경해야 합니다.'
      : '변경하면 로그아웃됩니다. 새 비밀번호로 다시 로그인하세요.'));
    const id = subject ? 'account-reset-submit' : 'account-submit';
    form.append(el('button', {id, type: 'submit', className: 'primary', disabled: true},
      subject ? '임시 비밀번호 설정' : '비밀번호 변경'));
    form.onsubmit = event => {
      event.preventDefault();
      if (busy || !current(form)) return;
      const size = [...next.value].length;
      if (size < 12 || size > 128 || !/\S/u.test(next.value) || new TextEncoder().encode(next.value).length > 512) {
        notice(policy, true);
        return next.focus();
      }
      if (next.value === old?.value) {
        notice('현재 비밀번호와 다른 비밀번호를 입력하세요.', true);
        return next.focus();
      }
      if (next.value !== confirm.value) {
        notice('입력한 비밀번호가 일치하지 않습니다.', true);
        return confirm.focus();
      }
      if (subject) {
        mutate(form, 'admin/reset', {subject, password: next.value}, () => notice('임시 비밀번호를 설정했습니다.'), changed);
      } else {
        mutate(form, 'password', {current_password: old.value, new_password: next.value});
      }
    };
    for (const item of form.elements) item.disabled = false;
    return form;
  }

  function sessionRow(session, reload) {
    const {session_id, current: here} = session;
    if (typeof session_id !== 'string' || !session_id || typeof here !== 'boolean') throw Error();
    const label = here ? '현재 세션' : '다른 세션';
    const dates = el('dl', {});
    for (const [key, text] of [['issued_at', '로그인'], ['last_seen', '마지막 활동'],
      ['idle_at', '비활동 만료'], ['expires_at', '최대 만료']]) {
      dates.append(el('dt', {}, text), el('dd', {}, time(session[key])));
    }
    const revoke = button('', '세션 종료', () => {
      const question = here ? '현재 세션을 종료하고 로그아웃할까요?' : `${stamp(session.issued_at)}에 시작된 세션을 종료할까요?`;
      if (window.confirm(question)) mutate(revoke, 'revoke', {session_id}, here ? null : () => {
        notice('세션을 종료했습니다.');
        reload();
      });
    }, 'account-danger');
    revoke.setAttribute('aria-label', `${label} 종료 · ${session_id}`);
    return el('li', {}, el('div', {className: 'head'}, el('strong', {}, label),
      el('code', {}, session_id.slice(0, 8)), revoke), dates);
  }

  // A new view owns new nodes. Even A → B → A cannot revive an old read.
  function records(page, path) {
    const activity = path === 'activity';
    const meta = el('small', {role: 'status'});
    const list = el('ul', {});
    const refresh = button('account-refresh', '새로고침', () => { notice(''); load(); });
    page.replaceChildren(el('div', {className: 'head'}, meta, refresh), list);
    if (activity) page.prepend(el('p', {}, me.admin ? '전체 사용자 · 최근 50건' : '내 활동 · 최근 50건'));
    async function load() {
      if (refresh.disabled || !current(list)) return;
      refresh.disabled = true;
      list.replaceChildren();
      meta.textContent = '불러오는 중…';
      try {
        const result = await request(path);
        if (!current(list)) return;
        const rows = activity ? result.events.slice(0, 50).map(eventRow) : result.sessions.map(item => sessionRow(item, load));
        const asOf = stamp(result.as_of);
        meta.textContent = rows.length ? `${asOf} 기준` : activity ? '활동 기록이 없습니다.' : '활성 세션이 없습니다.';
        list.append(...rows);
      } catch (error) {
        if (current(list)) meta.textContent = problem(error);
      } finally {
        refresh.disabled = false;
      }
    }
    load();
  }

  function personal() {
    const menu = el('div', {className: 'switch', role: 'group'});
    menu.setAttribute('aria-label', '계정 메뉴');
    const page = el('div', {id: 'account-page'});
    const pages = [['password', '비밀번호'], ['sessions', '활성 세션'], ['activity', me.admin ? '감사 기록' : '내 활동']];
    for (const [path, text] of pages) {
      const control = button(`account-${path}`, text, () => {
        if (control.ariaPressed === 'true') return;
        for (const item of menu.children) item.ariaPressed = String(item === control);
        notice('');
        page.querySelector('form')?.reset();
        if (path === 'password') page.replaceChildren(credentials());
        else records(page, path);
      });
      control.ariaPressed = String(path === 'password');
      menu.append(control);
    }
    page.append(credentials());
    controls.append(menu, page);
  }

  function show(subject, changed) {
    if (busy || !mounted()) return;
    clear();
    feedback.textContent = '';
    const title = el('h2', {id: 'account-title'}, subject ? '사용자 보안 관리' : '내 계정');
    const identity = el('p', {id: 'account-identity'}, subject ? '관리 대상' : me.name, ' · ', el('bdi', {}, subject ?? me.subject));
    dialog.replaceChildren(el('div', {className: 'head'}, title, close), identity, status, controls);
    if (!subject) personal();
    else {
      const revoke = button('account-revoke-all', '모든 세션 종료', () => {
        if (window.confirm(`${subject} 사용자의 모든 세션을 종료할까요?`)) {
          mutate(revoke, 'admin/revoke', {subject}, () => notice('모든 세션을 종료했습니다.'), changed);
        }
      }, 'account-danger');
      controls.append(credentials(subject, changed), revoke);
    }
    if (!dialog.open) dialog.showModal();
    else close.focus();
  }

  return function adminUser(subject, changed) {
    if (canManage(subject)) show(subject, changed);
  };
}
