// The parent owns authentication and cancellation. A mount owns just one access snapshot.
const actions = {read: '조회·통계', history: '이력', request: '변경 요청', approve: '승인', audit: '감사', export: '내보내기'};
const operations = {
  create_group: '그룹 생성', update_group: '그룹 수정', delete_group: '그룹 삭제',
  create_user: '사용자 생성', update_user: '사용자 수정', add_grant: '권한 추가', revoke_grant: '권한 회수',
};
const stamp = iso => new Date(Date.parse(iso) + 9 * 3600000).toISOString().slice(0, 19).replace('T', ' ') + ' KST';
const identity = item => `${item.name} · ${item.subject ?? item.id}`;
const loginLabels = {ALL: '전체 사용자', UNISSUED: '비밀번호 미발급', TEMPORARY: '변경 대기',
  SET: '설정 완료', DISABLED: '비활성', LIVE: '세션 보유'};

function loginIndex(rows, users) {
  if (!Array.isArray(rows) || rows.length !== users.length) throw Error('Missing login information');
  const byUser = new Map(rows.map(row => [row.subject, row]));
  for (const user of users) {
    const row = byUser.get(user.subject);
    if (!row || !['UNISSUED', 'TEMPORARY', 'SET'].includes(row.state) ||
        !Number.isInteger(row.active_sessions) || row.active_sessions < 0 || row.active_sessions > 10 ||
        ((!user.enabled || row.state === 'UNISSUED') && row.active_sessions > 0) ||
        (row.last_login_at !== null && (typeof row.last_login_at !== 'string' ||
          !row.last_login_at.endsWith('Z') || !Number.isFinite(Date.parse(row.last_login_at))))) {
      throw Error('Invalid login information');
    }
  }
  return byUser;
}

// Text and option labels from the server never enter an HTML or selector string.
function el(tag, props, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children);
  return node;
}
const box = (className, ...children) => el('div', {className}, ...children);
const hint = text => el('small', {}, text);
function button(id, text, click, className = '') {
  const control = el('button', {type: 'button', className}, text);
  if (id) control.id = id;
  control.onclick = () => { if (control.isConnected && !control.matches(':disabled')) click(); };
  return control;
}
const select = (id, pairs) => el('select', {id}, ...pairs.map(([value, text]) => new Option(text, value)));

function validNetwork(cidr) {
  const match = /^10\.10\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\/(1[6-9]|2\d|3[0-2])$/.exec(cidr);
  if (!match) return false;
  const [, high, low, prefix] = match.map(Number);
  return high < 256 && low < 256 && (high * 256 + low) % (2 ** (32 - prefix)) === 0;
}

function index(data) {
  if (!Number.isSafeInteger(data.revision) || data.revision < 0 || data.groups.length > 64 ||
      data.users.length > 128 || data.grants.length > 128) throw Error('Invalid snapshot');
  const groups = data.groups.filter(g => g.protected === false && g.id !== 'access-admin');
  const byId = new Map(groups.map(g => [g.id, g]));
  const paths = new Map();
  for (const group of groups) {
    const path = [];
    for (let g = group; g; g = byId.get(g.parent_id)) {
      if (path.length >= 8 || (g.parent_id !== null && !byId.has(g.parent_id))) throw Error('Invalid tree');
      path.unshift(g.id);
    }
    paths.set(group.id, path);
  }
  const users = data.users.filter(u => u.subject !== 'access' && u.groups.every(id => byId.has(id)));
  const departments = new Map(data.departments.map(d => [d.code, `${d.name} · ${d.code}`]));
  return {...data, groups, byId, paths, users, departments, groupCount: data.groups.length, userCount: data.users.length};
}

export function mountAccess(root, api, switchUser, manageAccount) {
  let model, groupId, subject, mode = 'groups';
  let logins, refreshPending = false;
  let retired = false, pending = false, sequence = 0;
  const reload = button('acl-reload', '새로고침', () => request());
  const meta = hint('');
  const status = el('p', {id: 'acl-status', role: 'status'});
  const content = box('acl-content');
  const heading = box('acl-row acl-heading', el('h2', {}, '접근 권한 관리'), meta, reload);
  root.replaceChildren(heading, status, content);

  let dialog, draft;
  const restore = button('acl-restore', '충돌한 초안 다시 검토', () => restoreDraft());
  restore.hidden = true;
  heading.append(restore);
  function dismiss() {
    dialog?.close();
    dialog?.remove();
    dialog = null;
    if (refreshPending) queueMicrotask(() => { if (refreshPending && !dialog) request(); });
  }

  function loginChanged() {
    if (retired) return;
    // Do not drop a draft or interrupt a policy write if the security dialog
    // closed before the server acknowledged a reset or revocation.
    if (pending || dialog) refreshPending = true;
    else request();
  }

  function request(payload) {
    if (retired || pending || (payload && model.write_enabled !== true)) return;
    refreshPending = false;
    const owner = ++sequence;
    restore.hidden = true;
    pending = reload.disabled = content.inert = true;
    status.className = '';
    status.textContent = payload ? '저장 중입니다.' : '권한 정보를 불러오고 있습니다.';
    if (dialog) {
      dialog.querySelector('fieldset').disabled = true;
      dialog.querySelector('#acl-error').textContent = status.textContent;
    }
    function fail(message, code) {
      if (retired || owner !== sequence) return;
      sequence++;
      pending = reload.disabled = false;
      refreshPending = false;
      // Only an explicit CAS refusal proves the edit did not commit. Never
      // resubmit on a timeout, or keep drafts past this administrator mount.
      if (payload && code === 'POLICY_STALE') draft = {payload, original: targetOf(payload)};
      else if (payload || code === 'UNAUTHENTICATED' || code === 'FORBIDDEN') draft = null;
      dismiss();
      content.replaceChildren();
      meta.textContent = '';
      status.className = 'acl-failed';
      status.textContent = String(message).includes('새로고침') ? message : `${message} 새로고침으로 다시 확인하세요.`;
      reload.focus();
    }
    api('access', 'access', null, data => {
      if (retired || owner !== sequence) return;
      if (refreshPending && !payload) {
        pending = false;
        return request();
      }
      if (!data || (model && data.revision < model.revision) || (payload && data.revision <= payload.revision)) {
        return fail('이전 버전의 응답입니다.');
      }
      try {
        model = index(data);
        logins = switchUser === null ? loginIndex(data.logins, model.users) : null;
        if (payload?.op === 'create_group') groupId = payload.id;
        if (payload?.op === 'create_user') subject = payload.subject;
        if (!model.byId.has(groupId)) groupId = model.groups.find(g => !g.parent_id)?.id;
        if (!model.users.some(u => u.subject === subject)) subject = model.users[0]?.subject;
        meta.textContent = `버전 ${data.revision} · ${stamp(data.as_of)} · ${data.write_enabled === true ? '편집 가능' : '읽기 전용'}`;
        render();
      } catch {
        return fail('권한 정보를 확인할 수 없습니다.');
      }
      sequence++;
      pending = reload.disabled = content.inert = false;
      dismiss();
      if (payload || !model.write_enabled) draft = null;
      restore.hidden = !draft;
      if (payload) directory.querySelector('[aria-current=true]')?.focus({preventScroll: true});
      status.textContent = payload ? `${operations[payload.op]} 완료 · 버전 ${data.revision}` :
        draft ? '최신 정책입니다. 충돌한 초안을 다시 검토하거나 다른 편집을 시작하세요.' : '';
    }, fail, payload);
  }

  function targetOf(p) {
    if (p.op.endsWith('_user')) return model.users.find(u => u.subject === p.subject);
    if (p.op === 'revoke_grant') return model.grants.find(g => g.id === p.id);
    return model.byId.get(p.group_id ?? p.id);
  }

  function restoreDraft() {
    if (!draft || dialog || pending || retired || !model.write_enabled) return;
    const {payload: p, original} = draft;
    const target = targetOf(p);
    const references = p.groups ?? (p.parent_id ? [p.parent_id] : []);
    if (JSON.stringify(target) !== JSON.stringify(original) || references.some(id => !model.byId.has(id)) ||
        (p.op === 'add_grant' && (!model.vrfs.includes(p.vrf) || (p.department_code && !model.departments.has(p.department_code))))) {
      status.textContent = `대상도 변경되어 자동 복원할 수 없습니다. 이전 초안: ${JSON.stringify(p)}`;
      return;
    }
    const field = id => dialog.querySelector('#acl-' + id);
    if (p.op.endsWith('_user')) {
      editUser(target);
      field('id').value = p.subject;
      field('name').value = p.name;
      field('enabled').checked = p.enabled;
      for (const input of field('memberships').querySelectorAll('input')) input.checked = p.groups.includes(input.value);
      field('memberships').onchange();
    } else if (p.op === 'add_grant') {
      addGrant(target);
      field('grant-vrf').value = p.vrf;
      field('cidr').value = p.cidr;
      field('department').value = p.department_code ?? '';
      for (const input of field('actions').querySelectorAll('input')) input.checked = p.actions.includes(input.value);
    } else if (p.op === 'delete_group' || p.op === 'revoke_grant') {
      choose(true, target.group_id ?? target.id);
      const selector = p.op === 'delete_group' ? '#acl-delete-group' : `[data-grant="${p.id}"] button`;
      root.querySelector(selector)?.click();
      if (!dialog) return;
    } else {
      editGroup(target);
      field('id').value = p.id;
      field('name').value = p.name;
      field('parent').value = p.parent_id ?? '';
      if (field('parent').selectedIndex < 0) {
        dismiss();
        status.textContent = '기존 상위 그룹으로 이동할 수 없습니다. 그룹 계층을 다시 확인하세요.';
        return;
      }
    }
    field('reason').value = p.reason;
    field('error').textContent = '초안을 복원했습니다. 최신 소속과 권한을 확인한 후 직접 저장하세요.';
    restore.hidden = true;
    draft = null;
  }

  function editButton(id, label, click, blocked = false, className = '') {
    const control = button(id, label, click, className);
    control.disabled = blocked || model.write_enabled !== true;
    return control;
  }

  // Only one entity can be edited at a time. The dialog stays bound to the loaded revision.
  function editor(op, fields, values, confirmMessage = () => '') {
    if (dialog || pending || retired || model.write_enabled !== true) return;
    const revision = model.revision;
    const reason = el('textarea', {id: 'acl-reason', required: true, maxLength: 200, rows: 2});
    const error = el('p', {id: 'acl-error', role: 'alert'});
    const destructive = ['delete_group', 'revoke_grant'].includes(op);
    const save = el('button', {type: 'submit', id: 'acl-save', className: destructive ? 'acl-danger' : 'primary'},
      destructive ? operations[op] : '저장');
    const form = el('form', {method: 'post', autocomplete: 'off'}, el('fieldset', {},
      ...fields, el('label', {}, '변경 사유 (필수 · 최대 200자)', reason), error,
      box('acl-row acl-footer', button('acl-cancel', '취소', dismiss), save)));
    form.onsubmit = event => {
      event.preventDefault();
      if (pending || retired || !dialog?.contains(form) || revision !== model.revision) return;
      const why = reason.value.trim();
      if (!why) {
        error.textContent = '변경 사유를 입력하세요.';
        return reason.focus();
      }
      const body = values();
      if (typeof body === 'string') {
        error.textContent = body;
        return;
      }
      const message = confirmMessage(body);
      if (!message || window.confirm(message)) request({op, revision, reason: why, ...body});
    };
    dialog = el('dialog', {id: 'acl-dialog'}, el('h2', {id: 'acl-dialog-title'}, operations[op]), form);
    dialog.setAttribute('aria-labelledby', 'acl-dialog-title');
    dialog.oncancel = event => { event.preventDefault(); if (!pending) dismiss(); };
    root.append(dialog);
    dialog.showModal();
  }

  function identityFields(item, label) {
    const id = el('input', {id: 'acl-id', required: true, maxLength: 32, pattern: '[a-z][a-z0-9_\\-]{0,31}',
      disabled: Boolean(item), value: item?.subject ?? item?.id ?? ''});
    const name = el('input', {id: 'acl-name', required: true, maxLength: 60, value: item?.name ?? ''});
    const fields = [el('label', {}, label + ' ID', id),
      hint('영문 소문자로 시작하는 1~32자 · 소문자, 숫자, - 및 _ 사용 가능'), el('label', {}, label + ' 이름', name)];
    return {id, name, fields};
  }

  function editGroup(group) {
    const {id, name, fields} = identityFields(group, '그룹');
    // Account for the full moving subtree, not just its new root.
    const below = [...model.paths.values()].filter(path => path.includes(group?.id));
    const height = group ? Math.max(...below.map(path => path.length - path.indexOf(group.id))) : 1;
    const parents = model.groups.filter(g => {
      const path = model.paths.get(g.id);
      return !path.includes(group?.id) && path.length + height <= 8;
    });
    const parent = select('acl-parent', [['', '최상위 그룹'], ...parents.map(g => [g.id, identity(g)])]);
    const initial = group ? group.parent_id : groupId;
    if (parents.some(g => g.id === initial)) parent.value = initial;
    fields.push(el('label', {}, '상위 그룹', parent), hint('최대 8단계 · 이동하면 하위 그룹과 소속 사용자의 상속 권한도 바뀝니다.'));
    editor(group ? 'update_group' : 'create_group', fields, () => {
      if (!name.value.trim()) return '그룹 이름을 입력하세요.';
      if (!group && (id.value === 'access-admin' || model.byId.has(id.value))) return '이미 사용 중인 그룹 ID입니다.';
      return {id: group?.id ?? id.value, name: name.value.trim(), parent_id: parent.value || null};
    });
  }

  function checkbox(value, label, checked) {
    const input = el('input', {type: 'checkbox', value, checked});
    return el('label', {className: 'acl-check'}, input, el('span', {}, label));
  }

  function editUser(user) {
    const {id, name, fields} = identityFields(user, '사용자');
    const enabled = el('input', {id: 'acl-enabled', type: 'checkbox', checked: user?.enabled ?? true});
    const count = el('legend', {});
    const memberships = el('fieldset', {id: 'acl-memberships'}, count,
      ...model.groups.map(g => checkbox(g.id, identity(g), user?.groups.includes(g.id) ?? false)));
    const selected = () => [...memberships.querySelectorAll('input:checked')].map(input => input.value);
    function limit() {
      const size = selected().length;
      count.textContent = `소속 그룹 · ${size} / 8개`;
      for (const input of memberships.querySelectorAll('input')) input.disabled = !input.checked && size >= 8;
    }
    memberships.onchange = limit;
    limit();
    fields.push(el('label', {className: 'acl-check'}, enabled, '계정 활성화'), memberships,
      hint('여러 그룹을 선택하면 각 그룹의 권한을 모두 받습니다. 소속이 없으면 권한도 없습니다.'));
    if (manageAccount && !user) fields.push(hint('생성 후 로그인 관리에서 임시 비밀번호를 발급해야 로그인할 수 있습니다.'));
    editor(user ? 'update_user' : 'create_user', fields, () => {
      if (!name.value.trim()) return '사용자 이름을 입력하세요.';
      if (!user && (id.value === 'access' || model.users.some(u => u.subject === id.value))) return '이미 사용 중인 사용자 ID입니다.';
      const groups = selected();
      if (groups.length > 8) return '그룹은 최대 8개까지 선택할 수 있습니다.';
      return {subject: user?.subject ?? id.value, name: name.value.trim(), groups, enabled: enabled.checked};
    }, body => user?.enabled && !body.enabled ? `${identity(user)} 계정을 비활성화할까요?` : '');
  }

  function addGrant(group) {
    const vrf = select('acl-grant-vrf', model.vrfs.map(v => [v, v]));
    const department = select('acl-department', [['', '전체 부서'], ...model.departments]);
    const cidr = el('input', {id: 'acl-cidr', required: true, maxLength: 18, placeholder: '예: 10.10.10.0/24'});
    const choices = el('fieldset', {id: 'acl-actions'}, el('legend', {}, '허용 작업'),
      ...Object.entries(actions).map(([key, label]) => checkbox(key, label, key === 'read')));
    choices.querySelector('[value=read]').disabled = true;
    editor('add_grant', [el('p', {}, `대상 그룹 · ${identity(group)}`), el('label', {}, 'VRF', vrf),
      el('label', {}, '대역 (CIDR)', cidr), hint('10.10.0.0/16 내의 네트워크 주소 · /16~32'),
      el('label', {}, '담당 부서', department), choices], () => {
      const network = cidr.value.trim();
      if (!validNetwork(network)) return '10.10.0.0/16 안에서 대역 시작 주소로 정렬한 CIDR(/16~32)을 입력하세요.';
      const selected = [...choices.querySelectorAll('input:checked:not(:disabled)')].map(input => input.value);
      return {group_id: group.id, vrf: vrf.value, cidr: network,
        department_code: department.value || null, actions: ['read', ...selected]};
    });
  }

  function revokeGrant(group, grant, department) {
    const scope = `${grant.vrf} · ${grant.cidr} · ${department}`;
    editor('revoke_grant', [el('p', {}, identity(group)), el('strong', {}, scope),
      el('p', {}, grant.actions.map(a => actions[a]).join(', ')),
      hint('하위 그룹도 이 권한을 잃습니다. 다른 그룹을 통해 받은 권한은 유지됩니다.')],
      () => ({id: grant.id}), () => `${identity(group)} 그룹에서 ${scope} 권한을 회수할까요?`);
  }

  const groupTab = button('acl-groups', '그룹', () => { mode = 'groups'; browse(); });
  const userTab = button('acl-users', '사용자', () => { mode = 'users'; browse(); });
  const directory = box('acl-directory');
  const detail = box('panel acl-detail');
  const search = el('input', {id: 'acl-search', type: 'search', placeholder: '이름 또는 ID 검색', autocomplete: 'off'});
  const sidebar = box('panel acl-sidebar', box('acl-tabs', groupTab, userTab), search, directory);
  const noResults = hint('일치하는 항목이 없습니다.');
  const overview = el('section', {id: 'acl-login-overview', ariaLabel: '로그인 현황'});

  function category(user) {
    return user.enabled ? logins.get(user.subject).state : 'DISABLED';
  }

  function matches(user, key) {
    if (key === 'ALL') return true;
    if (key === 'LIVE') return logins.get(user.subject).active_sessions > 0;
    return category(user) === key;
  }

  function loginOverview() {
    const cards = box('acl-login-cards');
    const sessions = model.users.reduce((n, user) => n + logins.get(user.subject).active_sessions, 0);
    for (const [key, label] of Object.entries(loginLabels)) {
      const count = model.users.filter(user => matches(user, key)).length;
      const card = button('', '', () => { mode = 'users'; browse(key); });
      card.dataset.state = key;
      card.append(el('span', {}, label), el('div', {}, el('strong', {}, String(count)), '명'));
      cards.append(card);
    }
    overview.replaceChildren(box('acl-row', el('h3', {}, '로그인 현황'),
      hint(`활성 세션 ${sessions}개 · 권한 관리자 제외 · 상태별로 사용자 보기`)), cards);
  }

  function loginDetail(user) {
    const {state, active_sessions: count, last_login_at: last} = logins.get(user.subject);
    const note = !user.enabled ? '비활성 계정입니다. 사용자 수정에서 활성화한 뒤 로그인 정보를 관리하세요.' :
      state === 'UNISSUED' ? '로그인 관리에서 임시 비밀번호를 발급해야 로그인할 수 있습니다.' :
      state === 'TEMPORARY' ? '임시 비밀번호를 변경해야 IP 관리 화면에 접근할 수 있습니다.' :
      'IP 조회와 변경 범위는 아래 그룹 권한에 따릅니다.';
    const metric = (label, value) => el('div', {}, hint(label), el('b', {}, value));
    return el('div', {id: 'acl-login-detail'}, metric('비밀번호', loginLabels[state]),
      metric('활성 세션', `${count}개`), metric('최근 로그인 성공', last ? stamp(last) : '기록 없음'), hint(note));
  }

  search.oninput = () => {
    const query = search.value.trim().toLowerCase();
    const visible = new Set();
    for (const row of directory.querySelectorAll('button')) {
      const id = row.dataset.group ?? row.dataset.user;
      const match = (row.title || row.textContent).toLowerCase().includes(query);
      if (match) for (const key of mode === 'groups' ? model.paths.get(id) : [id]) visible.add(key);
    }
    for (const row of directory.querySelectorAll('button')) {
      row.parentElement.hidden = !visible.has(row.dataset.group ?? row.dataset.user);
    }
    noResults.hidden = visible.size > 0;
    directory.scrollTop = 0;
    if (mode === 'users' && logins) {
      if (!visible.has(subject)) subject = visible.values().next().value;
      showSelection();
    }
  };

  function render() {
    const audit = el('section', {id: 'acl-audit', className: 'panel'}, el('h2', {}, '최근 변경 기록'));
    if (!model.audit.length) audit.append(hint('아직 변경 기록이 없습니다.'));
    for (const row of [...model.audit].sort((a, b) => b.revision - a.revision).slice(0, 10)) {
      const op = Object.hasOwn(operations, row.op) ? operations[row.op] : row.op;
      audit.append(box('acl-record', hint(`버전 ${row.revision} · ${stamp(row.at)}`),
        el('strong', {}, `${op} · ${row.target}`), el('span', {}, `${row.actor} · ${row.reason}`)));
    }
    content.replaceChildren(box('acl-workspace', sidebar, detail), audit);
    if (logins) {
      loginOverview();
      content.prepend(overview);
    }
    browse();
  }

  function browse(filter = 'ALL') {
    const groups = mode === 'groups';

    for (const card of overview.querySelectorAll('button')) {
      card.setAttribute('aria-pressed', String(!groups && card.dataset.state === filter));
    }
    groupTab.textContent = `그룹 ${model.groups.length}`;
    userTab.textContent = `사용자 ${model.users.length}`;
    groupTab.setAttribute('aria-pressed', String(groups));
    userTab.setAttribute('aria-pressed', String(!groups));
    function entry(item) {
      const key = item.subject ?? item.id;
      const row = button('', '', () => {
        if (groups) groupId = key;
        else subject = key;
        showSelection();
      });
      row.dataset[groups ? 'group' : 'user'] = key;
      row.append(el('strong', {}, item.name), hint(key + (!logins && item.enabled === false ? ' · 비활성' : '')));
      if (!groups && logins) {
        row.title = identity(item);
        const badge = hint(loginLabels[category(item)]);
        badge.dataset.state = category(item);
        row.append(badge);
      }
      return el('li', {}, row);
    }
    function branch(parent) {
      const list = el('ul', {});
      for (const group of model.groups.filter(g => g.parent_id === parent)) {
        const item = entry(group);
        const children = branch(group.id);
        if (children.childElementCount) item.append(children);
        list.append(item);
      }
      return list;
    }
    const users = logins ? model.users.filter(user => matches(user, filter)) : model.users;
    const list = groups ? branch(null) : el('ul', {}, ...users.map(entry));
    list.setAttribute('aria-label', groups ? '그룹 계층' : '사용자 목록');
    search.value = '';
    search.setAttribute('aria-label', groups ? '그룹 검색' : '사용자 검색');
    noResults.hidden = true;
    directory.replaceChildren(list, noResults);
    sidebar.querySelector('.acl-create')?.remove();
    sidebar.append(groups
      ? editButton('acl-create-group', '+ 그룹 생성', () => editGroup(), model.groupCount >= 64, 'acl-create')
      : editButton('acl-create-user', '+ 사용자 생성', () => editUser(), model.userCount >= 128, 'acl-create'));
    if (!groups && logins) search.oninput();
    else showSelection();
    const current = directory.querySelector('[aria-current=true]');
    if (current) directory.scrollTop = current.offsetTop - 8;
  }

  function choose(groups, key) {
    mode = groups ? 'groups' : 'users';
    if (groups) groupId = key;
    else subject = key;
    browse();
    directory.querySelector('[aria-current=true]')?.focus();
  }

  function showSelection() {
    const groups = mode === 'groups';
    const group = model.byId.get(groupId);
    const user = model.users.find(u => u.subject === subject);
    for (const row of directory.querySelectorAll('button')) {
      row.setAttribute('aria-current', String(groups ? row.dataset.group === groupId : row.dataset.user === subject));
    }
    const item = groups ? group : user;
    if (!groups && !item && model.users.length) return detail.replaceChildren(hint('조건에 맞는 사용자가 없습니다.'));
    if (!item) return detail.replaceChildren(hint(groups ? '등록된 그룹이 없습니다.' : '등록된 사용자가 없습니다.'));
    const direct = groups ? [group.id] : user.groups;
    const path = groups ? model.paths.get(group.id).map(id => model.byId.get(id).name).join('  ›  ')
      : `사용자 · ${user.enabled ? '활성' : '비활성'}`;
    const title = box('acl-row', el('h3', {}, item.name), el('code', {}, item.subject ?? item.id));
    const links = box('acl-row acl-links');
    detail.replaceChildren(hint(path), title, links);
    if (groups) {
      const people = model.users.filter(u => u.groups.some(id => model.paths.get(id).includes(groupId)));
      const occupied = people.length > 0 || model.groups.some(g => g.parent_id === group.id) ||
        model.grants.some(grant => grant.group_id === group.id);
      const remove = editButton('acl-delete-group', '그룹 삭제', () => editor('delete_group',
        [el('p', {}, `삭제 대상 · ${identity(group)}`)], () => ({id: group.id}),
        () => `${identity(group)} 그룹을 삭제할까요?`), occupied, 'acl-danger');
      if (occupied) remove.title = '하위 그룹, 사용자, 직접 권한이 없는 그룹만 삭제할 수 있습니다.';
      title.append(editButton('acl-edit-group', '그룹 수정', () => editGroup(group)), remove);
      links.id = 'acl-affected';
      links.append(el('strong', {}, `영향 사용자 ${people.filter(u => u.enabled).length}명`));
      for (const u of people) {
        const membership = u.groups.includes(groupId) ? '직접' : '하위';
        links.append(button('', `${identity(u)} · ${u.enabled ? membership : '비활성'}`, () => choose(false, u.subject)));
      }
    } else {
      if (switchUser) {
        const demo = button('acl-switch', '이 사용자로 체험', () => switchUser(user.subject));
        demo.disabled = !user.enabled;
        title.append(demo);
      } else if (manageAccount && model.write_enabled && user.enabled) {
        title.append(button('acl-login', '로그인 관리', () => manageAccount(user.subject, loginChanged), 'primary'));
      }
      title.append(editButton('acl-edit-user', '사용자 수정', () => editUser(user)));
      if (logins) detail.append(loginDetail(user));
      links.append(el('strong', {}, `소속 그룹 ${direct.length}개`));
      for (const id of direct) links.append(button('', identity(model.byId.get(id)), () => choose(true, id)));
    }
    showRights(direct, groups || user.enabled);
  }

  function showRights(direct, enabled) {
    const vrf = select('acl-vrf', [['', '전체 VRF'], ...model.vrfs.map(v => [v, v])]);
    const action = select('acl-action', [['', '전체 작업'], ...Object.entries(actions)]);
    const rights = el('div', {id: 'acl-rights'});
    const count = hint('');
    const controls = box('acl-row acl-filters', el('h2', {}, '유효 권한'), count,
      el('label', {}, 'VRF', vrf), el('label', {}, '작업', action));
    if (mode === 'groups') {
      const group = model.byId.get(groupId);
      controls.append(editButton('acl-add-grant', '+ 권한 추가', () => addGrant(group),
        model.grants.length >= 128 || !model.vrfs.length, 'primary'));
    }
    detail.append(controls, hint('직접 권한과 상위 그룹에서 상속한 권한을 모두 적용합니다.'), rights);
    const sources = new Set(direct.flatMap(id => model.paths.get(id)));
    const grants = enabled ? model.grants.filter(g => sources.has(g.group_id)) : [];
    function update() {
      const matches = grants.filter(g => (!vrf.value || g.vrf === vrf.value) &&
        (!action.value || g.actions.includes(action.value)));
      rights.replaceChildren();
      count.textContent = `${matches.length} / ${grants.length}건`;
      if (!matches.length) rights.append(hint(enabled ? '표시할 권한이 없습니다.' : '비활성 사용자에게 적용되는 권한은 없습니다.'));
      for (const grant of matches) {
        const inherited = !direct.includes(grant.group_id);
        const group = model.byId.get(grant.group_id);
        const department = model.departments.get(grant.department_code) ?? grant.department_code ?? '전체 부서';
        const row = box('acl-grant', box('acl-scope', el('strong', {}, grant.vrf), el('code', {}, grant.cidr), hint(department)),
          box('acl-row acl-badges', ...grant.actions.map(a => el('span', {}, actions[a]))),
          box('acl-source', el('b', {className: inherited ? 'acl-inherited' : ''}, inherited ? '상속' : '직접'), hint(identity(group))));
        row.dataset.grant = grant.id;
        if (mode === 'groups' && !inherited) {
          const revoke = editButton('', '회수', () => revokeGrant(group, grant, department), false, 'acl-danger');
          revoke.setAttribute('aria-label', `회수 · ${grant.vrf} · ${grant.cidr} · ${department}`);
          row.append(revoke);
        }
        rights.append(row);
      }
    }
    vrf.onchange = action.onchange = update;
    update();
  }

  request();
  return () => {
    if (retired) return;
    retired = true;
    draft = null;
    dismiss();
    root.replaceChildren();
  };
}
