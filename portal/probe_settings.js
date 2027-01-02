import {utc} from './metrics.js';

// As with the monitoring view, load styles only when this module is requested.
await new Promise((resolve, reject) => {
  const link = document.createElement('link');
  link.rel = 'stylesheet';
  link.href = '/probe_settings.css';
  link.onload = resolve;
  link.onerror = reject;
  document.head.append(link);
});

const kinds = {revealnetwork: 'RevealNetwork', arp: 'ARP', lease: 'DHCP 임대'};
const actions = {create: '등록', update: '수정', delete: '삭제'};
const states = {
  disabled: '비활성', pending: '수집 대기', expired: '결과 만료', invalid: '결과 오류', offline: '응답 없음',
  ready: '준비됨', limited: '일부 기능 제한', not_ready: '준비 안 됨', denied: '인증 거부',
  received: '수신됨', outside: '관리 범위 밖', unavailable: '확인 불가',
};

const text = s => typeof s === 'string' && s.trim() !== '';
const port = n => Number.isInteger(n) && n > 0 && n <= 65535;
const member = (map, s) => typeof s === 'string' && Object.hasOwn(map, s);

function validate(data, {vrf, session, requireData, network, validIP}) {
  const {management_cidr, gateways, services, networks, scopes, items, history} = data;
  requireData(data.vrf === vrf && utc(data.as_of) && network(management_cidr) &&
    (!session.vrf_scopes || session.vrf_scopes[vrf] === management_cidr) &&
    typeof data.write_enabled === 'boolean' && typeof data.local === 'boolean');
  requireData([gateways, services, networks, scopes, items, history].every(Array.isArray));
  requireData(scopes.length <= 256 && (data.next_scope === null ||
    (scopes.length === 256 && text(data.next_scope) && scopes.at(-1).id === data.next_scope)));
  requireData(gateways.every(g => network(g.cidr) && port(g.port)) && networks.every(network) &&
    services.every(s => validIP(s.ip) && port(s.port)) &&
    scopes.every(s => text(s.id) && ['arp', 'lease'].includes(s.kind) && network(s.network)));
  const ids = new Set();
  for (const item of items) {
    requireData(text(item.id) && !ids.has(item.id) && text(item.name) && member(kinds, item.kind) &&
      network(item.local_cidr) && typeof item.enabled === 'boolean' && typeof item.has_token === 'boolean' &&
      text(item.version) && /^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/i.test(item.version) &&
      (item.origin === null || endpoint(item.origin, validIP)) && (item.scope_id === null || text(item.scope_id)) &&
      member(states, item.state) && (item.last_at === null || utc(item.last_at)));
    ids.add(item.id);
  }
  requireData(history.every(e => utc(e.at) && text(e.actor) && text(e.id) && member(kinds, e.kind) &&
    member(actions, e.op) && text(e.reason) && typeof e.token_changed === 'boolean'));
}

// Browser URL parsing normalizes aliases and strips default ports. Compare the literal origin instead.
function endpoint(value, validIP) {
  const match = text(value) && /^(https?):\/\/([\d.]+):([1-9]\d{0,4})$/.exec(value);
  if (!match || !validIP(match[2]) || !port(Number(match[3]))) return null;
  return {scheme: match[1], ip: match[2], port: Number(match[3])};
}

function approvedOrigin(value, data, {validIP, contains}) {
  const target = endpoint(value, validIP);
  if (!target || target.scheme !== (data.local ? 'http' : 'https')) return false;
  const ip = target.ip + '/32';
  return contains('127.0.0.0/8', ip) === data.local &&
    data.gateways.some(rule => rule.port === target.port && contains(rule.cidr, ip));
}

function available(data, kind) {
  return kind === 'revealnetwork' ? data.gateways.length > 0 :
    Boolean(data.next_scope) || data.scopes.some(s => s.kind === kind);
}

function passivePicker(ctx, data, item, kind, details, field, error) {
  const {node, vrf, signal, api, contains} = ctx;
  const scope = field(details, 'scope', '등록된 수집 범위', 'select');
  const cidr = field(details, 'cidr', '연결망 CIDR');
  cidr.readOnly = true;
  const pages = node('div', '', 'ps-bar'), info = node('small');
  details.append(info, pages);
  const occupied = new Set(data.items.filter(r => r.id !== item?.id).map(r => r.scope_id));
  const current = () => scope.isConnected && !signal.aborted;
  function display(page, number) {
    const options = page.scopes.filter(s => s.kind === kind && contains(data.management_cidr, s.network));
    const visible = options.length;
    if (item && !options.some(s => s.id === item.scope_id)) {
      options.unshift({id: item.scope_id, network: item.local_cidr});
    }
    scope.replaceChildren(new Option('범위 선택', ''));
    for (const s of options) {
      const taken = occupied.has(s.id);
      const option = new Option(`${s.id} · ${s.network}${taken ? ' · 연결됨' : ''}`, s.id);
      option.disabled = taken;
      scope.append(option);
    }
    scope.onchange = () => { cidr.value = options.find(s => s.id === scope.value)?.network ?? ''; };
    scope.value = item?.scope_id ?? '';
    scope.onchange();
    info.textContent = `수집 범위 ${number}쪽 · ${kinds[kind]} ${visible}개` +
      (page.next_scope ? ' · 다음 쪽에도 수집 범위가 있습니다.' : ' · 마지막 쪽');
    pages.replaceChildren();
    if (number > 1) {
      const first = node('button', '처음으로');
      first.type = 'button';
      first.onclick = () => { display(data, 1); scope.focus(); };
      pages.append(first);
    }
    if (!page.next_scope) return;
    const next = node('button', '다음 범위');
    next.type = 'button';
    next.id = 'ps-next';
    next.onclick = () => {
      if (!current() || !next.isConnected || next.disabled) return;
      pages.querySelectorAll('button').forEach(b => { b.disabled = true; });
      error.textContent = '';
      const failed = () => {
        if (!current() || !next.isConnected) return;
        error.textContent = '다음 수집 범위를 확인하지 못했습니다. 다시 조회하세요.';
        pages.querySelectorAll('button').forEach(b => { b.disabled = false; });
      };
      api('probe-scopes', 'probe-settings', {vrf, scope_after: page.next_scope}, result => {
        if (!current() || !next.isConnected) return;
        try {
          validate(result, ctx);
          ctx.requireData(result.management_cidr === data.management_cidr && result.next_scope !== page.next_scope);
          display(result, number + 1);
          scope.focus();
        } catch { failed(); }
      }, failed);
    };
    pages.append(next);
  }
  display(data, 1);
  details.append(node('small', '기존 수집 범위만 연결합니다. 활성화하거나 연결을 삭제해도 원본 데이터 수집은 바뀌지 않습니다.'));
  return {scope, cidr};
}

function probeFields(ctx, data, item, fields, field, error) {
  const {node} = ctx;
  const kind = field(fields, 'kind', '유형', 'select');
  for (const [value, label] of Object.entries(kinds)) {
    const option = new Option(label, value);
    option.disabled = !item && !available(data, value);
    kind.append(option);
  }
  const id = field(fields, 'id', 'Probe ID');
  id.placeholder = '영문 소문자로 시작 · 숫자, _ 허용';
  const name = field(fields, 'name', '표시 이름');
  const enabled = node('input'), active = node('label', '', 'ps-active');
  enabled.id = 'ps-enabled';
  enabled.type = 'checkbox';
  active.append(enabled, '활성화');
  fields.append(active);
  if (item) {
    id.value = item.id;
    kind.value = item.kind;
    id.disabled = kind.disabled = true;
    name.value = item.name;
    enabled.checked = item.enabled;
  }
  const details = node('div', '', 'ps-fields ps-details');
  fields.append(details);
  let cidr, origin, token, scope;
  function selectKind() {
    ctx.cancelScopes?.();
    if (token) token.value = '';
    token = origin = scope = null;
    details.replaceChildren();
    error.textContent = '';
    if (kind.value !== 'revealnetwork') {
      ({scope, cidr} = passivePicker(ctx, data, item, kind.value, details, field, error));
      return;
    }
    cidr = field(details, 'cidr', '설치망 CIDR');
    const networks = node('datalist');
    networks.id = 'ps-networks';
    networks.append(...data.networks.filter(n => ctx.contains(data.management_cidr, n)).map(n => new Option(n, n)));
    details.append(networks);
    cidr.setAttribute('list', networks.id);
    cidr.placeholder = '목록 선택 또는 직접 입력';
    origin = field(details, 'origin', '게이트웨이 URL');
    origin.placeholder = data.local ? 'http://127.x.x.x:포트' : 'https://IPv4:포트';
    cidr.value = item?.local_cidr ?? '';
    origin.value = item?.origin ?? '';
    if (!data.local) {
      token = field(details, 'token', '인증 토큰');
      token.type = 'password';
      token.autocomplete = 'new-password';
      origin.oninput = () => {
        token.value = '';
        token.required = !item?.has_token || item.origin !== origin.value;
        token.placeholder = token.required ? '새 토큰 필수' : '비워 두면 기존 토큰 유지';
      };
      origin.oninput();
      details.append(node('small', '저장된 토큰은 표시되지 않습니다. 게이트웨이 주소를 바꾸면 새 토큰이 필요합니다. Bearer 접두어 없이 토큰만 입력하세요.'));
    }
  }

  kind.onchange = selectKind;
  selectKind();
  return invalid => {
    if (item && (id.value !== item.id || kind.value !== item.kind)) return;
    if (!item && (!/^[a-z][a-z0-9_]{0,31}$/.test(id.value) || data.items.some(i => i.id === id.value))) {
      return invalid(id, '중복되지 않는 ID를 입력하세요. 영문 소문자로 시작해 소문자, 숫자, _를 32자까지 쓸 수 있습니다.');
    }
    if (!text(name.value) || [...name.value.trim()].length > 40) return invalid(name, '표시 이름을 1~40자로 입력하세요.');
    if (scope && (!scope.value || scope.selectedOptions[0]?.disabled)) return invalid(scope, '유형에 맞는 등록 범위를 선택하세요.');
    const local_cidr = cidr.value;
    if (!ctx.contains(data.management_cidr, local_cidr)) {
      return invalid(cidr, `${data.management_cidr} 안에서 네트워크 경계에 맞는 설치망 CIDR을 입력하세요.`);
    }
    const stopping = item?.enabled && !enabled.checked && item.name === name.value.trim() &&
      item.local_cidr === local_cidr && item.origin === origin?.value && !token?.value;
    if (origin && !stopping && !approvedOrigin(origin.value, data, ctx)) {
      return invalid(origin, `허용된 게이트웨이 주소와 포트를 ${origin.placeholder} 형식으로 입력하세요.`);
    }
    if (token && (!item?.has_token || item.origin !== origin.value || token.value) &&
        !/^[A-Za-z0-9._~+/-]{16,512}={0,2}$/.test(token.value)) {
      return invalid(token, '인증 토큰의 형식과 길이(패딩 제외 16~512자)를 확인하세요.');
    }
    const values = {id: id.value, name: name.value.trim(), kind: kind.value, local_cidr, enabled: enabled.checked};
    if (scope) values.scope_id = scope.value;
    else values.origin = origin.value;
    if (token?.value) values.token = token.value;
    return values;
  };
}

function editor(ctx, data, op, item, close, submit) {
  const {node, vrf} = ctx;
  const form = node('form'), fields = node('div', '', 'ps-fields');
  const error = node('p', '', 'ps-warning'), removing = op === 'delete';
  error.setAttribute('role', 'alert');
  form.id = 'ps-editor';
  form.method = 'post';
  form.autocomplete = 'off';
  form.setAttribute('aria-label', `Probe ${actions[op]}`);
  function field(parent, key, title, tag = 'input') {
    const label = node('label', title), input = node(tag);
    input.id = `ps-${key}`;
    input.required = true;
    label.append(input);
    parent.append(label);
    return input;
  }
  function invalid(input, message) {
    error.textContent = message;
    input.focus();
  }
  if (removing) {
    fields.append(node('strong', `${item.name} · ${item.id} · ${item.local_cidr}`),
      node('p', item.kind === 'revealnetwork' ? '이 지점을 감시 목록에서 삭제합니다.' :
        '등록된 연결만 삭제합니다. 원본 데이터 수집은 바뀌지 않습니다.'));
  }
  const readFields = removing ? () => ({id: item.id}) : probeFields(ctx, data, item, fields, field, error);
  const reason = field(fields, 'reason', '변경 사유');
  reason.placeholder = '이력에 남길 사유 (비밀 정보 제외)';
  const buttons = node('div', '', 'ps-bar'), cancel = node('button', '취소'), save = node('button', actions[op], removing ? 'ps-danger' : 'primary');
  cancel.id = 'ps-cancel';
  cancel.type = 'button';
  cancel.onclick = close;
  form.onkeydown = event => {
    if (event.key === 'Escape') close();
  };
  save.id = 'ps-save';
  save.type = 'submit';
  buttons.append(cancel, save);
  form.append(node('h3', `Probe ${actions[op]}`), fields, error, buttons);
  form.onsubmit = event => {
    event.preventDefault();
    if (ctx.signal.aborted || !form.isConnected) return;
    error.textContent = '';
    const values = readFields(invalid);
    if (!values) return;
    if (!text(reason.value) || [...reason.value.trim()].length > 200) return invalid(reason, '변경 사유를 1~200자로 입력하세요.');
    if (values.token && [values.id, values.name, values.origin, reason.value].some(s => s.includes(values.token))) {
      return invalid(reason, '인증 토큰을 이름이나 변경 사유 등 다른 항목에 넣지 마세요.');
    }
    const payload = {op, vrf, ...values, reason: reason.value.trim()};
    if (item) payload.version = item.version;
    const target = `VRF ${vrf} · ${kinds[item?.kind ?? values.kind]} · ${values.id}`;
    const change = removing ? '삭제 후 되돌릴 수 없습니다.' :
      `${values.enabled ? '활성' : '비활성'} · ${values.local_cidr} · ${values.origin ?? values.scope_id}` +
      (values.token ? ' · 토큰 변경' : '');
    if (!window.confirm(`${target}\n${change}\n사유: ${payload.reason}\nProbe를 ${actions[op]}할까요?`)) return;
    form.reset();
    submit(payload);
  };
  return form;
}

export function mountProbeSettings(root, ctx) {
  const {vrf, session, signal, node, stamp, api, monitor} = ctx;
  if (signal.aborted) return;
  const authorized = () => Array.isArray(session?.probe_vrfs) && session.probe_vrfs.includes(vrf);
  const denied = '이 VRF의 Probe 관리 권한을 확인하세요.';
  const panel = node('div', '', 'panel'), head = node('div', '', 'ps-bar');
  const content = node('div'), notice = node('p');
  notice.id = 'ps-status';
  notice.tabIndex = -1;
  notice.setAttribute('role', 'status');
  const refresh = node('button', '새로고침');
  refresh.id = 'ps-refresh';
  refresh.onclick = () => request();
  head.append(node('h2', `Probe 관리 · VRF ${vrf}`));
  if (session.probes === true) {
    const jump = node('button', '지점 감시');
    jump.addEventListener('click', () => monitor(), {signal});
    head.append(jump);
  }
  head.append(refresh);
  panel.append(head, notice, content);
  root.replaceChildren(panel);
  root.hidden = false;
  signal.addEventListener('abort', () => {
    content.querySelector('form')?.reset();
    root.replaceChildren();
  }, {once: true});

  function show(data) {
    const summary = node('div', '', 'ps-bar ps-summary');
    summary.append(node('strong', `관리 범위 ${data.management_cidr}`), node('span', `조회 ${stamp(data.as_of)}`));
    if (!data.write_enabled) summary.append(node('b', '읽기 전용'));
    const policy = node('div', '', 'ps-policy');
    const gateways = data.gateways.map(rule => `${rule.cidr} · 포트 ${rule.port}`);
    const services = data.services.map(s => `${s.ip}:${s.port}`);
    policy.append(node('p', `허용 게이트웨이 · ${gateways.join(', ') || '없음'}`),
      node('p', `승인된 고정 서비스 · ${services.join(', ') || '없음'}`));
    policy.append(node('p', '설정을 저장해도 검사는 즉시 실행되지 않습니다. ARP와 DHCP 임대는 기존 수집 범위만 연결합니다.'));
    if (!gateways.length) policy.append(node('p',
      '수집기 정책에 허용된 게이트웨이가 없어 RevealNetwork를 등록할 수 없습니다. 수집기 관리자에게 문의하세요.', 'ps-warning'));
    if (!data.scopes.length) policy.append(node('p', '연결할 ARP·DHCP 임대 수집 범위가 없습니다.'));
    const list = node('div', '', 'ps-list'), slot = node('div');
    const add = node('button', 'Probe 등록', 'primary');
    add.id = 'ps-add';
    add.disabled = !data.write_enabled || data.items.length >= 32 || !Object.keys(kinds).some(kind => available(data, kind));
    if (data.items.length >= 32) policy.append(node('p', 'VRF당 32개까지 등록할 수 있습니다. 비활성 연결도 포함합니다.'));
    summary.append(add);
    add.onclick = () => open(add, 'create');
    function open(opener, op, item) {
      if (signal.aborted || !authorized() || !data.write_enabled || opener.disabled || !content.contains(opener)) return;
      const controls = panel.querySelectorAll('button:enabled');
      controls.forEach(button => { button.disabled = true; });
      const close = () => {
        ctx.cancelScopes?.();
        form.reset();
        slot.replaceChildren();
        controls.forEach(button => { button.disabled = false; });
        opener.focus();
      };
      const form = editor(ctx, data, op, item, close, payload => {
        ctx.cancelScopes?.();
        controls.forEach(button => { button.disabled = false; });
        request(payload);
      });
      slot.append(form);
      form.querySelector('select:enabled, input:enabled').focus();
    }
    if (!data.items.length) list.append(node('p', '등록된 Probe가 없습니다.', 'ps-empty'));
    for (const item of data.items) {
      const row = node('article', '', 'ps-row');
      const title = node('div'), location = node('div'), status = node('div');
      title.append(node('strong', item.name), node('small', `${kinds[item.kind]} · ${item.id}`));
      const destination = item.kind === 'revealnetwork' ? item.origin ?? '주소 확인 불가' : `연결 범위 · ${item.scope_id ?? '없음'}`;
      location.append(node('span', item.local_cidr, 'mono'), node('small', destination));
      const badge = node('b', states[item.state], 'ps-badge');
      badge.dataset.state = item.state;
      const timeLabel = item.kind === 'revealnetwork' ? '최근 검사' : '최근 수신';
      status.append(badge, node('small', `${timeLabel} · ${item.last_at ? stamp(item.last_at) : '기록 없음'}`));
      const buttons = node('div', '', 'ps-bar');
      for (const op of ['update', 'delete']) {
        const button = node('button', actions[op]);
        button.dataset[op === 'update' ? 'edit' : 'delete'] = item.id;
        button.setAttribute('aria-label', `${item.id} ${actions[op]}`);
        button.disabled = !data.write_enabled;
        button.onclick = () => open(button, op, item);
        buttons.append(button);
      }
      row.append(title, location, status, buttons);
      list.append(row);
    }
    const history = node('ol', '', 'ps-history');
    for (const entry of data.history) {
      const row = node('li');
      row.append(node('small', `${stamp(entry.at)} · ${entry.actor}`),
        node('strong', `${kinds[entry.kind]} · ${entry.id} ${actions[entry.op]}${entry.token_changed ? ' · 토큰 변경' : ''}`),
        node('span', entry.reason));
      history.append(row);
    }
    if (!data.history.length) history.append(node('li', '변경 이력이 없습니다.'));
    content.replaceChildren(summary, policy, slot, node('h3', `등록 목록 · ${data.items.length}개`), list,
      node('h3', '변경 이력 · 최근 20건'), history);
  }

  function request(payload, rejected = false) {
    if (signal.aborted) return;
    content.replaceChildren();
    refresh.disabled = true;
    if (!authorized()) {
      head.replaceChildren(head.firstChild);
      notice.textContent = denied;
      return;
    }
    // Only public fields are needed to check the returned snapshot. Never retry a POST.
    const {op, id, version, reason, token, vrf: targetVrf, ...expected} = payload ?? {};
    const changedToken = Boolean(token);
    notice.className = '';
    notice.textContent = op ? '저장하고 있습니다.' : '설정을 불러오고 있습니다.';
    if (op) notice.focus();
    let settled = false;
    function fail(message, code, status) {
      if (signal.aborted || settled) return;
      settled = true;
      refresh.disabled = false;
      notice.className = 'ps-warning';
      if (status === 403) notice.textContent = denied;
      else if (rejected) notice.textContent = '권한 정책이 변경되어 저장되지 않았습니다. 새로고침으로 설정을 다시 확인하세요.';
      else if (status === 429 && code === 'BUSY') notice.textContent = '수집이나 변경이 진행 중입니다. 잠시 후 새로고침하세요.';
      else if (status === 409 && code === 'POLICY_LIMIT') notice.textContent = '등록 수 또는 게이트웨이 활성 한도에 도달했습니다. 기존 연결을 확인하세요.';
      else if (status === 409 && code === 'ALREADY_EXISTS') notice.textContent = '같은 ID, 게이트웨이 또는 수집 범위가 이미 등록돼 있습니다.';
      else if (status === 409 && code === 'NO_CHANGE') notice.textContent = '기존 설정과 동일해 변경하지 않았습니다.';
      else if (status === 409) notice.textContent = '설정 충돌이 발생했습니다. 새로고침 후 최신 설정을 확인하세요.';
      else if (!op) notice.textContent = '설정을 확인하지 못했습니다. 새로고침으로 다시 조회하세요.';
      else if (status === 400 || status === 422) notice.textContent = '입력값 또는 수집기 정책을 확인한 뒤 새로고침하세요.';
      else notice.textContent = '저장 여부를 확인하지 못했습니다. 다시 저장하기 전에 새로고침으로 목록과 변경 이력을 확인하세요.';
    }
    function done(data) {
      if (signal.aborted || settled) return;
      if (!authorized()) return fail(null, null, 403);
      try {
        validate(data, ctx);
        if (op) {
          const saved = data.items.find(item => item.id === id);
          ctx.requireData(op === 'delete' ? !saved : saved && saved.version !== version &&
            (!changedToken || saved.has_token) && Object.entries(expected).every(([key, value]) => saved[key] === value));
        }
        show({...data, scopes: data.scopes.filter(s => ctx.contains(data.management_cidr, s.network))});
      } catch {
        return fail();
      }
      settled = true;
      refresh.disabled = false;
      notice.textContent = rejected ? '권한 정책이 변경되어 저장되지 않았습니다. 최신 목록을 확인하고 다시 입력하세요.' :
        op ? `${id} · ${actions[op]} 완료` : '';
      if (rejected) notice.className = 'ps-warning';
    }
    if (payload) api('probe-settings', 'probe-settings', null, done, fail, payload);
    else api('probe-settings', 'probe-settings', {vrf}, done, fail);
  }
  request(null, ctx.rejected);
}
