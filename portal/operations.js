import {micros, timeKey, utc} from './metrics.js';

// The parent owns authentication and transport. Retain only the current receipt,
// per-job limits and unresolved submission identity, never credentials or pages.
const owners = new WeakMap();
const allocation = {ASSIGNED: '할당', RESERVED: '예약', BLOCKED: '할당 제외', FREE: '미할당'};
const activity = {SEEN: '관측', QUIET: '미관측', UNKNOWN: '판정 불가'};
const statusNames = {QUEUED: '처리 대기', READY: '준비 완료', FAILED: '생성 실패', EXPIRED: '만료'};
const text = value => typeof value === 'string';
const integer = value => Number.isSafeInteger(value) && value >= 0;
const uuid = value => text(value) && /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(value);
const known = (names, value) => text(value) && Object.hasOwn(names, value);
const validIP = value => text(value) && value.split('.').length === 4 &&
  value.split('.').every(part => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) < 256);

function network(cidr) {
  if (!text(cidr)) return null;
  const [ip, bits, ...extra] = cidr.split('/');
  if (extra.length || !validIP(ip) || !/^(?:[0-9]|[12]\d|3[0-2])$/.test(bits)) return null;
  const first = ip.split('.').reduce((n, part) => n * 256 + Number(part), 0);
  const size = 2 ** (32 - Number(bits));
  return first % size ? null : {first, end: first + size, bits: Number(bits)};
}

function allowed(session, action, vrf, range, department) {
  if (!Array.isArray(session?.actions) || !session.actions.includes(action) || !vrf ||
      (session.vrfs && !session.vrfs.includes(vrf))) return false;
  if (!session.grants) return true;
  return session.grants.some(grant => {
    const scope = network(grant.cidr);
    return grant.vrf === vrf && grant.actions.includes(action) && scope &&
      (!range || (range.first < scope.end && scope.first < range.end)) &&
      (!department || grant.department_code == null || grant.department_code === department);
  });
}

function node(tag, label = '', id = '') {
  const el = document.createElement(tag);
  if (id) el.id = id;
  el.textContent = label;
  return el;
}

function panel(root, id, title) {
  const section = node('details', '', id);
  section.append(node('summary', title));
  root.append(section);
  return section;
}

function button(label, id) {
  const el = node('button', label, id);
  el.type = 'button';
  return el;
}

function feedback(role, id) {
  const el = node('p', '', id);
  el.setAttribute('role', role);
  return el;
}

// A settled callback or a retired owner must not publish into another selection.
function request({api, signal}, channel, path, params, done, fail, payload, key) {
  let settled = false;
  const once = callback => (...args) => {
    if (signal.aborted || settled) return;
    settled = true;
    callback(...args);
  };
  const error = once(fail);
  api(channel, path, params, once(done), error, payload, key)
    .catch(() => error('연결 상태를 확인하고 다시 시도하세요.'));
}

function target({vrf, cidr, department_code, allocation: kind, activity: seen}) {
  return [vrf, cidr, department_code && `부서 ${department_code}`, allocation[kind], activity[seen]]
    .filter(Boolean).join(' · ');
}

const exact = (row, keys) => row !== null && typeof row === 'object' && !Array.isArray(row) &&
  Object.keys(row).length === keys.length && keys.every(key => Object.hasOwn(row, key));
const jobOrder = row => timeKey(row.requested_at) + row.job_id;

function validExport(row, session, vrf, asOf) {
  if (!exact(row, ['job_id', 'status', 'requested_at', 'expires_at', 'cidr', 'department_code', 'allocation', 'activity'])) return false;
  const {job_id, requested_at, expires_at, department_code: code, status} = row;
  const range = network(row.cidr);
  return uuid(job_id) && job_id === job_id.toLowerCase() && known(statusNames, status) &&
    utc(requested_at) && utc(expires_at) && timeKey(requested_at) <= timeKey(asOf) &&
    micros(expires_at) - micros(requested_at) <= 900000000n &&
    (status === 'EXPIRED' || timeKey(expires_at) > timeKey(asOf)) &&
    (code === null || code === '-' || (text(code) && /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$/.test(code))) &&
    (row.allocation === null || known(allocation, row.allocation)) &&
    (row.activity === null || known(activity, row.activity)) &&
    range?.bits >= 24 && allowed(session, 'export', vrf, range, code);
}

function validExportPage(data, session, vrf, before, boundary) {
  if (!exact(data, ['as_of', 'vrf', 'items', 'next_cursor']) || data.vrf !== vrf || !utc(data.as_of) ||
      !Array.isArray(data.items) || data.items.length > 10) return false;
  const next = data.next_cursor;
  if (next !== null && (!text(next) || !/^[A-Za-z0-9_-]{43}$/.test(next) || next === before || !data.items.length)) return false;
  const ids = new Set();
  let previous = before === null ? null : boundary;
  for (const row of data.items) {
    if (!validExport(row, session, vrf, data.as_of) || ids.has(row.job_id) || (previous && jobOrder(row) >= previous)) return false;
    ids.add(row.job_id);
    previous = jobOrder(row);
  }
  return true;
}

// A server budget is relative to this request, not the original job's as_of.
// Count suspension as well as elapsed monotonic time, including body delivery.
function remaining(clock) {
  const now = performance.now(), wall = Date.now();
  clock.left = Math.max(0, clock.left - Math.max(0, now - clock.now, wall - clock.wall));
  clock.now = now;
  clock.wall = wall;
  return clock.left;
}

function receipt(data, previous, scope, clock, raw, budgetFor) {
  if (!uuid(data?.job_id) || (previous && previous.job_id !== data.job_id) ||
      !known(statusNames, data.status) || !utc(data.as_of) || !utc(data.expires_at) ||
      (previous?.requested_at && (timeKey(data.as_of) < timeKey(previous.requested_at) ||
        (data.status !== 'EXPIRED' && timeKey(data.expires_at) !== timeKey(previous.expires_at)))) ||
      !(data.status === 'READY' ? integer(data.row_count) && data.row_count <= 256 &&
        text(data.sha256) && /^[a-f\d]{64}$/.test(data.sha256) : data.row_count === null && data.sha256 === null)) return null;
  const {job_id, status, as_of, expires_at, row_count, sha256} = data;
  const duration = Date.parse(expires_at) - Date.parse(as_of);
  const knownTime = text(raw) && /^(0|[1-9]\d{0,5})$/.test(raw) && Number(raw) <= duration && duration <= 900000;
  // Retain the earlier bound even through a bad poll, but require a fresh
  // valid header to enable downloads again. Never restart a consumed budget.
  const budget = budgetFor(job_id, expires_at);
  if (status === 'EXPIRED') budget.closed = 'EXPIRED';
  if (knownTime) {
    clock.left = Number(raw);
    remaining(clock);
    if (budget.clock) clock.left = Math.min(clock.left, remaining(budget.clock));
    budget.clock = clock;
  }
  return {job_id, status, as_of, expires_at, row_count, sha256, budget, knownTime, scope};
}

function mountExport(root, context) {
  const {state, session, signal, jobs, download, stamp} = context;
  const {vrf, cidr, as_of, group_by, department_code, allocation: kind, activity: seen} = state;
  const range = network(cidr);
  const writable = session.write_enabled === true && !as_of && !group_by && range?.bits >= 24;
  const enabled = writable && allowed(session, 'export', vrf, range, department_code);
  const scope = {vrf, cidr};
  if (department_code) scope.department_code = department_code;
  if (kind) scope.allocation = kind;
  if (seen) scope.activity = seen;

  const section = panel(root, 'ops-export', 'CSV 내보내기');
  const form = node('form'), label = node('label', '내보내기 사유');
  const reason = node('input', '', 'export-reason'), submit = button('CSV 요청', 'export-submit');
  reason.autocomplete = 'off';
  const fallback = context.practiceMode ? '기능 검증 · CSV 내보내기' : '';
  reason.placeholder = fallback || '1~200자';
  reason.required = !fallback;
  reason.maxLength = 200;
  form.noValidate = true;
  label.append(reason);
  submit.type = 'submit';
  submit.className = 'primary';
  form.append(label, submit);
  const message = feedback('status', 'export-status'), error = feedback('alert', 'export-error');
  const info = node('div', '', 'export-receipt'), controls = node('div');
  const refresh = button('상태 다시 확인', 'export-check'), save = button('CSV 다운로드', 'export-download');
  controls.className = 'ops-actions';
  controls.append(refresh, save);
  const pager = node('div'), list = node('div', '', 'export-items');
  const first = button('내 CSV 작업', 'export-list'), older = button('이전 작업', 'export-next');
  const listStatus = feedback('status', 'export-list-status');
  pager.className = 'ops-actions';
  list.className = 'ops-list';
  pager.append(first, older);
  info.tabIndex = listStatus.tabIndex = message.tabIndex = -1;
  const hint = session.write_enabled !== true ? '읽기 전용입니다.' : '권한이 있는 현재 /24~32 주소 지도에서 요청하세요.';
  section.append(node('p', enabled ? `요청 범위 · ${target(scope)} · 조회 가능한 주소만 포함` : hint),
    form, message, error, info, controls, pager, listStatus, list);

  let busy = false, pollTimer, expiryTimer, cursor = null, boundary;
  // A → B → A, a remount, and a retry after a lost POST share the same limits.
  const budgets = jobs.budgets ??= new Map();
  function budgetFor(id, expires) {
    if (!budgets.has(id)) budgets.set(id, {polls: 0, end: timeKey(expires)});
    return budgets.get(id);
  }
  // Discard old limits only with DB evidence. A suspended tab may still
  // display a receipt that has moved off the current page.
  function retireExpired(instant) {
    const at = timeKey(instant);
    for (const [id, budget] of budgets) {
      if (budget.end <= at) {
        budget.closed = 'EXPIRED';
        budgets.delete(id);
      }
    }
  }
  const ready = job => writable && job?.scope.vrf === vrf && job.status === 'READY' &&
    !job.budget.closed && job.knownTime && remaining(job.budget.clock) > 0;
  function stop() {
    clearTimeout(pollTimer);
    clearTimeout(expiryTimer);
  }
  signal.addEventListener('abort', stop, {once: true});
  document.addEventListener('visibilitychange', () => {
    if (!busy && jobs.current) render();
  }, {signal});

  function render(notice = '') {
    stop();
    const job = jobs.current;
    reason.disabled = submit.disabled = busy || !enabled;
    first.disabled = busy;
    older.disabled = busy || cursor === null;
    for (const row of list.children) row.disabled = busy;
    controls.hidden = !job;
    save.disabled = busy || !ready(job);
    refresh.disabled = busy || !job || Boolean(job.budget.closed);
    info.replaceChildren();
    message.textContent = notice;
    if (!job) {
      section.firstElementChild.textContent = 'CSV 내보내기';
      if (!notice && jobs.pending) message.textContent = '접수 여부를 확인하지 못했습니다. 내 CSV 작업에서 먼저 확인하세요.';
      return;
    }
    const {budget} = job;
    const status = budget.closed ?? job.status;
    const left = job.knownTime ? remaining(budget.clock) : 0;
    const timed = status === 'QUEUED' || status === 'READY';
    const summary = status === 'STALE' ? '원장 변경 · 재신청 필요' :
      timed && !left ? '다운로드 기한을 다시 확인하세요.' :
      statusNames[status] + (status === 'READY' ? ` · ${job.row_count}행` : '');
    section.firstElementChild.textContent = `CSV 내보내기 · ${summary}`;
    info.append(node('strong', `선택한 작업 · ${summary}`), node('p', target(job.scope)),
      node('p', `작업 ID · ${job.job_id}`), node('p', `만료 · ${stamp(job.expires_at)}`));
    if (status === 'READY') info.append(node('p', `SHA-256 · ${job.sha256}`));
    if (busy) return;
    if (timed && !left) {
      save.disabled = true;
      message.textContent = summary;
      return;
    }
    if (status === 'QUEUED' && budget.polls < 10) {
      pollTimer = setTimeout(() => {
        if (signal.aborted) return;
        if (!remaining(budget.clock)) return render();
        budget.polls++;
        check();
      }, 1000);
    }
    if (!notice) message.textContent = status === 'QUEUED' && budget.polls >= 10 ?
      '자동 확인을 마쳤습니다. 상태를 다시 확인하세요.' : summary;
    if (timed) expiryTimer = setTimeout(() => render(), Math.ceil(left));
  }

  function entry({job_id, requested_at, status, expires_at, ...filters}) {
    const original = {vrf, ...filters};
    if (status === 'EXPIRED' && budgets.has(job_id)) budgets.get(job_id).closed = 'EXPIRED';
    const row = button(`${statusNames[status]} · ${target(original)}`);
    row.dataset.job = job_id;
    row.append(node('small', `요청 ${stamp(requested_at)} · 만료 ${stamp(expires_at)}`),
      node('small', `상태 확인 · ${job_id}`));
    row.addEventListener('click', () => {
      if (busy || signal.aborted || row.parentNode !== list) return;
      delete jobs.current;
      if (status === 'EXPIRED') budgetFor(job_id, expires_at).closed = 'EXPIRED';
      run({job_id, requested_at, expires_at, scope: original});
    });
    return row;
  }

  function load(before) {
    if (busy || signal.aborted) return;
    busy = true;
    error.textContent = '';
    list.replaceChildren();
    listStatus.textContent = '작업 목록 조회 중…';
    listStatus.focus();
    render();
    const query = before === null ? {vrf} : {vrf, cursor: before};
    function fail(message, code) {
      busy = false;
      cursor = code === 'CURSOR_STALE' ? null : before;
      listStatus.textContent = '';
      error.textContent = code === 'CURSOR_STALE' ? '목록이 만료됐습니다. 내 CSV 작업을 눌러 처음부터 확인하세요.' : message;
      render();
      if (document.activeElement === listStatus) (cursor === null ? first : older).focus();
    }
    request(context, 'ops-export-list', 'exports', query, data => {
      if (!validExportPage(data, session, vrf, before, boundary)) return fail('작업 목록의 범위나 내용을 확인할 수 없습니다.');
      retireExpired(data.as_of);
      cursor = data.next_cursor;
      boundary = cursor && jobOrder(data.items.at(-1));
      list.replaceChildren(...data.items.map(entry));
      listStatus.textContent = `${vrf} · ${stamp(data.as_of)} 기준 · ` +
        (data.items.length ? `이 페이지 ${data.items.length}건` : '작업이 없습니다.');
      busy = false;
      render();
      if (document.activeElement === listStatus) (list.firstElementChild ?? first).focus();
    }, fail);
  }
  first.addEventListener('click', () => load(null), {signal});
  older.addEventListener('click', () => { if (cursor !== null) load(cursor); }, {signal});

  function run(previous, payload, key) {
    const selecting = Boolean(previous?.requested_at);
    busy = true;
    error.textContent = '';
    render(previous ? '상태 확인 중…' : '요청 중…');
    if (selecting) message.focus();
    function fail(message, code) {
      busy = false;
      if (previous && (code === 'EXPORT_EXPIRED' || code === 'EXPORT_STALE')) {
        budgetFor(previous.job_id, previous.expires_at).closed = code === 'EXPORT_EXPIRED' ? 'EXPIRED' : 'STALE';
      }
      if (previous && !selecting) {
        previous.knownTime = false;
        previous.budget.polls = 10;
      }
      error.textContent = message;
      render();
    }
    const clock = {now: performance.now(), wall: Date.now()};
    request(context, 'ops-export', previous ? `exports/${previous.job_id}` : 'exports', null, (data, raw) => {
      const result = receipt(data, previous, previous?.scope ?? scope, clock, raw, budgetFor);
      if (!result) return fail('작업 응답을 확인할 수 없습니다. 다시 시도하세요.');
      if (!previous) {
        retireExpired(result.as_of);
        delete jobs.pending;
        reason.value = '';
      }
      jobs.current = result;
      busy = false;
      render();
      if (selecting && document.activeElement === message) info.focus();
    }, fail, payload, key);
  }

  function check() {
    if (busy || signal.aborted || !jobs.current) return;
    if (jobs.current.budget.closed) return render();
    run(jobs.current);
  }
  refresh.addEventListener('click', check, {signal});
  form.addEventListener('submit', event => {
    event.preventDefault();
    if (busy || !enabled) return;
    const value = reason.value.trim() || fallback;
    if (!value || [...value].length > 200) {
      error.textContent = '내보내기 사유를 1~200자로 입력하세요.';
      reason.focus();
      return;
    }
    const payload = {...scope, reason: value}, identity = JSON.stringify(payload);
    if (jobs.pending?.identity !== identity) jobs.pending = {identity, key: crypto.randomUUID()};
    // Never let an older poll erase a new submission error or re-enable
    // the previous file as though it belonged to the attempted request.
    delete jobs.current;
    run(null, payload, jobs.pending.key);
  }, {signal});
  save.addEventListener('click', async () => {
    const job = jobs.current;
    if (busy || !ready(job)) return render();
    busy = true;
    error.textContent = '';
    render('다운로드 중…');
    try {
      const blob = await download(job.job_id, signal);
      if (signal.aborted || jobs.current !== job || !ready(job)) return;
      const link = node('a');
      link.href = URL.createObjectURL(blob);
      link.download = `ipatlas-${job.job_id}.csv`;
      try { link.click(); } finally { URL.revokeObjectURL(link.href); }
    } catch (err) {
      if (signal.aborted || jobs.current !== job) return;
      if (err?.code === 'EXPORT_EXPIRED' || err?.status === 410) job.budget.closed = 'EXPIRED';
      if (err?.code === 'EXPORT_STALE') {
        job.budget.closed = 'STALE';
        error.textContent = '원장이나 관측 결과가 변경됐습니다. 현재 범위를 확인하고 CSV를 다시 요청하세요.';
      } else error.textContent = '다운로드하지 못했습니다. 작업 상태를 다시 확인하세요.';
    } finally {
      if (!signal.aborted && jobs.current === job) {
        busy = false;
        render();
      }
    }
  }, {signal});
  render();
}

const changes = {ASSIGN: '할당', RESERVE: '예약', RELEASE: '반납 유예', FINALIZE: '반납 확정', COMPENSATE: '보상 변경'};
const events = {REQUESTED: '요청', READY: '준비 완료', FAILED: '실패', DOWNLOADED: '다운로드'};

function validChange(row) {
  return integer(row?.audit_id) && uuid(row.change_id) &&
    [row.action, row.requester, row.approver, row.ticket, row.reason].every(text) &&
    utc(row.requested_at) && utc(row.approved_at) && integer(row.version) && integer(row.policy_version) &&
    known(allocation, row.before) && known(allocation, row.after) &&
    [row.before_department, row.after_department].every(value => value === null || text(value)) &&
    (row.published_at === null || utc(row.published_at)) && (row.release_id === null || uuid(row.release_id));
}

function validEvent(row) {
  return integer(row?.id) && uuid(row.job_id) && text(row.actor) && known(events, row.action) &&
    utc(row.at) && network(row.cidr) && text(row.reason) && (row.row_count === null || integer(row.row_count));
}

function auditEntry(row, address, stamp) {
  const entry = node('details');
  const title = address ? `${stamp(row.approved_at)} · ${known(changes, row.action) ? changes[row.action] : row.action} · ${row.ticket}` :
    `${stamp(row.at)} · ${events[row.action]} · ${row.cidr}`;
  const summary = node('summary', title);
  entry.append(summary);
  entry.addEventListener('toggle', () => {
    entry.querySelector('dl')?.remove();
    if (!entry.open || !entry.isConnected) return;
    const facts = node('dl');
    const fields = address ? [
      ['감사 번호', row.audit_id], ['변경 ID', row.change_id],
      ['요청자', row.requester], ['요청 시각', stamp(row.requested_at)],
      ...(row.approver === 'single:direct' ? [['처리 방식', '1인 운영 · 직접 적용'], ['적용 시각', stamp(row.approved_at)]] :
        [['승인자', row.approver], ['승인 시각', stamp(row.approved_at)]]),
      ['변경 전', `${allocation[row.before]} · ${row.before_department ?? '부서 미지정'}`],
      ['변경 후', `${allocation[row.after]} · ${row.after_department ?? '부서 미지정'}`],
      ['주소 버전', row.version], ['정책 버전', row.policy_version],
      ['게시 시각', row.published_at ? stamp(row.published_at) : '미게시'], ['반납 요청 ID', row.release_id],
    ] : [
      ['감사 번호', row.id], ['작업 ID', row.job_id], ['수행자', row.actor],
      ['행 수', row.row_count === null ? null : `${row.row_count}행`],
    ];
    for (const [name, value] of [...fields, ['사유', row.reason]]) {
      facts.append(node('dt', name), node('dd', value ?? '—'));
    }
    entry.append(facts);
  });
  return entry;
}

function mountAudit(root, context, path) {
  const {state: {vrf, ip}, signal, stamp} = context;
  const address = path === 'audit';
  const title = address ? `주소 감사 · ${vrf} · ${ip || '주소 미선택'}` : `내보내기 감사 · ${vrf}`;
  const section = panel(root, 'ops-' + path, title);
  if (address && !validIP(ip)) {
    section.append(node('p', '감사 기록을 보려면 지도에서 주소를 선택하세요.'));
    return;
  }
  const params = address ? {vrf, ip} : {vrf};
  const list = node('div', '', path + '-items'), controls = node('div');
  list.className = 'ops-list';
  controls.className = 'ops-actions';
  const first = button('최신 기록', path + '-refresh'), older = button('이전 기록', path + '-next');
  const status = feedback('status', path + '-status'), error = feedback('alert', path + '-error');
  controls.append(first, older);
  section.append(controls, status, error, list);
  let cursor = null, started = false;
  older.disabled = true;

  function load(before) {
    if (first.disabled || signal.aborted) return;
    started = first.disabled = older.disabled = true;
    status.textContent = '감사 기록 조회 중…';
    error.textContent = '';
    function finish() {
      first.disabled = false;
      older.disabled = cursor === null;
    }
    function fail(message) {
      status.textContent = list.childElementCount ? '이전에 조회한 기록입니다.' : '';
      error.textContent = message;
      finish();
    }
    const query = before === null ? params : {...params, before};
    request(context, 'ops-' + path, path, query, data => {
      const next = data?.next_before;
      if (data?.vrf !== vrf || (address ? data.ip !== ip : Object.hasOwn(data, 'ip')) || !utc(data.as_of) ||
          !(next === null || (integer(next) && next > 0 && (before === null || next < before))) ||
          !Array.isArray(data.items) || data.items.length > 50 || !data.items.every(address ? validChange : validEvent)) {
        return fail('감사 응답의 범위나 내용을 확인할 수 없습니다.');
      }
      cursor = next;
      list.replaceChildren(...data.items.map(row => auditEntry(row, address, stamp)));
      status.textContent = `${stamp(data.as_of)} 기준 · ` +
        (data.items.length ? `이 페이지 ${data.items.length}건` : '기록이 없습니다.');
      finish();
    }, fail);
  }
  section.addEventListener('toggle', () => {
    if (section.open && !started) load(null);
  }, {signal});
  first.addEventListener('click', () => load(null), {signal});
  older.addEventListener('click', () => { if (cursor !== null) load(cursor); }, {signal});
}

export function mountOperations(root, {session, state, api, download, stamp, jobs = {}, practiceMode = false}) {
  owners.get(root)?.();
  const owner = new AbortController();
  function cleanup() {
    if (owners.get(root) !== cleanup) return;
    owners.delete(root);
    owner.abort();
    root.replaceChildren();
    root.hidden = true;
  }
  owners.set(root, cleanup);
  root.replaceChildren();
  if (jobs.subject !== session?.subject || jobs.revision !== session?.revision) {
    delete jobs.current;
    delete jobs.pending;
    delete jobs.budgets;
    jobs.subject = session?.subject;
    jobs.revision = session?.revision;
  }
  const scope = jobs.current?.scope;
  if (scope && (scope.vrf !== state.vrf || !allowed(session, 'export', scope.vrf, network(scope.cidr), scope.department_code))) {
    delete jobs.current;
  }
  const context = {session, state, api, download, stamp, jobs, practiceMode, signal: owner.signal};
  if (allowed(session, 'export', state.vrf)) mountExport(root, context);
  if (allowed(session, 'audit', state.vrf)) {
    if (!state.ip || allowed(session, 'audit', state.vrf, network(`${state.ip}/32`))) {
      mountAudit(root, context, 'audit');
    }
    mountAudit(root, context, 'export-audit');
  }
  root.hidden = !root.childElementCount;
  return cleanup;
}
