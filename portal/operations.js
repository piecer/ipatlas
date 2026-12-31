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
    range?.bits >= 16 && allowed(session, 'export', vrf, range, code);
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
  const range = network(scope.cidr);
  if (!range || range.bits < 16 || !uuid(data?.job_id) || (previous && previous.job_id !== data.job_id) ||
      !known(statusNames, data.status) || !utc(data.as_of) || !utc(data.expires_at) ||
      (previous?.requested_at && (timeKey(data.as_of) < timeKey(previous.requested_at) ||
        (data.status !== 'EXPIRED' && timeKey(data.expires_at) !== timeKey(previous.expires_at)))) ||
      !(data.status === 'READY' ? integer(data.row_count) && data.row_count <= range.end - range.first &&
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

function downloadError({code, status, name}) {
  const guidance = {
    EXPORT_EXPIRED: '파일이 만료됐습니다. 현재 범위로 다시 요청하세요.',
    EXPORT_NOT_READY: '파일이 아직 준비되지 않았습니다. 상태를 다시 확인하세요.',
    EXPORT_STALE: '원장이나 관측 결과가 변경됐습니다. 현재 범위를 확인하고 CSV를 다시 요청하세요.',
    EXPORT_DIGEST: '파일 무결성 검사에 실패했습니다. 이 파일을 다시 받고 문제가 계속되면 운영자에게 문의하세요.',
    EXPORT_SIZE: '파일 크기가 맞지 않거나 한도를 초과했습니다. 범위를 좁혀 다시 요청하세요.',
    EXPORT_CONTEXT: '파일을 검증하려면 HTTPS 또는 로컬 주소로 다시 접속하세요.',
    EXPORT_FORMAT: 'CSV 응답 형식이 다릅니다. 접속 주소와 프록시 설정을 확인하세요.',
    EXPORT_REVISION: '응답에서 권한 버전을 확인할 수 없습니다. 서버와 프록시 설정을 확인하세요.',
    AUDIT_UNAVAILABLE: '내보내기 감사 기록을 저장하지 못했습니다. 잠시 후 다시 받으세요.',
    POLICY_STALE: '권한이 변경됐습니다. 새로고침 후 현재 범위로 다시 요청하세요.',
  };
  if (status === 410) return guidance.EXPORT_EXPIRED;
  if (typeof code === 'string' && Object.hasOwn(guidance, code)) return guidance[code];
  if (status === 403 || status === 404) return '작업 또는 내보내기 권한을 확인할 수 없습니다. 내 CSV 작업을 다시 조회하세요.';
  if (status === 429 || status === 503) return '서버에서 처리할 수 없습니다. 잠시 후 이 파일을 다시 받으세요.';
  if (name === 'TimeoutError') return '다운로드 시간이 초과됐습니다. 연결을 확인한 뒤 이 파일을 다시 받으세요.';
  return '다운로드하지 못했습니다. 연결과 브라우저의 다운로드 설정을 확인하고 이 파일을 다시 받으세요.';
}

function mountExport(root, context) {
  const {state, session, signal, jobs, download, stamp} = context;
  const {vrf, cidr, as_of, group_by, department_code, allocation: kind, activity: seen} = state;
  const range = network(cidr);
  const writable = session.write_enabled === true && !as_of;
  const stats = group_by && range?.bits < 24 && !kind && !seen;
  const enabled = writable && (stats || (!group_by && range?.bits >= 24)) &&
    range.bits >= 16 && allowed(session, 'export', vrf, range, department_code);
  const scope = {vrf, cidr};
  if (department_code) scope.department_code = department_code;
  if (kind) scope.allocation = kind;
  if (seen) scope.activity = seen;

  const section = panel(root, 'ops-export', 'CSV 내보내기');
  const form = node('form'), label = node('label', '내보내기 사유');
  const reason = node('input', '', 'export-reason'), submit = button('현재 범위 CSV 받기', 'export-submit');
  reason.autocomplete = 'off';
  const fallback = session.single_operator === true && session.subject === 'access' ? '1인 운영 · CSV 내보내기' :
    context.practiceMode ? '기능 검증 · CSV 내보내기' : '';
  reason.placeholder = fallback ? `자동 · ${fallback}` : '1~200자';
  reason.required = !fallback;
  reason.maxLength = 200;
  form.noValidate = true;
  label.append(reason);
  submit.type = 'submit';
  submit.className = 'primary';
  const prepare = node('input', '', 'export-prepare-only'), option = node('label');
  prepare.type = 'checkbox';
  prepare.autocomplete = 'off';
  option.append(prepare, '파일만 준비');
  prepare.onchange = () => { submit.textContent = prepare.checked ? 'CSV 요청' : '현재 범위 CSV 받기'; };
  form.append(label, option, submit);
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
  const hint = session.write_enabled !== true ? '읽기 전용입니다. 쓰기가 허용된 서버에서 요청하고 내려받으세요.' :
    as_of ? '과거 시점에서는 내보낼 수 없습니다. 필터에서 현재로 복귀 후 다시 시도하세요.' :
    range?.bits < 16 ? '한 파일에 최대 /16까지 내보냅니다. /16~32 대역으로 좁혀 조회하세요.' :
    '이 대역 또는 담당 부서의 내보내기 권한을 확인하세요.';
  const caption = node('p', enabled ? `요청 범위 · ${target(scope)}` : hint, 'export-scope');
  submit.setAttribute('aria-describedby', caption.id);
  section.append(caption);
  if (enabled) section.append(node('small', (stats ? '발행 통계가 아닌 현재 원장의 주소별 목록입니다. ' : '') +
    '적용된 필터와 내보내기 권한이 일치하는 주소만 포함합니다.'));
  section.append(form, message, error, info, controls, pager, listStatus, list);

  // An explicit click authorizes at most one automatic download on this mount.
  // Do not persist that intent with the receipt across navigation or recovery.
  let automatic = false, busy = false, pollTimer, expiryTimer, cursor = null, boundary;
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
    const left = job?.knownTime ? remaining(job.budget.clock) : 0;
    if (job && (!left || job.budget.closed)) automatic = false;
    reason.disabled = prepare.disabled = submit.disabled = busy || automatic || !enabled;
    first.disabled = busy;
    older.disabled = busy || cursor === null;
    for (const row of list.children) row.disabled = busy;
    controls.hidden = !job;
    save.disabled = busy || !ready(job);
    save.textContent = job ? `CSV 다운로드 · ${target(job.scope)}` : 'CSV 다운로드';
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
    if (!notice) {
      if (status === 'FAILED') message.textContent = '생성 실패 · 부서와 권한을 확인하고 대역을 좁혀 다시 요청하세요.';
      else if (status === 'EXPIRED') message.textContent = '파일이 만료됐습니다. 현재 범위로 다시 요청하세요.';
      else if (status === 'QUEUED' && budget.polls >= 10) message.textContent = '자동 확인을 마쳤습니다. 상태를 다시 확인하세요.';
      else if (automatic) message.textContent = '파일 준비 중 · 준비되면 다운로드를 시작합니다.';
      else message.textContent = summary;
    }
    if (timed) expiryTimer = setTimeout(() => render(), Math.ceil(left));
  }

  function entry({job_id, requested_at, status, expires_at, ...filters}) {
    const original = {vrf, ...filters};
    if (status === 'EXPIRED' && budgets.has(job_id)) budgets.get(job_id).closed = 'EXPIRED';
    const row = button(`${statusNames[status]} · ${target(original)}`);
    row.dataset.job = job_id;
    row.append(node('small', `요청 ${stamp(requested_at)} · 만료 ${stamp(expires_at)}`),
      node('small', `선택하여 상태 확인 · ${job_id}`));
    row.addEventListener('click', () => {
      if (busy || signal.aborted || row.parentNode !== list) return;
      automatic = false;
      delete jobs.current;
      if (status === 'EXPIRED') budgetFor(job_id, expires_at).closed = 'EXPIRED';
      run({job_id, requested_at, expires_at, scope: original});
    });
    return row;
  }

  function load(before) {
    if (busy || signal.aborted) return;
    automatic = false;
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
        (data.items.length ? `이 페이지 ${data.items.length}건 · 작업을 선택하면 다운로드 가능 여부를 확인합니다.` : '작업이 없습니다.');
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
      automatic = false;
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
      if (automatic && ready(result)) {
        automatic = false;
        return saveFile();
      }
      if (result.status !== 'QUEUED' || result.budget.polls >= 10) automatic = false;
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
    if (busy || automatic || !enabled) return;
    const value = reason.value.trim() || fallback;
    if (!value || [...value].length > 200) {
      error.textContent = '내보내기 사유를 1~200자로 입력하세요.';
      reason.focus();
      return;
    }
    if (!crypto.randomUUID || !crypto.subtle) {
      error.textContent = downloadError({code: 'EXPORT_CONTEXT'});
      return;
    }
    const payload = {...scope, reason: value}, identity = JSON.stringify(payload);
    if (jobs.pending?.identity !== identity) jobs.pending = {identity, key: crypto.randomUUID()};
    // Never let an older poll erase a new submission error or re-enable
    // the previous file as though it belonged to the attempted request.
    delete jobs.current;
    automatic = !prepare.checked;
    run(null, payload, jobs.pending.key);
  }, {signal});
  async function saveFile() {
    const job = jobs.current;
    if (busy || !ready(job)) return render();
    busy = true;
    let notice = '';
    error.textContent = '';
    render('다운로드 중…');
    try {
      const blob = await download(job.job_id, signal);
      if (signal.aborted || jobs.current !== job || !ready(job)) return;
      const link = node('a');
      link.href = URL.createObjectURL(blob);
      link.download = `ipatlas-${job.job_id}.csv`;
      document.body.append(link);
      try {
        link.click();
        notice = '브라우저에 파일을 전달했습니다. 저장되지 않았다면 다운로드 목록과 차단 설정을 확인하세요.';
      } finally {
        link.remove();
        setTimeout(() => URL.revokeObjectURL(link.href), 1000);
      }
    } catch (err) {
      if (signal.aborted || jobs.current !== job) return;
      if (err?.code === 'EXPORT_EXPIRED' || err?.status === 410) job.budget.closed = 'EXPIRED';
      else if (err?.code === 'EXPORT_STALE') job.budget.closed = 'STALE';
      error.textContent = downloadError(err ?? {});
    } finally {
      if (!signal.aborted && jobs.current === job) {
        busy = false;
        render(notice);
      }
    }
  }
  save.addEventListener('click', saveFile, {signal});
  render();
}

const changes = {ASSIGN: '할당', RESERVE: '예약', RELEASE: '반납 유예', FINALIZE: '반납 확정', COMPENSATE: '보상 변경'};
const events = {REQUESTED: '요청', READY: '준비 완료', FAILED: '실패', DOWNLOADED: '다운로드'};

function validChange(row) {
  return integer(row?.audit_id) && uuid(row.change_id) &&
    (!Object.hasOwn(row, 'force') || (row.force === 'MANUAL_UNUSED' && ['RELEASE', 'FINALIZE'].includes(row.action))) &&
    [row.action, row.requester, row.approver, row.ticket, row.reason].every(text) &&
    utc(row.requested_at) && utc(row.approved_at) && integer(row.version) && integer(row.policy_version) &&
    known(allocation, row.before) && known(allocation, row.after) &&
    [row.before_department, row.after_department].every(value => value === null || text(value)) &&
    (row.published_at === null || utc(row.published_at)) && (row.release_id === null || uuid(row.release_id));
}

function validEvent(row) {
  const range = network(row?.cidr);
  const counted = row?.action === 'READY' || row?.action === 'DOWNLOADED';
  return integer(row?.id) && uuid(row.job_id) && text(row.actor) && known(events, row.action) &&
    utc(row.at) && range?.bits >= 16 && text(row.reason) &&
    (counted ? integer(row.row_count) && row.row_count <= range.end - range.first : row.row_count === null);
}

function auditEntry(row, address, stamp) {
  const entry = node('details');
  const title = address ? `${stamp(row.approved_at)} · ${row.force ? '강제 ' : ''}${known(changes, row.action) ? changes[row.action] : row.action} · ${row.ticket}` :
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
    if (!state.group_by && (!state.ip || allowed(session, 'audit', state.vrf, network(`${state.ip}/32`)))) {
      mountAudit(root, context, 'audit');
    }
    mountAudit(root, context, 'export-audit');
  }
  root.hidden = !root.childElementCount;
  return cleanup;
}
