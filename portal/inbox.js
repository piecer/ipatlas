// A list is a snapshot, never an approval receipt. Both entry points use the
// same checks and re-read each selection through the receipt dialog.
import {timeKey, utc} from './metrics.js';

const kinds = ['ASSIGN', 'RESERVE', 'RELEASE', 'FINALIZE', 'COMPENSATE'];
const states = {PENDING: '승인 대기', APPLIED: '적용 완료', EXPIRED: '기한 만료'};

function permitted(session, vrf, action) {
  return session.actions.includes(action) && (!session.grants ||
    session.grants.some(g => g.vrf === vrf && g.actions.includes(action)));
}

function entries(data, query, root, {session, node, stamp, actions, uuid, validIP, requireData, select}) {
  const {box, vrf} = query;
  const rows = data.items, token = data.next_cursor;
  requireData(data.vrf === vrf && data.box === box && utc(data.as_of) && Array.isArray(rows) &&
    rows.length <= 20 && (token === null || (rows.length === 20 && typeof token === 'string' &&
      /^[A-Za-z0-9_-]{43}$/.test(token) && token !== query.cursor)));
  const ids = new Set();
  return rows.map(row => {
    const done = row.decision;
    requireData(typeof row.change_id === 'string' && uuid.test(row.change_id) && !ids.has(row.change_id) &&
      validIP(row.ip) && kinds.includes(row.action) && typeof row.requester === 'string' &&
      (!Object.hasOwn(row, 'force') || (row.force === 'MANUAL_UNUSED' && ['RELEASE', 'FINALIZE'].includes(row.action))) &&
      /^[a-z][a-z0-9_-]{0,31}$/.test(row.requester) && utc(row.requested_at) && utc(row.expires_at) &&
      timeKey(row.requested_at) <= timeKey(data.as_of) && timeKey(row.requested_at) < timeKey(row.expires_at) &&
      (!query.from || timeKey(row.requested_at) >= timeKey(query.from)) &&
      (!query.to || timeKey(row.requested_at) < timeKey(query.to)) &&
      ['status', 'ip', 'action'].every(key => !query[key] || row[key] === query[key]));
    if (row.status === 'APPLIED') {
      requireData(done && Object.keys(done).length === 3 && typeof done.approver === 'string' &&
        /^(?:[a-z][a-z0-9_-]{0,31}|single:direct|practice:auto)$/.test(done.approver) &&
        done.approver !== row.requester && Number.isSafeInteger(done.audit_id) && done.audit_id > 0 &&
        utc(done.approved_at) && timeKey(done.approved_at) >= timeKey(row.requested_at) &&
        timeKey(done.approved_at) <= timeKey(data.as_of) && timeKey(done.approved_at) < timeKey(row.expires_at));
    } else {
      requireData(!Object.hasOwn(row, 'decision') &&
        row.status === (timeKey(row.expires_at) <= timeKey(data.as_of) ? 'EXPIRED' : 'PENDING'));
    }
    requireData(box === 'mine' ? row.requester === session.subject : row.requester !== session.subject &&
      (box === 'review' ? row.status === 'PENDING' : done?.approver === session.subject));
    ids.add(row.change_id);
    const entry = node('li'), button = node('button');
    button.dataset.status = row.status;
    button.append(node('strong', `${row.ip} · ${row.force ? '강제 ' : ''}${actions[row.action]}`), node('span', states[row.status]),
      node('small', `${session.single_operator ? '작업자' : '신청자'} ${row.requester} · ${stamp(row.requested_at)}`));
    if (done) {
      const by = done.approver === 'single:direct' ? '1인 직접 적용' :
        done.approver === 'practice:auto' ? '실습 즉시 적용' : `승인자 ${done.approver}`;
      button.append(node('small', `${by} · ${stamp(done.approved_at)} · 감사 번호 ${done.audit_id}`));
    } else button.append(node('small', `승인 기한 · ${stamp(row.expires_at)}`));
    button.append(node('code', row.change_id));
    button.onclick = () => {
      if (button.isConnected && !root.disabled) select(row, vrf);
    };
    entry.append(button);
    return entry;
  });
}

export function mountInbox(root, context) {
  const {session, vrf, api, begin, node, stamp} = context;
  const picker = node('select');
  picker.id = 'inbox-vrf';
  picker.append(...session.vrfs.map(v => new Option(v, v)));
  picker.value = vrf;
  const filter = node('label', '목록 VRF');
  filter.append(picker);
  const bar = node('div', '', 'inbox-tools');
  const status = node('p'), items = node('ol');
  status.id = 'inbox-status';
  status.setAttribute('role', 'status');
  status.tabIndex = -1;
  items.id = 'inbox-items';
  const mine = node('button', session.single_operator ? '내 변경' : '내 신청'), review = node('button', '승인 대기'), next = node('button', '다음 페이지');
  review.hidden = session.single_operator === true;
  mine.id = 'inbox-mine';
  review.id = 'inbox-review';
  next.id = 'inbox-next';
  bar.append(filter, mine, review);
  root.replaceChildren(bar, node('small', session.single_operator ? '개별 IP 변경만 표시합니다. 대역 변경은 IP 자원 관리에서 확인하세요.' :
    '개별 IP 신청만 표시합니다. 항목을 선택하면 상세 내용을 다시 조회합니다.'),
    status, items, next);
  root.hidden = false;
  root.disabled = false;

  const allowed = action => permitted(session, picker.value, action);
  function reset() {
    items.replaceChildren();
    status.textContent = '';
    next.hidden = true;
    next.onclick = null;
    mine.disabled = !allowed('request');
    review.disabled = !allowed('approve');
    for (const button of [mine, review]) button.setAttribute('aria-pressed', 'false');
    if (mine.disabled && review.disabled) status.textContent = '이 VRF에는 신청·승인 권한이 없습니다. 다른 VRF를 선택하세요.';
  }

  function load(box, cursor, restarted = false) {
    if (!picker.isConnected || root.disabled || !allowed(box === 'mine' ? 'request' : 'approve')) return;
    begin();
    const current = picker.value, control = box === 'mine' ? mine : review;
    control.setAttribute('aria-pressed', 'true');
    status.textContent = session.single_operator ? '개별 IP 변경을 조회하고 있습니다.' : '개별 IP 신청을 조회하고 있습니다.';
    if (cursor) status.focus();
    const params = {vrf: current, box};
    if (cursor) params.cursor = cursor;
    api('change', 'changes', params, data => {
      const rows = data.items, token = data.next_cursor;
      items.replaceChildren(...entries(data, params, root, context));
      const count = rows.length ? `이번 페이지 ${rows.length}건` : '표시할 요청이 없습니다.';
      status.textContent = (restarted ? '목록이 변경되어 처음부터 조회했습니다. ' : '') +
        `${current} · ${control.textContent} · ${count} · ${stamp(data.as_of)} 기준`;
      next.hidden = !token;
      if (token) next.onclick = () => load(box, token);
    }, (error, code) => {
      if (cursor && code === 'CURSOR_STALE') return load(box, null, true);
      status.textContent = error + ' 목록 버튼을 눌러 다시 조회하세요.';
    });
  }
  picker.onchange = () => { if (picker.isConnected && !root.disabled) begin(); };
  mine.onclick = () => load('mine');
  review.onclick = () => load('review');
  reset();
  return {reset};
}

// Local calendar days include the selected end date. The API accepts [from, to) in UTC.
function dayBoundary(input, end) {
  if (input.validity.badInput) return null;
  if (!input.value) return '';
  const midnight = Date.parse(input.value + 'T00:00:00+09:00');
  const value = new Date(midnight + (end ? 86400000 : 0)).toJSON()?.replace('.000Z', 'Z');
  return utc(value) ? value : null;
}

export function mountRequests(root, context) {
  const {vrf, session, api, cancel, actions, stamp, validIP, openMap} = context;
  root.replaceChildren(document.getElementById('request-center').content.cloneNode(true));
  root.hidden = false;
  const field = id => root.querySelector('#requests-' + id);
  const mine = field('mine'), review = field('review'), approved = field('approved');
  const form = field('filters'), status = field('status'), items = field('items'), next = field('next');
  const tabs = {mine, review, approved};
  const direct = session.single_operator;
  mine.hidden = !permitted(session, vrf, 'request');
  review.hidden = approved.hidden = direct || !permitted(session, vrf, 'approve');
  field('new').hidden = mine.hidden || !session.write_enabled;
  field('new').onclick = () => { if (form.isConnected) openMap(); };
  if (direct) {
    field('new').textContent = '주소 탐색에서 변경 →';
    mine.textContent = '내 변경';
  }
  field('guide').textContent = (session.write_enabled ? '' : '읽기 전용입니다. ') + (direct ?
    '1인 운영에서 직접 적용한 내역입니다. 대역 변경은 IP 자원 관리에서 확인하세요.' :
    '신청 → 다른 담당자 검토 → 승인 시 적용. 신규 신청은 최대 24시간 이내에 처리하세요. 예약 시작이나 사용 종료가 더 빠르면 먼저 마감됩니다.');
  for (const key of kinds) field('action').add(new Option(actions[key], key));
  for (const [key, label] of Object.entries(states)) field('state').add(new Option(label, key));
  let box;
  const pending = new Set();

  function clear(message) {
    cancel('requests');
    pending.clear();
    next.hidden = true;
    next.onclick = null;
    items.replaceChildren();
    status.textContent = message;
  }

  function load(cursor, restarted = false) {
    if (!form.isConnected || !box) return;
    clear('요청을 조회하고 있습니다.');
    if (cursor) status.focus();
    const ip = field('ip').value.trim(), action = field('action').value;
    const from = dayBoundary(field('from'), false), to = dayBoundary(field('to'), true);
    if (ip && !validIP(ip)) return clear('IPv4 주소 하나를 입력하세요.');
    if (from === null || to === null || (from && to && from >= to)) return clear('신청일 시작과 끝 날짜를 확인하세요.');
    const params = {vrf, box};
    for (const [key, value] of Object.entries({ip, action, status: field('state').value, from, to, cursor})) {
      if (value) params[key] = value;
    }
    api('requests', 'changes', params, data => {
      const rows = entries(data, params, root, context);
      for (const row of data.items) if (row.status === 'PENDING') pending.add(row.change_id);
      items.replaceChildren(...rows);
      const count = rows.length ? `이번 페이지 ${rows.length}건 · 신청일 최신순` : '조건에 맞는 요청이 없습니다.';
      status.textContent = (restarted ? '목록이 변경되어 처음부터 조회했습니다. ' : '') +
        `${vrf} · ${count} · ${stamp(data.as_of)} 기준`;
      if (data.next_cursor) {
        next.hidden = false;
        next.onclick = () => load(data.next_cursor);
      }
    }, (message, code) => {
      if (cursor && code === 'CURSOR_STALE') return load(null, true);
      status.textContent = message + ' 조건을 확인한 후 다시 조회하세요.';
    });
  }

  function choose(key) {
    if (!form.isConnected || tabs[key].hidden) return;
    box = key;
    for (const [name, tab] of Object.entries(tabs)) tab.setAttribute('aria-pressed', String(name === box));
    field('state').disabled = key !== 'mine';
    field('state').value = {mine: '', review: 'PENDING', approved: 'APPLIED'}[key];
    field('help').textContent = {
      mine: direct ? '항목을 선택해 적용 결과를 확인하세요.' : '본인 신청은 승인할 수 없습니다. 만료된 건은 현재 주소 상태를 확인하고 다시 신청하세요.',
      review: '다른 사람의 미처리 신청입니다. 항목을 열어 대상·사유·기한을 확인하세요. 조회만으로 승인되지 않습니다.',
      approved: '내가 승인한 요청입니다. 승인 시각과 감사 번호를 확인할 수 있습니다.',
    }[key];
    load();
  }
  for (const [key, tab] of Object.entries(tabs)) tab.onclick = () => choose(key);
  form.oninput = () => clear('조회 조건이 변경되었습니다. 조회를 눌러 주세요.');
  form.onsubmit = event => { event.preventDefault(); load(); };
  field('reset').onclick = () => { form.reset(); choose(box); };
  if (mine.hidden && review.hidden) {
    form.hidden = true;
    status.textContent = '이 VRF에는 신청·승인 권한이 없습니다. 다른 VRF를 선택하세요.';
  } else choose(mine.hidden ? 'review' : 'mine');
  return {
    refresh: () => load(),
    settled(id) { if (pending.has(id)) load(); },
    invalidate: () => clear('요청 또는 조회 권한이 변경됐습니다. 목록을 다시 조회하세요.'),
    destroy() { clear(''); root.replaceChildren(); root.hidden = true; },
  };
}
