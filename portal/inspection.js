// A single department, up to one /16 of block counts and one live /24 at a time.
import {aggregate, micros, utc, validateEvidence} from './metrics.js';

const fields = {department: 'department_code', managing: 'managing_department_code', using: 'using_department_code'};
export const allocation = {ASSIGNED: '할당', RESERVED: '예약', BLOCKED: '할당 제외', FREE: '미할당'};
export const activity = {SEEN: '관측', QUIET: '미관측', UNKNOWN: '판정 불가'};
const coverageChecks = new Map([
  ['NO_SCOPE', ['필수 범위 미등록', '필수 관측 범위 등록 여부를 확인하세요.']],
  ['COVERAGE_GAP', ['수집 공백', '최근 30일의 수집 보고에서 누락 구간을 확인하세요.']],
  ['STALE', ['수집 기한 초과', '마지막 정상 구간의 종료 시각과 허용 지연을 확인하세요.']],
  ['OUTAGE', ['수집 장애', '장애 구간이 모두 복구됐는지 확인하세요.']],
  ['DELAYED', ['수집 지연', '지연된 자료가 모두 도착했는지 확인하세요.']],
  ['SAMPLED', ['표본 수집', '표본 수집 구간에 전체 기록이 있는지 확인하세요.']],
  ['INVALID', ['수집 오류', '수집 오류와 격리 내역을 확인하세요.']],
]);

export function coverageCheck(code) {
  const [label, advice] = coverageChecks.get(code) ?? [];
  return advice ? {code, label, advice} : {code: null, advice: '운영자에게 VRF와 IP, 조회 기준 시각을 알려 주세요.'};
}

const reasons = {
  assignedQuiet: ['미사용 검토', 'ASSIGNED', 'QUIET', [
    ['사용 부서 담당자', '30일 미관측만으로 미사용을 단정하지 말고 실제 사용 여부를 확인하세요.'],
    ['관리 부서 담당자', '보호·의존성과 예약 일정을 확인한 뒤 반납을 검토하세요.'],
  ]],
  freeQuiet: ['미할당 · 미관측', 'FREE', 'QUIET', '신규 배정 전에 예정 구간과 보호 정책을 확인하세요. 미관측만으로 가용 주소가 되지 않습니다.'],
  assignedUnknown: ['할당 · 판정 불가', 'ASSIGNED', 'UNKNOWN', '수집 공백을 먼저 확인하세요. 미사용으로 판정하지 않습니다.'],
  freeSeen: ['미할당 · 관측', 'FREE', 'SEEN', [
    ['네트워크 담당자', '관측 시각·출처를 이전 할당 이력과 대조하세요.'],
    ['관리 부서 담당자', '실제 사용처와 예약 일정을 확인할 때까지 배정을 보류하세요.'],
  ]],
  freeUnknown: ['미할당 · 판정 불가', 'FREE', 'UNKNOWN', '수집이 불완전합니다. 사용 여부를 먼저 확인하세요.'],
  assignedSeen: ['할당 · 관측', 'ASSIGNED', 'SEEN', '사용 증거가 현재 할당 기간에 속하는지 확인하세요.'],
  RESERVED: ['예약', 'RESERVED', '', '예약 기간과 사용 계획을 확인하세요.'],
  BLOCKED: ['제외 · 유예 포함', 'BLOCKED', '', '반납 유예는 확정 승인 전까지 계속 제외됩니다.'],
  coverage: ['수집 불완전 · 현재 원장', '', '', '집계 수는 해당 대역의 부서 주소 수입니다. 아래 목록은 수집이 불완전한 주소 중 최근 관측 기록이 있는 IP를 먼저 보여 줍니다.'],
};
const $ = id => document.getElementById(id);
const fmt = n => n.toLocaleString('ko-KR');

// Age only the displayed generation. A timer is not a server read or a session renewal.
export function showPublication(target, label, lagSeconds, receivedAt, advice = '새로고침 후 세대를 확인하세요.') {
  const age = document.createElement('span'), warning = document.createElement('strong');
  warning.className = 'publication-warning';
  warning.setAttribute('role', 'status');
  target.replaceChildren(label + ' · 집계 지연 약 ', age, warning);
  function update() {
    const lag = lagSeconds + (performance.now() - receivedAt) / 1000;
    age.textContent = `${fmt(Math.ceil(lag))}초`;
    // Announce the transition once, not every second.
    if (lag > 300 && !warning.textContent) warning.textContent = `5분 초과 · ${advice}`;
  }
  update();
  const timer = setInterval(update, 1000);
  document.addEventListener('visibilitychange', update);
  return () => {
    clearInterval(timer);
    document.removeEventListener('visibilitychange', update);
    if (age.parentNode === target) target.replaceChildren();
  };
}

function evidence(row, flags, stamp) {
  const notes = [];
  if (row.release_hold) notes.push('유예 · ' + stamp(row.release_hold.eligible_at) + '부터 재검증');
  if (!flags) notes.push('보호 정보 미확인');
  if (flags?.protected) notes.push('보호·의존성 차단');
  if (row.future_reserved) notes.push('향후 예약');
  else if (flags?.scheduled) notes.push('예정 구간 있음');
  else if (!flags) notes.push('일정 미확인');
  if (!row.covered) notes.push('수집 불완전');
  if (row.reason === 'PREVIOUS_ALLOCATION') notes.push('이전 할당 중 관측');
  else if (row.activity === 'SEEN') notes.push('최근 관측');
  return notes.join(' · ') || '담당자 확인 필요';
}

export function reviewBlock({validateRow, inside}, data, query) {
  if (data.vrf !== query.vrf || data.next_cursor !== null || !Array.isArray(data.items) || data.items.length > 256) {
    throw new Error('Incomplete block');
  }
  const unique = new Set(), flags = new Map();
  for (const row of data.items) {
    validateRow(row, query.vrf);
    if (!inside(row.ip, query.cidr) || unique.has(row.ip) || (query.allocation && row.allocation !== query.allocation) ||
        (query.activity && query.activity !== row.activity)) {
      throw new Error('Invalid review address');
    }
    unique.add(row.ip);
  }
  if (query.review) {
    if (!Array.isArray(data.restrictions) || data.restrictions.length > unique.size) throw new Error('Invalid flags');
    for (const entry of data.restrictions) {
      if (!unique.has(entry.ip) || flags.has(entry.ip) || typeof entry.protected !== 'boolean' ||
          typeof entry.scheduled !== 'boolean') throw new Error('Invalid restriction');
      flags.set(entry.ip, entry);
    }
  }
  return flags;
}

function renderAddresses(context, data, query, key, basis, snapshotCount, field) {
  const {node, stamp, inspect} = context;
  const coverage = field === 'coverage';
  const flags = reviewBlock(context, data, query);
  if (data.items.some(row => !Object.hasOwn(row, fields[basis]))) throw new Error('Missing department');
  // The address API filters effective departments, not managing or using roles.
  // Match the public, already masked code on the complete authorized block.
  const members = data.items.filter(row => row[fields[basis]] === key);
  const rows = coverage ? members.filter(row => !row.covered)
    .sort((a, b) => Number(b.activity === 'SEEN') - Number(a.activity === 'SEEN')) : members;
  if (field === 'assignedQuiet' || field === 'freeSeen') {
    if (!utc(data.as_of)) throw new Error('Invalid review time');
    const at = micros(data.as_of);
    for (const row of rows) validateEvidence(row, at);
  }
  const table = node('table'), head = table.createTHead().insertRow(), body = table.createTBody();
  table.setAttribute('aria-label', '검토 IP와 근거');
  for (const title of ['IP 상세', '용도', '유효 시작 · KST', '마지막 관측 · KST', '확인 사항']) {
    const th = node('th', title);
    th.scope = 'col';
    head.append(th);
  }
  const date = value => value ? stamp(value).slice(0, 10) : '기록 없음';
  for (const row of rows) {
    const tr = body.insertRow(), button = node('button', row.ip, 'mono'), flag = flags.get(row.ip);
    button.onclick = () => { if (button.isConnected) inspect(row.ip); };
    const address = tr.insertCell();
    address.append(button);
    const notes = node('td', evidence(row, flag, stamp), flag?.protected || flag?.scheduled || row.future_reserved ? 'denied' : '');
    if (coverage) {
      const {code, advice} = coverageCheck(row.coverage_reason);
      address.append(node('small', `${allocation[row.allocation]} · ${activity[row.activity]}`));
      notes.append(node('small', code ? `${code} · ${advice}` : advice, 'coverage-advice'));
    }
    tr.append(node('td', row.purpose || '—'), node('td', date(row.valid_from)), node('td', date(row.last_seen)), notes);
  }
  const summary = [`현재 원장 판단 기준 ${stamp(data.as_of)}`];
  if (coverage) {
    summary.push(`부서 주소 ${members.length}개`);
    if (members.length) {
      summary.push(`수집 불완전 ${rows.length}개`, `그중 관측 ${rows.filter(r => r.activity === 'SEEN').length}개`);
    } else summary.push('수집 상태 확인 불가');
  } else summary.push(`${rows.length}개`);
  if (snapshotCount !== members.length) summary.push(`집계 ${snapshotCount}개와 다릅니다. 최신 이력을 확인하세요.`);
  if (rows.length) summary.push('IP를 누르면 현재 원장을 다시 조회합니다.');
  const rule = $('review-rule'), advice = reasons[field][3];
  if (typeof advice === 'string') rule.textContent = advice;
  else if (rows.length) {
    for (const [role, check] of advice) {
      if (rule.hasChildNodes()) rule.append(node('br'));
      rule.append(node('strong', `${role}: `), check);
    }
  }
  $('plan-live-time').textContent = summary.join(' · ');
  const empty = coverage && members.length ? '조회한 부서 주소 중 수집이 불완전한 주소가 없습니다.' : '현재 조건에 맞는 주소가 없습니다.';
  $('plan-addresses').replaceChildren(rows.length ? table : node('p', empty));
  $('plan-addresses').scrollTop = 0;
  if (coverage && rows.length) {
    // Only offer the visible gaps after public department matching, never the entire block.
    context.appendCoverageHandoff($('plan-handoff'), data.vrf, data.as_of, {ips: rows.map(row => row.ip)});
  }
}

export function openInspection(context, {vrf, basis, range, key, label, snapshot, group}) {
  const {api, cancel, stamp, session} = context;
  const dialog = $('inspection-template').content.firstElementChild.cloneNode(true);
  (context.root ?? $('planning')).append(dialog);
  const reason = $('plan-reason'), blocks = $('plan-block'), status = $('plan-live-time');
  const reload = $('plan-reload');
  $('plan-addresses').setAttribute('aria-describedby', 'review-rule plan-live-time');
  let stopClock;
  function close() {
    stopClock?.();
    if (!dialog.isConnected) return;
    cancel('plan-blocks');
    cancel('plan-ips');
    dialog.close();
    dialog.remove();
  }
  $('close-inspect').onclick = close;
  dialog.oncancel = event => { event.preventDefault(); close(); };
  $('inspection-title').textContent = `${vrf} / ${label} · 주소 검토`;
  status.textContent = '조건별 대역을 확인하고 있습니다.';
  dialog.showModal();
  const fail = message => {
    status.textContent = message;
    reload.removeAttribute('aria-disabled');
  };
  api('plan-blocks', 'rollups', {vrf, cidr: range, group_by: 'block', filter_role: basis, department_code: key ?? '-'}, (data, receivedAt) => {
    const {keys, groups, totals} = aggregate(data, vrf, 'block');
    const latest = data.generation !== snapshot.generation;
    if (keys.some(cidr => !cidr.startsWith(range.split('.').slice(0, 2).join('.') + '.')) ||
        data.generation < snapshot.generation || (!latest && (data.as_of !== snapshot.as_of ||
          Object.keys(group).some(field => group[field] !== totals[field])))) throw new Error('Inconsistent rollup');
    const label = `${range} · 집계 기준 ${stamp(data.as_of)} · 세대 ${data.generation}` +
      (latest ? ' · 비교표 이후 새 집계입니다. 이 창은 새 집계 기준입니다.' : '');
    stopClock = showPublication($('plan-snapshot'), label, data.lag_seconds, receivedAt,
      '창을 닫고 비교표를 새로고침하세요.');
    if (!totals.total) return fail('새 집계에 이 부서의 주소가 없습니다. 비교표를 새로고침하세요.');
    for (const [field, [title]] of Object.entries(reasons)) {
      if (field === 'coverage') reason.add(new Option(title, field));
      else if (totals[field]) reason.add(new Option(`${title} · ${fmt(totals[field])}개`, field));
    }
    // Published groups contain activity, not collection completeness.
    const count = cidr => groups.get(cidr)[reason.value === 'coverage' ? 'total' : reason.value];
    function read() {
      if (!dialog.isConnected) return;
      const cidr = blocks.value, field = reason.value, [, state, observed] = reasons[field];
      const query = {vrf, cidr};
      if (state) query.allocation = state;
      if (observed) query.activity = observed;
      if (basis === 'department') query.department_code = key ?? '-';
      if (session.actions.includes('request')) query.review = 'true';
      reload.setAttribute('aria-disabled', 'true');
      $('review-rule').replaceChildren();
      $('plan-handoff').replaceChildren();
      $('plan-addresses').replaceChildren();
      status.textContent = '현재 원장을 확인하고 있습니다.';
      const snapshotCount = count(cidr);
      api('plan-ips', 'addresses', query, page => {
        renderAddresses(context, page, query, key, basis, snapshotCount, field);
        reload.removeAttribute('aria-disabled');
      }, fail);
    }
    function choose() {
      if (!dialog.isConnected) return;
      const field = reason.value, previous = blocks.value, coverage = field === 'coverage';
      const options = keys.filter(count).sort((a, b) => count(b) - count(a));
      blocks.replaceChildren(...options.map(cidr => new Option(`${cidr} · ${coverage ? '전체 ' : ''}${fmt(count(cidr))}개`, cidr)));
      if (coverage && options.includes(previous)) blocks.value = previous;
      read();
    }
    $('inspection-controls').hidden = false;
    reason.onchange = choose;
    blocks.onchange = read;
    reload.onclick = () => { if (reload.getAttribute('aria-disabled') !== 'true') read(); };
    choose();
  }, fail);
  return close;
}
