// Published counts and one current /24. No client-side enumeration of a /16.
import {candidateRuns, changeCombinations, comparisonFields, dashboardModel, evidenceChanges, evidenceWindow,
  ledgerTimelineModel, validLabel, timelineWindow, timelineZoom, verificationModel, zoomByType} from './metrics.js';
import {activity, allocation, coverageCheck, openInspection, reviewBlock, showPublication} from './inspection.js';

const $ = id => document.getElementById(id);
const fmt = n => n.toLocaleString('ko-KR');
const pct = (n, d) => d ? (100 * n / d).toFixed(1) + '%' : '—';
const used = g => g.ASSIGNED + g.RESERVED;
const occupancy = g => pct(used(g), g.total - g.BLOCKED);
const region = cidr => cidr.split('.').slice(0, 2).join('.') + '.0.0/16';
const host = row => Number(row.ip.split('.').at(-1));
const inventory = {ASSIGNED: '할당', RESERVED: '예약', FREE: '미할당', BLOCKED: '제외'};
const observed = {assignedSeen: '관측', assignedQuiet: '미관측', assignedUnknown: '판정 불가'};
const signals = {
  freeQuiet: ['신규 배정 검토', '미할당 · 미관측', 'FREE', 'QUIET'],
  assignedQuiet: ['수거 검토', '할당 · 30일 미관측', 'ASSIGNED', 'QUIET'],
  freeSeen: ['사용처 조사', '미할당 · 관측', 'FREE', 'SEEN'],
  UNKNOWN: ['판정 불가', '수집 불완전 · 관측 제외', '', 'UNKNOWN'],
};
const states = {assignedSeen: '할당·관측', assignedQuiet: '할당·미관측', check: '배정 검토',
  freeSeen: '미할당·관측', UNKNOWN: '판정 불가', held: '예약·보호', BLOCKED: '제외', unverified: '미확인'};

function bar(node, group, labels) {
  const track = node('span', '', 'dash-track');
  track.setAttribute('aria-hidden', 'true');
  for (const key of Object.keys(labels)) {
    if (!group[key]) continue;
    const mark = node('i');
    mark.dataset.tone = key;
    mark.style.flexGrow = group[key];
    track.append(mark);
  }
  return track;
}

function legend(node, target, labels, group) {
  for (const [key, label] of Object.entries(labels)) {
    const item = node('span', label);
    item.dataset.tone = key;
    if (group) item.append(node('b', fmt(group[key])));
    target.append(item);
  }
}

function summary(node, g) {
  $('dash-total').textContent = fmt(g.total);
  const ring = $('dash-ring');
  ring.style.setProperty('--fill', occupancy(g) === '—' ? '0%' : occupancy(g));
  ring.append(node('strong', occupancy(g)), node('span', '점유율'));
  $('dash-composition').append(bar(node, g, inventory));
  legend(node, $('dash-legend'), inventory, g);
  for (const [key, [title, hint]] of Object.entries(signals)) {
    const card = node('button');
    card.dataset.signal = key;
    card.dataset.tone = key;
    card.append(node('span', title), node('strong', fmt(g[key])), node('small', hint));
    $('dash-signals').append(card);
  }
}

function pager(node, target, page, length, size, change) {
  target.replaceChildren();
  if (length <= size) return;
  const prev = node('button', '이전'), next = node('button', '다음');
  prev.disabled = page === 0;
  next.disabled = (page + 1) * size >= length;
  prev.onclick = () => change(page - 1);
  next.onclick = () => change(page + 1);
  target.append(prev, node('span', `${page + 1} / ${Math.ceil(length / size)}`), next);
}

function teams(context, {keys, names, groups}, snapshot, draft) {
  const {node, navigate} = context, {vrf, cidr: range} = snapshot;
  const sort = $('dash-sort'), list = $('dash-team-list');
  const name = key => names.has(key) ? `${names.get(key)} · ${key}` : key ?? '미지정';
  const largest = Math.max(1, ...keys.map(key => groups.get(key).ASSIGNED));
  let close;
  legend(node, $('dash-team-key'), observed);
  function inspect(key) {
    close?.();
    close = openInspection(context, {vrf, range, key, label: name(key), snapshot, group: groups.get(key), basis: 'department'});
  }
  function draw(page) {
    const ratio = sort.value === 'ratio';
    const score = g => ratio ? (g.ASSIGNED ? g.assignedQuiet / g.ASSIGNED : -1) : g[sort.value];
    const ranked = [...keys].sort((a, b) => score(groups.get(b)) - score(groups.get(a)));
    list.replaceChildren();
    for (const key of ranked.slice(page * 8, page * 8 + 8)) {
      const g = groups.get(key), label = name(key);
      const row = node('button'), track = bar(node, g, observed);
      row.dataset.team = key ?? '';
      track.style.width = `${100 * g.ASSIGNED / (ratio ? g.ASSIGNED || 1 : largest)}%`;
      row.append(node('b', label), track, node('strong', `할당 ${fmt(g.ASSIGNED)}`),
        node('span', `미관측 ${fmt(g.assignedQuiet)} · ${pct(g.assignedQuiet, g.ASSIGNED)}`),
        node('small', `관측 ${fmt(g.assignedSeen)} · 판정 불가 ${fmt(g.assignedUnknown)}`));
      row.disabled = key === '-';
      row.onclick = () => { if (row.isConnected && !row.disabled) inspect(key); };
      list.append(row);
    }
    pager(node, $('dash-team-pages'), page, keys.length, 8, draw);
  }
  if (draft.sort) sort.value = draft.sort;
  sort.onchange = () => { draft.sort = sort.value; draw(0); };
  $('dash-plan').onclick = () => navigate({view: 'plan', basis: 'managing', range});
  draw(0);
  return {close: () => close?.(), name, inspect};
}

function priorities(node, {departments, totals, blocks}, team) {
  const panel = $('dash-priority');
  function action(key, title, hint, go) {
    const button = node('button');
    button.dataset.tone = key;
    button.append(node('b', title), node('span', hint));
    button.onclick = () => { if (button.isConnected) go(); };
    panel.append(button);
  }
  const {keys, groups} = departments;
  const first = [...keys].filter(k => k !== '-' && groups.get(k).assignedQuiet)
    .sort((a, b) => groups.get(b).assignedQuiet - groups.get(a).assignedQuiet)[0];
  if (first !== undefined) {
    const n = groups.get(first).assignedQuiet;
    action('assignedQuiet', `${team.name(first)} 수거 검토`,
      `할당 중 최근 30일 미관측 ${fmt(n)}개 · 전체 수거 검토의 ${pct(n, totals.assignedQuiet)}입니다. 사용 여부와 보호 사유를 확인하세요.`,
      () => team.inspect(first));
  }
  for (const [key, hint] of [['freeSeen', '현재 미할당이지만 관측 이력이 있습니다. 이전 할당과 관측 시각을 대조하세요.'],
    ['UNKNOWN', '발행 당시 수집 요건 미충족 · 미사용으로 판단하지 말고 현재 원장을 확인하세요.']]) {
    if (!totals[key]) continue;
    const top = blocks.reduce((a, b) => b[key] > a[key] ? b : a);
    action(key, `${signals[key][0]} · ${top.key}`, `${top[key]}개 주소 · ${hint}`,
      () => $('dash-signals').querySelector(`[data-signal=${key}]`).click());
  }
  if (!panel.childElementCount) panel.append(node('p', '발행 집계에 우선 검토할 항목이 없습니다.'));
}

function stateOf(row, flag, candidates) {
  if (row.activity === 'UNKNOWN') return 'UNKNOWN';
  if (row.allocation === 'BLOCKED') return 'BLOCKED';
  if (row.allocation === 'RESERVED') return 'held';
  if (row.allocation === 'ASSIGNED') return row.activity === 'SEEN' ? 'assignedSeen' : 'assignedQuiet';
  if (row.activity === 'SEEN') return 'freeSeen';
  if (row.future_reserved || flag?.protected || flag?.scheduled) return 'held';
  return candidates.has(row) ? 'check' : 'unverified';
}

// Preserve physical positions (including invisible holes), with a single tab stop.
function addressGrid({node, openMap}, cidr, items, flags, runs) {
  const grid = $('dash-grid'), cells = new Map(), candidates = new Set(runs.flat());
  const hover = $('dash-hover'), moves = {ArrowLeft: -1, ArrowRight: 1, ArrowUp: -16, ArrowDown: 16};
  const neutral = '끝자리를 누르면 IP 상세로 이동합니다. 빈칸은 조회 결과가 없습니다.';
  let focused = -1;
  for (const row of items) {
    const n = host(row), cell = node('button', n), flag = flags.get(row.ip);
    const state = stateOf(row, flag, candidates);
    cell.dataset.host = n;
    cell.dataset.state = state;
    cell.dataset.tone = state;
    cell.title = [row.ip, inventory[row.allocation], {QUIET: '미관측', SEEN: '관측', UNKNOWN: '판정 불가'}[row.activity],
      row.department_code, row.future_reserved ? '향후 예약' : flag?.scheduled ? '예정 구간' : '',
      flag?.protected ? '보호' : '', state === 'unverified' ? '제한 또는 관리 부서 미확인' : ''].filter(Boolean).join(' · ');
    if (!row.covered) {
      cell.dataset.gap = 'true';
      cell.title += ' · 수집 불완전';
    }
    cell.setAttribute('aria-label', cell.title);
    cell.tabIndex = cells.size ? -1 : 0;
    cell.onmouseenter = () => {
      if (cell.isConnected && !grid.contains(document.activeElement)) hover.textContent = cell.title;
    };
    cell.onfocus = () => {
      if (!cell.isConnected) return;
      focused = n;
      grid.querySelector('[tabindex="0"]').tabIndex = -1;
      cell.tabIndex = 0;
      hover.textContent = cell.title;
    };
    cell.onblur = event => {
      if (!cell.isConnected || grid.contains(event.relatedTarget)) return;
      hover.textContent = grid.querySelector('button:hover')?.title ?? neutral;
    };
    cell.onkeydown = event => {
      if (!Object.hasOwn(moves, event.key)) return;
      event.preventDefault();
      const step = moves[event.key];
      for (let i = n + step; i >= 0 && i < 256; i += step) {
        if (cells.has(i)) return cells.get(i).focus();
      }
    };
    cell.onclick = () => { if (cell.isConnected) openMap(cidr, '', '', row.ip); };
    cells.set(n, cell);
  }
  grid.replaceChildren(...Array.from({length: 256}, (_, i) => cells.get(i) || node('span')));
  hover.textContent = neutral;
  legend(node, $('dash-colors'), states);
  // Coverage is independent of the mutually exclusive activity buckets above.
  const gaps = items.filter(row => !row.covered);
  if (gaps.length) {
    const group = $('dash-coverage');
    group.append(node('small', '다음 IP →'));
    function shortcut(label, matches) {
      if (!matches.length) return;
      const jump = node('button', `${label} ${matches.length}개`);
      jump.setAttribute('aria-controls', grid.id);
      jump.onclick = () => {
        if (!jump.isConnected) return;
        const next = matches.find(row => host(row) > focused) || matches[0];
        cells.get(host(next)).focus();
      };
      group.append(jump);
    }
    shortcut('수집 불완전', gaps);
    shortcut('그중 관측', gaps.filter(row => row.activity === 'SEEN'));
  }
  return cells;
}

function proposal(node, cells, runs, demand, unverified) {
  const target = $('dash-proposal');
  target.replaceChildren();
  for (const cell of cells.values()) delete cell.dataset.match;
  if (!demand) return;
  const best = runs[0];
  if (!best || best.length < demand) {
    if (unverified) {
      target.append(node('b', '배정 전 확인 필요'), node('p', '보호 정책 또는 관리 부서가 확인되지 않은 주소는 연속 구간으로 제안하지 않습니다.'));
      return;
    }
    target.append(node('b', `연속 ${demand}개 검토 구간 없음`),
      node('p', `같은 관리 부서 내 최장 ${best?.length || 0}개 · 보호·예정 주소 제외`));
    return;
  }
  const chosen = best.slice(0, demand);
  for (const row of chosen) cells.get(host(row)).dataset.match = 'true';
  const label = chosen[0].ip + (demand > 1 ? ` – ${chosen.at(-1).ip}` : '');
  const jump = node('button', label, 'mono');
  jump.onclick = () => cells.get(host(chosen[0])).click();
  target.append(node('b', `연속 ${demand}개 검토 · 관리 ${chosen[0].managing_department_code}`), jump,
    node('p', '보호·예정 주소 제외 · 배정 전 사용 여부와 정책을 다시 확인하세요.'));
}

const issueLabels = {MISSING: '발행 누락', UNEXPECTED: '예상 외 발행', DUPLICATE: '중복 소속',
  CHANGED: '항목 차이', HISTORY_INCOMPLETE: '이력 부족으로 제외'};

function verificationList(node, render, prefix = '', beforeDraw) {
  const list = node('ul'), pages = node('div', '', 'dash-pages');
  const prev = node('button', '이전'), next = node('button', '다음'), counter = node('span');
  if (prefix) {
    prev.setAttribute('aria-label', `${prefix} 이전`);
    next.setAttribute('aria-label', `${prefix} 다음`);
  }
  counter.setAttribute('role', 'status');
  pages.append(prev, counter, next);
  const size = 8;
  let rows, page;
  function draw(index) {
    beforeDraw?.();
    page = index;
    list.replaceChildren(...rows.slice(index * size, (index + 1) * size).map(render));
    list.hidden = !rows.length;
    pages.hidden = rows.length <= size;
    counter.textContent = rows.length ? `${page + 1} / ${Math.ceil(rows.length / size)}` : '';
    prev.disabled = !page;
    next.disabled = (page + 1) * size >= rows.length;
  }
  prev.onclick = () => { draw(page - 1); if (prev.disabled) next.focus(); };
  next.onclick = () => { draw(page + 1); if (next.disabled) prev.focus(); };
  function reveal(row) {
    const index = rows.indexOf(row);
    if (index < 0) return;
    draw(Math.floor(index / size));
    return list.children[index % size];
  }
  return {list, pages, reveal, currentPage: () => page, show(subset, index = 0) { rows = subset; draw(index); }};
}

function issueAddress({node, openMap, exactStamp}, row, instant, action) {
  if (row.ledger_status !== 'COMPLETE') return node('b', row.ip, 'mono');
  const link = node('button', row.ip, 'mono');
  link.setAttribute('aria-label', `${row.ip} · ${action} · ${exactStamp(instant)}`);
  link.onclick = () => { if (link.isConnected) openMap(`${row.ip}/32`, '', '', row.ip, instant); };
  return link;
}

function issueFacts(row, label) {
  const facts = [label];
  if (row.reason === 'DUPLICATE') facts.push(`발행 그룹 ${row.published_memberships}개`);
  if (row.ledger_status === 'ABSENT') facts.push('원장에 없음');
  if (row.ledger_status === 'INCOMPLETE' && row.published_memberships) facts.push('이력 불완전');
  facts.push(...row.changed_fields.map(key => comparisonFields[key]));
  return facts.join(' · ');
}

function persistentFilters(node, {rows, groups, fields}, list, show) {
  const panel = node('div', '', 'verify-triage'), filters = node('div', '', 'verify-filters');
  const hint = node('p', '', 'dash-help');
  hint.setAttribute('role', 'status');
  panel.setAttribute('role', 'group');
  panel.setAttribute('aria-label', '지속 차이 점검');
  panel.hidden = true;
  const advice = {
    DUPLICATE: '같은 IP가 여러 발행 그룹에 포함된 경위를 확인하세요.',
    UNEXPECTED: '발행 시점에 주소 등록과 부서 이력이 있었는지 확인하세요.',
    MISSING: '발행에서 빠진 주소의 등록 시각과 소급 정정 여부를 확인하세요.',
    CHANGED: '이번 발행 시각의 원장에서 표시된 항목을 확인하세요.',
  };
  function filter(label, subset, help) {
    const button = node('button', `${label} ${subset.length}개`);
    button.setAttribute('aria-controls', list.id);
    button.setAttribute('aria-pressed', 'false');
    function activate() {
      for (const child of filters.querySelectorAll('button')) child.setAttribute('aria-pressed', String(child === button));
      list.setAttribute('aria-label', `지속 차이 · ${label}`);
      hint.textContent = help;
      show(subset);
    }
    button.onclick = activate;
    filters.append(button);
    return activate;
  }
  const all = filter('전체', rows, '발행 그룹 구성을 먼저 점검합니다. 밑줄 친 IP는 이번 발행 시점의 원장으로 연결됩니다.');
  let priority;
  for (const [key, subset] of groups) {
    const activate = filter(issueLabels[key], subset, advice[key]);
    priority ??= {activate, first: subset[0]};
  }
  if (fields.size) {
    filters.append(node('span', '다른 항목 · IP 중복 가능'));
    for (const [key, subset] of fields) filter(comparisonFields[key], subset, advice.CHANGED);
  }
  panel.append(node('b', '지속 차이 · 이번 유형'), filters, hint);
  return {panel, all, priority};
}

function ledgerLabel(key, value) {
  return key === 'activity' ? activity[value] : key === 'allocation' ? allocation[value] : value ?? '미지정';
}

function ledgerTable(node, rows) {
  const table = node('table');
  table.setAttribute('aria-label', '발행 시점과 현재 원장 값');
  const header = table.createTHead().insertRow(), body = table.createTBody();
  for (const label of ['항목', '발행 시점', '현재']) {
    const th = node('th', label);
    th.scope = 'col';
    header.append(th);
  }
  for (const {key, before, after, changed} of rows) {
    const row = body.insertRow(), th = node('th', comparisonFields[key]);
    th.scope = 'row';
    row.dataset.changed = String(changed);
    if (changed) th.append(node('span', '변경'));
    row.append(th);
    for (const value of [before, after]) {
      const cell = row.insertCell();
      cell.textContent = ledgerLabel(key, value);
      if (value === null) {
        cell.className = 'ledger-empty';
        cell.setAttribute('aria-label', '미지정 · 부서 코드 없음');
      }
    }
  }
  return table;
}

function edgeReasons(node, before, after, at) {
  const changes = evidenceChanges(before, after, at);
  const reasons = node('div', '', 'edge-reasons');
  function note(label, description, tone) {
    const line = node('p');
    line.dataset.kind = tone;
    line.append(node('strong', label), ' · ' + description);
    reasons.append(line);
  }
  if (changes.observation === 'NEW') {
    note('신규 관측', '이 시각에 관측된 기록이 있습니다.', 'seen');
  } else if (changes.observation === 'EXPIRED') {
    note('관측 유효기간 만료', '새 관측 없이 720시간을 넘겼습니다. 사용 중단을 뜻하지 않습니다.', 'expiry');
  }
  if (changes.coverage === 'RESTORED') {
    note('수집 범위 회복', `${coverageCheck(before.coverage_reason).label} → 충족`, 'covered');
  } else if (!after.covered) {
    const {label, advice} = coverageCheck(after.coverage_reason);
    if (changes.coverage === 'REASON') {
      note('수집 사유 변경', `${coverageCheck(before.coverage_reason).label} → ${label}`, 'gap');
    } else note(changes.coverage === 'LOST' ? '수집 불완전' : '수집 불완전 유지', label, 'gap');
    reasons.append(node('p', advice, 'edge-advice'));
  }
  if (changes.allocation === 'CHANGED') {
    note('할당 변경', `${allocation[before.allocation]} → ${allocation[after.allocation]}`, 'allocation');
  } else if (changes.allocation === 'REPLACED') {
    note('할당 구간 교체', `${allocation[after.allocation]} 상태는 같지만 새 구간이 시작됐습니다.`, 'allocation');
  }
  if (!reasons.childElementCount) reasons.append(node('p', '관측·수집·할당 변화 없음'));
  if (changes.priorObservation) {
    reasons.append(node('p', '마지막 관측은 이번 할당 전입니다. 새 할당의 사용 근거로 볼 수 없습니다.', 'edge-advice'));
  }
  return reasons;
}

function edgeTable({node, exactStamp, timeKey}, before, after, from, at) {
  const sides = [before, after];
  for (const row of sides) {
    if ((row.covered ? row.coverage_reason !== null : !coverageCheck(row.coverage_reason).code) ||
        (row.source !== null && !validLabel(row.source))) {
      throw new Error('Invalid observation evidence');
    }
  }
  function clock(key) {
    // Allow a line break before, not inside, the six distinguishing digits.
    const stamp = exactStamp(`${key.slice(0, 19)}.${key.slice(19)}Z`);
    const span = node('span', stamp.slice(0, 19));
    span.append(node('wbr'), stamp.slice(19));
    return span;
  }
  const table = node('table'), header = table.createTHead().insertRow();
  table.setAttribute('aria-label', '변경 직전과 적용 시각의 관측 근거');
  for (const [title, instant] of [['직전', from], ['적용 시각', at]]) {
    const th = node('th', title);
    th.scope = 'col';
    th.append(clock(timeKey(instant)));
    header.append(th);
  }
  let changed = 0;
  function field(label, read, display = value => value) {
    const [left, right] = sides.map(read);
    const body = table.createTBody(), th = node('th', label);
    th.scope = 'rowgroup';
    th.colSpan = 2;
    if (left !== right) {
      changed++;
      body.dataset.changed = 'true';
      th.append(node('span', '변경'));
    }
    body.insertRow().append(th);
    const row = body.insertRow();
    for (const value of [left, right]) {
      const cell = row.insertCell();
      cell.append(value === null ? '기록 없음' : display(value));
      if (value === null) cell.className = 'ledger-empty';
    }
  }
  field('할당', row => allocation[row.allocation]);
  field('활동 · 최근 30일', row => activity[row.activity]);
  field('마지막 관측', row => row.last_seen && timeKey(row.last_seen), clock);
  field('출처', row => row.source);
  field('수집 범위', row => row.covered ? '충족' : `불완전 · ${row.coverage_reason}`);
  field('해당 할당 중 관측', row => row.allocation !== 'ASSIGNED' ? '해당 없음' : row.seen_during_assignment ? '있음' : '없음');
  const same = before.activity === after.activity;
  const headline = node('span', same ? '활동 유지 · ' : '활동 변경 · ');
  headline.append(node('span', same ? activity[after.activity] : `${activity[before.activity]} → ${activity[after.activity]}`,
    'edge-activity'));
  const summary = changed ? `비교 항목 ${changed}개 변경` : '비교 항목 변화 없음';
  const gap = before.covered ? (after.covered ? '' : '적용 시각') : (after.covered ? '직전' : '두 시점 모두');
  return {table, headline, reasons: edgeReasons(node, before, after, at),
    summary: summary + (gap ? ` · ${gap} 수집 불완전` : '')};
}

function edgeComparison(context, details, ip) {
  const {node, api, cancel, exactStamp, validateHistory, snapshot} = context;
  let active;
  function clear() {
    if (!active) return;
    cancel('dash-edge');
    active.button.setAttribute('aria-expanded', 'false');
    active.button.removeAttribute('aria-controls');
    active.panel.remove();
    active = null;
  }
  function toggle(at) {
    const button = node('button', '전후 관측 근거 비교', 'edge-toggle');
    button.type = 'button';
    button.setAttribute('aria-label', `${ip} · 전후 관측 근거 비교 · ${exactStamp(at)}`);
    button.setAttribute('aria-expanded', 'false');
    button.onclick = () => {
      if (!button.isConnected || !details.open) return;
      const closing = active?.button === button;
      clear();
      if (closing) return;
      const panel = node('section', '', 'edge-comparison'), status = node('b', '관측 근거 조회 중…');
      panel.id = 'dash-edge-comparison';
      panel.setAttribute('aria-label', `${ip} 변경 전후 관측 근거`);
      status.setAttribute('role', 'status');
      panel.append(status);
      button.after(panel);
      active = {button, panel};
      button.setAttribute('aria-expanded', 'true');
      button.setAttribute('aria-controls', panel.id);
      let interval;
      try {
        interval = evidenceWindow(at);
      } catch {
        status.textContent = '비교할 수 없는 시각입니다.';
        return;
      }
      const query = {vrf: snapshot.vrf, ip, ...interval};
      api('dash-edge', 'history', query, data => {
        if (!details.open || !panel.isConnected) return;
        // A complete two-tick partition is either one coalesced interval or two single ticks.
        validateHistory(data, query, 2);
        const before = data.items[0].item, after = data.items.at(-1).item;
        if (!before || !after) {
          status.textContent = '이력 불완전 · 두 시점의 관측 근거를 비교할 수 없습니다.';
          return;
        }
        const result = edgeTable(context, before, after, query.from, at);
        panel.append(result.reasons, result.table,
          node('p', `재조회 · ${exactStamp(data.as_of)}. 늦게 들어온 기록이나 정정으로 타임라인과 다를 수 있습니다.`));
        status.replaceChildren(result.headline, ' ' + result.summary);
      }, (_, code, httpStatus) => {
        if (!details.open || !panel.isConnected) return;
        status.textContent = httpStatus === 403 || httpStatus === 404 ? '조회 권한과 범위를 확인하세요.' :
          '관측 근거를 비교하지 못했습니다. 닫고 다시 시도하세요.';
      });
    };
    return button;
  }
  return {clear, toggle};
}

function timelineTrend({node, exactStamp}, details, list, jump) {
  const chart = node('fieldset', '', 'timeline-trend');
  chart.setAttribute('aria-label', '변경 추이');
  function draw(bins, zoomed) {
    chart.replaceChildren();
    chart.hidden = !bins.length;
    if (!bins.length) return;
    const max = Math.max(...bins.map(bin => bin.count));
    const peaks = bins.filter(bin => bin.count === max).length;
    const header = node('div', '', 'trend-head'), bars = node('div', '', 'trend-bars');
    const range = node('div', '', 'trend-range');
    header.append(node('strong', zoomed ? '구간 내 변경 추이' : '변경 추이'),
      node('span', `최다 ${max}건` + (peaks > 1 ? ` · ${peaks}개 구간` : '')));
    const day = exactStamp(bins[0].from).split(' ')[0];
    const short = bins.length > 1 && day === exactStamp(bins.at(-1).to).split(' ')[0];
    const clock = iso => short ? exactStamp(iso).split(' ')[1] : exactStamp(iso).replace(/ KST$/, '');
    chart.append(header, bars);
    if (bins.length > 1) {
      const axis = node('div', '', 'trend-axis');
      if (short) axis.append(node('b', `${day} KST`));
      axis.append(node('span', clock(bins[0].from)), node('span', clock(bins.at(-1).to)));
      chart.append(axis);
    }
    chart.append(range, node('p', '막대를 누르면 구간의 첫 변경으로 이동합니다.'));
    let current;
    bins.forEach(({count, first, from, to}, index) => {
      const button = node('button'), track = node('span'), fill = node('i');
      const peak = count === max, label = `${index + 1}구간 · ${count}건` + (peak ? ' · 최다' : '');
      const interval = from === to ? exactStamp(from) : `${exactStamp(from)} ~ ${exactStamp(to)}`;
      button.type = 'button';
      // Empty intervals still need keyboard focus to expose their exact range.
      if (!count) button.setAttribute('aria-disabled', 'true');
      button.dataset.peak = String(peak);
      button.setAttribute('aria-label', `${label} · ${interval}` + (count ? ' · 첫 변경 시각으로 이동' : ''));
      button.setAttribute('aria-controls', list.id);
      fill.style.height = `${100 * count / max}%`;
      track.append(fill);
      button.append(node('b', String(count)), track);
      bars.append(button);
      function preview() {
        current?.removeAttribute('data-preview');
        current = button;
        current.dataset.preview = 'true';
        range.replaceChildren(node('b', `${label} · KST`), node('span', clock(from)));
        if (from !== to) range.append(' ~ ', node('span', clock(to)));
      }
      if (peak && !current) preview();
      button.onfocus = preview;
      button.onpointerenter = () => {
        if (!bars.contains(document.activeElement)) preview();
      };
      button.onclick = () => {
        if (!button.isConnected || !details.open || chart.disabled || !first) return;
        preview();
        jump(first);
      };
    });
  }
  return {chart, draw};
}

const timelineLabels = {all: '전체', multiple: '동시 변경', ...comparisonFields};

function zoomDistribution(node, zoom, {list, active, capture, render}) {
  const rows = node('div', '', 'zoom-counts');
  rows.setAttribute('role', 'group');
  rows.setAttribute('aria-label', '확대 구간의 변경 유형');
  const reset = node('button', '구간 전체 보기');
  reset.type = 'button';
  reset.disabled = true;
  reset.setAttribute('aria-controls', list.id);
  // Keep one bookmark for the unfiltered zoom, independent of its parent.
  let selected, saved;
  function restore() {
    if (!selected || !active(reset)) return;
    selected.setAttribute('aria-pressed', 'false');
    render(zoom, saved);
    selected.focus();
    selected = saved = null;
    reset.disabled = true;
  }
  reset.onclick = restore;
  for (const [key, amount] of Object.entries(zoom.counts)) {
    const row = node('button'), track = node('span'), fill = node('i');
    row.type = 'button';
    row.disabled = !amount;
    row.setAttribute('aria-label', `${timelineLabels[key]} · ${amount}건`);
    row.setAttribute('aria-controls', list.id);
    row.setAttribute('aria-pressed', 'false');
    track.setAttribute('aria-hidden', 'true');
    fill.style.width = amount ? `max(1px, ${100 * amount / zoom.events.length}%)` : '0';
    track.append(fill);
    row.append(node('span', timelineLabels[key]), track, node('b', `${amount}건`));
    row.onclick = () => {
      if (!active(row) || row.disabled) return;
      if (selected === row) return restore();
      const next = zoomByType(zoom, key);
      if (!next) return;
      if (!selected) saved = capture();
      selected?.setAttribute('aria-pressed', 'false');
      selected = row;
      row.setAttribute('aria-pressed', 'true');
      reset.disabled = false;
      render(next);
    };
    rows.append(row);
  }
  rows.append(reset);
  return rows;
}

// A single zoom owns the parent page and time selection. Rebuilding this
// control on a filter change retires the old buttons and their saved view.
function intervalExplorer({node, exactStamp}, details, list, capture, render) {
  const root = node('fieldset', '', 'timeline-zoom');
  root.setAttribute('aria-label', '구간 탐색');
  const active = button => button.isConnected && details.open && !root.disabled;
  function bounds(bin) {
    const range = node('p', '', 'zoom-range');
    range.append(node('span', exactStamp(bin.from)));
    if (bin.from !== bin.to) range.append(' ~ ', node('span', exactStamp(bin.to)));
    return range;
  }
  function reset(view, previous) {
    const {bins} = view;
    root.replaceChildren();
    root.hidden = !bins.length;
    if (!bins.length) return;
    const max = Math.max(...bins.map(b => b.count));
    const label = node('label', '확대할 구간'), picker = node('select');
    bins.forEach(({count}, i) => {
      if (count) picker.add(new Option(`${i + 1}구간 · ${count}건` + (count === max ? ' · 최다' : ''), String(i + 1)));
    });
    picker.value = String((previous ?? bins.findIndex(b => b.count === max)) + 1);
    const index = () => Number(picker.value) - 1;
    const enter = node('button', '구간 확대'), preview = node('div');
    enter.type = 'button';
    enter.setAttribute('aria-controls', list.id);
    label.append(picker);
    preview.setAttribute('role', 'status');
    preview.replaceChildren(bounds(bins[index()]));
    picker.onchange = () => {
      if (active(picker) && bins[index()]) preview.replaceChildren(bounds(bins[index()]));
    };
    root.append(label, preview, enter);
    enter.onclick = () => {
      if (!active(enter)) return;
      const selected = index(), zoom = timelineZoom(view, selected);
      if (!zoom) return;
      const saved = capture();
      const title = node('strong', `${selected + 1}구간 확대 · ${zoom.events.length}건`);
      const leave = node('button', '확대 해제');
      leave.type = 'button';
      leave.setAttribute('aria-controls', list.id);
      leave.onclick = () => {
        if (!active(leave)) return;
        render(view, saved);
        reset(view, selected).focus();
      };
      title.id = 'dash-zoom-title';
      const range = bounds(bins[selected]);
      range.id = 'dash-zoom-range';
      leave.setAttribute('aria-describedby', `${title.id} ${range.id}`);
      root.replaceChildren(title, range, leave,
        node('p', '가로 막대를 누르면 그 유형만 표시합니다. 한 시각에 여러 항목이 바뀌면 각각 셉니다.'),
        zoomDistribution(node, zoom, {list, active, capture, render}));
      render(zoom);
      leave.focus();
    };
    return enter;
  }
  return {root, reset};
}

// A combination is a shortcut into the current list, not another filter.
function combinationExplorer({node, exactStamp}, details, list, jump) {
  const root = node('fieldset', '', 'zoom-combos');
  root.setAttribute('aria-label', '동시 변경 조합');
  const active = control => control.isConnected && details.open && !root.disabled;
  let opened;
  function close() {
    if (!opened) return;
    opened.button.setAttribute('aria-expanded', 'false');
    opened.button.removeAttribute('aria-controls');
    opened.panel.remove();
    opened = null;
  }
  function open(button, events) {
    const panel = node('div', '', 'combo-times'), times = node('div');
    panel.id = 'dash-combo-times';
    button.setAttribute('aria-expanded', 'true');
    button.setAttribute('aria-controls', panel.id);
    opened = {button, panel};
    const size = 8;
    function show(start) {
      times.replaceChildren(...events.slice(start, start + size).map(event => {
        const stamp = exactStamp(event.at), link = node('button', stamp, 'combo-time');
        link.type = 'button';
        link.setAttribute('aria-label', `조합 시각으로 이동 · ${stamp}`);
        link.setAttribute('aria-controls', list.id);
        link.onclick = () => { if (active(link)) jump(event); };
        return link;
      }));
    }
    if (events.length > size) {
      const label = node('label', '조합 시각 범위'), pages = node('select');
      for (let i = 0; i < events.length; i += size) {
        pages.add(new Option(`${i + 1}–${Math.min(i + size, events.length)} / ${events.length}건`, String(i)));
      }
      pages.onchange = () => {
        if (active(pages) && pages.selectedIndex >= 0) show(pages.selectedIndex * size);
      };
      label.append(pages);
      panel.append(label);
    }
    show(0);
    panel.append(times);
    button.after(panel);
  }
  function draw(events) {
    close();
    root.replaceChildren();
    root.hidden = !events;
    if (!events) return;
    const {total, groups} = changeCombinations(events);
    root.append(node('strong', `동시 변경 조합 · ${groups.length}가지`));
    if (!total) {
      root.append(node('p', '동시에 바뀐 항목이 없습니다.'));
      return;
    }
    root.append(node('p', `현재 ${events.length}건 중 동시 변경 ${total}건입니다. 조합을 펼치고 시각을 누르면 해당 변경으로 이동합니다.`));
    const max = groups[0].events.length, peak = groups[1]?.events.length === max ? '공동 최다' : '최다';
    function choice({keys, events}) {
      const button = node('button', '', 'combo-choice');
      const names = keys.map(key => comparisonFields[key]);
      const amount = `${events.length}건` + (events.length === max ? ` · ${peak}` : '');
      button.type = 'button';
      button.setAttribute('aria-expanded', 'false');
      button.setAttribute('aria-label', `${names.join(' + ')} · ${amount}`);
      // Allow wrapping between names, not inside a department label.
      const label = names.map(name => name.replaceAll(' ', '\u00a0')).join(' + ');
      button.append(node('span', label), node('b', amount));
      button.onclick = () => {
        if (!active(button)) return;
        const closing = opened?.button === button;
        close();
        if (!closing) open(button, events);
      };
      return button;
    }
    root.append(...groups.slice(0, 3).map(choice));
    if (groups.length <= 3) return;
    const label = `나머지 ${groups.length - 3}가지 보기`;
    const more = node('button', label, 'combo-more'), extra = node('div', '', 'combo-extra');
    extra.id = 'dash-combo-extra';
    extra.hidden = true;
    more.type = 'button';
    more.setAttribute('aria-controls', extra.id);
    more.setAttribute('aria-expanded', 'false');
    more.onclick = () => {
      if (!active(more)) return;
      if (opened && extra.contains(opened.button)) close();
      extra.hidden = !extra.hidden;
      more.setAttribute('aria-expanded', String(!extra.hidden));
      more.textContent = extra.hidden ? label : '추가 조합 접기';
      extra.replaceChildren(...(extra.hidden ? [] : groups.slice(3).map(choice)));
    };
    root.append(more, extra);
  }
  return {root, draw, close};
}

function timelineNavigation(context, details, {list, show, reveal, currentPage}, {changes, period}) {
  const {node, exactStamp} = context, total = changes.length;
  const tools = node('div', '', 'timeline-tools'), toggle = node('button', '기간 · 시각 이동');
  const count = node('p', '', 'timeline-count'), panel = node('div');
  count.setAttribute('role', 'status');
  count.setAttribute('aria-atomic', 'true');
  toggle.type = 'button';
  panel.id = 'dash-timeline-period';
  toggle.setAttribute('aria-controls', panel.id);
  tools.append(toggle, panel);
  let from = '', to = '', subset, title, visible, refresh;
  function jump(event) {
    const link = reveal(event)?.querySelector('.ledger-point');
    if (!link) return;
    const picker = panel.querySelector('select');
    if (picker) picker.value = event.at;
    link.focus({preventScroll: true});
    link.scrollIntoView({block: 'center'});
  }
  const {chart, draw} = timelineTrend(context, details, list, jump);
  const combinations = combinationExplorer(context, details, list, jump);
  const capture = () => ({page: currentPage(), at: panel.querySelector('select')?.value});
  const zoom = intervalExplorer(context, details, list, capture, render);
  function render({events, bins, counts, filter, zoomTotal}, saved) {
    visible = events;
    show(events, saved?.page);
    draw(bins, Boolean(counts));
    combinations.draw(counts ? events : null);
    refresh?.(saved?.at);
    count.querySelector('.zoom-note')?.remove();
    if (counts) {
      const note = filter ? `확대 구간 · ${timelineLabels[filter]} ${events.length}건 / ${zoomTotal}건` :
        `확대 구간만 표시 · ${events.length}건`;
      count.append(node('span', note, 'zoom-note'));
    }
  }
  function apply(start, end) {
    const view = timelineWindow(subset, start, end, period);
    const {events, error} = view;
    if (error) return error;
    from = start.replace(/ KST$/, '');
    to = end.replace(/ KST$/, '');
    const limited = from || to;
    count.textContent = !limited && title === '전체' ? `전체 ${total}건 · 시간순` :
      `${title} · ${limited ? '기간 내 ' : ''}${events.length}건 / 전체 ${total}건`;
    if (limited) {
      const range = node('span', '적용 기간 (KST) ');
      range.append(node('bdi', from || '처음'), ' ~ ', node('bdi', to || '끝'));
      count.append(range);
    }
    if (!events.length) count.append(node('span', '조건에 맞는 변경이 없습니다. 기간이나 유형을 바꿔 보세요.', 'timeline-empty'));
    render(view);
    zoom.reset(view);
  }
  function update(rows, label) {
    subset = rows;
    title = label;
    apply(from, to);
  }
  function closeTools() {
    refresh = null;
    combinations.root.disabled = zoom.root.disabled = chart.disabled = false;
    panel.hidden = true;
    panel.replaceChildren();
    toggle.setAttribute('aria-expanded', 'false');
  }
  toggle.onclick = () => {
    if (!toggle.isConnected || !details.open) return;
    if (!panel.hidden) return closeTools();
    const form = node('form'), help = node('p', '날짜(YYYY-MM-DD)만 쓰면 하루 전체가 포함됩니다. 시각은 HH:mm:ss 뒤에 소수점 아래 6자리까지 쓸 수 있습니다.');
    const error = node('p'), actions = node('div'), submit = node('button', '기간 적용'), reset = node('button', '기간 해제');
    form.autocomplete = 'off';
    help.id = 'dash-period-help';
    error.id = 'dash-period-error';
    error.setAttribute('role', 'alert');
    form.append(help);
    function bound(label, value, placeholder) {
      const field = node('label', label), input = node('input');
      input.value = value;
      input.placeholder = placeholder;
      input.setAttribute('aria-describedby', `${help.id} ${error.id}`);
      field.append(input);
      form.append(field);
      return input;
    }
    const start = bound('시작 (KST)', from, '비우면 처음부터'), end = bound('종료 (KST)', to, '비우면 끝까지');
    submit.type = 'submit';
    reset.type = 'button';
    actions.append(submit, reset);
    form.append(actions, error);
    const target = node('label', '이동할 변경 시각 (KST)'), picker = node('select');
    const go = node('button', '변경으로 이동', 'timeline-jump'), draft = node('p', '기간을 적용한 뒤 이동하세요.');
    target.append(picker);
    go.type = 'button';
    go.setAttribute('aria-controls', list.id);
    panel.append(form, draft, target, go);
    panel.hidden = false;
    toggle.setAttribute('aria-expanded', 'true');
    const active = () => form.isConnected && details.open;
    const dirty = () => start.value !== from || end.value !== to;
    function sync() {
      combinations.root.disabled = zoom.root.disabled = chart.disabled = dirty();
      draft.hidden = !chart.disabled || Boolean(error.textContent);
      picker.disabled = go.disabled = !visible.length || chart.disabled;
    }
    refresh = at => {
      picker.replaceChildren(...visible.map(({at}) => new Option(exactStamp(at).replace(/ KST$/, ''), at)));
      if (at) picker.value = at;
      sync();
    };
    refresh();
    function clearError() {
      error.textContent = '';
      start.removeAttribute('aria-invalid');
      end.removeAttribute('aria-invalid');
    }
    form.oninput = () => {
      if (!active()) return;
      clearError();
      sync();
    };
    form.onsubmit = event => {
      event.preventDefault();
      if (!active()) return;
      clearError();
      const problem = apply(start.value.trim(), end.value.trim());
      if (problem) {
        const invalid = problem === 'start' ? start : end;
        error.textContent = problem === 'order' ? '종료 시각이 시작보다 이릅니다.' :
          `${problem === 'start' ? '시작' : '종료'} 날짜와 시각을 확인하세요.`;
        invalid.setAttribute('aria-invalid', 'true');
        sync();
        invalid.focus();
        return;
      }
      start.value = from;
      end.value = to;
      sync();
    };
    reset.onclick = () => {
      if (!active()) return;
      clearError();
      start.value = end.value = '';
      apply('', '');
    };
    go.onclick = () => {
      if (!active() || dirty() || go.disabled) return;
      jump(visible.find(row => row.at === picker.value));
    };
  };
  closeTools();
  return {tools, chart, zoom: zoom.root, combinations: combinations.root, count, update,
    close() { closeTools(); combinations.close(); }};
}

function timelineFilters(node, details, {types, destinations}, list, {count, update}) {
  const group = node('div', '', 'timeline-filters'), buttons = node('div', '', 'timeline-types');
  group.setAttribute('role', 'group');
  group.setAttribute('aria-label', '변경 유형');
  const destination = node('label', '변경 후 활동'), picker = node('select');
  picker.setAttribute('aria-controls', list.id);
  picker.add(new Option(`전체 ${types.get('activity').length}건`, 'all'));
  for (const [key, events] of destinations) {
    const option = new Option(`${activity[key]} ${events.length}건`, key);
    option.disabled = !events.length;
    picker.add(option);
  }
  destination.append(picker);
  let selected = 'all';
  function draw() {
    const target = picker.value;
    const events = target === 'all' ? types.get(selected) : destinations.get(target);
    const title = target === 'all' ? timelineLabels[selected] : `활동 → ${activity[target]}`;
    update(events, title);
  }
  picker.onchange = () => {
    if (!picker.isConnected || !details.open || selected !== 'activity') return;
    if (!destinations.get(picker.value)?.length) picker.value = 'all';
    draw();
  };
  for (const [key, events] of types) {
    const button = node('button', `${timelineLabels[key]} ${events.length}건`);
    button.type = 'button';
    button.disabled = !events.length;
    button.setAttribute('aria-controls', list.id);
    button.setAttribute('aria-pressed', String(key === selected));
    button.onclick = () => {
      if (!button.isConnected || !details.open || button.disabled || key === selected) return;
      selected = key;
      for (const item of buttons.children) item.setAttribute('aria-pressed', String(item === button));
      picker.value = 'all';
      destination.hidden = key !== 'activity';
      draw();
    };
    buttons.append(button);
  }
  destination.hidden = true;
  group.append(node('p', '유형별 건수는 전체 기간 기준입니다. 같은 시각에 여러 항목이 바뀌면 전체는 한 건으로 셉니다.'),
    buttons, destination, count);
  draw();
  return group;
}

function ledgerTimeline(context, ip, model) {
  const {status, changes} = model;
  const {node, exactStamp, openTimelinePoint} = context;
  if (!changes) {
    const reason = {HISTORY_INCOMPLETE: '중간 이력 불완전', RANGE_TOO_DENSE: '이력 경계 500개 초과',
      RANGE_TOO_LONG: '조회 기간 366일 초과'};
    return node('p', `변경 타임라인 확인 불가 · ${reason[status]}. 두 시점의 값만 표시합니다.`, 'ledger-warning');
  }
  const title = `변경 타임라인 · ${changes.length}건`;
  if (!changes.length) return node('p', `${title} · 이 기간에 다섯 항목의 값이 바뀌지 않았습니다.`, 'ledger-none');
  const details = node('details', '', 'ledger-timeline');
  const edges = edgeComparison(context, details, ip);
  const summary = node('summary', title);

  function valueCell(key, value, label) {
    const cell = node('bdi', ledgerLabel(key, value), value === null ? 'ledger-empty' : '');
    cell.setAttribute('role', 'group');
    cell.setAttribute('aria-label', value === null ? `${label} 부서 코드 없음` : label);
    return cell;
  }
  const pager = verificationList(node, ({at, fields}) => {
    const item = node('li'), time = node('time', exactStamp(at)), link = node('button', '', 'ledger-point');
    time.dateTime = at;
    link.type = 'button';
    link.setAttribute('aria-label', `${ip} · 변경 시점 상세 · ${exactStamp(at)}`);
    link.append(time, node('span', '변경 시점 상세 →'));
    link.onclick = () => {
      if (link.isConnected && details.open) openTimelinePoint(ip, at);
    };
    item.append(link);
    for (const {key, before, after} of fields) {
      const row = node('div', '', 'ledger-field'), arrow = node('span', '→');
      arrow.setAttribute('aria-hidden', 'true');
      row.append(node('strong', comparisonFields[key]), valueCell(key, before, '변경 전'), arrow,
        valueCell(key, after, '변경 후'));
      item.append(row);
    }
    item.append(edges.toggle(at));
    return item;
  }, '변경 이력', edges.clear);
  const {list, pages} = pager;
  list.id = 'dash-ledger-events';
  list.setAttribute('aria-label', '시각별 원장 변경');
  const navigation = timelineNavigation(context, details, pager, model);
  function collapse() {
    edges.clear();
    navigation.close();
  }
  summary.onclick = () => { if (details.isConnected && details.open) collapse(); };
  details.ontoggle = () => { if (details.isConnected && !details.open) collapse(); };
  details.append(summary, node('p', '시각을 누르면 상세로 이동합니다. 전후 비교는 변경 1마이크로초 전과 적용 시각을 함께 조회합니다.'),
    timelineFilters(node, details, model, list, navigation), navigation.tools, navigation.chart, navigation.zoom,
    navigation.combinations, list, pages);
  return details;
}

// One disclosure owns one read. Retire the channel as well as the row so
// a delayed body cannot act on a replacement view of the very same IP.
function ledgerComparison(context) {
  const {node, api, cancel, exactStamp, snapshot} = context;
  const {vrf, generation, as_of: published_at} = snapshot;
  let active;
  function clear() {
    cancel('dash-pair');
    cancel('dash-edge');
    if (!active) return;
    active.button.setAttribute('aria-expanded', 'false');
    active.button.removeAttribute('aria-controls');
    active.panel.remove();
    active = null;
  }
  function toggle(line, ip, stale) {
    const button = node('button', '두 시점 원장 비교', 'ledger-toggle');
    button.setAttribute('aria-label', `${ip} · 두 시점 원장 비교`);
    button.setAttribute('aria-expanded', 'false');
    button.onclick = () => {
      if (!button.isConnected) return;
      const closing = active?.button === button;
      clear();
      if (closing) return;
      const panel = node('section', '', 'ledger-pair'), status = node('b', '두 시점 원장 조회 중…');
      panel.id = 'dash-ledger-pair';
      panel.setAttribute('aria-label', `${ip} 두 시점 원장`);
      status.setAttribute('role', 'status');
      panel.append(status);
      line.append(panel);
      active = {button, panel};
      button.setAttribute('aria-expanded', 'true');
      button.setAttribute('aria-controls', panel.id);
      api('dash-pair', 'dashboard/ledger-pair', {vrf, ip, generation, include_timeline: 'true'}, data => {
        const model = ledgerTimelineModel(data, {vrf, ip, generation, published_at});
        const count = model.rows.filter(row => row.changed).length;
        panel.append(node('p', `발행 시점 · ${exactStamp(published_at)}`), node('p', `현재 · ${exactStamp(data.as_of)}`),
          ledgerTable(node, model.rows), ledgerTimeline(context, ip, model),
          node('p', '발행 집계가 아니라 두 시점의 원장을 비교합니다. 변화가 없어도 집계와의 차이는 남을 수 있습니다.'));
        status.textContent = `원장 변화 ${count}개` + (!count && model.changes?.length ? ' · 중간에 변경 후 원상복귀' : '');
      }, (_, code, httpStatus) => {
        if (httpStatus === 409 && code === 'GENERATION_MISMATCH') return stale();
        status.textContent = code === 'HISTORY_INCOMPLETE' ? '이력 불완전 · 두 시점의 원장을 확인할 수 없습니다.' :
          '원장을 비교하지 못했습니다. 접근 권한과 대조 결과를 확인하세요.';
      });
    };
    return button;
  }
  return {clear, toggle};
}

function changeReport(context, {changes, triage}, instant, stale) {
  const {node} = context;
  const group = node('div', '', 'verify-delta'), buttons = node('div', '', 'verify-types');
  const title = 'IP별 차이 변화';
  group.setAttribute('role', 'group');
  group.setAttribute('aria-label', title);
  const labels = {...issueLabels, MATCH: '일치', ABSENT: '원장·발행 모두 없음'};
  const {list, pages, show} = verificationList(node, ({ip, before, after, item}) => {
    const line = node('li');
    const change = before ? `${labels[before]} → ${labels[after]}` : `신규 · ${labels[after]}`;
    if (item) {
      line.tabIndex = -1;
      line.append(issueAddress(context, item, instant, '지속 차이 원장 보기'), node('span', issueFacts(item, change)));
      if (item.ledger_status === 'COMPLETE') line.append(context.pair.toggle(line, ip, stale));
    } else line.append(node('b', ip, 'mono'), node('span', change));
    return line;
  }, '변화', context.pair.clear);
  show([]);
  list.id = 'verify-transitions';
  const checks = triage && persistentFilters(node, triage, list, show);
  function select(key, label, priority = false) {
    for (const child of buttons.children) child.setAttribute('aria-expanded', String(child.dataset.change === key));
    if (checks) checks.panel.hidden = key !== 'persistent';
    if (key === 'persistent') {
      if (priority) checks.priority.activate();
      else checks.all();
      if (priority) (list.querySelector('li:first-child button') || list.firstElementChild).focus();
    } else {
      list.setAttribute('aria-label', label);
      show(key ? changes[key] : []);
    }
  }
  for (const [key, label] of Object.entries({added: '신규', persistent: '지속', resolved: '해소', excluded: '확인 필요'})) {
    const rows = changes[key];
    const button = node('button', `${label} ${rows.length}개`);
    button.dataset.change = key;
    button.disabled = !rows.length;
    button.setAttribute('aria-expanded', 'false');
    button.setAttribute('aria-controls', list.id);
    button.onclick = () => {
      if (button.getAttribute('aria-expanded') === 'true') select('', '');
      else select(key, label);
    };
    buttons.append(button);
  }
  group.append(node('b', title), buttons);
  if (changes.excluded.length) group.append(node('p', '확인 필요: 이력이 부족하거나 대조 대상에서 빠져 일치를 확인할 수 없습니다.', 'dash-help'));
  if (triage) {
    const {first} = checks.priority;
    const jump = node('button', `우선 점검 · ${labels[first.after]} · ${first.ip}`, 'verify-priority');
    jump.setAttribute('aria-controls', list.id);
    jump.onclick = () => { if (jump.isConnected) select('persistent', '지속', true); };
    group.append(node('p', `지속 ${triage.rows.length}개 중 유형 변경 ${triage.switched}개`, 'dash-help'), jump, checks.panel);
  }
  group.append(list, pages);
  return group;
}

function comparisonReport(context, {matched, differences, gaps, overlap, details}, instant) {
  const {node} = context;
  const report = node('div', '', 'verify-report');
  if (!matched && !details.length) {
    report.append(node('p', '이 범위에는 원장 주소와 발행 주소가 모두 없습니다.'));
    return report;
  }
  const track = node('div', '', 'dash-track');
  track.setAttribute('aria-hidden', 'true');
  // Disjoint segments: history-only exclusions are not differences.
  for (const count of [matched, differences, gaps - overlap]) {
    const segment = node('i');
    segment.style.flexGrow = count;
    track.append(segment);
  }
  const summary = node('div', '', 'verify-summary');
  summary.append(node('b', `일치 ${matched}개`), node('b', `차이 ${differences}개`),
    node('b', `이력 불완전 ${gaps}개` + (overlap ? ` (차이와 중복 ${overlap}개)` : '')));
  report.append(track, summary);
  if (!details.length) return report;
  const filters = node('div', '', 'verify-filters');
  filters.setAttribute('role', 'group');
  filters.setAttribute('aria-label', '확인할 IP 유형');
  const {list, pages, show} = verificationList(node, row => {
    const item = node('li');
    item.dataset.issue = row.reason;
    item.append(issueAddress(context, row, instant, '발행 시점 원장 보기'), node('span', issueFacts(row, issueLabels[row.reason])));
    return item;
  });
  for (const [key, label] of Object.entries({all: '전체', ...issueLabels})) {
    const subset = key === 'all' ? details : details.filter(row => row.reason === key);
    if (!subset.length) continue;
    const button = node('button', `${label} ${subset.length}개`);
    button.setAttribute('aria-pressed', String(key === 'all'));
    button.onclick = () => {
      for (const child of filters.children) child.setAttribute('aria-pressed', String(child === button));
      show(subset);
    };
    filters.append(button);
  }
  show(details);
  if (filters.childElementCount === 2) filters.replaceChildren(node('b', filters.lastElementChild.textContent));
  const hint = details.some(row => row.ledger_status === 'COMPLETE') ? '밑줄 친 IP로 발행 시점 원장을 다시 조회할 수 있습니다.' :
    '주소 등록과 부서 이력이 발행 시점을 포함하는지 확인하세요.';
  report.append(filters, list, pages, node('p', hint, 'dash-help'));
  return report;
}

function verification(context, {key: block, total}) {
  const {api, cancel, session, node, network, numericIP, intersects, snapshot, exactStamp} = context;
  const {vrf, as_of, generation} = snapshot;
  const root = $('dash-verify');
  context.pair.clear();
  cancel('dash-verify');
  root.replaceChildren();
  root.hidden = true;
  if (context.rehearsal) return;
  // Show maximal single-grant slices only. Never round a partial grant up to the tile.
  const grants = session.grants.filter(g => g.vrf === vrf && g.department_code === null &&
    g.actions.includes('read') && g.actions.includes('history') && intersects(block, g.cidr));
  const choices = [...new Set(grants.map(g => network(g.cidr).bits <= 24 ? block : g.cidr))]
    .sort((a, b) => network(a).bits - network(b).bits)
    .filter((net, i, all) => !all.slice(0, i).some(other => intersects(net, other)))
    .sort((a, b) => numericIP(network(a).ip) - numericIP(network(b).ip));
  if (!choices.length) return;
  const header = node('div', '', 'verify-head'), run = node('button', '발행 시점 대조');
  const selector = node('select'), status = node('p'), body = node('div');
  selector.setAttribute('aria-label', '대조 가능 범위');
  selector.append(...choices.map(cidr => new Option(cidr, cidr)));
  status.setAttribute('role', 'status');
  header.append(choices.length > 1 ? selector : node('b', choices[0], 'mono'), run);
  root.append(header, status, body);
  root.hidden = false;
  const basis = `세대 ${generation} · ${exactStamp(as_of)}`;
  function reset() {
    context.pair.clear();
    cancel('dash-verify');
    body.replaceChildren();
    run.removeAttribute('aria-disabled');
    status.textContent = selector.value === block ? '발행 당시와 같은 시각으로 원장을 다시 계산합니다.' : '일부 범위만 대조 가능합니다.';
  }
  reset();
  selector.onchange = () => { if (selector.isConnected) reset(); };
  function refreshButton(cidr, baseline) {
    const again = node('button', '최신 집계로 같은 범위 재대조', 'verify-again');
    again.onclick = () => {
      if (!again.isConnected || selector.value !== cidr) return;
      // Keep only this check's differences and gap count, never a chain of reports.
      context.refreshComparison({vrf, range: snapshot.cidr, block, cidr, generation, as_of, baseline});
    };
    return again;
  }
  function compare(previous) {
    const cidr = selector.value;
    if (!run.isConnected || run.hasAttribute('aria-disabled') || !choices.includes(cidr)) return;
    function stale() {
      const restore = body.contains(document.activeElement);
      reset();
      status.textContent = '발행 세대가 바뀌었습니다. 같은 범위를 재대조하거나 상단 새로고침으로 집계를 다시 읽으세요.';
      const retry = refreshButton(cidr);
      body.append(retry);
      if (restore) retry.focus();
    }
    context.pair.clear();
    run.setAttribute('aria-disabled', 'true');
    body.replaceChildren();
    status.textContent = `${basis} · 대조 중…`;
    const prior = previous?.baseline, params = {vrf, cidr, generation};
    if (prior?.issues.size) params.include_matches = 'true';
    api('dash-verify', 'dashboard/verification', params, data => {
      const model = verificationModel(data, {vrf, cidr, generation, as_of}, cidr === block ? total : undefined, prior);
      const report = comparisonReport(context, model, as_of);
      if (model.changes) report.prepend(changeReport(context, model, as_of, stale), node('b', '이번 대조 결과', 'verify-current'));
      context.appendVerificationHandoff(report, data);
      const close = node('button', '결과 닫기');
      close.onclick = () => { if (close.isConnected) { reset(); run.focus(); } };
      const actions = node('div', '', 'verify-actions');
      actions.append(refreshButton(cidr, model.baseline), close);
      report.append(actions);
      body.replaceChildren(report);
      const summary = model.details.length ? `확인할 IP ${model.details.length}개` : !model.matched ? '대상 없음' :
        model.changes?.excluded.length ? '현재 차이 없음' : '모두 일치';
      status.textContent = `${basis} · ${summary}`;
      if (previous) {
        const change = previous.generation === generation ? `같은 세대 ${generation}` : `세대 ${previous.generation} → ${generation}`;
        const counts = prior ? ` · 차이 ${prior.issues.size}개 → ${model.differences}개 · 이력 불완전 ${prior.gaps}개 → ${model.gaps}개` : '';
        const missing = model.changes?.excluded.length;
        const warning = missing ? ` · 일치 확인 필요 ${missing}개` : '';
        status.append(node('span', change + counts + warning, 'verify-change'));
      }
      run.removeAttribute('aria-disabled');
    }, (error, code, httpStatus) => {
      run.removeAttribute('aria-disabled');
      if (httpStatus === 409 && code === 'GENERATION_MISMATCH') return stale();
      status.textContent = `대조하지 못했습니다. ${error}`;
    });
  }
  run.onclick = () => compare();
  return previous => {
    if (previous.block !== block || !choices.includes(previous.cidr)) return false;
    selector.value = previous.cidr;
    compare(previous);
    if (document.activeElement === document.body) run.focus();
    return true;
  };
}

function detail(context, vrf) {
  const {node, api, stamp, session, openMap} = context;
  const live = $('dash-live'), reload = $('dash-reload');
  const pair = ledgerComparison(context);
  let update, recheck;
  function select(g, demand) {
    const cidr = g.key;
    $('dash-links').replaceChildren();
    $('dash-selected').textContent = cidr;
    $('dash-map').onclick = () => openMap(cidr);
    for (const [key, [title, , allocation, activity]] of Object.entries(signals)) {
      const button = node('button', title + ' ');
      button.dataset.open = key;
      button.append(node('b', g[key]));
      button.onclick = () => openMap(cidr, allocation, activity);
      button.disabled = !g[key];
      $('dash-links').append(button);
    }
    reload.onclick = () => {
      if (reload.isConnected && reload.getAttribute('aria-disabled') !== 'true') readCurrent(g, demand);
    };
    recheck = verification({...context, pair}, g);
    readCurrent(g, demand);
  }
  function clearCurrent() {
    update = null;
    for (const id of ['dash-handoff', 'dash-coverage', 'dash-grid', 'dash-hover', 'dash-colors', 'dash-proposal']) {
      $(id).replaceChildren();
    }
  }
  function readCurrent(g, demand) {
    const cidr = g.key;
    pair.clear();
    clearCurrent();
    reload.setAttribute('aria-disabled', 'true');
    live.textContent = '현재 원장을 확인하고 있습니다.';
    const query = {vrf, cidr, limit: 500};
    if (session.actions.includes('request')) query.review = 'true';
    api('dash-live', 'addresses', query, data => {
      const flags = reviewBlock(context, data, query);
      const items = [...data.items].sort((a, b) => host(a) - host(b));
      const runs = candidateRuns(items, flags).sort((a, b) => b.length - a.length);
      const changed = items.length !== g.total || Object.entries(signals).some(([key, [, , allocation, activity]]) =>
        items.filter(r => (!allocation || allocation === r.allocation) && r.activity === activity).length !== g[key]);
      live.textContent = `현재 원장 ${stamp(data.as_of)} · ${items.length}개` +
        (changed ? ' · 위 집계와 수량 차이' : '') + (flags.size < items.length ? ' · 일부 보호 정보 미확인' : '');
      const cells = addressGrid(context, cidr, items, flags, runs);
      // reviewBlock checks uniqueness and containment. Never widen a partial read to the whole /24.
      if (items.length === 256 && items.some(row => !row.covered)) {
        context.appendCoverageHandoff($('dash-handoff'), vrf, data.as_of, {cidr});
      }
      const unverified = [...cells.values()].some(cell => cell.dataset.state === 'unverified');
      update = n => proposal(node, cells, runs, n, unverified);
      update(demand());
      reload.removeAttribute('aria-disabled');
    }, error => {
      clearCurrent();
      live.textContent = `현재 주소를 확인하지 못했습니다. ${error}`;
      reload.removeAttribute('aria-disabled');
    });
  }
  return {select, resize: n => update?.(n), recheck: previous => recheck?.(previous)};
}

function regions(context, blocks, vrf, draft) {
  const {node} = context, order = $('dash-order'), input = $('dash-demand');
  const view = detail(context, vrf), tiles = $('dash-tiles'), best = $('dash-best');
  if (draft.order) order.value = draft.order;
  if (draft.demand) input.value = draft.demand;
  const demand = () => input.validity.valid ? input.valueAsNumber : 0;
  const score = g => order.value === 'occupancy' ? (g.total === g.BLOCKED ? -1 : used(g) / (g.total - g.BLOCKED)) :
    order.value === 'ip' ? 0 : g[order.value];
  const max = Math.max(...blocks.map(g => g.longest));
  $('dash-block-count').textContent = `/24 · ${blocks.length}개`;
  let selected = blocks.find(g => g.key === draft.block), page = 0;
  function select(g) {
    if (selected !== g || !$('dash-selected').textContent) view.select(g, demand);
    selected = g;
    draft.block = g.key;
    for (const tile of tiles.children) tile.setAttribute('aria-pressed', String(tile.dataset.block === g.key));
  }
  function draw(index, reset = true) {
    const n = demand(), field = order.value;
    draft.demand = n;
    draft.order = field;
    const ranked = [...blocks].sort((a, b) => score(b) - score(a));
    page = reset ? index : Math.floor(ranked.indexOf(selected) / 10);
    const count = ranked.filter(g => g.longest >= n).length;
    const split = ranked.filter(g => g.freeQuiet >= n && g.longest < n).length;
    input.setAttribute('aria-invalid', String(!n));
    $('dash-supply').textContent = n ? `연속 충족 ${count}개 대역 · 총량만 충족 ${split}개 대역` : '1~256 사이 정수를 입력하세요.';
    $('dash-fragment').textContent = n && split && !count ?
      `최장 ${max}개입니다. 연속 ${n}개가 필요하면 분산 배정 또는 다른 범위를 검토하세요.` : '';
    best.disabled = !n || !max;
    const top = ranked[0], focus = Object.hasOwn(signals, field);
    $('dash-insight').textContent = focus ? (top[field] ? `발행 집계 · ${signals[field][0]} 우선 대역  ${top.key} · ${top[field]}개` :
      `발행 집계 · ${signals[field][0]} 0개`) : field === 'longest' ? `미할당·미관측 최장 ${max}개 연속 · 관리 부서 경계 확인 전` :
      field === 'ip' ? '주소 순으로 정렬했습니다. 대역을 눌러 세부 현황을 확인하세요.' :
      top.total === top.BLOCKED ? '점유율을 계산할 수 있는 주소가 없습니다.' :
      `점유율 최고  ${top.key} · ${occupancy(top)}  /  미할당 ${top.FREE}개 중 미관측 ${top.freeQuiet}개`;
    for (const card of $('dash-signals').children) card.setAttribute('aria-pressed', String(card.dataset.signal === field));
    const shown = ranked.slice(page * 10, page * 10 + 10);
    tiles.replaceChildren();
    for (const g of shown) {
      const tile = node('button'), head = node('span', '', 'dash-tile-head');
      tile.dataset.block = g.key;
      head.append(node('b', g.key, 'mono'), node('strong', focus ? `${g[field]}개` : occupancy(g)));
      const footer = node('span', '', 'dash-tile-info');
      footer.append(node('span', `${g.total < 256 ? `일부 ${g.total} · ` : ''}미할당 ${g.FREE}`),
        node('b', `연속 ${g.longest}${n && g.longest >= n ? ' ✓' : ''}`));
      tile.dataset.fit = String(Boolean(n && g.longest >= n));
      tile.title = Object.entries(inventory).map(([key, label]) => `${label} ${g[key]}`).join(' · ') + ` · 점유율 ${occupancy(g)}`;
      tile.append(head, bar(node, g, inventory), footer);
      tile.onclick = () => {
        select(g);
        if (matchMedia('(max-width: 900px)').matches) $('dash-selected').scrollIntoView({block: 'start'});
      };
      tiles.append(tile);
    }
    pager(node, $('dash-block-pages'), page, blocks.length, 10, draw);
    select(reset ? shown[0] : selected);
  }
  input.oninput = () => { draw(page, false); view.resize(demand()); };
  order.onchange = () => draw(0);
  function sortBy(field) {
    order.value = field;
    draw(0);
    tiles.firstElementChild.focus();
  }
  best.onclick = () => sortBy('longest');
  for (const card of $('dash-signals').children) card.onclick = () => sortBy(card.dataset.signal);
  draw(0, !selected);
  return view;
}

// Only the active identity can restore choices after drilling into a map and going Back.
const drafts = new WeakMap();

export function mountDashboard(context, recheck = null) {
  const {state, session, node, api, stamp, save, navigate, cancel} = context;
  const {vrf} = state, root = $('dashboard'), selector = $('dash-range');
  const ranges = new Set((session.grants || []).filter(g => g.vrf === vrf && g.actions.includes('read')).map(g => region(g.cidr)));
  const current = region(state.cidr);
  const cidr = ranges.has(state.range) ? state.range : ranges.has(current) ? current : [...ranges][0];
  Object.assign(state, {basis: '', range: cidr || ''});
  save();
  selector.replaceChildren(...Array.from(ranges, value => new Option(value, value)));
  selector.value = cidr || '';
  selector.onchange = () => navigate({range: selector.value});
  let close, stopClock;
  $('message').textContent = cidr ? '할당과 관측 정보를 비교하고 있습니다.' : '분석할 수 있는 대역이 없습니다.';
  if (recheck) $('message').textContent = '같은 범위를 재대조하기 위해 최신 집계를 읽고 있습니다.';
  if (cidr) api('dashboard', 'dashboard', {vrf, cidr}, (data, receivedAt) => {
    const model = dashboardModel(data, vrf, cidr);
    const {blocks, totals, departments} = model;
    if (recheck && (data.generation < recheck.generation || context.timeKey(data.as_of) < context.timeKey(recheck.as_of) ||
        (data.generation === recheck.generation && data.as_of !== recheck.as_of))) {
      throw new Error('Inconsistent publication');
    }
    stopClock = showPublication($('as-of'), `조회 권한 내 · ${stamp(data.as_of)} · 세대 ${data.generation}`,
      data.lag_seconds, receivedAt, '상단 새로고침 후 집계 세대를 확인하세요.');
    const missing = '최신 집계에서 같은 범위를 찾을 수 없습니다. 상단 새로고침 후 대역을 다시 선택하세요.';
    if (recheck && (vrf !== recheck.vrf || cidr !== recheck.range || !blocks.some(g => g.key === recheck.block))) {
      $('message').textContent = missing;
      return;
    }
    if (!totals.total) {
      $('message').textContent = '집계된 관리 주소가 없습니다. 범위나 VRF를 바꿔 보세요.';
      return;
    }
    root.replaceChildren($('dashboard-template').content.cloneNode(true));
    summary(node, totals);
    const previous = drafts.get(session);
    const draft = previous?.vrf === vrf && previous.cidr === cidr ? previous : {vrf, cidr};
    drafts.set(session, draft);
    const team = teams({...context, root}, departments, data, draft);
    close = team.close;
    if (recheck) draft.block = recheck.block;
    const view = regions({...context, snapshot: data}, blocks, vrf, draft);
    priorities(node, model, team);
    root.hidden = false;
    $('message').textContent = recheck && !view.recheck(recheck) ? missing : '';
    recheck = null;
  }, error => {
    stopClock?.();
    root.replaceChildren();
    $('message').textContent = `대시보드를 표시하지 못했습니다. ${error}`;
  });
  return () => {
    cancel('dashboard');
    cancel('dash-verify');
    cancel('dash-pair');
    cancel('dash-edge');
    cancel('dash-live');
    stopClock?.();
    close?.();
    selector.onchange = null;
    selector.replaceChildren();
    root.hidden = true;
    root.replaceChildren();
  };
}
