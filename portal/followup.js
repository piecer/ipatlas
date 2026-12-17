const phases = {SIMULATED: '모의 전환', ATLAS: '신규 원장 전환', STOPPED: '쓰기 중단', REPLAYED: '역반영 완료', RETURNED: '기존 원장 복귀'};
const stages = {baseline: '전환 기준', day: '24시간 후', week: '7일 후', current: '현재'};
const measures = {
  total: '전체', assigned: '할당', reserved: '예약', blocked: '할당 제외', free: '미할당',
  assigned_seen: '할당 중 관측', assigned_quiet: '할당 중 미관측', assigned_unknown: '할당 중 판정 불가',
  free_seen: '미할당 중 관측', uncovered: '수집 공백',
};
const fields = Object.keys(measures);
const integer = n => Number.isSafeInteger(n) && n >= 0;
const label = (s, max) => s === null || (typeof s === 'string' && [...s].length <= max &&
  /^[\p{L}\p{M}\p{N}\p{P}\p{S} ]+$/u.test(s) && s.trim() === s);

function check(ok) {
  if (!ok) throw new Error('Invalid followup');
}

function shape(value, keys) {
  check(value && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key)));
}

// Check calendar seconds by round trip; keep sub-millisecond checkpoint boundaries exact.
function utc(s) {
  check(typeof s === 'string' && /^(?!0000)\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?Z$/.test(s));
  const [seconds, fraction = ''] = s.slice(0, -1).split('.');
  const date = new Date(seconds + 'Z');
  check(date.toJSON() === seconds + '.000Z');
  return BigInt(date.getTime()) * 1000n + BigInt(fraction.padEnd(6, '0'));
}

function summarize(snapshot) {
  shape(snapshot, ['departments', 'feedback']);
  const {departments, feedback} = snapshot;
  if (feedback !== null) {
    shape(feedback, ['inquiries', 'misjudgments', 'open']);
    check(Object.values(feedback).every(integer));
    const cases = feedback.inquiries + feedback.misjudgments;
    check(cases <= 64 && feedback.open <= cases);
  }
  check(Array.isArray(departments) && departments.length >= 1 && departments.length <= 16);
  const groups = new Map(), totals = Object.fromEntries(fields.map(key => [key, 0]));
  for (const row of departments) {
    shape(row, ['code', 'name', ...fields]);
    check(label(row.name, 256) && label(row.code, 64) && !groups.has(row.code));
    check(fields.every(key => integer(row[key])) && row.total > 0 && row.total <= 16 &&
      row.total === row.assigned + row.reserved + row.blocked + row.free &&
      row.assigned === row.assigned_seen + row.assigned_quiet + row.assigned_unknown &&
      row.free_seen <= row.free && row.assigned_unknown <= row.uncovered && row.uncovered <= row.total);
    for (const key of fields) totals[key] += row[key];
    groups.set(row.code, {...row});
  }
  check(totals.total === 16);
  return {groups, totals, feedback};
}

function validate(data) {
  shape(data, ['as_of', 'profile', 'vrf', 'cidr', 'phase', 'started_at', 'decision', 'production_ready', 'publication', 'checkpoints']);
  check(data.vrf === 'lab' && data.cidr === '10.10.10.128/28' && data.decision === 'HOLD' && data.production_ready === false);
  check(['synthetic-history', 'rehearsal'].includes(data.profile) && Object.keys(phases).includes(data.phase));
  check((data.profile === 'synthetic-history') === (data.phase === 'SIMULATED'));
  const start = utc(data.started_at), now = utc(data.as_of), pub = data.publication;
  shape(pub, ['as_of', 'generation', 'lag_seconds', 'matches']);
  const elapsed = now - utc(pub.as_of);
  check(start <= now && elapsed >= 0n && integer(pub.generation) && pub.generation > 0 &&
    typeof pub.matches === 'boolean' && Number.isFinite(pub.lag_seconds) &&
    pub.lag_seconds === Number(elapsed) / 1e6);
  const day = 86_400_000_000n, times = [start, start + day, start + 7n * day, now];
  check(Array.isArray(data.checkpoints) && data.checkpoints.length === times.length);
  return times.map((when, i) => {
    const point = data.checkpoints[i];
    shape(point, ['key', 'at', 'snapshot']);
    const {key, at, snapshot} = point;
    check(key === Object.keys(stages)[i] && utc(at) === when && (snapshot === null) === (when > now));
    return {key, at, ...(snapshot === null ? {} : summarize(snapshot))};
  });
}

function overview(data, {node, stamp, inspect}) {
  const box = node('section', '', 'panel review-overview'), intro = node('div');
  const profile = data.profile === 'synthetic-history' ? '합성 이력 재구성' : '전환 훈련';
  const heading = node('h2', '전환 후 점검'), dates = node('p', '', 'review-dates');
  heading.append(node('span', `${data.vrf} ${data.cidr}`, 'mono'));
  dates.append(node('span', `전환 ${stamp(data.started_at)}`), node('span', `조회 ${stamp(data.as_of)}`));
  intro.append(node('p', `${profile} · ${phases[data.phase]}`), heading, dates);
  const verdict = node('div'), button = node('button', '현재 대역 보기');
  verdict.id = 'followup-verdict';
  verdict.append(node('strong', '확대 보류 · HOLD'), node('p', '자동 확대 차단 · 운영 인수·장시간 시험 필요'));
  button.id = 'followup-inspect';
  button.type = 'button';
  button.onclick = () => { if (box.isConnected) inspect(''); };
  box.append(intro, verdict, button);
  if (data.phase === 'RETURNED') box.append(node('strong', '복귀 후 신규 원장은 기준 원장이 아닙니다. 기존 원장에서 확인하세요.', 'review-return'));
  const {generation, as_of, lag_seconds, matches} = data.publication;
  const pub = node('div', '', 'review-publication');
  const lag = Math.ceil(lag_seconds * 100) / 100;
  pub.append(node('span', `집계 발행 · 세대 ${generation} · ${stamp(as_of)}`),
    node('b', matches ? '집계 일치' : '집계 불일치', matches ? '' : 'review-alert'),
    node('b', `조회 시 지연 ${lag}초 · ${lag_seconds > 300 ? '5분 초과' : '5분 이내'}`, lag_seconds > 300 ? 'review-alert' : ''));
  box.append(pub);
  return box;
}

const change = n => n > 0 ? `+${n}` : String(n);

function checkpoint({key, at, totals: t, feedback: f}, baseline, {node, stamp}, choose) {
  const card = node('article', '', 'panel'), time = node('time', stamp(at));
  card.dataset.checkpoint = key;
  time.dateTime = at;
  const lineTitle = node('div', '', 'review-title');
  lineTitle.append(node('h3', stages[key]));
  card.append(lineTitle, time);
  if (!t) {
    card.classList.add('review-pending');
    card.append(node('p', '미도래 · 점검 예정'));
    return card;
  }
  const compare = node('button', '부서 비교');
  compare.type = 'button';
  compare.setAttribute('aria-label', `${stages[key]} 부서 비교`);
  compare.setAttribute('aria-controls', 'followup-departments');
  compare.onclick = () => { if (card.isConnected) choose(key); };
  lineTitle.append(compare);
  const line = (style, ...items) => {
    const row = node('div', '', `review-line ${style}`);
    row.append(...items);
    card.append(row);
  };
  line('review-assigned', node('strong', `할당 ${t.assigned} / ${t.total}`),
    node('span', key === 'baseline' ? '비교 기준' : `기준 대비 ${change(t.assigned - baseline)}`));
  const bar = node('div', '', 'review-strip');
  bar.setAttribute('aria-hidden', 'true');
  for (const field of ['assigned', 'reserved', 'blocked', 'free']) {
    for (let i = 0; i < t[field]; i++) bar.append(node('i', '', field));
  }
  card.append(bar);
  line('review-key', ...['reserved', 'blocked', 'free'].map(k => node('span', `${measures[k]} ${t[k]}`, k)));
  line('review-activity', node('span', `할당 중 관측 ${t.assigned_seen}`), node('b', `미관측 ${t.assigned_quiet}`),
    node('b', `판정 불가 ${t.assigned_unknown}`));
  line('', node('span', `미할당 중 관측 ${t.free_seen}`), node('span', `수집 공백 ${t.uncovered}`));
  line('', node('span', `수집 범위 ${t.total - t.uncovered} / ${t.total}`));
  const feedback = f === null ? '문의·오판 자료 없음' : `문의 ${f.inquiries}건 · 오판 ${f.misjudgments}건 · 미해결 ${f.open}건`;
  line('review-feedback', node('b', '누적'), node('span', feedback));
  return card;
}

function comparison(points, timeline, node, inspect) {
  const panel = node('section', '', 'panel review-compare'), top = node('div', '', 'review-line');
  const title = node('h2', '유효 담당 부서별 비교'), picker = node('label', '비교 시점'), select = node('select');
  title.id = 'followup-departments';
  for (const {key, groups} of points) {
    const option = node('option', stages[key] + (groups ? '' : ' · 미도래'));
    option.value = key;
    option.disabled = !groups;
    select.append(option);
  }
  select.value = 'current';
  picker.append(select);
  const controls = node('div', '', 'review-controls');
  const history = node('button', '이 시점의 주소 보기');
  history.id = 'followup-history';
  history.type = 'button';
  history.onclick = () => {
    const selected = points[select.selectedIndex];
    if (panel.isConnected && selected?.groups && selected.key !== 'current') inspect(selected.at);
  };
  controls.append(picker, history);
  top.append(title, controls);
  const table = node('table'), head = node('tr'), body = node('tbody');
  table.setAttribute('aria-labelledby', title.id);
  const columns = ['total', 'base', 'assigned', 'delta', ...fields.slice(2)];
  const labels = {...measures, base: '기준 할당', delta: '할당 증감'};
  for (const text of ['담당 부서', ...columns.map(k => labels[k])]) {
    const th = node('th', text);
    th.scope = 'col';
    head.append(th);
  }
  table.createTHead().append(head);
  table.append(body);
  function update() {
    const point = points[select.selectedIndex];
    if (!point?.groups) return;
    const baseline = points[0].groups, selected = point.groups;
    history.hidden = point.key === 'current';
    for (const card of timeline.children) {
      card.querySelector('button')?.setAttribute('aria-pressed', String(card.dataset.checkpoint === point.key));
    }
    const codes = new Set([...selected.keys(), ...baseline.keys()]);
    body.replaceChildren(...Array.from(codes, code => {
      const row = selected.get(code), before = baseline.get(code), base = before?.assigned ?? 0;
      const name = (row ?? before).name, tr = node('tr');
      const th = node('th', [name, code].filter(Boolean).join(' · ') || '미지정');
      th.scope = 'row';
      tr.append(th);
      const values = {...row, base, delta: change((row?.assigned ?? 0) - base)};
      for (const key of columns) {
        const td = node('td', values[key] ?? 0);
        td.dataset.label = labels[key];
        td.dataset.field = key;
        tr.append(td);
      }
      return tr;
    }));
  }
  select.onchange = update;
  panel.append(top, node('p', '개별 지정이 없으면 대역 관리 부서로 집계합니다. 할당 증감은 전환 기준과 비교한 주소 수입니다.'), table);
  function choose(key) {
    select.value = key;
    update();
    select.focus();
    panel.scrollIntoView({block: 'nearest'});
  }
  return {panel, update, choose};
}

export function renderFollowup(root, data, {node, stamp, inspect}) {
  const points = validate(data);
  const timeline = node('div', '', 'review-timeline');
  const table = comparison(points, timeline, node, inspect);
  timeline.append(...points.map(p => checkpoint(p, points[0].totals.assigned, {node, stamp}, table.choose)));
  table.update();
  const note = node('div', '', 'review-note');
  note.append(node('strong', '미관측 ≠ 수거 확정'), node('span', '각 시점 직전 30일 기준입니다. 수집 공백은 관측과 겹칠 수 있습니다.'));
  if (points.some(p => p.feedback === null)) {
    note.append(node('span', '문의·오판 수집 범위가 확인되지 않으면 0건이 아닌 ‘자료 없음’으로 표시합니다.'));
  }
  root.replaceChildren(overview(data, {node, stamp, inspect}), note, timeline, table.panel);
}
