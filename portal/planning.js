// One authorized rollup supplies all KPIs, rankings and scenarios on this screen.
import {aggregate, project} from './metrics.js';
import {openInspection} from './inspection.js';

const $ = id => document.getElementById(id);
const fmt = n => n.toLocaleString('ko-KR');
const pct = (part, whole) => whole ? (100 * part / whole).toFixed(1) + '%' : '—';
const used = g => g.ASSIGNED + g.RESERVED;
const capacity = g => g.total - g.BLOCKED;
const allocation = {ASSIGNED: '할당', RESERVED: '예약', BLOCKED: '제외', FREE: '미할당'};
const activity = {assignedSeen: '관측', assignedQuiet: '미관측 · 수거 검토', assignedUnknown: '판정 불가'};
const free = {freeQuiet: '미관측 · 예약 확인 필요', freeSeen: '관측 · 사용처 조사', freeUnknown: '판정 불가 · 수집 확인'};
const basisNotes = {
  department: '개별 지정이 있으면 해당 부서, 없으면 대역의 관리 부서로 집계합니다.',
  managing: '대역을 관리하는 부서 기준입니다. 미지정과 권한상 비공개는 함께 표시합니다.',
  using: '할당에 기록된 사용 부서 기준입니다. 미할당·예약·제외는 사용 부서가 없으므로 여력은 관리 부서에서 비교하세요.',
};
const pageSize = 10;

function composition(node, g, labels) {
  const bar = node('div', '', 'composition');
  bar.setAttribute('role', 'img');
  bar.setAttribute('aria-label', Object.entries(labels).map(([key, label]) => `${label} ${fmt(g[key])}`).join(', '));
  for (const key of Object.keys(labels)) {
    if (!g[key]) continue;
    const part = node('span');
    part.dataset.metric = key;
    part.style.flexGrow = g[key];
    bar.append(part);
  }
  return bar;
}

function breakdown(node, g, labels) {
  const legend = node('div', '', 'plan-legend');
  for (const [key, label] of Object.entries(labels)) {
    const item = node('div'), value = node('b', fmt(g[key]));
    item.dataset.swatch = key;
    value.dataset.metric = key;
    item.append(node('span', label), value);
    legend.append(item);
  }
  return legend;
}

function overview(node, g, vrf) {
  $('plan-context').textContent = `${vrf} · 조회 권한 내`;
  $('plan-total').textContent = fmt(g.total);
  $('plan-rates').textContent = `할당률 ${pct(g.ASSIGNED, capacity(g))}  /  점유율 ${pct(used(g), capacity(g))}`;
  $('plan-allocation').append(composition(node, g, allocation), breakdown(node, g, allocation));
  const ring = $('plan-donut');
  ring.setAttribute('role', 'img');
  ring.setAttribute('aria-label', `할당 ${fmt(g.ASSIGNED)}개 중 관측 비중 ${pct(g.assignedSeen, g.ASSIGNED)}`);
  if (g.ASSIGNED) {
    ring.style.setProperty('--end-seen', `${100 * g.assignedSeen / g.ASSIGNED}%`);
    ring.style.setProperty('--end-quiet', `${100 * (g.assignedSeen + g.assignedQuiet) / g.ASSIGNED}%`);
  } else ring.className = 'no-assignment';
  ring.append(node('strong', pct(g.assignedSeen, g.ASSIGNED)), node('span', '관측 비중'));
  $('plan-observed').append(breakdown(node, g, activity));
  $('plan-free').append(breakdown(node, g, free));
}

function compare({node, basis}, {keys, groups, names}, select) {
  const title = code => code === null ? (basis === 'department' ? '미지정' : '미지정·비공개') : names.get(code) || code;
  const label = code => names.has(code) ? `${title(code)} · ${code}` : title(code);
  const sort = $('plan-sort'), search = $('plan-search'), body = $('plan-rows');
  const freeLabels = {FREE: '미할당', freeSeen: '미할당 중 관측', freeQuiet: '미할당 중 미관측'};
  $('basis-note').textContent = basisNotes[basis];
  let page = 0, selected;
  function choose(key, focus = false) {
    if (selected !== key) {
      selected = key;
      select(key, label(key), groups.get(key));
    }
    for (const button of body.querySelectorAll('button')) {
      button.setAttribute('aria-pressed', String(button.dataset.key === JSON.stringify(key)));
    }
    if (focus && matchMedia('(max-width: 1200px)').matches) $('plan-detail').focus();
  }
  function row(key, freeField) {
    const g = groups.get(key), tr = node('tr'), name = node('th'), button = node('button', title(key));
    button.dataset.key = JSON.stringify(key);
    if (names.has(key)) button.append(node('small', key));
    button.onclick = () => { if (body.isConnected) choose(key, true); };
    name.scope = 'row';
    name.append(button);
    const chart = node('td'), distribution = node('div', '', 'plan-ratio');
    distribution.append(composition(node, g, activity), node('span', pct(g.assignedSeen, g.ASSIGNED)));
    chart.append(distribution);
    const count = field => {
      const cell = node('td', fmt(g[field]));
      cell.dataset.field = field;
      if (g[field]) cell.dataset.metric = field;
      return cell;
    };
    tr.append(name, count('total'), count('ASSIGNED'), chart, count('assignedQuiet'), count('assignedUnknown'),
      count(freeField), node('td', pct(used(g), capacity(g))));
    return tr;
  }
  function render() {
    const filter = search.value.trim().toLowerCase();
    const result = keys.filter(key => label(key).toLowerCase().includes(filter));
    const score = g => sort.value === 'rate' ? (capacity(g) ? used(g) / capacity(g) : -1) : g[sort.value];
    result.sort((a, b) => (sort.value !== 'name' && score(groups.get(b)) - score(groups.get(a))) ||
      label(a).localeCompare(label(b), 'ko', {numeric: true}));
    const first = page * pageSize, shown = result.slice(first, first + pageSize);
    const freeField = Object.hasOwn(freeLabels, sort.value) ? sort.value : 'FREE';
    $('plan-free-label').textContent = freeLabels[freeField];
    body.replaceChildren(...shown.map(key => row(key, freeField)));
    $('plan-table').hidden = $('plan-detail').hidden = !shown.length;
    $('plan-prev').hidden = $('plan-next').hidden = result.length <= pageSize;
    $('plan-prev').disabled = page === 0;
    $('plan-next').disabled = first + pageSize >= result.length;
    $('plan-page').textContent = shown.length ? `${first + 1}–${first + shown.length} / ${fmt(result.length)}개 항목` : '일치하는 부서가 없습니다.';
    if (shown.length) choose(shown[0]);
    else {
      selected = undefined;
      $('plan-detail').replaceChildren();
    }
  }
  search.oninput = sort.onchange = () => { page = 0; render(); };
  $('plan-prev').onclick = () => { page--; render(); };
  $('plan-next').onclick = () => { page++; render(); };
  render();
}

function scenario(node, g, draft) {
  const panel = node('section', '', 'plan-scenario');
  const fields = node('div', '', 'plan-inputs'), balance = node('output');
  balance.id = 'plan-balance';
  function field(title, max, key) {
    const label = node('label', title), input = node('input');
    Object.assign(input, {type: 'text', inputMode: 'numeric', maxLength: 10, autocomplete: 'off', value: draft[key]});
    input.oninput = () => { draft[key] = input.value; calculate(); };
    input.setAttribute('aria-describedby', 'scenario-rule');
    label.append(input);
    fields.append(label);
    return () => {
      const valid = /^\d+$/.test(input.value) && Number(input.value) <= max;
      input.setAttribute('aria-invalid', String(!valid));
      return valid ? Number(input.value) : NaN;
    };
  }
  const demand = field('신규 수요', 20_000_000, 'demand');
  const returns = field('수거 가정', g.assignedQuiet, 'returns');
  function calculate() {
    const need = demand(), recovered = returns();
    balance.className = '';
    if (!Number.isInteger(need) || !Number.isInteger(recovered)) {
      balance.className = 'short';
      balance.textContent = `수요는 0~2천만, 수거는 0~${fmt(g.assignedQuiet)} 사이 정수로 입력하세요.`;
      return;
    }
    const {pool, after, shortage} = project(g, need, recovered);
    balance.className = shortage ? 'short' : '';
    balance.replaceChildren(node('span', `가정 합계 ${fmt(pool)}개`),
      node('strong', shortage ? `${fmt(shortage)}개 부족` : `${fmt(after)}개 남음`));
  }
  const rule = node('p', `미할당 중 미관측 ${fmt(g.freeQuiet)}개를 모두 쓸 수 있고, 반납분은 이 관리 부서로 돌아온다고 가정합니다.`);
  rule.id = 'scenario-rule';
  panel.append(node('h3', '수급 시뮬레이션'), rule, fields, balance,
    node('p', '예약·보호 정책을 반영하기 전의 추정치입니다. 입력한 값은 저장되지 않습니다.'));
  calculate();
  return panel;
}

function describe(node, label, g) {
  const detail = $('plan-detail'), allocationLine = node('p', '', 'plan-amounts');
  for (const [key, name] of Object.entries(allocation)) allocationLine.append(node('span', `${name} ${fmt(g[key])}`));
  const line = node('div', '', 'plan-title');
  line.append(node('h2', label), node('small', `할당률 ${pct(g.ASSIGNED, capacity(g))}`));
  detail.replaceChildren(line, allocationLine, breakdown(node, g, activity),
    node('p', `미할당 중 미관측 ${fmt(g.freeQuiet)} · 관측 ${fmt(g.freeSeen)} · 판정 불가 ${fmt(g.freeUnknown)}`, 'free-line'));
  return detail;
}

export function mountPlanning(context) {
  const {state, session, api, cancel, navigate, save, node, stamp} = context;
  const {vrf} = state, root = $('planning'), clock = $('plan-time'), dropdown = $('plan-range');
  const regions = new Set((session.grants || []).filter(g => g.vrf === vrf && g.actions.includes('read'))
    .map(g => g.cidr.split('.').slice(0, 2).join('.') + '.0.0/16'));
  if (!regions.has(state.range)) state.range = '';
  if (!Object.hasOwn(basisNotes, state.basis)) state.basis = 'department';
  const {range, basis} = state;
  save();
  dropdown.replaceChildren(new Option('VRF 전체', ''), ...Array.from(regions, cidr => new Option(cidr, cidr)));
  dropdown.value = range;
  dropdown.onchange = () => navigate({range: dropdown.value});
  const choices = $('plan-basis').querySelectorAll('button');
  for (const button of choices) {
    button.setAttribute('aria-pressed', String(button.dataset.basis === basis));
    button.onclick = () => { if (button.dataset.basis !== basis) navigate({basis: button.dataset.basis}); };
  }
  let timer, closeInspection;
  function clear() {
    closeInspection?.();
    clearInterval(timer);
    root.hidden = true;
    root.replaceChildren();
    clock.textContent = '';
    clock.className = '';
  }
  $('message').textContent = '부서별 현황을 불러오고 있습니다.';
  api('plan', 'rollups', {vrf, group_by: basis, names: 'true', ...(range ? {cidr: range} : {})}, data => {
    const model = aggregate(data, vrf, basis);
    const start = performance.now();
    const age = () => {
      const lag = Math.ceil(data.lag_seconds + (performance.now() - start) / 1000);
      clock.textContent = `${stamp(data.as_of)} · 세대 ${data.generation} · 지연 ${fmt(lag)}초` + (lag > 300 ? ' · 5분 초과' : '');
      clock.className = lag > 300 ? 'plan-stale' : '';
    };
    age();
    timer = setInterval(age, 1000);
    if (!model.totals.total) {
      $('message').textContent = '이 범위에 집계된 관리 주소가 없습니다. 다른 범위나 VRF를 선택하세요.';
      return;
    }
    root.replaceChildren($('plan-template').content.cloneNode(true));
    overview(node, model.totals, vrf);
    const drafts = new Map();
    compare({node, basis}, model, (key, label, group) => {
      const detail = describe(node, label, group);
      const region = range || (regions.size === 1 ? [...regions][0] : '');
      if (region && key !== '-') {
        const inspect = node('button', '검토 IP 보기 →', 'primary');
        inspect.id = 'inspect-plan';
        inspect.onclick = () => {
          if (!inspect.isConnected) return;
          closeInspection?.();
          closeInspection = openInspection(context, {vrf, basis, range: region, key, label, snapshot: data, group});
        };
        detail.append(inspect);
      } else detail.append(node('p', key === '-' ? '이 코드는 미지정 필터와 구분할 수 없습니다.' :
        '검토 IP를 보려면 상단 계획 범위에서 /16 대역을 선택하세요.', 'free-line'));
      if (basis !== 'managing') {
        const section = node('section', '', 'plan-scenario');
        const switchBasis = node('button', '관리 부서별 수급 계산 →');
        switchBasis.id = 'plan-capacity';
        switchBasis.onclick = () => {
          const target = $('plan-basis').querySelector('[data-basis=managing]');
          target.focus();
          target.click();
        };
        section.append(node('h3', '수거 계획'),
          node('p', '미관측 주소는 담당자에게 사용 여부를 확인하세요. 반납이 확정되면 해당 대역을 관리하는 부서로 돌아갑니다.'),
          switchBasis);
        detail.append(section);
        return;
      }
      if (key === null) {
        detail.append(node('p', '관리 부서가 미지정이거나 비공개여서 부서별 여력을 계산할 수 없습니다.', 'free-line'));
        return;
      }
      if (!drafts.has(key)) drafts.set(key, {demand: '0', returns: '0'});
      detail.append(scenario(node, group, drafts.get(key)));
    });
    root.hidden = false;
    $('message').textContent = '';
  }, error => {
    clear();
    $('message').textContent = `부서별 집계를 표시하지 못했습니다. ${error}`;
  });
  return () => {
    cancel('plan');
    clear();
    dropdown.replaceChildren();
    dropdown.onchange = null;
    for (const button of choices) button.onclick = null;
  };
}
