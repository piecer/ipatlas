// The caller validates the snapshot and owns all changes to it.
export const states = {DELEGATED: '부서 배정', HELD: '예비', FREE: '미배정', LEGACY: '기존 원장'};
const pageSize = 12;
const address = cidr => cidr.split('/')[0].split('.').reduce((n, octet) => n * 256 + Number(octet), 0);
const byAddress = (a, b) => address(a.cidr) - address(b.cidr);
const slots = cidr => 2 ** (32 - Number(cidr.split('/')[1]));
const fmt = n => n.toLocaleString('ko-KR');
const node = (tag, text = '', className = '') =>
  Object.assign(document.createElement(tag), {textContent: text, className});

function panel(title, note, style = 'ptree-panel') {
  const section = node('section', '', style), head = node('div', '', 'ptree-head');
  section.setAttribute('aria-label', title);
  head.append(node('h3', title), node('small', note));
  section.append(head);
  return section;
}

function track(counts) {
  const bar = node('span', '', 'ptree-track');
  bar.setAttribute('aria-hidden', 'true');
  for (const [key, n] of Object.entries(counts)) {
    if (!n) continue;
    const part = node('i');
    part.dataset.ptone = key;
    part.style.flexGrow = n;
    bar.append(part);
  }
  return bar;
}

function legend(labels, counts) {
  const key = node('div', '', 'ptree-legend');
  for (const [tone, label] of Object.entries(labels)) {
    const item = node('span', label);
    item.dataset.ptone = tone;
    if (counts) item.append(node('b', fmt(counts[tone])));
    key.append(item);
  }
  return key;
}

function overview({vrf, scope}, leaves) {
  const section = panel('주소 현황', `VRF ${vrf} · ${scope}`, 'ptree-hero');
  const capacity = {DELEGATED: 0, HELD: 0, FREE: 0, LEGACY: 0};
  const sum = key => leaves.reduce((n, leaf) => n + leaf[key], 0);
  const registered = sum('registered'), assigned = sum('assigned'), reserved = sum('reserved'), blocked = sum('blocked');
  const metrics = node('dl', '', 'ptree-stats');
  for (const [title, count] of [['등록 IP', registered], ['개별 할당', assigned],
    ['미할당', registered - assigned - reserved - blocked], ['예약', reserved], ['할당 제외', blocked]]) {
    const item = node('div');
    item.append(node('dt', title), node('dd', fmt(count)));
    metrics.append(item);
  }
  for (const leaf of leaves) capacity[leaf.state] += slots(leaf.cidr);
  const total = Object.values(capacity).reduce((a, b) => a + b);
  section.append(metrics, node('p', `블록 상태별 용량 · 총 ${fmt(total)}개 주소`), track(capacity), legend(states, capacity));
  return section;
}

// Only mount one page. Keep controls stable when changing pages by keyboard.
function pages(section, rows, list, render) {
  if (rows.length <= pageSize) {
    list.append(...render(rows));
    section.append(list);
    return;
  }
  const controls = node('div', '', 'ptree-pages'), range = node('select');
  const prev = node('button', '이전'), next = node('button', '다음');
  const title = section.getAttribute('aria-label');
  let current = -1;
  function show(index) {
    if (index === current) return;
    const start = index * pageSize;
    list.replaceChildren(...render(rows.slice(start, start + pageSize)));
    current = index;
    range.selectedIndex = index;
    prev.disabled = index === 0;
    next.disabled = start + pageSize >= rows.length;
  }
  range.setAttribute('aria-label', `${title} 표시 범위`);
  for (let i = 0; i < rows.length; i += pageSize) {
    range.append(node('option', `${i + 1}–${Math.min(i + pageSize, rows.length)} / ${rows.length}`));
  }
  range.onchange = () => show(range.selectedIndex);
  for (const move of [prev, next]) {
    move.type = 'button';
    move.setAttribute('aria-label', `${title} ${move.textContent} 페이지`);
    move.onclick = () => {
      show(current + (move === prev ? -1 : 1));
      if (move.disabled) range.focus({preventScroll: true});
    };
  }
  controls.append(prev, range, next);
  show(0);
  section.append(controls, list);
  return cidr => {
    const index = rows.findIndex(row => row.cidr === cidr);
    if (index >= 0) show(Math.floor(index / pageSize));
  };
}

// A complete partition starts at the parent's network address. Its two halves
// may have very different leaf counts, so split at the address midpoint.
function branch(rows, prefix, name, button, visible, depth = 0) {
  if (!rows.some(leaf => visible.has(leaf))) return [];
  if (rows.length === 1) return [button(rows[0], name)];
  const cidr = `${rows[0].cidr.split('/')[0]}/${prefix}`;
  const middle = address(cidr) + slots(cidr) / 2;
  const index = rows.findIndex(leaf => address(leaf.cidr) >= middle);
  const group = node('details'), summary = node('summary'), children = node('div', '', 'ptree-children');
  // A /0 → /32 path needs all 32 disclosure levels, but not 32 full indents.
  if (depth >= 8) children.style.setProperty('--pt-step', 'clamp(0px, 1cqi - 3px, 6px)');
  group.open = true;
  summary.append(node('code', cidr));
  if (name) summary.append(node('span', name));
  summary.append(node('small', `${rows.length}개 블록 · 주소 ${fmt(slots(cidr))}개`));
  children.append(...branch(rows.slice(0, index), prefix + 1, '', button, visible, depth + 1),
    ...branch(rows.slice(index), prefix + 1, '', button, visible, depth + 1));
  group.append(summary, children);
  return [group];
}

function compare(root, leaves, names) {
  const totals = new Map();
  for (const leaf of leaves) {
    if (leaf.state !== 'DELEGATED') continue;
    const code = leaf.department_code;
    const team = totals.get(code) ?? {code, size: 0, blocks: 0, assigned: 0, free: 0};
    team.blocks++;
    team.size += slots(leaf.cidr);
    team.assigned += leaf.assigned;
    team.free += leaf.registered - leaf.assigned - leaf.reserved - leaf.blocked;
    totals.set(code, team);
  }
  if (!totals.size) return;
  const ranked = [...totals.values()].sort((a, b) => b.size - a.size);
  const section = panel('부서별 배정 비교', `${ranked.length}개 부서 · 배정 규모순`);
  section.append(node('p', '관리 부서 기준입니다. 진한 부분은 개별 할당 수이며 사용 부서별 집계와 다릅니다. 미할당은 미사용을 뜻하지 않습니다.', 'ptree-help'));
  pages(section, ranked, node('ul', '', 'ptree-teams'), page => page.map(({code, size, blocks, assigned, free}) => {
    const row = node('li'), bar = track({assigned, other: size - assigned});
    bar.style.width = `${100 * size / ranked[0].size}%`;
    row.append(node('b', names.get(code) ?? code), bar,
      node('small', `블록 ${blocks}개 · 배정 ${fmt(size)} · 개별 할당 ${fmt(assigned)} · 미할당 ${fmt(free)}`));
    return row;
  }));
  root.append(section);
}

export function renderTree(container, data, select) {
  const root = node('div', '', 'ptree');
  const names = new Map(data.departments.map(d => [d.code, `${d.name} · ${d.code}`]));
  const pools = [...data.pools].sort(byAddress).map(p => ({...p, leaves: [...p.leaves].sort(byAddress)}));
  const leaves = pools.flatMap(p => p.leaves);
  let selected, showLegacy;

  function mark(cidr) {
    selected = cidr;
    showTree?.(cidr);
    showLegacy?.(cidr);
    for (const item of root.querySelectorAll('[data-pool-cidr]')) {
      const active = item.dataset.poolCidr === selected;
      item.setAttribute('aria-pressed', active);
      if (active) {
        for (let p = item.parentElement; p !== root; p = p.parentElement) {
          if (p.matches('details')) p.open = true;
        }
      }
    }
  }

  function button(leaf, name = '') {
    const {cidr, state, department_code: code, registered, assigned} = leaf;
    const item = node('button', '', 'ptree-leaf');
    item.type = 'button';
    item.dataset.poolCidr = cidr;
    item.setAttribute('aria-pressed', cidr === selected);
    const badge = node('span', states[state], 'ptree-badge');
    badge.dataset.ptone = state;
    item.append(node('code', cidr), badge);
    const owner = state === 'DELEGATED' ? names.get(code) ?? code : '';
    if (name || owner) item.append(node('span', [name, owner].filter(Boolean).join(' · ')));
    item.append(node('small', `등록 ${fmt(registered)} / ${fmt(slots(cidr))} · 개별 할당 ${fmt(assigned)}`));
    item.onclick = () => {
      if (!item.isConnected || root.parentElement !== container) return;
      mark(cidr);
      select(leaf);
    };
    return item;
  }

  const tree = panel('대역 트리', `상위 대역 ${pools.length}개 · 블록 ${leaves.length}개`);
  if (!pools.length) tree.append(node('p', '아직 등록된 상위 대역이 없습니다. 상위 대역 등록 후 필요한 호스트 수로 부서 배정안을 만들 수 있습니다.', 'ptree-help'));
  if (leaves.length > pageSize) tree.append(node('p', '상위 대역의 블록 수와 용량은 모든 페이지를 합친 값입니다.', 'ptree-help'));
  const showTree = pages(tree, leaves, node('div'), page => {
    const visible = new Set(page);
    return pools.flatMap(p => branch(p.leaves, Number(p.cidr.split('/')[1]), p.name, button, visible));
  });
  root.append(overview(data, [...leaves, ...data.legacy]));
  compare(root, leaves, names);
  root.append(tree);
  if (data.legacy.length) {
    const legacy = panel('기존 대역', `등록 대역 밖 · 블록 ${data.legacy.length}개`);
    const grid = node('div', '', 'ptree-imports');
    const protectedRange = slots(data.scope) < 256 ? `관리 범위 ${data.scope}` : '기존 /24';
    legacy.append(node('p', `일부 IP만 등록된 경우에도 ${protectedRange} 전체가 잠깁니다.`, 'ptree-help'),
      legend({assigned: '개별 할당', other: '그 외 등록', missing: '미등록'}));
    showLegacy = pages(legacy, [...data.legacy].sort(byAddress), grid, page => page.map(leaf => {
      const {cidr, registered, assigned} = leaf, card = button(leaf);
      card.append(track({assigned, other: registered - assigned, missing: slots(cidr) - registered}));
      return card;
    }));
    root.append(legacy);
  }
  container.replaceChildren(root);
  return mark;
}
