import {renderTree, states} from './pool_tree.js';
import {utc} from './metrics.js';

const $ = id => document.getElementById(id);
const el = id => $('pool-' + id);
const fmt = n => n.toLocaleString('ko-KR');
const size = cidr => 2 ** (32 - Number(cidr.split('/')[1]));
const usable = cidr => size(cidr) - (size(cidr) > 2 ? 2 : 0);
// Intersecting canonical CIDRs are nested, but the outer one is not necessarily first.
const contains = (ctx, outer, inner) => ctx.intersects(outer, inner) && size(outer) >= size(inner);
const minAllocationBits = 16;
const validDemand = n => Number.isInteger(n) && n >= 1 && n <= 65534;
const allocationHelp = '미배정 구간 안에서 /16~32 범위를 골라 부서에 맡깁니다.';
const ip = n => [24, 16, 8, 0].map(shift => (n >>> shift) & 255).join('.');

const status = {APPLIED: '적용 완료', PENDING: '승인 대기', EXPIRED: '기한 만료'};

// Keep the lazy import pending until both the tree and history can wrap on mobile.
function loadStyle(href) {
  return new Promise((resolve, reject) => {
    const link = document.createElement('link');
    link.rel = 'stylesheet';
    link.href = href;
    link.onload = resolve;
    link.onerror = reject;
    document.head.append(link);
  });
}
await Promise.all(['/pool_tree.css', '/pools.css'].map(loadStyle));

function reveal(element) {
  element.focus({preventScroll: true});
  element.scrollIntoView({block: 'nearest'});
}

const historyKeys = ['view', 'vrf', 'scope', 'as_of', 'policy_version', 'departments', 'history', 'next_before'];
const changeId = value => typeof value === 'string' && /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(value);
const count = n => Number.isSafeInteger(n) && n >= 0;

// History, approval handoffs and drafts must obey the same address boundaries.
function validChange(ctx, scope, p) {
  if (p.vrf !== ctx.vrf || !count(p.policy_version) || !contains(ctx, scope, p.cidr) ||
      typeof p.action !== 'string' || !p.action.startsWith('POOL_') || !Object.hasOwn(ctx.actions, p.action)) return false;
  const {bits} = ctx.network(p.cidr);
  if (['POOL_ALLOCATE', 'POOL_TRANSFER', 'POOL_RECLAIM', 'POOL_MOVE'].includes(p.action) && bits < minAllocationBits) return false;
  if (['POOL_SPLIT', 'POOL_MERGE'].includes(p.action) && bits === 32) return false;
  if (p.action !== 'POOL_MOVE') return p.destination === undefined;
  return contains(ctx, scope, p.destination) && ctx.network(p.destination).bits === bits && p.cidr !== p.destination;
}

function sourceFor(ctx, data, match) {
  return data.pools.find(r => r.cidr === match.root)?.leaves.find(l =>
    l.state === 'FREE' && contains(ctx, l.cidr, match.cidr));
}

// The request (never a response field) determines whether a tree is required.
function validatePage(ctx, data, historyOnly) {
  const {vrf, session, network, numericIP, requireData} = ctx;
  const scope = network(data.scope);
  requireData(data.vrf === vrf && Object.hasOwn(session.vrf_scopes, vrf) && data.scope === session.vrf_scopes[vrf] && scope &&
    count(data.policy_version) && utc(data.as_of));
  requireData((ctx.registration == null || contains(ctx, data.scope, ctx.registration)) &&
    (ctx.appliedPool == null || validChange(ctx, data.scope, ctx.appliedPool)));
  requireData(Array.isArray(data.departments) && data.departments.length <= 256 &&
    data.departments.every(d => typeof d.code === 'string' && d.code.trim() &&
    typeof d.name === 'string' && d.name.trim()) && new Set(data.departments.map(d => d.code)).size === data.departments.length);
  requireData(Array.isArray(data.history) && data.history.length <= 20 && data.history.every(entry =>
    validChange(ctx, data.scope, entry.payload) && typeof entry.status === 'string' &&
    Object.hasOwn(status, entry.status) && changeId(entry.change_id)));
  requireData(!Object.hasOwn(data, 'next_before') || data.next_before === null || changeId(data.next_before));
  if (historyOnly) {
    requireData(data.view === 'history' && Object.keys(data).length === historyKeys.length &&
      historyKeys.every(k => Object.hasOwn(data, k)));
    return;
  }
  // Verify exact partitioning and host conservation before using capacity.
  requireData(!Object.hasOwn(data, 'view') && Array.isArray(data.pools) && Array.isArray(data.legacy) &&
    data.pools.length <= 256 && data.legacy.length <= 256);
  let limit = 512, end = 0;
  const roots = data.pools.map(({cidr, leaves}) => ({cidr, leaves}));
  for (const root of [...roots, ...data.legacy.map(l => ({cidr: l.cidr, leaves: [l], outside: true}))]
    .sort((a, b) => numericIP(network(a.cidr).ip) - numericIP(network(b.cidr).ip))) {
    const net = network(root.cidr);
    requireData(contains(ctx, data.scope, root.cidr) && numericIP(net.ip) >= end && Array.isArray(root.leaves));
    let next = numericIP(net.ip);
    end = next + size(root.cidr);
    if (!root.outside) limit -= root.leaves.length;
    requireData(limit >= 0);
    for (const l of root.leaves) {
      const block = network(l.cidr), width = size(l.cidr);
      requireData(numericIP(block.ip) === next && next + width <= end && typeof l.state === 'string' && Object.hasOwn(states, l.state) &&
        [l.registered, l.assigned, l.reserved, l.blocked].every(count) &&
        l.assigned + l.reserved + l.blocked <= l.registered && l.registered <= width &&
        (!root.outside || l.state === 'LEGACY') && (l.state !== 'LEGACY' || block.bits === Math.max(24, scope.bits)));
      // Only a delegated leaf can generate a /24 picker, at most 256 options.
      if (l.state === 'DELEGATED') requireData(block.bits >= minAllocationBits && typeof l.department_code === 'string' &&
        l.department_code.trim() && l.registered === width);
      else requireData(l.department_code === null && (l.state === 'LEGACY' || l.registered === 0));
      next += width;
    }
    requireData(next === end);
  }
  if (data.demand != null) requireData(validDemand(data.demand));
  const match = data.recommendation;
  if (match != null) {
    const net = network(match.cidr), source = sourceFor(ctx, data, match);
    const needed = data.demand <= 2 ? data.demand : data.demand + 2;
    requireData(validDemand(data.demand) && net?.bits >= minAllocationBits && source &&
      net.bits === 32 - Math.ceil(Math.log2(needed)) && match.usable === usable(match.cidr) && match.usable >= data.demand &&
      net.bits - network(source.cidr).bits <= limit);
  }
}

function rejectPage(ctx) {
  ctx.retire();
  $('message').textContent = '대역 원장 응답을 확인할 수 없습니다. 새로고침 후 다시 확인하세요.';
  return false;
}

function acceptPage(ctx, data, historyOnly = false) {
  try {
    validatePage(ctx, data, historyOnly);
    return true;
  } catch {
    return rejectPage(ctx);
  }
}

function samePolicy(ctx, data, page, historyOnly) {
  if (!acceptPage(ctx, page, historyOnly)) return false;
  if (page.policy_version === data.policy_version) return true;
  ctx.retire();
  $('message').textContent = '대역 구성이 바뀌었습니다. 새로고침 후 다시 확인하세요.';
  return false;
}

function poolReadError(ctx, data, target, historyOnly = false) {
  return (error, code, status, page) => {
    if (code !== 'STALE_POOL_READ' || samePolicy(ctx, data, page, historyOnly)) target.textContent = error;
  };
}

function historyPane(ctx, data, syncDirectory) {
  const {api, vrf, actions, stamp, node, reviewPool} = ctx;
  const log = el('history');
  function display(page, previous) {
    const rows = page.history.map(entry => {
      const p = entry.payload;
      const row = node('button');
      row.dataset.poolChange = entry.change_id;
      row.dataset.status = entry.status;
      const target = [p.cidr, p.from_department, p.destination || p.department_code || p.name].filter(Boolean).join(' → ');
      const decision = entry.approver === 'single:direct' ? '1인 운영 · 직접 적용' : `${entry.approver} 승인`;
      const detail = entry.approved_at ? `${decision} · ${stamp(entry.approved_at)} · 감사 #${entry.audit_id}` :
        `${stamp(entry.expires_at)} 만료`;
      const context = node('span');
      context.append(node('strong', (p.force ? '강제 ' : '') + actions[p.action]), node('small', `${p.ticket} · ${entry.requester}`));
      const facts = node('span');
      facts.append(node('strong', target), node('small', p.reason));
      const when = node('span', stamp(entry.requested_at));
      when.append(node('small', detail));
      row.append(node('b', status[entry.status]), context, facts, when, node('span', '확인 ›'));
      row.onclick = () => { if (row.isConnected) reviewPool(entry.change_id); };
      return row;
    });
    log.replaceChildren(...(rows.length ? rows : [node('p', '아직 대역 변경 이력이 없습니다.')]));
    const kind = ctx.session.single_operator ? '변경' : '신청';
    el('log-info').textContent = (previous ? '이전' : '최근') + ` ${kind} ${rows.length}건 · 선택하여 상세 확인`;
    el('older').hidden = !page.next_before;
    el('first').hidden = !previous;
    el('older').onclick = () => load(page.next_before);
    el('first').onclick = () => load(null);
  }
  function load(before) {
    if (!log.isConnected) return;
    el('error').textContent = '';
    const params = {vrf, view: 'history'};
    if (before) params.before = before;
    api('pool-log', 'pools', params, page => {
      if (!syncDirectory(page)) return;
      display(page, Boolean(before));
      reveal(el('log'));
    }, poolReadError(ctx, data, el('error'), true));
  }
  el('log-link').onclick = () => { if (log.isConnected) reveal(el('log')); };
  display(data, false);
}

function calculator(ctx, data, select, canRequest, syncDirectory) {
  const {vrf, api, cancel, node} = ctx;
  const root = el('root'), demand = el('demand'), result = el('result');
  demand.valueAsNumber = Math.min(demand.valueAsNumber, usable(data.scope));
  el('fit').hidden = !data.pools.length;
  root.parentElement.hidden = data.pools.length < 2;
  root.add(new Option('등록 대역 전체', ''));
  for (const r of data.pools) root.add(new Option(`${r.name} · ${r.cidr}`, r.cidr));
  let ready;
  function syncAdopt() {
    const current = result.querySelector('#pool-adopt');
    if (!ready || !canRequest || !data.departments.length) {
      current?.remove();
      return;
    }
    if (current) return;
    const recommendation = ready;
    const adopt = node('button', '이 대역으로 배정안 작성 ↓');
    adopt.type = 'button';
    adopt.id = 'pool-adopt';
    adopt.onclick = () => {
      if (adopt.isConnected && ready === recommendation && data.departments.length &&
          demand.valueAsNumber === ready.count && root.value === ready.root) select(ready.source, ready.cidr);
    };
    result.append(adopt);
  }
  function reset() {
    if (!result.isConnected) return;
    ready = null;
    cancel('pool-fit');
    result.textContent = '필요한 호스트가 들어가는 가장 작은 CIDR을 찾습니다. /31과 /32는 모든 주소를 사용할 수 있습니다.';
  }
  reset();
  el('fit').oninput = reset;
  el('fit').onsubmit = event => {
    event.preventDefault();
    if (!result.isConnected) return;
    ready = null;
    const count = demand.valueAsNumber;
    if (!validDemand(count) || (root.value && !data.pools.some(r => r.cidr === root.value))) {
      reset();
      result.textContent = '등록 대역과 필요한 호스트 수(1~65,534)를 확인하세요.';
      return;
    }
    const params = {vrf, demand: count};
    if (root.value) params.root = root.value;
    result.textContent = '미배정 대역을 확인하고 있습니다.';
    api('pool-fit', 'pools', params, page => {
      if (page?.demand !== count || page.recommendation === undefined) return rejectPage(ctx);
      if (!syncDirectory(page)) return;
      const match = page.recommendation;
      if (match === null) {
        result.textContent = '수요와 구간 수 한도에 맞는 추천이 없습니다. 다른 상위 대역이나 미배정 형제 구간의 병합을 검토하세요.';
        return;
      }
      // Adopt only the exact free leaf shared by the mounted and returned trees.
      const source = sourceFor(ctx, data, match);
      if (!source || (params.root && params.root !== match.root) || source.cidr !== sourceFor(ctx, page, match).cidr) {
        return rejectPage(ctx);
      }
      result.replaceChildren(node('strong', match.cidr, 'mono'),
        node('p', `전체 ${fmt(size(match.cidr))}개 · 호스트 ${fmt(match.usable)}개 · 수요 외 ${fmt(match.usable - count)}개`));
      ready = {source, cidr: match.cidr, count, root: params.root || ''};
      syncAdopt();
    }, poolReadError(ctx, data, result));
  };
  return syncAdopt;
}

function workflow(ctx, data, leaves, canRequest, choose) {
  const {session, registration, openMap} = ctx;
  const steps = el('steps'), free = el('free'), assigned = el('assigned');
  el('approval-help').textContent = !session.write_enabled ? '읽기 전용 · 미리보기까지만 가능하며 신청·승인은 할 수 없습니다.' :
    session.single_operator ? '각 단계에서 미리보기 후 직접 적용하세요. 사유와 티켓을 비우면 작업명과 내부 번호를 기록합니다.' :
    ctx.quickApply && canRequest ? '미리보기에서 검증용 즉시 적용을 누르면 역할을 바꾸지 않고 다음 단계로 진행합니다. 승인 요청은 별도 검토가 필요합니다.' :
    ctx.canHandoff && canRequest ? '신청 후 같은 창에서 승인자로 전환해 검토하세요. 승인하고 신청자로 돌아오면 다음 단계를 진행할 수 있습니다.' :
    canRequest ? '각 단계는 다른 승인자가 승인해야 적용됩니다. 승인 후 새로고침하세요. 대역 신청은 아래 이력에서, 개별 IP는 요청 ID로 확인합니다.' :
    '대역 신청은 신청·승인 이력에서 검토하세요. 개별 IP는 상단의 요청 확인 · 승인에서 요청 ID로 조회하세요.';
  if (!canRequest) {
    if (!ctx.appliedPool) return leaves[0];
    const target = ctx.appliedPool.destination || ctx.appliedPool.cidr;
    return leaves.find(leaf => leaf.cidr === target);
  }
  steps.hidden = false;
  if (session.single_operator) {
    el('mode').textContent = '미리보기에서 직접 적용하면 바로 반영됩니다.';
    el('log-link').textContent = '대역 변경 이력 ↓';
    el('log').querySelector('h3').textContent = '대역 변경 이력';
    el('use-help').textContent = '부서 대역에서 IP 한 개를 고르고 용도를 등록합니다.';
  } else if (ctx.quickApply) el('mode').textContent = '합성 원장 · 즉시 적용 또는 승인 요청을 선택하세요.';
  const add = el('add'), allocate = el('allocate'), use = el('use');
  const teams = new Map(data.departments.map(d => [d.code, d.name]));
  const available = leaves.filter(l => l.state === 'FREE');
  const delegated = leaves.filter(l => l.state === 'DELEGATED' && teams.has(l.department_code));
  for (const {cidr} of available) {
    const capacity = ctx.network(cidr).bits < minAllocationBits ? `주소 ${fmt(size(cidr))}개` : `호스트 ${fmt(usable(cidr))}개`;
    free.add(new Option(`${cidr} · ${capacity}`, cidr));
  }
  for (const {cidr, department_code: code} of delegated) {
    const option = new Option(`${cidr} · ${code}`, cidr);
    option.dataset.owner = `${teams.get(code)} · ${code}`;
    assigned.add(option);
  }
  add.disabled = data.pools.reduce((sum, r) => sum + size(r.cidr), 0) === size(data.scope);
  if (add.disabled) el('add-help').textContent = '관리 범위가 모두 등록됐습니다. 미배정 구간이나 기존 부서 대역을 선택하세요.';
  free.parentElement.hidden = !available.length;
  if (!available.length) el('allocate-help').textContent = data.pools.length ? '미배정 구간이 없습니다. 대역 트리에서 구성을 확인하세요.' :
    ctx.quickApply ? '관리 대역을 먼저 등록하세요. 미리보기에서 즉시 적용할 수 있습니다.' : '먼저 관리 대역을 추가하고 승인을 받으세요.';
  else if (!teams.size) el('allocate-help').textContent = session.single_operator ? '상단 VRF·부서 설정에서 부서를 등록하세요.' : '권한 관리자에게 부서 등록을 요청하세요.';
  else el('allocate-help').textContent = allocationHelp;
  assigned.parentElement.hidden = !delegated.length;
  if (!delegated.length) el('use-help').textContent = ctx.quickApply ? '대역을 부서에 배정한 뒤 IP를 선택하세요.' :
    '현재 배정된 활성 부서 대역이 없습니다. 부서 배정 승인 후 진행하세요.';
  for (const [picker, options] of [[assigned, delegated], [free, available]]) {
    // On practice return only the matching leaf may preselect a workflow step.
    if (ctx.appliedPool && options.length) {
      const prompt = new Option('대역을 선택하세요', '', true, true);
      prompt.disabled = true;
      picker.add(prompt, 0);
    }
    picker.onchange = () => {
      const leaf = options.find(l => l.cidr === picker.value);
      if (picker.isConnected && leaf) choose(leaf, null, false);
    };
  }
  add.onclick = () => {
    if (!add.isConnected || add.disabled) return;
    if (el('action').value !== 'POOL_REGISTER') choose(null, registration);
    reveal(el('cidr'));
  };
  allocate.onclick = () => {
    const leaf = available.find(l => l.cidr === free.value);
    if (!allocate.isConnected || allocate.disabled || !leaf) return;
    if (el('edit').dataset.source !== leaf.cidr) choose(leaf);
    else if (el('action').value !== 'POOL_ALLOCATE') {
      el('action').value = 'POOL_ALLOCATE';
      el('action').dispatchEvent(new Event('change'));
    }
    reveal(el('cidr'));
  };
  use.onclick = () => {
    const leaf = delegated.find(l => l.cidr === assigned.value);
    if (!use.isConnected || !leaf) return;
    if (size(leaf.cidr) <= 256) return openMap(leaf.cidr, true);
    if (el('edit').dataset.source !== leaf.cidr) choose(leaf);
    else if (!el('edit').hidden) el('maintain').click();
    reveal(el('block'));
  };
  // A receipt is only a hint. Select an actual current leaf, never a pending draft.
  // On return prefer this receipt over newer changes from another tab.
  const last = ctx.appliedPool ?? data.history.filter(entry => entry.status === 'APPLIED')
    .sort((a, b) => b.audit_id - a.audit_id)[0]?.payload;
  if (last?.action === 'POOL_REGISTER' || last?.action === 'POOL_SPLIT') {
    // A later merge can leave an overlapping parent wider than the receipt.
    const matches = leaf => contains(ctx, last.cidr, leaf.cidr);
    const fresh = available.find(matches);
    if (fresh) return fresh;
    if (ctx.appliedPool) {
      const legacy = leaves.find(l => l.state === 'LEGACY' && matches(l));
      if (legacy) {
        el('approval-help').textContent = `승인한 ${last.cidr}에는 미배정 구간이 없습니다. 기존 원장 보호 구간을 확인하거나 다른 대역을 선택하세요.`;
        return legacy;
      }
    }
  }
  if (last) {
    const changed = leaves.find(l => l.cidr === (last.destination || last.cidr));
    if (changed || ctx.appliedPool) return changed;
  }
  return delegated[0] || available[0] || leaves[0];
}

function editor(ctx, data, canRequest) {
  const {vrf, session, actions, network, numericIP, intersects, openMap, previewPool} = ctx;
  const form = el('edit'), action = el('action'), cidr = el('cidr'), team = el('team');
  const dest = el('destination'), impact = el('impact'), block = el('block');
  const force = el('force'), confirmation = el('force-target'), reason = el('reason');
  const reasonHint = reason.placeholder, required = reason.required;
  const manual = () => !force.disabled && force.checked && action.value === 'POOL_RECLAIM';
  const start = value => numericIP(network(value).ip);
  const scope = network(data.scope);
  const example = scope.bits >= 24 ? data.scope : `${ip(start(data.scope) + (scope.bits <= 16 ? 32 * 256 : 0))}/24`;
  const options = {FREE: ['ALLOCATE', 'HOLD', 'SPLIT'], HELD: ['UNHOLD'],
    DELEGATED: ['TRANSFER', 'MOVE', 'RECLAIM'], LEGACY: []};
  let leaf, root, parent, draftCidr;
  const fixedTarget = op => op === 'POOL_MERGE' ? parent : leaf?.cidr;
  el('mode').textContent = session.write_enabled ? '다른 사용자의 승인을 거쳐 반영됩니다.' : '읽기 전용 · 미리보기만 가능합니다.';
  const maintain = el('maintain');
  maintain.onclick = () => {
    if (!maintain.isConnected || maintain.hidden) return;
    form.hidden = !form.hidden;
    maintain.setAttribute('aria-expanded', String(!form.hidden));
    if (form.hidden && manual()) fields();
    if (!form.hidden) reveal(action);
  };
  el('explore').onclick = () => {
    if (block.isConnected && !el('drill').hidden && block.value) openMap(block.value, canRequest && leaf.state === 'DELEGATED');
  };

  function explain() {
    if (!form.isConnected) return false;
    const op = action.value, target = cidr.value.trim(), net = network(target);
    const forced = manual();
    confirmation.disabled = confirmation.parentElement.hidden = !forced;
    reason.required = required || forced;
    reason.placeholder = forced ? '미사용 확인 방법과 강제 회수 사유 (필수)' : reasonHint;
    let error = '', note = '';
    if (!net || !contains(ctx, data.scope, target)) error = `${data.scope} 안에서 경계에 맞는 CIDR을 입력하세요.`;
    else if (cidr.readOnly && target !== fixedTarget(op)) error = '선택한 작업의 대상 대역을 다시 확인하세요.';
    else if (op === 'POOL_REGISTER') {
      const legacy = data.legacy.filter(l => intersects(l.cidr, target));
      const partial = legacy.find(l => !contains(ctx, target, l.cidr));
      if (data.pools.some(r => intersects(r.cidr, target))) error = '이미 등록된 상위 대역과 겹칩니다.';
      else if (partial) error = `기존 원장 보호 구간 ${partial.cidr}의 일부만 등록할 수 없습니다. 구간 전체를 포함하세요.`;
      else {
        const locked = legacy.reduce((sum, l) => sum + size(l.cidr), 0);
        note = `전체 ${fmt(size(target))}개 중 기존 원장 ${fmt(locked)}개 보호 · 미배정 ${fmt(size(target) - locked)}개. 부서 배정 전에는 개별 IP를 만들지 않습니다.`;
      }
    } else if (op === 'POOL_MERGE') note = `미배정 형제 구간 두 개를 ${target} 하나로 합칩니다.`;
    else if (!contains(ctx, leaf.cidr, target)) error = `선택 구간 ${leaf.cidr} 안의 CIDR을 입력하세요.`;
    else if (op === 'POOL_SPLIT') note = `/${net.bits + 1} 두 구간으로 분할합니다. 각 ${fmt(size(target) / 2)}개입니다.`;
    else if (op === 'POOL_ALLOCATE') {
      if (net.bits < minAllocationBits) error = '부서 배정은 한 번에 /16~32(최대 65,536개 주소)입니다. 더 작은 범위를 입력하거나 CIDR 추천을 이용하세요.';
      else note = `전체 ${fmt(size(target))}개 · 호스트 ${fmt(usable(target))}개 · 경계 보호 ${size(target) - usable(target)}개. 나머지 구간은 미배정으로 유지합니다.`;
    } else if (op === 'POOL_HOLD') note = `주소 ${fmt(size(target))}개를 추천에서 제외합니다. 개별 IP 예약과 다릅니다.`;
    else if (op === 'POOL_UNHOLD') note = '이 구간을 다시 미배정으로 전환합니다.';
    else {
      note = '할당·예약·보호 내역과 관측 근거를 적용 시 다시 확인합니다. 호스트를 자동 이전하지 않습니다.';
      if (op === 'POOL_MOVE') {
        const to = dest.value.trim();
        if (network(to)?.bits !== net.bits || !root.leaves.some(l => l.state === 'FREE' && contains(ctx, l.cidr, to))) {
          error = `같은 상위 대역의 미배정 구간 안에서 /${net.bits} 위치를 지정하세요.`;
        }
      }
    }
    if (!error && !team.parentElement.hidden && team.options.length === 1) {
      error = op === 'POOL_TRANSFER' ? '이관할 다른 활성 부서가 없습니다. 권한 관리자에게 부서 등록을 요청하세요.' :
        '배정할 활성 부서가 없습니다. 권한 관리자에게 부서 등록을 요청하세요.';
    }
    if (!force.disabled) note = '수집 공백만 남은 빈 대역이라면 강제 회수할 수 있습니다. 할당·예약·유예·보호·최근 관측은 건너뛸 수 없습니다.';
    if (!error && forced && confirmation.value !== `${vrf}/${target}`) error = '강제 회수할 VRF와 대역을 표시된 대로 입력하세요.';
    if (!error && forced && !reason.value.trim()) error = '직접 확인한 미사용 근거를 변경 사유에 입력하세요.';
    impact.textContent = error || note;
    impact.classList.toggle('invalid', Boolean(error));
    el('preview').disabled = Boolean(error);
    return !error;
  }

  function fields() {
    if (!form.isConnected) return;
    const op = action.value;
    const adding = op === 'POOL_REGISTER', allocating = op === 'POOL_ALLOCATE';
    el('cidr-label').textContent = adding ? '추가할 관리 대역 (CIDR)' : allocating ? '부서에 배정할 범위 (CIDR)' : '대상 CIDR';
    cidr.placeholder = adding ? example : leaf.cidr;
    el('form-help').textContent = adding ? `예: ${example}. 등록 후 부서에 배정해야 개별 IP를 선택할 수 있습니다.` :
      allocating ? `선택한 ${leaf.cidr} 안에서 배정할 범위(/16~32)를 입력하고 관리 부서를 고르세요. 개별 IP 사용 등록은 다음 단계입니다.` :
      '대역 전체에 적용하는 작업입니다. 개별 IP를 변경하려면 주소 탐색을 이용하세요.';
    for (const [field, live] of [[el('name'), op === 'POOL_REGISTER'], [dest, op === 'POOL_MOVE'],
      [team, ['POOL_ALLOCATE', 'POOL_TRANSFER'].includes(op)]]) {
      field.disabled = field.parentElement.hidden = !live;
    }
    if (team.options.length === 1) team.disabled = true;
    // Split/merge operate on whole leaves, not on the user's narrower allocation draft.
    cidr.readOnly = !['POOL_REGISTER', 'POOL_ALLOCATE', 'POOL_HOLD'].includes(op);
    cidr.value = cidr.readOnly ? fixedTarget(op) : draftCidr;
    const available = ctx.accountMode && canRequest && session.write_enabled && op === 'POOL_RECLAIM' &&
      leaf.assigned === 0 && leaf.reserved === 0 && leaf.blocked === size(leaf.cidr) - usable(leaf.cidr);
    el('manual').hidden = force.disabled = !available;
    el('force-label').textContent = available ? `${vrf}/${leaf.cidr}` : '';
    force.checked = false;
    confirmation.value = '';
    explain();
  }
  action.onchange = fields;
  force.onchange = () => { confirmation.value = ''; explain(); };
  confirmation.oninput = explain;
  reason.oninput = () => { if (manual()) explain(); };
  cidr.oninput = () => { draftCidr = cidr.value; explain(); };
  dest.oninput = explain;
  form.onsubmit = event => {
    event.preventDefault();
    if (!canRequest || form.hidden || !explain()) return;
    const body = {action: action.value, vrf, cidr: cidr.value.trim(), policy_version: data.policy_version,
      ...ctx.changeNotes(action.value, 'pool-')};
    if (!el('name').disabled) body.name = el('name').value.trim();
    if (!dest.disabled) body.destination = dest.value.trim();
    if (!team.disabled) body.department_code = team.value;
    if (leaf?.department_code) body.from_department = leaf.department_code;
    if (manual()) Object.assign(body, {force: 'MANUAL_UNUSED', confirm_target: confirmation.value, checks: 'ASSET_DNS_SECURITY'});
    if (Object.values(body).includes('')) {
      impact.textContent = '빈 항목을 확인하세요.';
      return;
    }
    if (validChange(ctx, data.scope, body)) previewPool(body);
  };

  function populateTeams(previous = '') {
    team.replaceChildren(new Option('부서 선택', ''), ...data.departments.filter(d => d.code !== leaf?.department_code)
      .map(d => new Option(`${d.name} · ${d.code}`, d.code)));
    team.value = previous;
    if (team.selectedIndex < 0) team.value = '';
    fields();
  }

  // A recommendation or history page also carries a fresh directory. Merge only
  // changes that leave every displayed owner's identity and eligibility intact.
  let directoryAt = data.as_of;
  function syncDirectory(page, historyOnly = false) {
    if (!samePolicy(ctx, data, page, historyOnly)) return false;
    if (ctx.timeKey(page.as_of) < ctx.timeKey(directoryAt)) return true;
    directoryAt = page.as_of;
    if (JSON.stringify(page.departments) === JSON.stringify(data.departments)) return true;
    const names = list => new Map(list.map(d => [d.code, d.name]));
    const before = names(data.departments), after = names(page.departments);
    if (data.pools.some(r => r.leaves.some(l => l.department_code && before.get(l.department_code) !== after.get(l.department_code)))) {
      ctx.retire();
      $('message').textContent = '배정된 부서 정보가 바뀌었습니다. 원장을 새로고침하세요.';
      return false;
    }
    data.departments = page.departments;
    if (!canRequest) return true;
    if (el('free').options.length) {
      el('allocate').disabled = !after.size || !el('free').value;
      el('allocate-help').textContent = after.size ? allocationHelp : session.single_operator ?
        '상단 VRF·부서 설정에서 부서를 등록하세요.' : '권한 관리자에게 부서 등록을 요청하세요.';
    }
    if (action.options.length) populateTeams(team.value);
    return true;
  }

  function select(selection, target, focus = true) {
    if (selection && selection === leaf && target == null) {
      if (focus) reveal(el('work'));
      return;
    }
    leaf = selection;
    root = leaf && data.pools.find(r => contains(ctx, r.cidr, leaf.cidr));
    form.reset();
    form.dataset.source = leaf?.cidr || '';
    draftCidr = target ?? leaf?.cidr ?? (data.pools.length || session.single_operator ? '' : data.scope);

    const inactive = leaf?.state === 'DELEGATED' && !data.departments.some(d => d.code === leaf.department_code);
    if (leaf?.state === 'FREE') el('free').value = leaf.cidr;
    if (leaf?.state === 'DELEGATED' && !inactive) el('assigned').value = leaf.cidr;
    el('allocate').disabled = !el('free').value || !data.departments.length;
    el('use').disabled = !el('assigned').value;
    el('owner').textContent = el('assigned').selectedOptions[0]?.dataset.owner || '';
    const step = !leaf ? 'add' : leaf.state === 'FREE' ? 'allocate' : leaf.state === 'DELEGATED' && !inactive ? 'use' : '';
    for (const id of ['add', 'allocate', 'use']) {
      const card = el(id).parentElement;
      if (id === step) card.setAttribute('aria-current', 'step');
      else card.removeAttribute('aria-current');
    }
    const choices = leaf ? options[leaf.state].filter(op => !inactive || op !== 'MOVE') : ['REGISTER'];
    if (leaf?.state === 'FREE') {
      const bits = network(leaf.cidr).bits, width = size(leaf.cidr) * 2;
      if (bits === 32) choices.pop();
      if (bits > network(root.cidr).bits) {
        parent = `${ip(Math.floor(start(leaf.cidr) / width) * width)}/${bits - 1}`;
        if (root.leaves.some(l => l.state === 'FREE' && l.cidr !== leaf.cidr &&
            size(l.cidr) === width / 2 && contains(ctx, parent, l.cidr))) choices.push('MERGE');
      }
    }
    el('selected').textContent = leaf ? `${states[leaf.state]} · ${leaf.cidr}` : canRequest ? '관리 대역 추가' : '대역 검토';
    el('info').textContent = !leaf ? (canRequest ? `${data.scope} 안에 관리할 CIDR을 등록하세요.` : '이력에서 신청 내용을 확인하세요.') :
      leaf.state === 'LEGACY' ? '기존 원장 보호 구간입니다. 일괄 변경할 수 없습니다.' :
      leaf.state === 'DELEGATED' ? `${leaf.department_code} · 할당 ${fmt(leaf.assigned)} · 예약 ${fmt(leaf.reserved)} · 제외 ${fmt(leaf.blocked)}` :
      `${root.name} · ${fmt(size(leaf.cidr))}개`;
    if (inactive) el('info').append(' · 현재 부서 목록에 없음. 활성 부서로 이관하거나 회수하세요.');
    if (step === 'use' && size(leaf.cidr) > 256) el('info').append(' · 조회할 /24 구간을 고르고 주소 탐색을 누르세요.');
    el('drill').hidden = !leaf?.registered || inactive;
    block.replaceChildren();
    if (leaf?.registered) {
      if (size(leaf.cidr) <= 256) block.add(new Option(leaf.cidr, leaf.cidr));
      else for (let offset = 0; offset < size(leaf.cidr); offset += 256) {
        const value = `${ip(start(leaf.cidr) + offset)}/24`;
        block.add(new Option(value, value));
      }
    }
    maintain.hidden = !canRequest || step !== 'use';
    maintain.setAttribute('aria-expanded', 'false');
    form.hidden = !canRequest || !choices.length || !maintain.hidden;
    action.replaceChildren();
    if (canRequest && choices.length) {
      action.replaceChildren(...choices.map(a => new Option(actions['POOL_' + a], 'POOL_' + a)));
      const soleTeam = session.single_operator && action.value === 'POOL_ALLOCATE' && data.departments.length === 1;
      populateTeams(soleTeam ? data.departments[0].code : '');
    }
    if (focus) reveal(el('work'));
  }
  return {select, syncDirectory};
}

export function mountPools(ctx) {
  const {vrf, canRequest, api, stamp} = ctx;
  const container = $('pools');
  api('pools', 'pools', {vrf}, data => {
    if (!acceptPage(ctx, data)) return;
    container.replaceChildren(el('template').content.cloneNode(true));
    el('meta').textContent = `${vrf} · ${data.scope} · 정책 v${data.policy_version}`;
    $('as-of').textContent = `${stamp(data.as_of)} 원장 기준`;
    const leaves = data.pools.flatMap(r => r.leaves);
    const {select, syncDirectory} = editor(ctx, data, canRequest);
    const tree = el('tree'), highlight = renderTree(tree, data, item => select(item));
    const choose = (leaf, target, focus) => {
      if (!tree.isConnected) return;
      highlight(leaf?.cidr ?? null);
      select(leaf, target, focus);
    };
    const first = workflow(ctx, data, leaves, canRequest, choose);
    if (canRequest && ctx.registration) {
      highlight(null);
      select(null, ctx.registration, false);
      el('info').textContent = `등록 링크에서 가져온 초안입니다. ${vrf} · ${ctx.registration} 범위를 확인하세요.`;
    } else if (ctx.appliedPool && !first) {
      const target = ctx.appliedPool.destination || ctx.appliedPool.cidr;
      el('approval-help').textContent = `승인한 ${target}과 일치하는 구간이 현재 원장에 없습니다. 확인할 대역을 직접 선택하세요.`;
      el('selected').textContent = '대역 선택';
      el('info').textContent = '대역 트리에서 현재 구간을 선택하세요.';
      el('edit').hidden = el('allocate').disabled = el('use').disabled = true;
    } else {
      if (first) highlight(first.cidr);
      select(first, null, false);
    }
    const syncAdopt = calculator(ctx, data, choose, canRequest, syncDirectory);
    historyPane(ctx, data, page => {
      if (!syncDirectory(page, true)) return false;
      syncAdopt();
      return true;
    });
    $('message').textContent = '';
    container.hidden = false;
  }, error => {
    container.replaceChildren();
    $('message').textContent = error;
  });
}
