// Display only the saved policy object. Current names, memberships and login
// status are not evidence of who was affected by a historical change.
import {utc} from './metrics.js';

const labels = {id: 'ID', name: '이름', parent_id: '상위 그룹', subject: '사용자 ID', enabled: '계정 상태',
  groups: '직접 소속', group_id: '그룹 ID', vrf: 'VRF', cidr: '대역', department_code: '담당 부서',
  actions: '허용 작업', code: '부서 코드', policy_version: 'VRF 정책 버전', scope: '관리 대역', ticket: '티켓 번호'};
const fields = {
  group: ['id', 'name', 'parent_id'], user: ['subject', 'name', 'enabled', 'groups'],
  grant: ['id', 'group_id', 'vrf', 'cidr', 'department_code', 'actions'],
  department: ['code', 'name'], vrf: ['vrf', 'policy_version'],
  pool: ['vrf', 'cidr', 'name', 'ticket', 'policy_version'],
};
const positive = value => Number.isSafeInteger(value) && value > 0;
const text = value => typeof value === 'string' && value.length > 0;
const identifier = value => text(value) && /^[a-z][a-z0-9_-]{0,31}$/.test(value);
const distinct = (items, limit) => Array.isArray(items) && items.length <= limit && new Set(items).size === items.length;
const uuid = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/;

function requireValue(ok) {
  if (!ok) throw Error('Invalid policy history');
}

function display(key, value, actions) {
  if (key === 'enabled') {
    requireValue(typeof value === 'boolean');
    return value ? '활성' : '비활성';
  }
  if (key === 'parent_id' && value === null) return '최상위';
  if (key === 'department_code' && value === null) return '전체 부서';
  if (key === 'groups' || key === 'actions') {
    requireValue(distinct(value, 8) && value.every(text));
    if (key === 'groups') return value.join(', ') || '소속 없음';
    requireValue(value.includes('read') && value.every(a => Object.hasOwn(actions, a)));
    return value.map(a => actions[a]).join(', ');
  }
  requireValue(text(value) || (key === 'id' && positive(value)) ||
    (key === 'policy_version' && Number.isSafeInteger(value) && value >= 0));
  return String(value);
}

export function accessHistory(model, read, {el, stamp, actions, operations, parseNetwork, expands}) {
  const heading = el('h2', {tabIndex: -1}, '최근 변경 기록');
  const op = el('select', {id: 'acl-history-op'}, new Option('모든 작업', ''),
    ...Object.entries(operations).map(([key, label]) => new Option(label, key)));
  const target = el('input', {id: 'acl-history-target', placeholder: 'ID 또는 규칙 번호', maxLength: 65, autocomplete: 'off'});
  const reset = el('button', {id: 'acl-history-reset', type: 'button'}, '조건 초기화');
  const form = el('form', {className: 'acl-row', ariaLabel: '권한 변경 이력 검색'}, el('label', {}, '작업', op),
    el('label', {}, '대상', target), el('button', {id: 'acl-history-load', className: 'primary', type: 'submit'}, '이력 조회'), reset);
  const status = el('p', {id: 'acl-history-status', role: 'status', tabIndex: -1});
  const results = el('div', {});
  const next = el('button', {type: 'button', id: 'acl-history-next', hidden: true}, '이전 기록 보기');
  const panel = el('section', {id: 'acl-audit', className: 'panel'}, heading, form,
    el('small', {}, '대상은 대소문자를 구분해 정확히 입력하세요. 이력 조회 후 항목을 펼치면 저장 당시의 전후 값을 볼 수 있습니다.'),
    status, results, next);
  let sequence = 0, newest = model.revision;

  function summary(row, tag) {
    const name = Object.hasOwn(operations, row.op) ? operations[row.op] : row.op;
    return el(tag, {className: 'acl-record'}, el('small', {}, `버전 ${row.revision} · ${stamp(row.at)}`),
      el('strong', {}, `${name} · ${row.target}`), el('span', {}, `${row.actor} · ${row.reason}`));
  }
  const recent = [...model.audit].sort((a, b) => b.revision - a.revision).slice(0, 20);
  if (!recent.length) status.textContent = '아직 변경 기록이 없습니다.';
  results.append(...recent.map(row => summary(row, 'div')));

  function delta(label, oldValue, newValue) {
    return el('div', {className: 'acl-delta'}, el('strong', {}, label),
      el('span', {}, el('small', {}, '변경 전'), oldValue), el('span', {}, el('small', {}, '변경 후'), newValue));
  }

  function checkGrant(g) {
    requireValue(positive(g.id) && identifier(g.group_id) && g.group_id !== 'access-admin' &&
      text(g.vrf) && parseNetwork(g.cidr) && (g.department_code === null || text(g.department_code)));
  }

  function dissolution({id, protected: locked, members, children, grants}) {
    requireValue(identifier(id) && id !== 'access-admin' && locked === false &&
      distinct(members, 128) && members.every(m => identifier(m) && m !== 'access') &&
      distinct(children, 64) && children.every(c => identifier(c) && c !== id && c !== 'access-admin') &&
      Array.isArray(grants) && grants.length <= 128 && distinct(grants.map(g => g.id), 128));
    const rules = grants.map(g => {
      checkGrant(g);
      requireValue(g.group_id === id);
      return `#${g.id} · ${g.vrf} · ${g.cidr} · ${g.department_code ?? '전체 부서'} · ${display('actions', g.actions, actions)}`;
    });
    const effect = (label, values, result) => delta(label, values.join('\n') || '없음', values.length ? result : '없음');
    return [effect(`직접 소속 ${members.length}명`, members, '소속 해제 · 사용자 유지'),
      effect(`직속 하위 ${children.length}개`, children, '최상위로 이동 · 이 경로의 상속 해제'),
      effect(`직접 권한 ${rules.length}건`, rules, '모두 회수')];
  }

  function record(row) {
    requireValue(utc(row.at) && text(row.op) && Object.hasOwn(operations, row.op) && text(row.actor) && text(row.reason) && text(row.target) &&
      text(row.request_id) && uuid.test(row.request_id));
    const [verb, kind] = row.op.split('_'), keys = [...fields[kind]];
    const {before, after} = row;
    for (const [item, absent] of [[before, verb === 'create' || verb === 'add'], [after, ['delete', 'revoke', 'dissolve'].includes(verb)]]) {
      requireValue(absent ? item === null : item && String(item[keys[0]]) === row.target);
      if (item && kind === 'grant') checkGrant(item);
    }
    if (kind === 'pool') {
      requireValue(parseNetwork(after.cidr) && positive(after.policy_version) &&
        Object.keys(after).length === keys.length);
    }
    if (row.op === 'expand_vrf') {
      keys.push('scope');
      requireValue([before, after].every(item => item.vrf === row.target && Object.keys(item).length === keys.length) &&
        Number.isSafeInteger(before.policy_version) && before.policy_version >= 0 &&
        positive(after.policy_version) && after.policy_version === before.policy_version + 1 &&
        expands(before.scope, after.scope));
    } else if (row.op === 'delete_vrf') {
      keys.push('scope');
      requireValue(identifier(before.vrf) && before.vrf === row.target && Object.keys(before).length === keys.length &&
        Number.isSafeInteger(before.policy_version) && before.policy_version >= 0 && parseNetwork(before.scope));
    } else if (kind === 'vrf') {
      // Legacy registrations did not record a scope. Never substitute today's value.
      if (Object.hasOwn(after, 'scope')) {
        requireValue(parseNetwork(after.scope));
        keys.push('scope');
      }
      requireValue(after.policy_version === 1 && Object.keys(after).length === keys.length);
    }
    const changes = el('div', {className: 'acl-changes'});
    for (const key of keys) {
      const oldValue = before ? display(key, before[key], actions) : '없음';
      const newValue = after ? display(key, after[key], actions) : '없음';
      if (before && after && oldValue === newValue) continue;
      changes.append(delta(labels[key], oldValue, newValue));
    }
    requireValue(changes.childElementCount > 0);
    if (row.op === 'dissolve_group') changes.append(...dissolution(before));
    if (row.op === 'update_grant') {
      requireValue(before.group_id === after.group_id);
      changes.prepend(el('strong', {}, `원본 그룹 · ${before.group_id} · 규칙 #${before.id}`));
    }
    changes.append(el('small', {}, '요청 ID · ', el('code', {}, row.request_id)));
    return el('details', {}, summary(row, 'summary'), changes);
  }

  function clear() {
    sequence++;
    results.replaceChildren();
    next.hidden = true;
    next.onclick = null;
    status.textContent = '조건을 적용하려면 이력 조회를 누르세요.';
  }
  function load(before) {
    if (!panel.isConnected || panel.closest('[inert]')) return;
    clear();
    heading.textContent = '권한 변경 이력';
    const params = {};
    if (op.value) params.op = op.value;
    if (target.value) params.target = target.value;
    if (before) params.before = before;
    const owner = sequence;
    const current = () => panel.isConnected && owner === sequence && !panel.closest('[inert]');
    status.textContent = '변경 이력을 조회하고 있습니다.';
    if (before) status.focus();
    read(params, data => {
      if (!current()) return;
      try {
        const {items, revision, next_before: more} = data;
        requireValue(utc(data.as_of) && positive(revision) && revision >= newest && Array.isArray(items) && items.length <= 20);
        let upper = before ?? Infinity;
        const rows = items.map(row => {
          requireValue(positive(row.revision) && row.revision < upper && row.revision <= revision &&
            (!params.op || params.op === row.op) && (!params.target || params.target === row.target));
          upper = row.revision;
          return record(row);
        });
        requireValue(more === null || (items.length === 20 && more === upper));
        newest = revision;
        results.replaceChildren(...rows);
        status.textContent = (rows.length ? `이번 페이지 ${rows.length}건 · 버전 ${items[0].revision}~${upper}` : '해당 기록이 없습니다.') +
          (revision > model.revision ? ' · 새 변경이 있습니다. 편집 전 새로고침하세요.' : '');
        next.hidden = more === null;
        if (more) next.onclick = () => load(more);
      } catch {
        status.textContent = '변경 이력을 확인할 수 없습니다. 다시 조회하세요.';
      }
    }, error => { if (current()) status.textContent = `${error} 이력을 다시 조회하세요.`; });
  }
  op.onchange = target.oninput = clear;
  form.onsubmit = event => { event.preventDefault(); load(); };
  reset.onclick = () => { form.reset(); load(); };
  return {panel, open() {
    heading.focus();
    heading.scrollIntoView({block: 'start'});
    load();
  }};
}
