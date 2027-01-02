// The parent owns authentication and cancellation. A mount owns just one access snapshot.
import {accessHistory} from './access_history.js';

const actions = {read: '조회·통계', history: '이력', request: '변경 요청', approve: '승인', audit: '감사', export: '내보내기',
  manage_probes: 'Probe 관리'};
const operations = {
  create_vrf: 'VRF 등록', expand_vrf: '관리망 확장', delete_vrf: 'VRF 삭제',
  create_department: '부서 등록', create_pool: 'CIDR 직접 등록',
  update_department: '부서명 수정', delete_department: '부서 삭제',
  create_group: '그룹 생성', update_group: '그룹 수정', delete_group: '그룹 삭제', dissolve_group: '그룹 정리 후 삭제',
  create_user: '사용자 생성', update_user: '사용자 수정', delete_user: '사용자 삭제',
  add_grant: '권한 추가', update_grant: '권한 수정', revoke_grant: '권한 회수',
};
// These operations require a fresh review from the directory, never a restored draft.
const freshReview = new Set(['dissolve_group', 'delete_user', 'update_department', 'delete_department', 'update_grant', 'delete_vrf']);
const stamp = iso => new Date(Date.parse(iso) + 9 * 3600000).toISOString().slice(0, 19).replace('T', ' ') + ' KST';
const identity = item => `${item.name} · ${item.subject ?? item.id}`;
const sameSet = (a, b) => a.length === b.length && a.every(value => b.includes(value));
// Keep the stored rule editable after expansion; only a whole VRF confers management.
const effective = (model, g, key) => g.actions.includes(key) && (key !== 'manage_probes' ||
  (g.department_code === null && g.cidr === model.scopes.get(g.vrf)));
const actionLabel = (model, g, key) => effective(model, g, key) ? actions[key] : `${actions[key]} (재위임 필요)`;
const grantActions = (model, grant) => grant.actions.map(key => actionLabel(model, grant, key)).join(', ');
const groupPath = (model, id) => model.paths.get(id).map(key => model.byId.get(key).name).join(' › ');
const scopeName = (model, g) => model.departments.get(g.department_code) ?? g.department_code ?? '전체 부서';
const ruleDescription = (model, g) => `${g.vrf} · ${g.cidr} · ${scopeName(model, g)} · ${grantActions(model, g)}`;
const applies = (model, g, {vrf, action, code, specific}) => (!vrf || g.vrf === vrf) && (!action || effective(model, g, action)) &&
  (!code || g.department_code === code || (!specific && g.department_code === null));
const effectiveRules = (model, direct, enabled) => enabled ? [...new Set(direct.flatMap(id => model.rules.get(id)))] : [];
const recipients = (model, group) => model.users.filter(u => u.groups.some(id => model.paths.get(id).includes(group)));
const loginLabels = {ALL: '일반 사용자', UNISSUED: '비밀번호 미발급', TEMPORARY: '변경 대기',
  SET: '설정 완료', DISABLED: '비활성', LIVE: '세션 보유'};

function loginIndex(rows, users) {
  if (!Array.isArray(rows) || rows.length !== users.length) throw Error('Missing login information');
  const byUser = new Map(rows.map(row => [row.subject, row]));
  for (const user of users) {
    const row = byUser.get(user.subject);
    if (!row || !['UNISSUED', 'TEMPORARY', 'SET'].includes(row.state) ||
        !Number.isInteger(row.active_sessions) || row.active_sessions < 0 || row.active_sessions > 10 ||
        ((!user.enabled || row.state === 'UNISSUED') && row.active_sessions > 0) ||
        (row.last_login_at !== null && (typeof row.last_login_at !== 'string' ||
          !row.last_login_at.endsWith('Z') || !Number.isFinite(Date.parse(row.last_login_at))))) {
      throw Error('Invalid login information');
    }
  }
  return byUser;
}

// Text and option labels from the server never enter an HTML or selector string.
function el(tag, props, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children);
  return node;
}
const box = (className, ...children) => el('div', {className}, ...children);
const hint = text => el('small', {}, text);
function button(id, text, click, className = '') {
  const control = el('button', {type: 'button', className}, text);
  if (id) control.id = id;
  control.onclick = () => { if (control.isConnected && !control.matches(':disabled')) click(); };
  return control;
}
const select = (id, pairs) => el('select', {id}, ...pairs.map(([value, text]) => new Option(text, value)));

// Keep the exclusive upper bound as a Number: it may be one past 255.255.255.255.
function parseNetwork(cidr) {
  if (typeof cidr !== 'string') return null;
  const [ip, bits, ...extra] = cidr.split('/');
  const parts = ip.split('.');
  if (extra.length || !/^([0-9]|[12]\d|3[0-2])$/.test(bits) || parts.length !== 4 ||
      !parts.every(p => /^(0|[1-9]\d{0,2})$/.test(p) && Number(p) < 256)) return null;
  const start = parts.reduce((n, p) => n * 256 + Number(p), 0);
  const prefix = Number(bits), size = 2 ** (32 - prefix);
  if (start % size) return null;
  return {prefix, start, end: start + size};
}

function inScope(cidr, scope) {
  const net = parseNetwork(cidr), bounds = parseNetwork(scope);
  return net !== null && bounds !== null && bounds.start <= net.start && net.end <= bounds.end;
}

const expands = (current, proposed) => current !== proposed && inScope(current, proposed);
const scopeLabel = scope => scope === '0.0.0.0/0' ? `${scope} (IPv4 전체)` : scope;

function cidrHelp(scope) {
  const {prefix} = parseNetwork(scope);
  return prefix === 32 ? `이 관리망의 CIDR은 ${scope}만 가능합니다.` :
    `${scopeLabel(scope)} 안에서 네트워크 시작 주소로 정렬한 CIDR(/${prefix}~32)을 입력하세요.`;
}

// The directory lists rules by ID. An expansion must not rewrite even a whole-scope grant.
function unchangedGrants(previous, next) {
  return previous.length === next.length && previous.every((g, i) =>
    ['id', 'group_id', 'vrf', 'cidr', 'department_code'].every(key => g[key] === next[i][key]) &&
    sameSet(g.actions, next[i].actions));
}

// A newer directory alone is not a receipt for this edit. Check its target and
// the related records that must survive before replacing the mounted snapshot.
function matchesChange(previous, next, p) {
  if (next.revision !== p.revision + 1) return false;
  switch (p.op) {
    case 'delete_vrf': {
      const receipt = next.audit[0];
      return receipt?.revision === next.revision && receipt.op === p.op && receipt.target === p.vrf &&
        receipt.actor === 'access' && receipt.reason === p.reason && !next.scopes.has(p.vrf) &&
        next.scopes.size === previous.scopes.size - 1 && next.vrfs.every(v => next.scopes.get(v) === previous.scopes.get(v)) &&
        next.pool_versions && typeof next.pool_versions === 'object' && !Array.isArray(next.pool_versions) &&
        !Object.hasOwn(next.pool_versions, p.vrf) && unchangedGrants(previous.grants, next.grants);
    }
    case 'delete_user':
      return !next.users.some(u => u.subject === p.subject) && next.userCount === previous.userCount - 1;
    case 'update_department':
      return next.namesByCode.get(p.code) === p.name;
    case 'delete_department':
      return !next.departments.has(p.code) && unchangedGrants(previous.grants, next.grants);
    case 'update_grant': {
      const original = previous.grants.find(g => g.id === p.id);
      const saved = next.grants.find(g => g.id === p.id);
      return saved?.group_id === original.group_id && saved.vrf === p.vrf && saved.cidr === p.cidr &&
        saved.department_code === p.department_code && sameSet(saved.actions, p.actions);
    }
    case 'dissolve_group':
      return !next.byId.has(p.id) && next.groupCount === previous.groupCount - 1 &&
        previous.groups.every(g => g.id === p.id || next.byId.get(g.id)?.parent_id === (g.parent_id === p.id ? null : g.parent_id)) &&
        previous.users.every(u => next.users.some(v => v.subject === u.subject && sameSet(v.groups, u.groups.filter(id => id !== p.id)))) &&
        unchangedGrants(previous.grants.filter(g => g.group_id !== p.id), next.grants);
  }
}

// Keep one extra character so a pasted /320 can't be truncated into a valid /32.
const cidrInput = (id, props) => el('input', {id, maxLength: 19, required: true, ...props});

function poolVersion(model, vrf, advancing = true) {
  const versions = model.pool_versions;
  if (!versions || Array.isArray(versions) || !Object.hasOwn(versions, vrf)) return null;
  const value = versions[vrf];
  return Number.isSafeInteger(value) && value >= 0 && (!advancing || value < Number.MAX_SAFE_INTEGER) ? value : null;
}

function scopeIndex({vrfs, vrf_scopes: values, grants}) {
  if (!Array.isArray(vrfs) || !values || typeof values !== 'object' || Array.isArray(values)) throw Error('Missing VRF scopes');
  const scopes = new Map(Object.entries(values));
  if (scopes.size !== vrfs.length || new Set(vrfs).size !== vrfs.length ||
      !vrfs.every(v => typeof v === 'string' && v && parseNetwork(scopes.get(v))) ||
      !grants.every(g => inScope(g.cidr, scopes.get(g.vrf)))) throw Error('Invalid VRF scopes');
  return scopes;
}

// A partial CIDR or a department-specific grant cannot be combined into
// authority over the whole pool ledger. Count people, not rules.
function readiness(model, logins, vrf) {
  if (!vrf) return '먼저 주소 공간(VRF)을 등록하세요.';
  const scope = model.scopes.get(vrf);
  const rules = model.grants.filter(g => g.vrf === vrf && g.cidr === scope &&
    g.department_code === null && g.actions.includes('read'));
  const writers = new Set(), reviewers = new Set();
  let waiting = 0;
  for (const user of model.users) {
    if (!user.enabled) continue;
    const sources = new Set(user.groups.flatMap(id => model.paths.get(id)));
    const rights = new Set(rules.filter(g => sources.has(g.group_id)).flatMap(g => g.actions));
    if (!rights.has('request') && !rights.has('approve')) continue;
    if (logins.get(user.subject).state !== 'SET') { waiting++; continue; }
    if (rights.has('request')) writers.add(user.subject);
    if (rights.has('approve')) reviewers.add(user.subject);
  }
  const pair = writers.size && reviewers.size && new Set([...writers, ...reviewers]).size >= 2;
  return `${vrf} · ${scope} · 신청 ${writers.size}명 · 승인 ${reviewers.size}명` +
    (waiting ? ` · 비밀번호 발급 또는 변경 필요 ${waiting}명` : '') +
    (pair ? ' — 서로 다른 계정에 신청·승인 권한이 있습니다.' : ' — 부서 배정에는 신청자와 별도 승인자가 필요합니다.');
}

function index(data) {
  if (!Number.isSafeInteger(data.revision) || data.revision < 0 || data.groups.length > 64 ||
      data.users.length > 128 || data.grants.length > 128 || data.vrfs.length > 128 ||
      data.departments.length > 256) throw Error('Invalid snapshot');
  const scopes = scopeIndex(data);
  const groups = data.groups.filter(g => g.protected === false && g.id !== 'access-admin');
  const byId = new Map(groups.map(g => [g.id, g]));
  const paths = new Map();
  for (const group of groups) {
    const path = [];
    for (let g = group; g; g = byId.get(g.parent_id)) {
      if (path.length >= 8 || (g.parent_id !== null && !byId.has(g.parent_id))) throw Error('Invalid tree');
      path.unshift(g.id);
    }
    paths.set(group.id, path);
  }
  // The administrator is visible in the directory but is not a grant recipient
  // or an account that the ordinary login-management API can manage.
  const admin = data.users.find(u => u.subject === 'access');
  const protectedGroups = data.groups.filter(g => g.id === 'access-admin');
  if (admin && (admin.enabled !== true || !Array.isArray(admin.groups) || !sameSet(admin.groups, ['access-admin']) ||
      protectedGroups.length !== 1 || protectedGroups[0].protected !== true || protectedGroups[0].parent_id !== null)) {
    throw Error('Invalid administrator');
  }
  const users = data.users.filter(u => u.subject !== 'access');
  if (new Set(data.users.map(u => u.subject)).size !== data.users.length ||
      !users.every(u => u.groups.every(id => byId.has(id)))) throw Error('Invalid memberships');
  const namesByCode = new Map(data.departments.map(d => [d.code, d.name]));
  const departments = new Map(data.departments.map(d => [d.code, `${d.name} · ${d.code}`]));
  // A missing select option must not turn a designated rule into an unrestricted one.
  if (new Set(data.grants.map(g => g.id)).size !== data.grants.length || !data.grants.every(g =>
    Number.isSafeInteger(g.id) && g.id > 0 && byId.has(g.group_id) &&
    (g.department_code === null || (g.department_code && departments.has(g.department_code))) &&
    Array.isArray(g.actions) && g.actions.includes('read') && new Set(g.actions).size === g.actions.length &&
    g.actions.every(a => typeof a === 'string' && Object.hasOwn(actions, a)))) throw Error('Invalid grant');
  // Index complete rules, never the Cartesian product of their scopes and actions.
  const rules = new Map(groups.map(g => [g.id, data.grants.filter(r => paths.get(g.id).includes(r.group_id))]));
  const members = new Map(groups.map(g => [g.id, users.filter(u => u.groups.includes(g.id))]));
  return {...data, scopes, groups, byId, paths, users, admin, departments, namesByCode, rules, members,
    groupCount: data.groups.length, userCount: data.users.length};
}

const impactLabels = {gain: '새로 받음', loss: '잃음', kept: '다른 경로로 유지'};

function rangeName({start, end}) {
  const ip = n => [24, 16, 8, 0].map(shift => (n >>> shift) & 255).join('.');
  const bits = Math.log2(end - start);
  return Number.isInteger(bits) && start % (end - start) === 0
    ? `${ip(start)}/${32 - bits}` : `${ip(start)}–${ip(end - 1)}`;
}

// Compare department codes, never their display names. A leading null means
// all departments (including unassigned), except the remaining codes.
function departmentChanges({removed, added, other}) {
  const classify = code => {
    const covers = codes => codes.has(null) || codes.has(code);
    const from = covers(removed), to = covers(added);
    if (!from && !to) return null;
    if (covers(other) || (from && to)) return 'kept';
    return from ? 'loss' : 'gain';
  };
  const all = classify(null), exceptions = [], scopes = new Map();
  const affected = new Set([...removed, ...added]);
  if (all) for (const code of other) affected.add(code);
  for (const code of affected) {
    const key = classify(code);
    if (!key || key === all) continue;
    exceptions.push(code);
    if (!scopes.has(key)) scopes.set(key, []);
    scopes.get(key).push(code);
  }
  if (all) scopes.set(all, [null, ...exceptions]);
  return scopes;
}

function departmentNames(model, codes) {
  const name = code => model.departments.get(code) ?? code;
  if (codes[0] !== null) return codes.map(name).join(', ');
  return codes.length === 1 ? '전체 부서' : `전체 부서(미지정 포함) 중 ${codes.slice(1).map(name).join(', ')} 제외`;
}

// Slice only at rule boundaries, independently for each VRF/action, even for /0.
// Merge adjacent runs even if a redundant grant introduced another boundary.
function scopeChanges(model, removed, added, other) {
  const changes = {gain: [], loss: [], kept: []};
  const ranges = Object.entries({removed, added, other}).flatMap(([side, grants]) => grants.map(g => {
    const {start, end} = parseNetwork(g.cidr);
    return {g, side, start, end};
  }));
  for (const vrf of new Set([...removed, ...added].map(g => g.vrf))) {
    for (const [action, label] of Object.entries(actions)) {
      const rules = ranges.filter(r => r.g.vrf === vrf && effective(model, r.g, action));
      if (!rules.some(r => r.side !== 'other')) continue;
      const edges = [...new Set(rules.flatMap(r => [r.start, r.end]))].sort((a, b) => a - b);
      for (let i = 1; i < edges.length; i++) {
        const start = edges[i - 1], end = edges[i];
        const codes = {removed: new Set(), added: new Set(), other: new Set()};
        for (const r of rules) if (r.start <= start && start < r.end) codes[r.side].add(r.g.department_code);
        for (const [key, dept] of departmentChanges(codes)) {
          const last = changes[key].at(-1);
          if (last && last.end === start && last.vrf === vrf && last.label === label && sameSet(last.dept, dept)) last.end = end;
          else changes[key].push({key, start, end, vrf, label, dept});
        }
      }
    }
  }
  return changes;
}

function impactUser(model, user, changes, open, showKinds) {
  const summary = el('summary', {}, identity(user));
  const details = el('details', {name: 'acl-impact-user', open}, summary);
  const kinds = Object.keys(changes).filter(key => changes[key].length);
  if (showKinds) summary.append(hint(kinds.map(key => impactLabels[key]).join(' · ')));
  function expand() {
    const rows = kinds.flatMap(key => changes[key]);
    const size = 6;
    let offset = 0;
    const list = el('ul', {}), page = el('span', {ariaLive: 'polite'});
    const prev = button('', '이전 범위', () => draw(offset - size));
    const next = button('', '다음 범위', () => draw(offset + size));
    function draw(start) {
      offset = start;
      const focused = document.activeElement;
      prev.disabled = offset === 0;
      next.disabled = offset + size >= rows.length;
      if (prev.disabled && focused === prev) next.focus();
      if (next.disabled && focused === next) prev.focus();
      page.textContent = `${offset / size + 1} / ${Math.ceil(rows.length / size)}`;
      list.replaceChildren(...rows.slice(offset, offset + size).map(scope => el('li', {},
        el('b', {className: `acl-${scope.key}`}, impactLabels[scope.key]),
        ` · ${scope.vrf} · ${rangeName(scope)} · ${departmentNames(model, scope.dept)} · ${scope.label}`)));
    }
    draw(0);
    if (rows.length > size) details.append(box('acl-row', prev, page, next));
    details.append(list);
  }
  if (open) expand();
  details.ontoggle = () => {
    if (!details.isConnected) return;
    if (!details.open) details.replaceChildren(summary);
    else if (details.childElementCount === 1) expand();
  };
  return details;
}

function impactPreview(model, group, {grant, parent, dissolve}) {
  // A common ancestor is not a changed path. Its grants can still cover a
  // change, as can a separate membership outside the moving subtree.
  // Dissolving disconnects the entire subtree from this group and its ancestors.
  const from = grant ? [grant] : model.rules.get(dissolve ? group.id : group.parent_id) ?? [];
  const to = model.rules.get(parent) ?? [];
  const removed = from.filter(g => !to.includes(g)), added = to.filter(g => !from.includes(g));
  const people = recipients(model, group.id);
  const inactive = people.filter(u => !u.enabled);
  const active = people.length - inactive.length;
  const byRules = new Map();
  const counts = {gain: 0, loss: 0, kept: 0};
  const title = '권한 변화 미리보기';
  const status = el('div', {role: 'status'});
  const list = box('acl-impact-list');
  for (const user of people) {
    if (!user.enabled) continue;
    const outside = user.groups.filter(id => !model.paths.get(id).includes(group.id));
    const other = effectiveRules(model, user.groups, true).filter(g => !removed.includes(g) ||
      (!grant && outside.some(id => model.rules.get(id).includes(g))));
    const ids = other.map(g => g.id).join(',');
    if (!byRules.has(ids)) byRules.set(ids, scopeChanges(model, removed, added, other));
    const changes = byRules.get(ids);
    for (const key of Object.keys(counts)) if (changes[key].length) counts[key]++;
    if (removed.length || added.length) list.append(impactUser(model, user, changes, !list.childElementCount, active > 1));
  }
  status.append(el('strong', {}, `${title} · 활성 ${active}명 · 비활성 ${inactive.length}명 제외`),
    box('acl-row', ...Object.entries(impactLabels).map(([key, label]) => el('b', {className: `acl-${key}`}, `${label} ${counts[key]}명`))));
  if (!list.childElementCount) list.append(hint('활성 사용자에게 적용되는 권한 변화가 없습니다.'));
  if (inactive.length) list.append(el('details', {}, el('summary', {}, '비활성 사용자 보기'), hint(inactive.map(identity).join(', '))));
  return el('section', {id: 'acl-impact', ariaLabel: title}, status, list);
}

function ruleRow(model, grant, inherited, directLabel = '직접 부여') {
  const source = model.byId.get(grant.group_id);
  return box('acl-grant', box('acl-scope', el('strong', {}, grant.vrf, hint(` · #${grant.id}`)), el('code', {}, grant.cidr), hint(scopeName(model, grant))),
    box('acl-row acl-badges', ...Object.keys(actions).filter(k => grant.actions.includes(k)).map(k => el('span', {}, actionLabel(model, grant, k)))),
    box('acl-source', el('b', {className: inherited ? 'acl-inherited' : ''}, inherited ? '상속' : directLabel), hint(identity(source))));
}

export function mountAccess(root, api, switchUser, manageAccount, navigation, practice = false, onDirectory, operator = null) {
  let model, groupId, subject, mode = 'groups';
  let logins, refreshPending = false;
  let retired = false, pending = false, sequence = 0;
  const setup = el('details', {id: 'acl-setup', className: 'panel'});
  let setupVrf = operator?.vrf, setupDept, setupCidr;
  const advanced = operator ? el('details', {id: 'operator-advanced'}) : null;
  const team = {code: '', query: '', vrf: '', action: '', specific: false, page: 0};
  let returnToTeam = false;
  let directoryScope;
  const reload = button('acl-reload', '새로고침', () => request());
  const meta = hint('');
  const status = el('p', {id: 'acl-status', role: 'status'});
  const content = box('acl-content');
  const sectionTitle = el('h2', {}, '접근 권한 관리');
  const openHistory = el('button', {id: 'acl-history-open', type: 'button', hidden: true}, '변경 이력');
  const heading = box('acl-row acl-heading', sectionTitle, meta, reload, openHistory);
  root.replaceChildren(heading, status, content);

  let dialog, draft;
  const restore = button('acl-restore', '충돌한 초안 다시 검토', () => restoreDraft());
  restore.hidden = true;
  heading.append(restore);
  function dismiss() {
    dialog?.close();
    dialog?.remove();
    dialog = null;
    if (refreshPending) queueMicrotask(() => { if (refreshPending && !dialog) request(); });
  }

  function loginChanged() {
    if (retired) return;
    // Do not drop a draft or interrupt a policy write if the security dialog
    // closed before the server acknowledged a reset or revocation.
    if (pending || dialog) refreshPending = true;
    else request();
  }

  function request(payload) {
    if (retired || pending || (payload && model.write_enabled !== true)) return;
    refreshPending = false;
    const owner = ++sequence;
    const review = freshReview.has(payload?.op);
    restore.hidden = true;
    pending = reload.disabled = content.inert = true;
    openHistory.hidden = true;
    openHistory.onclick = null;
    if (navigation) navigation.inert = true;
    status.className = '';
    status.textContent = payload ? '저장 중입니다.' : '권한 정보를 불러오고 있습니다.';
    if (dialog) {
      dialog.querySelector('fieldset').disabled = true;
      dialog.querySelector('#acl-error').textContent = status.textContent;
    }
    function fail(message, code, httpStatus) {
      if (retired || owner !== sequence) return;
      sequence++;
      pending = reload.disabled = false;
      refreshPending = false;
      const accountSetup = switchUser === null && ['create_pool', 'create_vrf', 'expand_vrf', 'create_department'].includes(payload?.op);
      const stale = code === 'POLICY_STALE' && (!accountSetup || httpStatus === 409);
      if (review) {
        const rejected = httpStatus === 401 || httpStatus === 403 || (httpStatus === 404 && code === 'NOT_FOUND') ||
          (httpStatus === 422 && code === 'INVALID_INPUT') || (httpStatus === 409 &&
            (['POLICY_STALE', 'NO_CHANGE', 'ALREADY_EXISTS', 'DEPARTMENT_IN_USE', 'GROUP_IN_USE', 'POLICY_LIMIT'].includes(code) ||
             (payload.op === 'delete_vrf' && ['VRF_IN_USE', 'VERSION_CONFLICT', 'HISTORY_INCOMPLETE'].includes(code))));
        if (!rejected) {
          const target = payload.subject ?? payload.code ?? payload.id ?? payload.vrf;
          message = `${operations[payload.op]} · ${target} 결과를 확인하지 못했습니다. 다시 제출하지 말고 새로고침 후 변경 이력에서 대상과 사유를 확인하세요.`;
        }
      } else if (accountSetup) {
        // A gateway can return a coded error even after the registration committed.
        const conflict = httpStatus === 409 && ['POLICY_STALE', 'VERSION_CONFLICT', 'POOL_LIMIT',
          'POOL_OVERLAP', 'POOL_CONFLICT', 'ALREADY_EXISTS', 'POLICY_LIMIT', 'RETIRED_ID'].includes(code);
        const rejected = conflict || httpStatus === 401 || httpStatus === 403 ||
          (httpStatus === 404 && code === 'NOT_FOUND') || (httpStatus === 422 && code === 'INVALID_INPUT');
        if (payload.op === 'create_pool' && !stale) setupCidr = '';
        if (!rejected) {
          const check = payload.op === 'create_pool' ? '새로고침 → 변경 이력에서 CIDR과 티켓 번호를' : '새로고침 후 목록과 변경 이력을';
          const action = payload.op === 'expand_vrf' ? '관리망 확장' : '등록';
          const clock = httpStatus === 503 && code === 'CLOCK_SKEW' ? message + ' ' : '';
          message = `${clock}${action} 결과를 확인하지 못했습니다. 다시 제출하지 말고 ${check} 확인하세요.`;
        } else if (conflict && code === 'VERSION_CONFLICT') {
          message += ' 대역 정책이 변경됐습니다.';
        } else if (conflict && code === 'POOL_CONFLICT') {
          message = '기존 원장 보호 구간과 상위 대역 경계가 충돌합니다. 등록 대역과 기존 위임을 확인하세요.';
        } else if (conflict && code === 'POOL_LIMIT') {
          message = '상위 대역, 말단 구간 또는 기존 원장 보호 구간 수가 한도를 초과합니다.';
        }
      }
      // Only an explicit CAS refusal proves the edit did not commit. Never
      // resubmit on a timeout, or keep drafts past this administrator mount.
      if (payload && stale && !review) {
        draft = {payload, original: draftContext(payload)};
        if (mode === 'teams' && payload.op === 'add_grant') draft.team = {...team};
      } else if (payload || code === 'UNAUTHENTICATED' || code === 'FORBIDDEN') draft = null;
      dismiss();
      content.replaceChildren();
      navigation?.replaceChildren();
      sectionTitle.textContent = '접근 권한 관리';
      meta.textContent = '';
      status.className = 'acl-failed';
      status.textContent = String(message).includes('새로고침') ? message : `${message} 새로고침으로 다시 확인하세요.`;
      reload.focus();
    }
    api('access', 'access', null, data => {
      if (retired || owner !== sequence) return;
      if (refreshPending && !payload) {
        pending = false;
        return request();
      }
      if (!data || (model && data.revision < model.revision) || (payload && data.revision <= payload.revision)) {
        return fail('이전 버전의 응답입니다.');
      }
      try {
        if (!model) setup.open = !!operator || !data.vrfs.length || !data.departments.length;
        const previousParent = model?.byId.get(groupId)?.parent_id;
        const next = index(data);
        if (review && !matchesChange(model, next, payload)) return fail();
        if (payload?.op === 'create_vrf' && next.scopes.get(payload.vrf) !== payload.scope) {
          return fail('등록한 VRF의 관리 대역을 확인할 수 없습니다.');
        }
        if (payload?.op === 'expand_vrf' && (data.revision !== payload.revision + 1 ||
            next.scopes.get(payload.vrf) !== payload.scope || data.pool_versions?.[payload.vrf] !== payload.policy_version + 1 ||
            !unchangedGrants(model.grants, next.grants))) return fail();
        if (payload?.op === 'create_pool') {
          const saved = data.registered_pool;
          if (!saved || data.revision !== payload.revision + 1 ||
              !['vrf', 'cidr', 'name', 'ticket'].every(k => saved[k] === payload[k]) ||
              saved.policy_version !== payload.policy_version + 1 || data.pool_versions?.[payload.vrf] !== saved.policy_version ||
              !inScope(saved.cidr, next.scopes.get(saved.vrf))) {
            return fail();
          }
          setupCidr = '';
        }
        if (model && setupVrf && next.scopes.get(setupVrf) !== model.scopes.get(setupVrf)) setupCidr = '';
        logins = switchUser === null ? loginIndex(data.logins, next.users) : null;
        model = next;
        if (payload?.op === 'create_vrf') {
          setupVrf = payload.vrf;
          setupCidr = '';
        }
        if (payload?.op === 'create_department') {
          setupDept = payload.code;
          Object.assign(team, {code: payload.code, query: '', vrf: '', action: '', specific: false, page: 0});
          returnToTeam = false;
        }
        if (payload?.op === 'update_department') {
          setupDept = payload.code;
          if (!model.departments.get(payload.code).toLowerCase().includes(team.query.trim().toLowerCase())) team.query = '';
        }
        if (payload?.op === 'delete_department') Object.assign(team, {query: '', page: 0});
        if (!model.vrfs.includes(team.vrf)) team.vrf = '';
        if (!model.departments.has(team.code)) returnToTeam = false;
        if (payload?.op === 'create_group') groupId = payload.id;
        if (payload?.op === 'create_user') subject = payload.subject;
        if (!model.byId.has(groupId)) {
          groupId = model.byId.has(previousParent) ? previousParent : model.groups.find(g => !g.parent_id)?.id;
        }
        if (!model.users.some(u => u.subject === subject) && subject !== model.admin?.subject) {
          subject = model.users[0]?.subject ?? model.admin?.subject;
        }
        meta.textContent = `버전 ${data.revision} · ${stamp(data.as_of)} · ${data.write_enabled === true ? '편집 가능' : '읽기 전용'}`;
        render();
        onDirectory?.(data.users);
      } catch {
        return fail('권한 정보를 확인할 수 없습니다.');
      }
      sequence++;
      pending = reload.disabled = content.inert = false;
      if (navigation) navigation.inert = false;
      dismiss();
      if (payload || !model.write_enabled) draft = null;
      restore.hidden = !draft;
      if (payload) directory.querySelector('[aria-current=true]')?.focus({preventScroll: true});
      status.textContent = payload ? `${operations[payload.op]} 완료 · 버전 ${data.revision}` :
        draft ? '최신 정책입니다. 충돌한 초안을 다시 검토하거나 다른 편집을 시작하세요.' : '';
      if (payload?.op === 'expand_vrf') {
        status.textContent += ` · ${payload.vrf} · ${payload.scope} · 대역 정책 버전 ${data.pool_versions[payload.vrf]}` +
          (operator ? ' — IP 자원 관리에서 확장된 관리망을 확인하세요.' :
            ' — 기존 규칙은 그대로입니다. 대역 관리와 Probe 관리에 필요한 새 관리망 전체 권한을 확인하세요.');
        setup.querySelector('#setup-vrf').focus();
      }
      if (payload?.op === 'delete_vrf') {
        status.textContent += ` · ${payload.vrf} · ${payload.scope} — 이력은 보존되며 ID를 재사용할 수 없습니다.`;
        setup.querySelector(model.vrfs.length ? '#setup-vrf' : '#setup-vrf-add').focus();
      }
      if (payload?.op === 'create_pool') {
        const guidance = model.departments.size ? '신청자는 IP 자원 관리에서 미배정 구간과 활성 부서를 확인하세요.' :
          '부서 등록을 먼저 완료한 뒤 신청자에게 안내하세요.';
        status.textContent += ` · ${payload.vrf} · ${payload.cidr} · ${payload.name} — ${guidance}`;
        setup.querySelector('#setup-cidr').focus();
      }
      if (mode === 'teams' && ['add_grant', 'update_grant'].includes(payload?.op) && !applies(model, payload, team)) {
        status.textContent += payload.department_code && payload.department_code !== team.code
          ? ` · 변경한 권한은 현재 부서 필터와 다릅니다. ${scopeName(model, payload)}에서 확인하세요.`
          : ' · 저장한 권한은 현재 필터와 일치하지 않습니다. 조건 초기화로 확인하세요.';
      }
    }, fail, payload);
  }

  function targetOf(p) {
    if (p.op === 'create_vrf') return model.vrfs.find(v => v === p.vrf);
    if (p.op === 'create_pool' || p.op === 'expand_vrf') return poolVersion(model, p.vrf);
    if (p.op === 'create_department') return model.departments.get(p.code);
    if (p.op.endsWith('_user')) return model.users.find(u => u.subject === p.subject);
    if (p.op === 'revoke_grant') return model.grants.find(g => g.id === p.id);
    return model.byId.get(p.group_id ?? p.id);
  }

  function draftContext(p) {
    // The same group IDs may confer different rights after a concurrent move.
    const target = targetOf(p);
    const ids = [...(p.groups ?? []), ...(target?.groups ?? []), p.parent_id, p.group_id, target?.group_id];
    if (p.op.endsWith('_group')) ids.push(p.id);
    const sources = new Set(ids.flatMap(id => model.paths.get(id) ?? []));
    const alternatePaths = new Map();
    let people = [];
    const moving = p.op === 'update_group' && target?.parent_id !== p.parent_id;
    const affected = moving ? p.id : p.op === 'revoke_grant' ? target?.group_id : p.group_id;
    if (affected) {
      // Both ancestry paths supply rules; only the edited subtree inherits the change.
      for (const group of model.groups) if (model.paths.get(group.id).includes(affected)) sources.add(group.id);
      const members = recipients(model, affected);
      // A separate membership can turn a loss into retained access, even
      // when the edited group and the user's direct memberships did not change.
      if (moving || p.op === 'revoke_grant') {
        for (const user of members) if (user.enabled) {
          for (const id of user.groups) for (const source of model.paths.get(id)) {
            if (!sources.has(source)) alternatePaths.set(source, model.byId.get(source).parent_id);
          }
        }
      }
      people = members.map(u => [u.subject, u.groups, u.enabled]);
    }
    const grants = model.grants.filter(g => sources.has(g.group_id) || alternatePaths.has(g.group_id));
    return JSON.stringify([target, model.scopes.get(p.vrf), model.groups.filter(g => sources.has(g.id)), [...alternatePaths],
      grants, grants.filter(g => effective(model, g, 'manage_probes')).map(g => g.id), people]);
  }

  function restoreDraft() {
    if (!draft || dialog || pending || retired || !model.write_enabled) return;
    const {payload: p, original} = draft;
    const target = targetOf(p);
    if ((p.op === 'create_pool' || p.op === 'expand_vrf') && (setupVrf !== p.vrf ||
        (p.op === 'create_pool' && setupCidr !== p.cidr) || draftContext(p) !== original)) {
      status.textContent = '선택한 VRF·CIDR 또는 대역 정책이 변경되어 복원할 수 없습니다. 관리망과 대상 대역을 다시 확인하세요.';
      return;
    }
    if (draft.team && model.grants.length >= 128) {
      status.textContent = '권한이 이미 128건이어서 추가할 수 없습니다.';
      return;
    }
    if (draftContext(p) !== original ||
        (draft.team?.vrf && !model.vrfs.includes(draft.team.vrf)) ||
        (p.op === 'add_grant' && (!inScope(p.cidr, model.scopes.get(p.vrf)) ||
          (p.department_code && !model.departments.has(p.department_code))))) {
      status.textContent = `대상·하위 그룹·영향 사용자 또는 상속 권한이 변경되어 복원할 수 없습니다. 이전 초안: ${JSON.stringify(p)}`;
      return;
    }
    const field = id => dialog.querySelector('#acl-' + id);
    if (p.op === 'expand_vrf') {
      expandVrf(p.vrf);
      field('scope').value = p.scope;
    } else if (p.op === 'create_pool') {
      registerPool(p.vrf, p.cidr);
      field('name').value = p.name;
      field('ticket').value = p.ticket;
    } else if (p.op === 'create_vrf' || p.op === 'create_department') {
      register(p.op);
      field('id').value = p.vrf ?? p.code;
      if (p.op === 'create_vrf') field('scope').value = p.scope;
      else field('name').value = p.name;
    } else if (p.op.endsWith('_user')) {
      choose(false, target?.subject ?? subject);
      editUser(target);
      field('id').value = p.subject;
      field('name').value = p.name;
      field('enabled').checked = p.enabled;
      for (const input of field('memberships').querySelectorAll('input')) input.checked = p.groups.includes(input.value);
      field('memberships').onchange();
    } else if (p.op === 'add_grant') {
      if (draft.team) {
        Object.assign(team, draft.team);
        openTeam();
        // A renamed department may no longer match the saved search.
        if (team.code !== p.department_code) openTeam(p.department_code);
        editGrant(null, team);
        field('grant-group').value = p.group_id;
        field('grant-group').onchange();
      } else {
        choose(true, p.group_id);
        editGrant(target);
      }
      field('grant-vrf').value = p.vrf;
      field('grant-vrf').onchange();
      field('cidr').value = p.cidr;
      field('department').value = p.department_code ?? '';
      for (const input of field('actions').querySelectorAll('input')) input.checked = p.actions.includes(input.value);
    } else if (p.op === 'delete_group' || p.op === 'revoke_grant') {
      choose(true, target.group_id ?? target.id);
      const selector = p.op === 'delete_group' ? '#acl-delete-group' : `[data-grant="${p.id}"] button`;
      root.querySelector(selector)?.click();
      if (!dialog) {
        status.textContent = p.op === 'delete_group' ? '하위 그룹·소속 사용자·직접 권한이 남아 있는 그룹은 삭제할 수 없습니다.' :
          '현재 그룹에서 회수할 수 없는 권한입니다.';
        return;
      }
    } else {
      choose(true, target?.id ?? p.parent_id ?? groupId);
      editGroup(target, true);
      field('id').value = p.id;
      field('name').value = p.name;
      field('parent').value = p.parent_id ?? '';
      if (field('parent').selectedIndex < 0) {
        dismiss();
        status.textContent = '기존 상위 그룹으로 이동할 수 없습니다. 그룹 계층을 다시 확인하세요.';
        return;
      }
      field('parent').onchange?.();
    }
    field('reason').value = p.reason;
    field('error').textContent = '초안을 복원했습니다. 최신 소속과 권한을 확인한 후 직접 저장하세요.';
    restore.hidden = true;
    draft = null;
  }

  function editButton(id, label, click, blocked = false, className = '') {
    const control = button(id, label, click, className);
    control.disabled = blocked || model.write_enabled !== true;
    return control;
  }

  // Only one entity can be edited at a time. The dialog stays bound to the loaded revision.
  function editor(op, fields, values, confirmMessage = () => '') {
    if (dialog || pending || retired || model.write_enabled !== true) return;
    const revision = model.revision;
    const fallback = practice ? `기능 검증 · ${operations[op]}` :
      operator && ['create_vrf', 'create_department'].includes(op) ? `1인 운영 · ${operations[op]}` : '';
    const reason = el('textarea', {id: 'acl-reason', required: !fallback, maxLength: 200, rows: 2, placeholder: fallback});
    const error = el('p', {id: 'acl-error', role: 'alert'});
    const destructive = ['delete_group', 'delete_user', 'delete_department', 'delete_vrf', 'dissolve_group', 'revoke_grant', 'expand_vrf'].includes(op);
    const save = el('button', {type: 'submit', id: 'acl-save', className: destructive ? 'acl-danger' : 'primary'},
      destructive || op === 'create_pool' ? operations[op] : '저장');
    const form = el('form', {method: 'post', autocomplete: 'off'}, el('fieldset', {},
      ...fields, el('label', {}, practice ? '변경 사유 (비우면 예시로 기록)' :
        fallback ? '변경 사유 (선택 · 비우면 작업명으로 기록)' : '변경 사유 (필수 · 한 줄 최대 200자)', reason), error,
      box('acl-row acl-footer', button('acl-cancel', '취소', dismiss), save)));
    form.onsubmit = event => {
      event.preventDefault();
      if (pending || retired || !dialog?.contains(form) || revision !== model.revision) return;
      const why = reason.value.trim() || fallback;
      if (!why) {
        error.textContent = '변경 사유를 입력하세요.';
        return reason.focus();
      }
      // The access API accepts printable, single-line names and audit reasons.
      for (const input of [reason, form.querySelector('#acl-name'), form.querySelector('#acl-ticket')]) {
        if (input && /[\p{C}\p{Z}]/u.test(input.value.trim().replaceAll(' ', ''))) {
          const label = input === reason ? '변경 사유' : input.id === 'acl-ticket' ? '티켓 번호' : '이름';
          error.textContent = `${label}는 특수 공백과 제어 문자 없이 한 줄로 입력하세요.`;
          return input.focus();
        }
      }
      const body = values();
      if (typeof body === 'string') {
        error.textContent = body;
        return;
      }
      const message = confirmMessage(body);
      if (!message || window.confirm(message)) request({op, revision, reason: why, ...body});
    };
    // Start long deletion reviews at the target, not at the first scrollable list or reason field.
    const title = el('h2', {id: 'acl-dialog-title'}, operations[op]);
    if (destructive && freshReview.has(op)) Object.assign(title, {tabIndex: -1, autofocus: true});
    dialog = el('dialog', {id: 'acl-dialog'}, title, form);
    dialog.setAttribute('aria-labelledby', 'acl-dialog-title');
    dialog.oncancel = event => { event.preventDefault(); if (!pending) dismiss(); };
    root.append(dialog);
    dialog.showModal();
  }

  function identityFields(item, label) {
    const id = el('input', {id: 'acl-id', required: true, maxLength: 32, pattern: '[a-z][a-z0-9_\\-]{0,31}',
      disabled: Boolean(item), value: item?.subject ?? item?.id ?? ''});
    const name = el('input', {id: 'acl-name', required: true, maxLength: 60, value: item?.name ?? ''});
    const fields = [el('label', {}, label + ' ID', id),
      hint('영문 소문자로 시작하는 1~32자 · 소문자, 숫자, - 및 _ 사용 가능'), el('label', {}, label + ' 이름', name)];
    return {id, name, fields};
  }

  function register(op) {
    const vrf = op === 'create_vrf';
    const id = el('input', {id: 'acl-id', required: true, maxLength: 32, placeholder: vrf ? '예: west-hq' : '예: HQ-ENG'});
    const input = vrf ? cidrInput('acl-scope', {placeholder: '10.10.0.0/16'}) :
      el('input', {id: 'acl-name', required: true, maxLength: 60});
    const fields = [el('label', {}, vrf ? 'VRF ID' : '부서 코드', id),
      hint(`${vrf ? '영문 소문자' : '영문자'}로 시작 · ${vrf ? '소문자' : '대소문자'}, 숫자, - 및 _ 사용 · 최대 32자`),
      el('label', {}, vrf ? '관리 대역 (IPv4 /0~32)' : '부서 이름', input),
      hint(vrf ? '주소 공간과 최초 정책만 만듭니다. IP 대역이나 권한을 자동 등록하지 않습니다.' :
        '모든 VRF에서 사용할 공통 부서입니다. 저장 시점부터 부서 이력이 시작됩니다.')];
    editor(op, fields, () => {
      const key = id.value.trim();
      if (!(vrf ? /^[a-z][a-z0-9_-]{0,31}$/ : /^[A-Za-z][A-Za-z0-9_-]{0,31}$/).test(key)) return 'ID 형식을 확인하세요.';
      if (vrf ? model.vrfs.includes(key) : model.departments.has(key)) return '이미 등록된 항목입니다.';
      if (vrf) {
        if (!parseNetwork(input.value)) return '관리 대역은 IPv4 네트워크 시작 주소와 접두사 길이(/0~32)로 입력하세요.';
        return {vrf: key, scope: input.value};
      }
      if (!input.value.trim()) return '부서 이름을 입력하세요.';
      return {code: key, name: input.value.trim()};
    });
  }

  function editDepartment(code) {
    const current = model.namesByCode.get(code);
    const id = el('input', {id: 'acl-id', disabled: true, value: code});
    // Preserve long imported names. Never truncate a pasted replacement into a valid name.
    const name = el('input', {id: 'acl-name', required: true, maxLength: 256, value: current});
    editor('update_department', [el('label', {}, '부서 코드', id), el('label', {}, '부서 이름 · 변경 시 최대 60자', name),
      hint('모든 VRF에서 공유하는 부서 이름만 바뀝니다. 부서 코드와 권한은 그대로입니다.')], () => {
      const next = name.value.trim();
      if (!next) return '부서 이름을 입력하세요.';
      if (current === next) return '변경된 내용이 없습니다.';
      if ([...next].length > 60) return '새 부서 이름은 60자 이하로 입력하세요.';
      return {code, name: next};
    }, body => `${code} 부서 이름을 수정할까요?\n${current} → ${body.name}`);
  }

  function deleteDepartment(code) {
    const label = model.departments.get(code);
    const grants = model.grants.filter(g => g.department_code === code);
    const retention = '이력은 보존되며 부서 코드는 재사용할 수 없습니다.';
    editor('delete_department', [
      el('p', {}, el('strong', {}, `삭제 대상 · ${label}`)),
      affectedList(`부서 지정 ${grants.length}건 · 모든 VRF 기준`, grants.map(g =>
        `#${g.id} · ${identity(model.byId.get(g.group_id))} · ${ruleDescription(model, g)}`)),
      el('p', {}, '부서 지정 규칙, 미결 신청, 현재·예정 사용 또는 하위 부서가 있으면 삭제할 수 없습니다.'),
      el('p', {}, '전체 부서 규칙은 유지됩니다. ' + retention),
    ], () => ({code}), () => `${label} 부서를 삭제할까요?\n${retention}`);
  }

  function canExpand(vrf) {
    return logins && !practice && model.write_enabled === true && vrf === setupVrf &&
      poolVersion(model, vrf) !== null && parseNetwork(model.scopes.get(vrf))?.prefix > 0;
  }

  function expandVrf(vrf) {
    if (!canExpand(vrf)) return;
    const current = model.scopes.get(vrf), version = poolVersion(model, vrf);
    const scope = cidrInput('acl-scope');
    editor('expand_vrf', [
      el('p', {}, el('strong', {}, `${vrf} · 현재 관리망 ${current}`), hint(` · 대역 정책 버전 ${version}`)),
      el('label', {}, '새 관리망 (IPv4 CIDR)', scope),
      hint('현재 관리망 전체를 포함하는 더 넓은 상위망만 입력하세요. 확장 후 축소할 수 없습니다.'),
      el('p', {}, '기존 권한은 자동으로 확대되지 않습니다. 대역 관리와 Probe 관리에는 부서 제한 없이 새 관리망 전체에 대한 권한이 필요합니다.'),
      el('p', {}, '이 VRF에서 승인 대기 중인 변경은 다시 신청해야 합니다.'),
    ], () => {
      if (!expands(current, scope.value)) return `${current} 전체를 포함하는 더 넓은 IPv4 상위망을 입력하세요.`;
      return {vrf, scope: scope.value, policy_version: version};
    }, body => `${vrf} 관리망을 확장할까요?\n${current} → ${scopeLabel(body.scope)}\n확장 후 축소할 수 없으며 Probe 관리 권한은 다시 위임해야 합니다.`);
  }

  function deletionBlock(vrf) {
    if (!logins || practice || !model.write_enabled) return '읽기 전용입니다.';
    if (!model.scopes.has(vrf)) return '삭제할 VRF를 선택하세요.';
    if (poolVersion(model, vrf, false) === null) return '대역 정책을 확인할 수 없어 삭제할 수 없습니다.';
    if (model.grants.some(g => g.vrf === vrf)) return '권한 규칙이 연결된 VRF는 삭제할 수 없습니다. 마지막 담당자 권한을 회수하기 전에 Probe를 정리하세요.';
    return '';
  }

  function deleteVrf(vrf) {
    if (vrf !== setupVrf || deletionBlock(vrf)) return;
    const scope = model.scopes.get(vrf), version = poolVersion(model, vrf, false);
    const confirmId = el('input', {id: 'acl-confirm-vrf', required: true, spellcheck: false});
    editor('delete_vrf', [
      el('p', {}, el('strong', {}, `${vrf} · ${scopeLabel(scope)}`), hint(` · 대역 정책 버전 ${version}`)),
      el('p', {}, '삭제하면 목록에서 사라집니다. 이력은 보존되며 이 ID는 다시 사용할 수 없습니다.'),
      hint('등록된 Probe(비활성 포함), 대역, IP, 위임, 권한, 관측 범위, 반출 작업이나 미결 신청이 남아 있으면 삭제되지 않습니다.'),
      el('label', {}, '확인을 위해 VRF ID를 그대로 입력하세요.', confirmId),
    ], () => confirmId.value === vrf ? {vrf, scope, policy_version: version} : '삭제할 VRF ID와 일치하지 않습니다.',
    () => `${vrf} (${scope}) VRF를 삭제할까요?\n삭제 후 ID를 재사용할 수 없습니다.`);
  }

  function registerPool(vrf, cidr) {
    const version = poolVersion(model, vrf);
    if (!logins || version === null || !inScope(cidr, model.scopes.get(vrf))) return;
    const name = el('input', {id: 'acl-name', required: true, maxLength: 60});
    const ticket = el('input', {id: 'acl-ticket', required: true, maxLength: 100});
    editor('create_pool', [
      el('p', {}, el('strong', {}, `${vrf} · ${cidr}`), hint(` · 대역 정책 버전 ${version}`)),
      hint('별도 승인 없이 상위 대역을 등록합니다. 등록 후 삭제할 수 없습니다. 기존 원장은 보호하며 부서 배정과 IP 생성은 하지 않습니다.'),
      el('p', {}, '대역 정책이 변경됩니다. 이 VRF에서 승인 대기 중인 변경은 다시 신청해야 합니다.'),
      el('label', {}, '대역 이름', name), el('label', {}, '티켓 번호', ticket),
    ], () => {
      if (!name.value.trim() || !ticket.value.trim()) return '대역 이름과 티켓 번호를 입력하세요.';
      return {vrf, cidr, policy_version: version, name: name.value.trim(), ticket: ticket.value.trim()};
    }, body => `${vrf}에 ${cidr} (${body.name})을 별도 승인 없이 등록할까요?`);
  }

  function editGroup(group, topLevel = false) {
    const {id, name, fields} = identityFields(group, '그룹');
    // Account for the full moving subtree, not just its new root.
    const below = [...model.paths.values()].filter(path => path.includes(group?.id));
    const height = group ? Math.max(...below.map(path => path.length - path.indexOf(group.id))) : 1;
    const parents = model.groups.filter(g => {
      const path = model.paths.get(g.id);
      return !path.includes(group?.id) && path.length + height <= 8;
    });
    const parent = select('acl-parent', [['', '최상위 그룹'], ...parents.map(g => [g.id, identity(g)])]);
    const initial = group ? group.parent_id : topLevel ? null : groupId;
    if (initial) parent.value = initial;
    const depthWarning = '선택한 그룹은 이미 8단계입니다. 최상위 또는 다른 상위 그룹을 선택하세요.';
    fields.push(el('label', {}, '상위 그룹', parent), hint(parent.selectedIndex < 0 ? depthWarning :
      '최대 8단계 · 이동하면 하위 그룹과 소속 사용자의 상속 권한도 바뀝니다.'));
    if (group) {
      const preview = el('div', {});
      parent.onchange = () => {
        const target = parent.value || null;
        preview.replaceChildren();
        if (target !== group.parent_id) preview.append(impactPreview(model, group, {parent: target}));
      };
      fields.push(preview);
    }
    editor(group ? 'update_group' : 'create_group', fields, () => {
      if (parent.selectedIndex < 0) return depthWarning;
      if (!name.value.trim()) return '그룹 이름을 입력하세요.';
      if (!group && (id.value === 'access-admin' || model.byId.has(id.value))) return '이미 사용 중인 그룹 ID입니다.';
      if (group && group.name === name.value.trim() && group.parent_id === (parent.value || null)) return '변경된 내용이 없습니다.';
      return {id: group?.id ?? id.value, name: name.value.trim(), parent_id: parent.value || null};
    });
  }

  function affectedList(title, items) {
    return box('acl-affected-list', el('strong', {}, title),
      el('ul', {}, ...items.map(text => el('li', {}, text))));
  }

  function dissolveGroup(group, children, people, grants) {
    const direct = model.members.get(group.id);
    const indirect = people.filter(u => !u.groups.includes(group.id));
    const person = u => identity(u) + (u.enabled ? '' : ' · 비활성');
    const members = `직접 소속 ${direct.length}명 해제`;
    const rights = `직접 권한 ${grants.length}건 회수`;
    const move = `직속 하위 ${children.length}개 최상위로 이동`;
    editor('dissolve_group', [
      el('p', {}, el('strong', {}, `삭제 대상 · ${identity(group)}`)),
      el('p', {}, '사용자와 하위 그룹은 삭제하지 않습니다. 이 그룹을 통한 상속은 끊기며 다른 경로의 권한은 유지됩니다.'),
      affectedList(members, direct.map(person)),
      affectedList(rights, grants.map(g => `#${g.id} · ${ruleDescription(model, g)}`)),
      affectedList(move, children.map(identity)),
      affectedList(`하위에만 소속된 영향 사용자 ${indirect.length}명`, indirect.map(person)),
      impactPreview(model, group, {dissolve: true}),
    ], () => ({id: group.id}), () => `${identity(group)} 그룹을 정리 후 삭제할까요?\n${members} · ${rights}\n${move} · 이 경로의 상속이 사라집니다.`);
  }

  function checkbox(value, label, checked) {
    const input = el('input', {type: 'checkbox', value, checked});
    return el('label', {className: 'acl-check'}, input, el('span', {}, label));
  }

  function deleteUser(user) {
    const sessions = logins ? `활성 세션 ${logins.get(user.subject).active_sessions}개를` : '세션을';
    const impact = `그룹 소속과 로그인 정보를 삭제하고 ${sessions} 종료합니다.`;
    const retention = '이력은 보존되며 사용자 ID는 재사용할 수 없습니다.';
    editor('delete_user', [
      el('p', {}, el('strong', {}, `삭제 대상 · ${identity(user)}`)),
      affectedList(`직접 소속 ${user.groups.length}개`, user.groups.map(id => identity(model.byId.get(id)))),
      el('p', {}, impact), el('p', {}, retention),
      hint('일시 중지만 필요하면 사용자 수정에서 계정을 비활성화하세요.'),
    ], () => ({subject: user.subject}), () => `${identity(user)} 사용자를 삭제할까요?\n${impact}\n${retention}`);
  }

  function editUser(user, preferredGroup) {
    const {id, name, fields} = identityFields(user, '사용자');
    const enabled = el('input', {id: 'acl-enabled', type: 'checkbox', checked: user?.enabled ?? true});
    const count = el('legend', {});
    const memberships = el('fieldset', {id: 'acl-memberships'}, count,
      ...model.groups.map(g => checkbox(g.id, `${groupPath(model, g.id)} · ${g.id}`,
        user?.groups.includes(g.id) ?? (g.id === preferredGroup))));
    const selected = () => [...memberships.querySelectorAll('input:checked')].map(input => input.value);
    const summary = el('summary', {ariaLive: 'polite'});
    const preview = el('details', {id: 'acl-membership-preview'}, summary);
    function limit() {
      const direct = selected(), size = direct.length;
      count.textContent = `소속 그룹 · ${size} / 8개`;
      for (const input of memberships.querySelectorAll('input')) input.disabled = !input.checked && size >= 8;
      const rules = effectiveRules(model, direct, enabled.checked);
      summary.textContent = `저장 후 적용 규칙 ${rules.length}건 · ${enabled.checked ? '미리보기' : '계정 비활성'}`;
      const list = el('ul', {});
      for (const g of rules) {
        const origin = direct.includes(g.group_id) ? '소속 그룹' : '상속';
        list.append(el('li', {}, el('strong', {}, `${g.vrf} · ${g.cidr} · ${scopeName(model, g)}`),
          el('span', {}, grantActions(model, g)), hint(`${origin} · ${identity(model.byId.get(g.group_id))}`)));
      }
      preview.replaceChildren(summary, rules.length ? list : hint('현재 선택으로는 적용되는 IP 권한이 없습니다.'));
    }
    memberships.onchange = enabled.onchange = limit;
    limit();
    fields.push(el('label', {className: 'acl-check'}, enabled, '계정 활성화'), memberships,
      hint('선택한 그룹과 그 상위 그룹의 권한을 받습니다. 같은 규칙은 한 번만 표시합니다.'), preview);
    if (manageAccount && !user) fields.push(hint('생성 후 로그인 관리에서 임시 비밀번호를 발급해야 로그인할 수 있습니다.'));
    editor(user ? 'update_user' : 'create_user', fields, () => {
      if (!name.value.trim()) return '사용자 이름을 입력하세요.';
      if (!user && (id.value === 'access' || model.users.some(u => u.subject === id.value))) return '이미 사용 중인 사용자 ID입니다.';
      const groups = selected();
      if (groups.length > 8) return '그룹은 최대 8개까지 선택할 수 있습니다.';
      if (user && user.name === name.value.trim() && user.enabled === enabled.checked &&
          sameSet(user.groups, groups)) return '변경된 내용이 없습니다.';
      return {subject: user?.subject ?? id.value, name: name.value.trim(), groups, enabled: enabled.checked};
    }, body => user?.enabled && !body.enabled ? `${identity(user)} 계정을 비활성화할까요?` : '');
  }

  function editGrant(group, {grant, preset, vrf: filteredVrf, code: filteredDepartment} = {}) {
    const fromTeam = group === null;
    const fields = [];
    let picker;
    if (fromTeam) {
      if (!filteredDepartment || !model.departments.has(filteredDepartment)) return;
      picker = select('acl-grant-group', [['', '그룹 선택'], ...model.groups.map(g => [g.id, identity(g)])]);
      picker.required = true;
      const impact = el('small', {id: 'acl-grant-impact', ariaLive: 'polite'});
      picker.onchange = () => {
        const selected = model.byId.get(picker.value);
        impact.textContent = selected ? `${groupPath(model, selected.id)} · ${selected.id} — 하위 그룹에도 상속됩니다.` :
          '이 부서에 아직 권한이 없는 그룹도 선택할 수 있습니다.';
      };
      picker.onchange();
      fields.push(el('label', {}, '대상 그룹', picker), impact);
    } else if (grant) {
      fields.push(el('p', {}, el('strong', {}, `규칙 #${grant.id} · 원본 그룹 · ${identity(group)}`)),
        el('p', {}, `변경 전 · ${ruleDescription(model, grant)}`),
        hint('이 그룹과 하위 그룹에 함께 적용됩니다. 전체 부서로 변경하면 부서 제한이 사라집니다.'));
    } else fields.push(el('p', {}, `대상 그룹 · ${identity(group)}`));
    const vrf = select('acl-grant-vrf', model.vrfs.map(v => [v, v]));
    const department = select('acl-department', fromTeam ? [[filteredDepartment, model.departments.get(filteredDepartment)]] :
      [['', '전체 부서'], ...model.departments]);
    if (fromTeam) {
      // The setup VRF and the action filter are not permission choices.
      vrf.prepend(new Option('VRF 선택', ''));
      vrf.required = true;
      vrf.value = filteredVrf;
      department.disabled = true;
    } else if (grant) {
      vrf.value = grant.vrf;
      department.value = grant.department_code ?? '';
    } else {
      if (filteredVrf || setupVrf) vrf.value = filteredVrf || setupVrf;
      if (model.departments.has(filteredDepartment)) department.value = filteredDepartment;
    }
    const cidr = cidrInput('acl-cidr');
    const guidance = el('small', {ariaLive: 'polite'});
    vrf.onchange = () => {
      const scope = model.scopes.get(vrf.value);
      vrf.form?.querySelector('#acl-error')?.replaceChildren();
      cidr.value = '';
      cidr.placeholder = scope ?? '';
      guidance.textContent = scope ? cidrHelp(scope) : '먼저 VRF를 선택하세요.';
    };
    vrf.onchange();
    const choices = el('fieldset', {id: 'acl-actions'}, el('legend', {}, '허용 작업'),
      ...Object.entries(actions).filter(([key]) => key !== 'manage_probes' || (logins && !fromTeam))
        .map(([key, label]) => checkbox(key, label, grant ? grant.actions.includes(key) : key === 'read')));
    choices.querySelector('[value=read]').disabled = true;
    if (logins && !fromTeam) choices.append(hint('Probe 관리는 선택한 VRF의 관리망 전체와 전체 부서로 위임하세요. 관리망 확장 후에는 규칙을 다시 검토하세요.'));
    if (grant) cidr.value = grant.cidr;
    if (preset) {
      cidr.value = model.scopes.get(vrf.value);
      choices.querySelector(`[value=${preset}]`).checked = true;
    }
    editor(grant ? 'update_grant' : 'add_grant', [...fields, el('label', {}, 'VRF', vrf),
      el('label', {}, '대역 (CIDR)', cidr), guidance,
      el('label', {}, '담당 부서', department), choices], () => {
      const target = group ?? model.byId.get(picker.value);
      if (!target || !model.vrfs.includes(vrf.value)) return '대상 그룹과 VRF를 선택하세요.';
      const network = cidr.value, scope = model.scopes.get(vrf.value);
      if (!inScope(network, scope)) return cidrHelp(scope);
      const selected = Array.from(choices.querySelectorAll('input:checked'), input => input.value);
      const code = fromTeam ? filteredDepartment : department.value || null;
      if (selected.includes('manage_probes') && (code !== null || network !== scope)) {
        return `Probe 관리는 ${vrf.value} 관리망 전체(${scope})와 전체 부서를 선택해야 합니다.`;
      }
      const existing = model.grants.find(g => g.group_id === target.id && g.vrf === vrf.value && g.cidr === network &&
        g.department_code === code && sameSet(g.actions, selected));
      if (existing) return existing === grant ? '변경된 내용이 없습니다.' : '이 그룹에 이미 등록된 권한입니다.';
      const key = grant ? {id: grant.id} : {group_id: target.id};
      return {...key, vrf: vrf.value, cidr: network, department_code: code, actions: selected};
    }, body => grant ? `${identity(group)} · 규칙 #${grant.id} 수정 내용을 적용할까요?\n` +
      `변경 전 · ${ruleDescription(model, grant)}\n변경 후 · ${ruleDescription(model, body)}\n하위 그룹에도 적용됩니다.` : '');
  }

  function revokeGrant(group, grant) {
    const label = `${identity(group)} · 규칙 #${grant.id}`;
    const scope = ruleDescription(model, grant);
    editor('revoke_grant', [el('p', {}, label), el('strong', {}, scope),
      hint('하위 그룹에서도 이 규칙을 회수합니다. 다른 규칙으로 허용된 범위는 유지됩니다.'), impactPreview(model, group, {grant})],
      () => ({id: grant.id}), () => `${label}\n${scope} 권한을 회수할까요?`);
  }

  function grantButtons(group, grant) {
    const edit = editButton('', '수정', () => editGrant(group, {grant}));
    const revoke = editButton('', '회수', () => revokeGrant(group, grant), false, 'acl-danger');
    edit.dataset.editGrant = revoke.dataset.revokeGrant = grant.id;
    for (const control of [edit, revoke]) {
      control.ariaLabel = `${control.textContent} · 규칙 #${grant.id} · ${identity(group)} · ${ruleDescription(model, grant)}`;
    }
    return {edit, revoke};
  }

  function tab(key, label, path, selectTab) {
    const control = button(`acl-${key}`, '', () => {
      if (pending || retired) return;
      if (advanced) advanced.open = true;
      selectTab();
      if (!navigation) return;
      // Move keyboard focus with the view without opening a soft keyboard on tap.
      if (control.matches(':focus-visible')) search.focus({preventScroll: true});
      search.scrollIntoView({block: 'nearest'});
    });
    control.title = label;
    if (navigation) {
      const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
      svg.setAttribute('viewBox', '0 0 20 20');
      svg.setAttribute('aria-hidden', 'true');
      const shape = document.createElementNS(svg.namespaceURI, 'path');
      shape.setAttribute('d', path);
      svg.append(shape);
      control.append(svg);
    }
    control.append(el('span', {}, label));
    return control;
  }
  const groupTab = tab('groups', '그룹', 'M2 3h6v5H2zM12 12h6v5h-6zM5 8v6h7', () => { mode = 'groups'; browse(); });
  const userTab = tab('users', '사용자', 'M10 3a3 3 0 1 1-.01 0M4 17v-1a6 5 0 0 1 12 0v1', () => { mode = 'users'; browse(); });
  const teamTab = tab('teams', '팀별 권한', 'M3 17V3h9v14m0-10h5v10M1 17h18M6 7h3m-3 4h3', () => openTeam());
  const directory = box('acl-directory');
  const detail = box('panel acl-detail');
  const search = el('input', {id: 'acl-search', type: 'search', placeholder: '이름 또는 ID 검색', autocomplete: 'off'});
  const sidebar = box('panel acl-sidebar', search, directory);
  if (!navigation) sidebar.prepend(box('acl-tabs', groupTab, userTab, teamTab));
  const noResults = hint('일치하는 항목이 없습니다.');
  const overview = el('section', {id: 'acl-login-overview', ariaLabel: '로그인 현황'});

  function category(user) {
    return user.enabled ? logins.get(user.subject).state : 'DISABLED';
  }

  function matches(user, key) {
    if (key === 'ALL') return true;
    if (key === 'LIVE') return logins.get(user.subject).active_sessions > 0;
    return category(user) === key;
  }

  function loginOverview() {
    const cards = box('acl-login-cards');
    const sessions = model.users.reduce((n, user) => n + logins.get(user.subject).active_sessions, 0);
    for (const [key, label] of Object.entries(loginLabels)) {
      const count = model.users.filter(user => matches(user, key)).length;
      const card = button('', '', () => { mode = 'users'; browse(key); });
      card.dataset.state = key;
      card.append(el('span', {}, label), el('div', {}, el('strong', {}, String(count)), '명'));
      cards.append(card);
    }
    const title = box('acl-row', el('h3', {}, '일반 사용자 로그인 현황'), hint(`활성 세션 ${sessions}개 · 보호 계정 제외`));
    if (model.admin) title.append(button('acl-view-admin', '보호 계정 access 보기', () => choose(false, model.admin.subject)));
    overview.replaceChildren(title, cards);
  }

  function loginDetail(user) {
    const {state, active_sessions: count, last_login_at: last} = logins.get(user.subject);
    const note = !user.enabled ? '비활성 계정입니다. 사용자 수정에서 활성화한 뒤 로그인 정보를 관리하세요.' :
      state === 'UNISSUED' ? '로그인 관리에서 임시 비밀번호를 발급해야 로그인할 수 있습니다.' :
      state === 'TEMPORARY' ? '임시 비밀번호를 변경해야 IP 관리 화면에 접근할 수 있습니다.' :
      'IP 조회와 변경 범위는 아래 그룹 권한에 따릅니다.';
    const metric = (label, value) => el('div', {}, hint(label), el('b', {}, value));
    return el('div', {id: 'acl-login-detail'}, metric('비밀번호', loginLabels[state]),
      metric('활성 세션', `${count}개`), metric('최근 로그인 성공', last ? stamp(last) : '기록 없음'), hint(note));
  }

  search.oninput = () => filterDirectory(true);
  function filterDirectory(typing) {
    if (mode === 'teams') return searchTeams(typing);
    const query = search.value.trim().toLowerCase();
    const groups = mode === 'groups';
    const matched = new Set(), visible = new Set();
    for (const row of directory.querySelectorAll('button')) {
      const id = row.dataset.group ?? row.dataset.user;
      if (!id.includes(query) && !row.querySelector('strong').textContent.toLowerCase().includes(query)) continue;
      matched.add(id);
      // Ancestors provide context, but are not automatic edit targets.
      for (const key of groups ? model.paths.get(id) : [id]) visible.add(key);
    }
    for (const row of directory.querySelectorAll('button')) {
      row.parentElement.hidden = !visible.has(row.dataset.group ?? row.dataset.user);
    }
    noResults.hidden = visible.size > 0;
    directory.scrollTop = 0;
    const current = groups ? groupId : subject;
    const next = matched.has(query) ? query : matched.has(current) ? current : matched.values().next().value;
    if (groups) groupId = next;
    else subject = next;
    if (!typing || current !== next) showSelection();
  }

  function renderSetup() {
    const step = (label, ...nodes) => box('setup-step', el('h3', {}, label), ...nodes);
    const row = (...nodes) => box('acl-row', ...nodes);
    const add = (id, label, fn, blocked) => editButton('setup-' + id, label, fn, blocked);
    const picker = (key, label, entries, selected) => {
      const input = select('setup-' + key, entries.length ? entries : [['', '등록된 항목 없음']]);
      input.disabled = !entries.length;
      input.setAttribute('aria-label', label);
      if (entries.some(([id]) => id === selected)) input.value = selected;
      return input;
    };
    const choices = model.vrfs.map(v => [v, v]);
    // Do not silently retarget setup or a destructive action after retirement.
    if (choices.length && setupVrf !== undefined && !model.scopes.has(setupVrf)) choices.unshift(['', 'VRF 선택']);
    const vrfs = picker('vrf', '설정 VRF', choices, setupVrf);
    const depts = picker('department', '등록 부서 목록', [...model.departments], setupDept);
    const teamRights = button('setup-team-rights', '이 부서 권한 보기', () => openTeam(depts.value));
    teamRights.disabled = !model.departments.size;
    const groups = picker('group', '대상 그룹', model.groups.map(g => [g.id, identity(g)]), groupId);
    if (setupVrf !== vrfs.value) setupCidr = '';
    setupVrf = vrfs.value;

    depts.onchange = () => { setupDept = depts.value; };
    groups.onchange = () => {
      if (!groups.isConnected || !model.byId.has(groups.value)) return;
      groupId = groups.value;
      mode = 'groups';
      browse();
    };
    const role = (action, label) => add(action, label, () => {
      mode = 'groups';
      browse();
      editGrant(model.byId.get(groupId), {preset: action});
    }, !setupVrf || !groupId || model.grants.length >= 128);
    const ready = el('p', {id: 'setup-readiness', role: 'status'});
    const current = hint('');
    const expand = add('vrf-expand', operations.expand_vrf, () => expandVrf(vrfs.value));
    const remove = editButton('setup-vrf-delete', operations.delete_vrf, () => deleteVrf(vrfs.value), true, 'acl-danger');
    const removalHelp = el('small', {id: 'setup-vrf-delete-help'});
    remove.setAttribute('aria-describedby', removalHelp.id);
    if (operator) {
      const manage = button('setup-manage', 'IP 자원 관리로 이동 →', () => {
        if (!pending && !retired && setupVrf === vrfs.value && model.scopes.has(setupVrf)) operator.open(setupVrf);
      }, 'primary');
      function select() {
        setupVrf = vrfs.value;
        const scope = model.scopes.get(setupVrf);
        current.textContent = scope ? `관리망 ${scopeLabel(scope)}` : '관리할 네트워크를 등록하거나 선택하세요.';
        expand.disabled = !canExpand(setupVrf);
        removalHelp.textContent = scope ? deletionBlock(setupVrf) : '';
        remove.disabled = !!deletionBlock(setupVrf);
        manage.disabled = !scope;
        ready.textContent = !scope ? '먼저 VRF를 선택하세요.' : !model.departments.size ?
          '대역을 배정하려면 부서가 필요합니다. 혼자 관리할 때는 운영팀 하나로 시작하세요.' :
          `${setupVrf}에서 대역을 등록하고 부서를 선택한 다음 IP를 할당하세요.`;
      }
      vrfs.onchange = select;
      select();
      setup.replaceChildren(el('summary', {}, '1인 운영 시작하기'), box('setup-grid',
        step('01  주소 공간', row(vrfs, add('vrf-add', 'VRF 등록', () => register('create_vrf'), model.vrfs.length >= 128)),
          current, row(expand, remove), removalHelp),
        step('02  부서', row(depts, add('department-add', '부서 등록', () => register('create_department'), model.departments.size >= 256)),
          hint('IP를 사용할 부서입니다. 사용자나 권한 그룹을 따로 만들 필요가 없습니다.')),
        step('03  대역과 IP', ready, manage)));
      return;
    }
    const cidr = cidrInput('setup-cidr', {value: setupCidr, className: 'mono', disabled: !setupVrf, required: false});
    const direct = add('pool-add', operations.create_pool, () => registerPool(vrfs.value, cidr.value));
    const guidance = el('small', {id: 'setup-guidance'});
    cidr.setAttribute('aria-describedby', guidance.id);
    const link = el('input', {id: 'setup-handoff', readOnly: true, ariaLabel: '신청자에게 전달할 링크'});
    const feedback = el('small', {role: 'status'});
    const copy = button('setup-copy', '링크 복사', async () => {
      const address = link.value;
      try {
        await navigator.clipboard.writeText(address);
        if (address === link.value) feedback.textContent = '링크를 복사했습니다.';
      } catch {
        if (address !== link.value || !link.isConnected) return;
        link.select();
        feedback.textContent = '선택된 링크를 직접 복사하세요.';
      }
    });
    function updateRegistration() {
      const scope = model.scopes.get(setupVrf);
      const valid = inScope(cidr.value, scope);
      const unavailable = poolVersion(model, setupVrf) === null;
      direct.disabled = !valid || unavailable || model.write_enabled !== true;
      guidance.textContent = !scope ? (model.vrfs.length ? '설정할 VRF를 선택하세요.' : '먼저 VRF를 등록하세요.') :
        !model.write_enabled ? '읽기 전용입니다.' :
        unavailable ? '대역 정책을 확인할 수 없어 직접 등록할 수 없습니다.' :
        valid ? `${setupVrf} · 직접 등록하면 별도 승인 없이 적용됩니다.` : cidrHelp(scope);
      setupCidr = cidr.value;
      link.value = valid ? `${location.origin}/?` + new URLSearchParams({view: 'pools', vrf: setupVrf, register: setupCidr}) : '';
      copy.disabled = !valid;
      feedback.textContent = '';
    }
    cidr.oninput = () => { if (cidr.isConnected) updateRegistration(); };
    function selectVrf() {
      if (setupVrf !== vrfs.value) cidr.value = '';
      setupVrf = vrfs.value;
      const scope = model.scopes.get(setupVrf);
      cidr.placeholder = scope ?? '';
      cidr.disabled = !scope;
      current.textContent = scope ? `현재 관리망 ${scopeLabel(scope)}` : '';
      expand.disabled = !canExpand(setupVrf);
      const block = deletionBlock(setupVrf);
      remove.disabled = !!block;
      removalHelp.textContent = scope ? block || '빈 VRF만 삭제할 수 있습니다. 삭제한 ID는 재사용할 수 없습니다.' : '';
      ready.textContent = !scope && model.vrfs.length ? '설정할 VRF를 선택하세요.' : readiness(model, logins, setupVrf);
      for (const id of ['request', 'approve']) {
        const control = setup.querySelector('#setup-' + id);
        if (control) control.disabled = !scope || !groupId || !model.write_enabled || model.grants.length >= 128;
      }
      updateRegistration();
    }
    vrfs.onchange = () => { if (vrfs.isConnected) selectVrf(); };
    selectVrf();
    const counts = `VRF ${model.vrfs.length}개 · 부서 ${model.departments.size}개 · 그룹 ${model.groups.length}개`;
    setup.replaceChildren(el('summary', {}, '운영 초기 설정', hint(counts)), box('setup-grid',
      step('01  주소 공간과 부서', row(vrfs, add('vrf-add', 'VRF 등록', () => register('create_vrf'), model.vrfs.length >= 128)),
        row(current, expand, remove), removalHelp,
        row(depts, add('department-add', '부서 등록', () => register('create_department'), model.departments.size >= 256), teamRights),
        hint('부서는 모든 VRF에서 공유합니다. 등록만으로 IP가 배정되지는 않습니다.')),
      step('02  상위 대역 등록', el('label', {}, '등록할 CIDR', cidr), guidance, direct,
        hint('또는 신청자에게 링크를 보내 별도 승인을 받으세요.'), row(link, copy), feedback),
      step('03  그룹별 권한과 사용자', row(groups, add('group-add', '그룹 생성', () => {
        mode = 'groups'; browse(); editGroup(null, true);
      }, model.groupCount >= 64)), row(role('request', '신청 권한'), role('approve', '승인 권한'),
        add('user-add', '사용자 생성', () => { mode = 'users'; browse(); editUser(null, groupId); }, !groupId || model.userCount >= 128)),
        hint('두 그룹에 각각 전체 부서 · 관리망 전체 권한을 설정하세요. 사용자 생성 후 로그인 관리에서 임시 비밀번호를 발급하세요.'))), ready);
  }

  function render() {
    // Sharing the directory channel makes a refresh or save supersede a history
    // read. An audit page never replaces the editor's revision or draft.
    const history = accessHistory(model, (params, done, fail) => {
      if (!pending && !retired) api('access', 'access/history', params, done, fail);
    }, {el, stamp, actions, operations, parseNetwork, expands});
    content.replaceChildren(box('acl-workspace', sidebar, detail), history.panel);
    navigation?.replaceChildren(el('span', {className: 'nav-label'}, '접근 권한'), groupTab, userTab, teamTab);
    if (logins) {
      loginOverview();
      renderSetup();
      if (advanced) {
        const workspace = content.firstElementChild;
        advanced.replaceChildren(el('summary', {}, '사용자·권한 관리 (선택)'), overview, workspace);
        content.prepend(setup, advanced);
      } else content.prepend(setup, overview);
    } else content.prepend(hint('시연에서는 기존 VRF를 사용합니다. VRF 등록과 관리망 확장은 계정 모드의 권한 관리자만 할 수 있습니다. 빈 VRF 삭제도 계정 모드에서만 가능합니다.'));
    browse();
    openHistory.onclick = history.open;
    openHistory.hidden = false;
  }

  function browse(filter = '', scope) {
    // A drill-down owns its filters across row clicks and search results.
    // Never mutate the team bookmark or carry the filters into a new tab.
    directoryScope = scope && {...scope};
    const groups = mode === 'groups';
    sectionTitle.textContent = operator ? '기본 설정' : groups ? '그룹 관리' : mode === 'users' ? '사용자 관리' : '팀별 권한';

    for (const card of overview.querySelectorAll('button[data-state]')) {
      card.setAttribute('aria-pressed', String(mode === 'users' && card.dataset.state === filter));
    }
    groupTab.lastElementChild.textContent = `그룹 ${model.groups.length}`;
    userTab.lastElementChild.textContent = `사용자 ${model.userCount}`;
    groupTab.setAttribute('aria-pressed', String(groups));
    userTab.setAttribute('aria-pressed', String(mode === 'users'));
    teamTab.setAttribute('aria-pressed', String(mode === 'teams'));
    sidebar.querySelector('.acl-create')?.remove();
    search.placeholder = mode === 'teams' ? '부서명 또는 코드 검색' : '이름 또는 ID 검색';
    if (mode === 'teams') {
      search.value = team.query;
      search.setAttribute('aria-label', search.placeholder);
      searchTeams();
      if (logins || practice) sidebar.append(editButton('acl-create-department', '+ 부서 등록',
        () => register('create_department'), model.departments.size >= 256, 'acl-create'));
      return;
    }
    function entry(item) {
      const key = item.subject ?? item.id;
      const row = button('', '', () => {
        if (groups) groupId = key;
        else subject = key;
        showSelection();
      });
      row.dataset[groups ? 'group' : 'user'] = key;
      row.append(el('strong', {}, item.name), hint(key + (!logins && item.enabled === false ? ' · 비활성' : '')));
      if (item === model.admin) {
        row.append(el('small', {className: 'acl-protected'}, '보호 계정'));
        return el('li', {}, row);
      }
      if (groups) row.append(hint(`직접 소속 ${model.members.get(key).length}명 · 규칙 ${model.rules.get(key).length}건`));
      else row.append(hint(item.groups.length ? `소속 · ${model.byId.get(item.groups[0]).name}` +
        (item.groups.length > 1 ? ` 외 ${item.groups.length - 1}개` : '') : '소속 없음'));
      if (!groups && logins) {
        row.title = identity(item);
        const badge = hint(loginLabels[category(item)]);
        badge.dataset.state = category(item);
        row.append(badge);
      }
      return el('li', {}, row);
    }
    function branch(parent) {
      const list = el('ul', {});
      for (const group of model.groups.filter(g => g.parent_id === parent)) {
        const item = entry(group);
        const children = branch(group.id);
        if (children.childElementCount) item.append(children);
        list.append(item);
      }
      return list;
    }
    const users = logins && filter ? model.users.filter(user => matches(user, filter)) :
      model.admin ? [model.admin, ...model.users] : model.users;
    const list = groups ? branch(null) : el('ul', {}, ...users.map(entry));
    list.setAttribute('aria-label', groups ? '그룹 계층' : '사용자 목록');
    search.value = '';
    search.setAttribute('aria-label', groups ? '그룹 검색' : '사용자 검색');
    noResults.hidden = true;
    directory.replaceChildren(list, noResults);
    sidebar.append(groups
      ? editButton('acl-create-group', '+ 그룹 생성', () => editGroup(), model.groupCount >= 64, 'acl-create')
      : editButton('acl-create-user', '+ 사용자 생성', () => editUser(), model.userCount >= 128, 'acl-create'));
    filterDirectory(false);
    const current = directory.querySelector('[aria-current=true]');
    if (current) directory.scrollTop = current.offsetTop - 8;
  }

  function openTeam(code) {
    if (code) Object.assign(team, {code, query: '', vrf: '', action: '', specific: false, page: 0});
    mode = 'teams';
    returnToTeam = false;
    browse();
    search.focus();
  }

  function searchTeams(typing) {
    team.query = search.value;
    const key = team.query.trim().toLowerCase();
    const codes = [...model.departments.keys()].filter(code => model.departments.get(code).toLowerCase().includes(key));
    const exact = typing ? (codes.find(code => code === team.query.trim()) ?? codes.find(code => code.toLowerCase() === key)) : undefined;
    const selected = exact ?? (codes.includes(team.code) ? team.code : codes[0]);
    if (selected !== team.code) team.page = 0;
    team.code = selected;
    const list = el('ul', {ariaLabel: '담당 부서 목록'});
    for (const code of codes) {
      const item = button('', '', () => {
        team.code = code;
        team.page = 0;
        for (const row of list.querySelectorAll('button')) row.setAttribute('aria-current', String(row === item));
        teamDetail();
      });
      item.dataset.dept = code;
      item.setAttribute('aria-current', String(code === selected));
      const count = model.grants.filter(g => g.department_code === code).length;
      item.append(el('strong', {}, model.departments.get(code)), hint(`부서 지정 ${count}건`));
      list.append(el('li', {}, item));
    }
    directory.replaceChildren(list);
    const current = list.querySelector('[aria-current=true]');
    directory.scrollTop = current ? current.offsetTop - 8 : 0;
    if (current) teamDetail();
    else detail.replaceChildren(hint(model.departments.size ? '일치하는 부서가 없습니다. 부서명이나 코드를 확인하세요.' :
      '등록된 부서가 없습니다. 계정 모드의 운영 초기 설정에서 부서를 등록하세요.'));
  }

  function teamDetail() {
    const vrf = select('acl-team-vrf', [['', '전체 VRF'], ...model.vrfs.map(v => [v, v])]);
    const action = select('acl-team-action', [['', '전체 작업'], ...Object.entries(actions)]);
    const specific = el('input', {type: 'checkbox', id: 'acl-team-specific', checked: team.specific});
    vrf.value = team.vrf;
    action.value = team.action;
    const summary = el('div', {id: 'acl-team-summary', role: 'status'});
    const results = el('section', {id: 'acl-team-results', ariaLabel: '부서 접근 그룹 및 권한'});
    const reset = button('acl-team-reset', '조건 초기화', () => {
      vrf.value = action.value = '';
      specific.checked = false;
      filter();
    });
    const add = editButton('acl-team-add-grant', '이 부서에 권한 추가', () => editGrant(null, team),
      !team.code || !model.groups.length || !model.vrfs.length || model.grants.length >= 128, 'primary');
    const title = box('acl-row', el('h3', {}, model.departments.get(team.code)));
    if (logins || practice) title.append(
      editButton('acl-edit-department', operations.update_department, () => editDepartment(team.code)),
      editButton('acl-delete-department', operations.delete_department, () => deleteDepartment(team.code), false, 'acl-danger'));
    title.append(add);
    detail.replaceChildren(hint('팀별 권한 · 담당 부서 기준'), title,
      el('p', {className: 'acl-caption'}, '이 부서의 IP에 적용되는 그룹 권한입니다. 사용자 소속은 사용자 탭에서 확인하세요.'),
      box('acl-row acl-filters', el('label', {}, 'VRF', vrf), el('label', {}, '작업', action),
        el('label', {className: 'acl-check'}, specific, '이 부서 지정만'), reset), summary, results);
    function filter() {
      if (!results.isConnected) return;
      Object.assign(team, {vrf: vrf.value, action: action.value, specific: specific.checked, page: 0});
      draw();
    }
    function follow(groups, key) {
      returnToTeam = true;
      choose(groups, key, team);
    }
    function draw() {
      const matches = model.groups.map(group => ({group, rules: model.rules.get(group.id).filter(g => applies(model, g, team))}))
        .filter(m => m.rules.length);
      const priority = m => m.rules.some(g => g.department_code === team.code && g.group_id === m.group.id) ? 0 :
        m.rules.some(g => g.department_code === team.code) ? 1 : 2;
      matches.sort((a, b) => priority(a) - priority(b));
      const people = new Set(), sources = new Set();
      for (const {group, rules} of matches) {
        for (const user of model.members.get(group.id)) if (user.enabled) people.add(user.subject);
        for (const rule of rules) sources.add(rule);
      }
      const assigned = [...sources].filter(g => g.department_code === team.code).length;
      summary.replaceChildren(...[`대상 그룹 ${matches.length}개`, `활성 사용자 ${people.size}명`,
        `부서 지정 ${assigned}건`, `전체 부서 ${sources.size - assigned}건`].map(text => el('strong', {}, text)));
      results.replaceChildren();
      if (!matches.length) return results.append(hint('조건에 일치하는 권한이 없습니다. VRF와 작업, 부서 지정 조건을 확인하세요.'));
      results.append(hint('사용자와 원본 규칙은 중복 없이 집계합니다. 그룹별로 직접 소속된 활성 사용자만 표시합니다.'),
        hint('부서 지정 규칙은 직접 부여한 그룹에서 수정·회수할 수 있습니다. 상속 또는 전체 부서 규칙은 원본 그룹에서 관리하세요.'));
      const size = 6, pages = Math.ceil(matches.length / size);
      team.page = Math.min(team.page, pages - 1);
      if (pages > 1) {
        const move = delta => {
          team.page += delta;
          draw();
          results.querySelector('button:enabled').focus();
        };
        const prev = button('', '이전 그룹', () => move(-1)), next = button('', '다음 그룹', () => move(1));
        prev.disabled = team.page === 0;
        next.disabled = team.page === pages - 1;
        results.append(box('acl-row acl-pages', prev, `${team.page + 1} / ${pages}`, next));
      }
      for (const match of matches.slice(team.page * size, (team.page + 1) * size)) results.append(teamCard(match, follow));
    }
    vrf.onchange = action.onchange = specific.onchange = filter;
    draw();
  }

  function teamCard({group, rules}, follow) {
    const jump = button('', identity(group) + ' 그룹 보기', () => follow(true, group.id), 'acl-jump');
    const people = model.members.get(group.id).filter(u => u.enabled);
    const links = box('acl-row acl-links', hint(`직접 소속 ${people.length}명`),
      ...people.map(u => button('', identity(u), () => follow(false, u.subject))));
    const hasTeamRule = rules.some(g => g.department_code === team.code);
    const tag = hint(hasTeamRule ? '부서 지정 포함' : '전체 부서만');
    if (hasTeamRule) tag.className = 'acl-designated';
    const card = box('acl-team-card', box('acl-row acl-team-head', el('strong', {}, groupPath(model, group.id)), tag, jump), links);
    card.dataset.effectiveGroup = group.id;
    rules.sort((a, b) => Number(a.department_code === null) - Number(b.department_code === null));
    const renderRule = grant => {
      const row = ruleRow(model, grant, grant.group_id !== group.id);
      row.dataset.rule = grant.id;
      if (grant.group_id === group.id && grant.department_code === team.code) {
        const {edit, revoke} = grantButtons(group, grant);
        row.append(box('acl-row acl-team-actions', edit, revoke));
      } else {
        const source = button('', '원본 그룹 보기', () => {
          follow(true, grant.group_id);
          const edit = [...detail.querySelectorAll('[data-edit-grant]')].find(b => b.dataset.editGrant === String(grant.id));
          if (edit?.disabled) edit.closest('.acl-managed-rule').scrollIntoView({block: 'center'});
          else edit?.focus();
        });
        source.ariaLabel = `원본 그룹 보기 · 규칙 #${grant.id} · ${identity(model.byId.get(grant.group_id))}`;
        row.append(box('acl-row acl-team-actions', source));
      }
      return row;
    };
    card.append(...rules.slice(0, 3).map(renderRule));
    if (rules.length > 3) {
      const more = el('details', {}, el('summary', {}, `나머지 규칙 ${rules.length - 3}건 보기`));
      more.ontoggle = () => {
        if (!more.isConnected) return;
        if (!more.open) more.replaceChildren(more.firstChild);
        else if (more.childElementCount === 1) more.append(...rules.slice(3).map(renderRule));
      };
      card.append(more);
    }
    return card;
  }

  function choose(groups, key, scope) {
    mode = groups ? 'groups' : 'users';
    if (groups) groupId = key;
    else subject = key;
    browse('', scope);
    directory.querySelector('[aria-current=true]')?.focus();
  }

  function groupLink(id, scope, fullPath = false) {
    const label = fullPath ? `${groupPath(model, id)} · ${id}` : identity(model.byId.get(id));
    const link = button('', label, () => choose(true, id, scope));
    link.dataset.link = id;
    return link;
  }

  function showSelection() {
    const groups = mode === 'groups';
    const group = model.byId.get(groupId);
    if (logins && groups && !operator) {
      setup.querySelector('#setup-group').value = group?.id ?? '';
      const blocked = !group || !model.write_enabled;
      for (const role of ['request', 'approve']) {
        setup.querySelector('#setup-' + role).disabled = blocked || !setupVrf || model.grants.length >= 128;
      }
      setup.querySelector('#setup-user-add').disabled = blocked || model.userCount >= 128;
    }
    const user = model.users.find(u => u.subject === subject);
    for (const row of directory.querySelectorAll('button')) {
      row.setAttribute('aria-current', String(groups ? row.dataset.group === groupId : row.dataset.user === subject));
    }
    if (!groups && model.admin && subject === model.admin.subject) {
      detail.replaceChildren(box('acl-row', el('h3', {}, model.admin.name), el('code', {}, subject),
        el('small', {className: 'acl-protected'}, '보호 계정')),
      el('p', {}, '소속 그룹 · ', el('code', {}, model.admin.groups[0])),
      el('p', {}, operator ? '1인 운영 중에는 각 관리망 안에서 직접 IP를 관리합니다. 다른 사용자의 신청은 승인할 수 없습니다.' :
        '권한과 사용자를 관리하는 전용 계정입니다. IP 조회·신청·승인 권한은 없습니다.'),
      hint('사용자 정보와 소속을 변경하거나 계정을 삭제할 수 없습니다.' +
        (logins ? ' 비밀번호와 세션은 내 계정에서 관리하세요.' : '')));
      return;
    }
    const item = groups ? group : user;
    if (groups && !item && model.groups.length) return detail.replaceChildren(hint('조건에 맞는 그룹이 없습니다.'));
    if (!groups && !item && model.userCount) return detail.replaceChildren(hint('조건에 맞는 사용자가 없습니다.'));
    if (!item) return detail.replaceChildren(hint(groups ? '등록된 그룹이 없습니다.' : '등록된 사용자가 없습니다.'));
    const direct = groups ? [group.id] : user.groups;
    const filters = directoryScope ?? {};
    const title = box('acl-row', el('h3', {}, item.name), el('code', {}, item.subject ?? item.id));
    const links = box('acl-row acl-links');
    const lineage = el('div', {id: 'acl-lineage', className: 'acl-row acl-links'});
    detail.replaceChildren(lineage, title, links);
    if (returnToTeam) detail.prepend(button('acl-team-back', `← ${model.departments.get(team.code)} 권한으로`, () => openTeam(), 'acl-jump'));
    if (groups) {
      const parents = model.paths.get(group.id).slice(0, -1);
      lineage.append(hint(parents.length ? '상위 그룹' : '최상위 그룹'));
      for (const id of parents) lineage.append(groupLink(id, filters), '›');
      if (parents.length) lineage.append(el('strong', {}, group.name));
      const children = model.groups.filter(g => g.parent_id === group.id);
      if (children.length) title.after(el('div', {id: 'acl-children', className: 'acl-row acl-links'},
        el('strong', {}, `하위 그룹 ${children.length}개`), ...children.map(g => groupLink(g.id, filters))));
      const people = recipients(model, groupId);
      const grants = model.grants.filter(g => g.group_id === group.id);
      const occupied = people.length > 0 || children.length > 0 || grants.length > 0;
      const remove = editButton('acl-delete-group', '그룹 삭제', () => editor('delete_group',
        [el('p', {}, `삭제 대상 · ${identity(group)}`)], () => ({id: group.id}),
        () => `${identity(group)} 그룹을 삭제할까요?`), occupied, 'acl-danger');
      if (occupied) remove.title = '하위 그룹, 사용자, 직접 권한이 없는 그룹만 삭제할 수 있습니다.';
      title.append(editButton('acl-edit-group', '그룹 수정', () => editGroup(group)), remove);
      if (occupied) title.append(editButton('acl-dissolve-group', operations.dissolve_group,
        () => dissolveGroup(group, children, people, grants), false, 'acl-danger'));
      links.id = 'acl-affected';
      links.append(el('strong', {}, `영향 사용자 · 활성 ${people.filter(u => u.enabled).length}명`));
      for (const u of people) {
        const membership = u.groups.includes(groupId) ? '직접' : '하위';
        links.append(button('', `${identity(u)} · ${membership}${u.enabled ? '' : ' · 비활성'}`, () => choose(false, u.subject, filters)));
      }
    } else {
      lineage.append(hint(`사용자 · ${user.enabled ? '활성' : '비활성'}`));
      if (switchUser) {
        const demo = button('acl-switch', '이 사용자로 체험', () => switchUser(user.subject));
        demo.disabled = !user.enabled;
        title.append(demo);
      } else if (manageAccount && model.write_enabled && user.enabled) {
        title.append(button('acl-login', '로그인 관리', () => manageAccount(user.subject, loginChanged), 'primary'));
      }
      title.append(editButton('acl-edit-user', '사용자 수정', () => editUser(user)),
        editButton('acl-delete-user', operations.delete_user, () => deleteUser(user), false, 'acl-danger'));
      if (logins) detail.append(loginDetail(user));
      links.id = 'acl-direct';
      links.append(el('strong', {}, `직접 소속 그룹 ${direct.length}개`));
      for (const id of direct) links.append(groupLink(id, filters, true));
    }
    showRights(direct, groups || user.enabled, filters);
  }

  function showRights(direct, enabled, scope) {
    const vrf = select('acl-vrf', [['', '전체 VRF'], ...model.vrfs.map(v => [v, v])]);
    const action = select('acl-action', [['', '전체 작업'], ...Object.entries(actions)]);
    // Legacy department codes may contain punctuation; avoid a real code as the filter sentinel.
    let globalOnly = '*';
    while (model.departments.has(globalOnly)) globalOnly += '*';
    const dept = select('acl-department-filter', [['', '모든 규칙'], [globalOnly, '전체 부서 규칙만'], ...model.departments]);
    const specific = el('input', {type: 'checkbox', id: 'acl-specific'});
    const only = el('label', {className: 'acl-check'}, specific, '이 부서 지정만');
    vrf.value = scope.vrf ?? '';
    action.value = scope.action ?? '';
    dept.value = scope.code ?? '';
    specific.checked = Boolean(scope.specific);
    const rights = el('div', {id: 'acl-rights'});
    const summary = el('strong', {id: 'acl-rule-summary', role: 'status'});
    const origins = el('div', {id: 'acl-origin-links', className: 'acl-row acl-links'});
    const directLabel = mode === 'groups' ? '직접 부여' : '소속 그룹';
    const count = hint('');
    const controls = box('acl-row acl-filters', el('h2', {}, '유효 권한'), count, summary);
    const filters = box('acl-row acl-scopes', el('label', {}, 'VRF', vrf), el('label', {}, '작업', action),
      el('label', {}, '담당 부서', dept), only, button('acl-rights-reset', '조건 초기화', () => {
        vrf.value = action.value = dept.value = '';
        update();
      }));
    if (mode === 'groups') {
      const group = model.byId.get(groupId);
      controls.append(editButton('acl-add-grant', '+ 권한 추가', () => editGrant(group, {vrf: vrf.value, code: dept.value}),
        model.grants.length >= 128 || !model.vrfs.length, 'primary'));
    }
    detail.append(controls, filters, origins, rights);
    const grants = effectiveRules(model, direct, enabled);
    function update() {
      only.hidden = !model.departments.has(dept.value);
      if (only.hidden) specific.checked = false;
      Object.assign(scope, {vrf: vrf.value, action: action.value, code: dept.value, specific: specific.checked});
      const matches = grants.filter(g => applies(model, g, scope));
      rights.replaceChildren();
      count.textContent = `${matches.length} / ${grants.length}건`;
      const own = matches.filter(g => direct.includes(g.group_id)).length;
      summary.textContent = `${directLabel} ${own}건 · 상속 ${matches.length - own}건`;
      const ids = new Set(matches.map(g => g.group_id).filter(id => mode === 'users' || id !== groupId));
      origins.hidden = !ids.size;
      origins.replaceChildren(hint('권한 출처 보기'), ...[...ids].map(id => groupLink(id, scope)));
      if (!matches.length) rights.append(hint(enabled ? '표시할 권한이 없습니다.' : '비활성 사용자에게 적용되는 권한은 없습니다.'));
      for (const grant of matches) {
        const inherited = !direct.includes(grant.group_id);
        const group = model.byId.get(grant.group_id);
        const row = ruleRow(model, grant, inherited, directLabel);
        row.dataset.grant = grant.id;
        if (mode === 'groups' && !inherited) {
          const {edit, revoke} = grantButtons(group, grant);
          // Keep the original [data-grant] button unambiguous for revoke and draft recovery.
          row.append(revoke);
          rights.append(box('acl-managed-rule', row, edit));
        } else rights.append(row);
      }
    }
    vrf.onchange = action.onchange = dept.onchange = specific.onchange = update;
    update();
  }

  request();
  return () => {
    if (retired) return;
    retired = true;
    draft = null;
    dismiss();
    navigation?.replaceChildren();
    root.replaceChildren();
  };
}
