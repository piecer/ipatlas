const integer = n => Number.isSafeInteger(n) && n >= 0;
// Match api.inputs.check_keys: printable, trimmed, up to 128 Unicode code points.
const text = s => typeof s === 'string' && /^[\p{L}\p{M}\p{N}\p{P}\p{S} ]{1,128}$/u.test(s) && s.trim() === s;
const block = s => typeof s === 'string' && /^(?:(?:0|[1-9]\d?|1\d\d|2[0-4]\d|25[0-5])\.){3}0\/24$/.test(s);

export function utc(s) {
  if (typeof s !== 'string' || !/^(?!0000)\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?Z$/.test(s)) return false;
  const seconds = s.slice(0, 19);
  return new Date(seconds + 'Z').toJSON() === seconds + '.000Z';
}

function check(ok) {
  if (!ok) throw new Error('Invalid rollup');
}

function counts() {
  return {total: 0, ASSIGNED: 0, RESERVED: 0, BLOCKED: 0, FREE: 0, SEEN: 0, QUIET: 0, UNKNOWN: 0,
    assignedSeen: 0, assignedUnknown: 0, assignedQuiet: 0, freeSeen: 0, freeQuiet: 0, freeUnknown: 0,
    reservedSeen: 0, blockedSeen: 0};
}

export function aggregate(data, vrf, groupBy) {
  const department = ['department', 'managing', 'using'].includes(groupBy);
  check(utc(data.as_of) && text(vrf) && data.vrf === vrf && data.group_by === groupBy &&
    (department || groupBy === 'block' || groupBy === 'total') &&
    integer(data.generation) && data.generation > 0 && Number.isFinite(data.lag_seconds) && data.lag_seconds >= 0 &&
    integer(data.total) && data.total <= 2 ** 32 && Array.isArray(data.groups) && data.groups.length <= 4096);
  const totals = counts(), groups = new Map(), names = new Map(), buckets = new Set();
  for (const {key, allocation: a, activity: b, count} of data.groups) {
    check(groupBy === 'block' ? block(key) : key === null || (department && text(key)));
    check(['ASSIGNED', 'RESERVED', 'BLOCKED', 'FREE'].includes(a) && ['SEEN', 'QUIET', 'UNKNOWN'].includes(b) &&
      integer(count) && count > 0 && count <= data.total - totals.total);
    const bucket = JSON.stringify([key, a, b]);
    check(!buckets.has(bucket));
    buckets.add(bucket);
    if (!groups.has(key)) groups.set(key, counts());
    check(groupBy !== 'block' || groups.get(key).total + count <= 256);
    const joint = a.toLowerCase() + b[0] + b.slice(1).toLowerCase();
    for (const group of [groups.get(key), totals]) {
      group.total += count;
      group[a] += count;
      group[b] += count;
      if (Object.hasOwn(group, joint)) group[joint] += count;
    }
  }
  check(totals.total === data.total);

  const labels = Object.hasOwn(data, 'department_names') ? data.department_names : [];
  check(Array.isArray(labels) && labels.length <= groups.size);
  for (const entry of labels) {
    const {code, name} = entry;
    check(department && Object.keys(entry).length === 2 && code !== null && groups.has(code) &&
      !names.has(code) && text(name));
    names.set(code, name);
  }
  const keys = [...groups.keys()].sort((a, b) => String(a).localeCompare(String(b), 'ko', {numeric: true}));
  return {keys, groups, totals, names};
}

// The two axes describe the same addresses, not two pools to be added.
export function dashboardModel(data, vrf, cidr) {
  check(data.cidr === cidr && data.total <= 65536 && Array.isArray(data.department_names) &&
    Array.isArray(data.spans) && data.spans.length <= 256);
  const axis = aggregate({...data, groups: data.blocks, group_by: 'block', department_names: []}, vrf, 'block');
  const departments = aggregate({...data, groups: data.departments, group_by: 'department'}, vrf, 'department');
  const joint = new Map();
  for (const [rows, sign] of [[data.blocks, 1], [data.departments, -1]]) {
    for (const {allocation, activity, count} of rows) {
      const key = allocation + ':' + activity;
      joint.set(key, (joint.get(key) || 0) + sign * count);
    }
  }
  check([...joint.values()].every(n => n === 0));
  const longest = new Map();
  for (const {block, longest: length} of data.spans) {
    const count = axis.groups.get(block)?.freeQuiet;
    // Even with partial grants, the other 256 - count positions can separate at most 257 - count runs.
    check(!longest.has(block) && integer(length) && length > 0 && length <= count && length * (257 - count) >= count);
    longest.set(block, length);
  }
  const blocks = axis.keys.map(key => {
    const group = axis.groups.get(key);
    check(key.split('.').slice(0, 2).join('.') + '.0.0/16' === cidr && longest.has(key) === (group.freeQuiet > 0));
    return {...group, key, longest: longest.get(key) || 0};
  });
  return {blocks, departments, totals: axis.totals};
}

// Ordered rows of a single live /24. Unknown restrictions cannot authorize a suggestion.
export function candidateRuns(items, flags) {
  const runs = [];
  for (const row of items) {
    const limit = flags.get(row.ip), owner = row.managing_department_code;
    if (row.allocation !== 'FREE' || row.activity !== 'QUIET' || !row.covered || row.future_reserved ||
        !text(owner) || limit?.protected !== false || limit.scheduled !== false) continue;
    const last = runs.at(-1)?.at(-1);
    if (!last || last.managing_department_code !== owner ||
        Number(last.ip.split('.').at(-1)) + 1 !== Number(row.ip.split('.').at(-1))) runs.push([]);
    runs.at(-1).push(row);
  }
  return runs;
}

// A hypothetical balance, not a decision about eligibility or release.
export function project({freeQuiet, assignedQuiet}, demand, returns) {
  if (![freeQuiet, assignedQuiet, demand, returns].every(integer) || demand > 20_000_000 ||
      returns > assignedQuiet || !integer(freeQuiet + returns)) throw new RangeError('Invalid projection');
  const pool = freeQuiet + returns;
  return {pool, after: Math.max(0, pool - demand), shortage: Math.max(0, demand - pool)};
}
