const integer = n => Number.isSafeInteger(n) && n >= 0;
// Match api.inputs.check_keys: printable, trimmed, up to 128 Unicode code points.
const text = s => typeof s === 'string' && /^[\p{L}\p{M}\p{N}\p{P}\p{S} ]{1,128}$/u.test(s) && s.trim() === s;
const block = s => typeof s === 'string' && /^(?:(?:0|[1-9]\d?|1\d\d|2[0-4]\d|25[0-5])\.){3}0\/24$/.test(s);

function utc(s) {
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

// A hypothetical balance, not a decision about eligibility or release.
export function project({freeQuiet, assignedQuiet}, demand, returns) {
  if (![freeQuiet, assignedQuiet, demand, returns].every(integer) || demand > 20_000_000 ||
      returns > assignedQuiet || !integer(freeQuiet + returns)) throw new RangeError('Invalid projection');
  const pool = freeQuiet + returns;
  return {pool, after: Math.max(0, pool - demand), shortage: Math.max(0, demand - pool)};
}
