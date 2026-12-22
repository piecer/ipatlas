const integer = n => Number.isSafeInteger(n) && n >= 0;
// Match api.inputs.check_keys: printable, trimmed, up to 128 Unicode code points.
const text = s => typeof s === 'string' && /^[\p{L}\p{M}\p{N}\p{P}\p{S} ]{1,128}$/u.test(s) && s.trim() === s;
export {text as validLabel};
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

export const comparisonFields = {managing_department_code: '관리 부서', using_department_code: '사용 부서',
  department_code: '담당 부서', allocation: '할당', activity: '활동'};

// UTC wire timestamps can differ by a single microsecond.
export const timeKey = iso => iso.slice(0, 19) + iso.slice(20, -1).padEnd(6, '0');
export const micros = iso => BigInt(Date.parse(iso.slice(0, 19) + 'Z')) * 1000n + BigInt(iso.slice(20, -1).padEnd(6, '0'));

// The last tick at exactly 720 hours is still positive evidence, even during an outage.
export function validateEvidence(row, start, last = start) {
  function instant(value) {
    if (value === null) return null;
    check(utc(value));
    return micros(value);
  }
  const from = instant(row.valid_from), to = instant(row.valid_to), seen = instant(row.last_seen);
  check(row.allocation === 'FREE' ? from === null && to === null :
    from !== null && from <= start && (to === null || last < to));
  check(seen === null ? row.source === null : typeof row.source === 'string' && row.source.length > 0 && seen <= start);
  const through = seen === null ? null : seen + 720n * 3600n * 1000000n;
  if (through !== null && start <= through) check(row.activity === 'SEEN' && last <= through);
  else check(row.activity === (row.covered ? 'QUIET' : 'UNKNOWN'));
  return {from, to, seen};
}

// Classify the two adjacent ticks of one authorized history read, not the older timeline.
export function evidenceChanges(before, after, at) {
  check(utc(at));
  const tick = micros(at);
  function point(row, time) {
    const value = validateEvidence(row, time);
    const assigned = row.allocation === 'ASSIGNED';
    check(row.seen_during_assignment === (assigned && value.seen !== null && value.seen >= value.from));
    return value;
  }
  const left = point(before, tick - 1n), right = point(after, tick);
  const result = {observation: null, coverage: null, allocation: null,
    priorObservation: after.allocation === 'ASSIGNED' && right.seen !== null && right.seen < right.from};
  if (left.seen !== right.seen) {
    check(right.seen === tick);
    result.observation = 'NEW';
  } else {
    check(before.source === after.source);
    if (before.activity === 'SEEN' && after.activity !== 'SEEN') result.observation = 'EXPIRED';
  }
  if (before.covered !== after.covered) result.coverage = after.covered ? 'RESTORED' : 'LOST';
  else if (before.coverage_reason !== after.coverage_reason) result.coverage = 'REASON';

  // A new interval can replace a previous one without changing its allocation label.
  if (left.from !== right.from) {
    check((left.from === null || left.to === tick) && (right.from === null || right.from === tick));
    result.allocation = before.allocation === after.allocation ? 'REPLACED' : 'CHANGED';
  } else check(before.allocation === after.allocation && left.to === right.to);
  return result;
}

// Only the whole second goes through Date, including for pre-epoch instants.
function tickStamp(tick) {
  const fraction = ((tick % 1000000n) + 1000000n) % 1000000n;
  const second = new Date(Number((tick - fraction) / 1000n)).toISOString().split('.')[0];
  const iso = `${second}.${String(fraction).padStart(6, '0')}Z`;
  check(utc(iso));
  return iso;
}

// History excludes `to`.
export function evidenceWindow(at) {
  check(utc(at));
  const point = micros(at);
  return {from: tickStamp(point - 1n), to: tickStamp(point + 1n)};
}

const ledgerKeys = Object.keys(comparisonFields);
function checkLedger(row) {
  check(Object.keys(row).length === ledgerKeys.length && ledgerKeys.every(key => Object.hasOwn(row, key)) &&
    ['ASSIGNED', 'RESERVED', 'BLOCKED', 'FREE'].includes(row.allocation) &&
    ['SEEN', 'QUIET', 'UNKNOWN'].includes(row.activity) &&
    [row.managing_department_code, row.using_department_code, row.department_code].every(v => v === null || text(v)) &&
    row.using_department_code === (row.allocation === 'ASSIGNED' ? row.department_code : null));
}

export function ledgerPairModel(data, target) {
  const {vrf, ip, generation, published_at} = target;
  const {at_publication: prior, current, as_of} = data;
  check(Object.keys(data).length === 7 && data.vrf === vrf && data.ip === ip && data.generation === generation &&
    data.published_at === published_at && utc(published_at) && utc(as_of) && timeKey(as_of) >= timeKey(published_at));
  checkLedger(prior);
  checkLedger(current);
  const rows = ledgerKeys.map(key => ({key, before: prior[key], after: current[key], changed: prior[key] !== current[key]}));
  check(timeKey(as_of) !== timeKey(published_at) || rows.every(row => !row.changed));
  return rows;
}

export function ledgerTimelineModel({timeline, ...pair}, target) {
  const rows = ledgerPairModel(pair, target);
  const {status, changes} = timeline;
  const elapsed = micros(pair.as_of) - micros(pair.published_at);
  check((elapsed > 366n * 86400n * 1000000n) === (status === 'RANGE_TOO_LONG'));
  if (status !== 'COMPLETE') {
    check(Object.keys(timeline).length === 1 && (status === 'RANGE_TOO_LONG' ||
      (status === 'RANGE_TOO_DENSE' && elapsed >= 500n) || (status === 'HISTORY_INCOMPLETE' && elapsed >= 2n)));
    return {rows, status, changes: null};
  }
  check(Object.keys(timeline).length === 2 && Array.isArray(changes) && changes.length <= 499);
  const events = [], end = timeKey(pair.as_of);
  let previous = pair.at_publication, last = timeKey(pair.published_at);
  for (const event of changes) {
    const {at, values} = event;
    check(Object.keys(event).length === 2 && utc(at) && last < timeKey(at) && timeKey(at) <= end);
    checkLedger(values);
    const fields = ledgerKeys.filter(key => previous[key] !== values[key])
      .map(key => ({key, before: previous[key], after: values[key]}));
    check(fields.length > 0);
    events.push({at, fields});
    previous = values;
    last = timeKey(at);
  }
  check(ledgerKeys.every(key => previous[key] === pair.current[key]));
  // Index whole events after validating the full chain. A filtered predecessor
  // is not necessarily the value in effect immediately before the change.
  const types = new Map([['all', events], ['multiple', []]]);
  for (const key of ledgerKeys) types.set(key, []);
  const destinations = new Map([['SEEN', []], ['QUIET', []], ['UNKNOWN', []]]);
  for (const event of events) {
    if (event.fields.length > 1) types.get('multiple').push(event);
    for (const {key, after} of event.fields) {
      types.get(key).push(event);
      if (key === 'activity') destinations.get(after).push(event);
    }
  }
  const period = {published_at: pair.published_at, as_of: pair.as_of};
  return {rows, status, changes: events, types, destinations, period};
}

// Parse the same wall time shown on the timeline, without browser-local time
// or Date's millisecond rounding. Only a bare end date spans the whole day.
function timelineBound(value, endOfDay) {
  if (value === '') return null;
  if (typeof value !== 'string') return undefined;
  const parts = /^(\d{4}-\d\d-\d\d)(?: (\d\d:\d\d:\d\d(?:\.\d{1,6})?)(?: KST)?)?$/.exec(value);
  if (!parts) return undefined;
  const clock = parts[2] ?? (endOfDay ? '23:59:59.999999' : '00:00:00');
  const wall = `${parts[1]}T${clock}Z`;
  return utc(wall) ? micros(wall) - 9n * 3600n * 1000000n : undefined;
}

// Divide elapsed ticks, not row positions. Adjacent inclusive bins differ in
// width by at most one tick, even when there are fewer than six instants.
function timelineBins(events, start, end) {
  if (!events.length) return [];
  const span = end - start + 1n, size = span < 6n ? span : 6n;
  const bins = [];
  let cursor = 0, left = start;
  for (let i = 1n; i <= size; i++) {
    const next = start + span * i / size, begin = cursor;
    while (cursor < events.length && micros(events[cursor].at) < next) cursor++;
    bins.push({from: tickStamp(left), to: tickStamp(next - 1n), count: cursor - begin,
      first: cursor > begin ? events[begin] : undefined});
    left = next;
  }
  return bins;
}

export function timelineWindow(events, from, to, period) {
  let start = timelineBound(from, false), end = timelineBound(to, true);
  if (start === undefined) return {error: 'start'};
  if (end === undefined) return {error: 'end'};
  if (start !== null && end !== null && start > end) return {error: 'order'};
  // The verified comparison covers (publication, read]. Do not manufacture
  // quiet intervals outside it or shrink the axis to the first and last hit.
  if (period) {
    const first = micros(period.published_at) + 1n, last = micros(period.as_of);
    if (start === null || start < first) start = first;
    if (end === null || end > last) end = last;
  }
  const visible = events.filter(({at}) => {
    const instant = micros(at);
    return (start === null || start <= instant) && (end === null || instant <= end);
  });
  return period ? {events: visible, bins: timelineBins(visible, start, end)} : {events: visible};
}

// Slice the verified, filtered window by original event identity. A field may
// have changed alongside the selected type, even on a later page.
export function timelineZoom(view, index) {
  const bin = integer(index) && view.bins[index];
  if (!bin?.first) return null;
  const offset = view.events.indexOf(bin.first);
  if (offset < 0) return null;
  const events = view.events.slice(offset, offset + bin.count);
  const counts = {multiple: 0};
  for (const key of ledgerKeys) counts[key] = 0;
  for (const {fields} of events) {
    if (fields.length > 1) counts.multiple++;
    for (const {key} of fields) counts[key]++;
  }
  return {events, counts, bins: timelineBins(events, micros(bin.from), micros(bin.to))};
}

// Always filter the original zoom, never the previously selected bar. Keep
// the full interval as the time axis and its counts as the denominator.
export function zoomByType(zoom, key) {
  if (typeof key !== 'string' || !Object.hasOwn(zoom.counts, key) || !zoom.counts[key]) return null;
  const events = zoom.events.filter(({fields}) => key === 'multiple'
    ? fields.length > 1 : fields.some(field => field.key === key));
  const bins = timelineBins(events, micros(zoom.bins[0].from), micros(zoom.bins.at(-1).to));
  return {events, bins, counts: zoom.counts, filter: key, zoomTotal: zoom.events.length};
}

// The validated timeline has one event per instant, in ledger key order.
// Group the complete set, not its pairs; stable ties keep the earliest hit.
export function changeCombinations(events) {
  const bySet = new Map();
  let total = 0;
  for (const event of events) {
    if (event.fields.length < 2) continue;
    const keys = event.fields.map(field => field.key), id = keys.join(',');
    if (!bySet.has(id)) bySet.set(id, {keys, events: []});
    bySet.get(id).events.push(event);
    total++;
  }
  const groups = [...bySet.values()].sort((a, b) => b.events.length - a.events.length);
  return {total, groups};
}

// A gap may itself be published incorrectly. Count the IP once in the list,
// but reconcile both counters before exposing any address or drill-down.
export function verificationModel(data, target, publishedTotal, prior) {
  const {vrf, cidr, generation, as_of} = target;
  if (prior) check(prior.vrf === vrf && prior.cidr === cidr);
  const needMatches = Boolean(prior?.issues.size);
  const [base, bits] = cidr.split('/'), size = 2 ** (32 - Number(bits));
  const prefix = base.slice(0, base.lastIndexOf('.') + 1), start = Number(base.split('.').at(-1));
  const {matched_count: matched, difference_count: differences, history_incomplete_count: gaps, details} = data;
  check(block(prefix + '0/24') && /^(2[4-9]|3[0-2])$/.test(bits) && start < 256 && start % size === 0 &&
    cidr === `${prefix}${start}/${bits}` && text(vrf) && integer(generation) && generation > 0 && utc(as_of) &&
    Object.keys(data).length === (needMatches ? 9 : 8) && data.vrf === vrf && data.cidr === cidr && data.generation === generation &&
    data.as_of === as_of && [matched, differences, gaps].every(integer) && Array.isArray(details) &&
    matched + details.length <= size);
  function position(ip, previous) {
    check(typeof ip === 'string');
    const last = Number(ip.split('.').at(-1));
    check(ip === prefix + last && integer(last) && last > previous && last < start + size);
    return last;
  }
  const matches = new Set(), issues = new Map(), excluded = new Set();
  if (needMatches) {
    check(Array.isArray(data.matched_ips) && data.matched_ips.length === matched);
    let previous = start - 1;
    for (const ip of data.matched_ips) {
      previous = position(ip, previous);
      matches.add(ip);
    }
  }
  let previous = start - 1, incomplete = 0, published = matched;
  for (const row of details) {
    const {ip, ledger_status: ledger, published_memberships: groups, changed_fields: fields} = row;
    previous = position(ip, previous);
    check(Object.keys(row).length === 5 && !matches.has(ip) &&
      ['COMPLETE', 'INCOMPLETE', 'ABSENT'].includes(ledger) && integer(groups) && groups <= 256 &&
      Array.isArray(fields) && fields.length <= 5 && new Set(fields).size === fields.length &&
      fields.every(key => typeof key === 'string' && Object.hasOwn(comparisonFields, key)));
    published += groups;
    const complete = ledger === 'COMPLETE';
    const reason = groups > 1 ? 'DUPLICATE' : groups === 1 ? (complete ? 'CHANGED' : 'UNEXPECTED') :
      complete ? 'MISSING' : 'HISTORY_INCOMPLETE';
    check(row.reason === reason && (groups > 0 || ledger !== 'ABSENT') && Boolean(fields.length) === (reason === 'CHANGED'));
    if (ledger === 'INCOMPLETE') incomplete++;
    if (reason === 'HISTORY_INCOMPLETE') excluded.add(ip);
    else issues.set(ip, reason);
  }
  check(incomplete === gaps && differences === issues.size);
  // The tile counts memberships, not distinct IPs. A narrower grant has a different denominator.
  if (publishedTotal !== undefined) check(published === publishedTotal);
  const baseline = {vrf, cidr, gaps, issues};
  const changes = prior && differenceChanges(prior.issues, issues, matches, excluded);
  const triage = changes?.persistent.length ? persistentChecks(changes.persistent, details) : undefined;
  return {matched, differences, gaps, overlap: gaps - excluded.size, details, baseline, changes, triage};
}

// Each input map is already in numeric IP order. Disappearance from a sparse
// issue list alone is not a match: a host can also leave both populations.
function differenceChanges(prior, current, matches, excluded) {
  const added = [], persistent = [], resolved = [], unconfirmed = [];
  for (const [ip, after] of current) {
    if (prior.has(ip)) persistent.push({ip, before: prior.get(ip), after});
    else added.push({ip, after});
  }
  for (const [ip, before] of prior) {
    if (current.has(ip)) continue;
    if (matches.has(ip)) resolved.push({ip, before, after: 'MATCH'});
    else unconfirmed.push({ip, before, after: excluded.has(ip) ? 'HISTORY_INCOMPLETE' : 'ABSENT'});
  }
  return {added, persistent, resolved, excluded: unconfirmed};
}

// Check membership before fields. Group by today's evidence, even if the
// previous reason was different. The original IP order survives each filter.
function persistentChecks(persistent, details) {
  const current = new Map(details.map(row => [row.ip, row]));
  const rows = persistent.map(change => ({...change, item: current.get(change.ip)}));
  const groups = new Map(), fields = new Map();
  for (const reason of ['DUPLICATE', 'UNEXPECTED', 'MISSING', 'CHANGED']) {
    const subset = rows.filter(row => row.after === reason);
    if (subset.length) groups.set(reason, subset);
  }
  for (const key of Object.keys(comparisonFields)) {
    const subset = rows.filter(row => row.item.changed_fields.includes(key));
    if (subset.length) fields.set(key, subset);
  }
  return {rows, groups, fields, switched: rows.filter(row => row.before !== row.after).length};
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
