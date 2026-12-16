import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {test} from 'node:test';

// The portal serves browser modules without a Node package.json.
const source = await readFile(new URL('../portal/metrics.js', import.meta.url));
const {aggregate, project} = await import(`data:text/javascript;base64,${source.toString('base64')}`);

const row = (key, count = 1, allocation = 'FREE', activity = 'QUIET') => ({key, allocation, activity, count});
const rollup = (groups, group_by = 'department') => ({
  as_of: '2024-02-29T23:59:59.123456Z', vrf: 'core', generation: 32, lag_seconds: 312.1,
  group_by, groups, total: groups.reduce((n, r) => n + r.count, 0),
});
const read = (groups, axis, extra) => aggregate({...rollup(groups, axis), ...extra}, 'core', axis);

test('joint buckets preserve both axes without filling missing addresses', () => {
  const rows = ['ASSIGNED', 'RESERVED', 'BLOCKED', 'FREE'].flatMap((a, i) =>
    ['SEEN', 'QUIET', 'UNKNOWN'].map((b, j) => row(null, i * 3 + j + 1, a, b)));
  const expected = {total: 78, ASSIGNED: 6, RESERVED: 15, BLOCKED: 24, FREE: 33,
    SEEN: 22, QUIET: 26, UNKNOWN: 30, assignedSeen: 1, assignedUnknown: 3, assignedQuiet: 2,
    freeSeen: 10, freeQuiet: 11, freeUnknown: 12, reservedSeen: 4, blockedSeen: 7};
  assert.deepEqual(read(rows, 'total'), {keys: [null], groups: new Map([[null, expected]]),
    totals: expected, names: new Map()});
  const empty = read([], 'total');
  assert.deepEqual(empty.keys, []);
  assert.deepEqual(Object.values(empty.totals), Object.keys(expected).map(() => 0));
});

test('legacy partial blocks are grouped and numerically sorted without modifying input', () => {
  const a = '10.10.10.0/24', b = '10.10.2.0/24';
  const data = rollup([row(a, 255), row(b, 37), row(a, 1, 'ASSIGNED', 'SEEN')], 'block');
  const before = structuredClone(data);
  const {keys, groups, totals} = aggregate(data, 'core', 'block');
  assert.deepEqual(data, before);
  assert.deepEqual(keys, [b, a]);
  assert.equal(groups.get(a).total, 256);
  assert.equal(groups.get(b).total, 37);
  assert.equal(totals.freeQuiet, 255 + 37);
  assert.equal(totals.assignedSeen, 1);
});

test('UTC timestamps require real calendar seconds and at most six fractional digits', () => {
  for (const fraction of ['', '.1', '.123', '.123456']) {
    read([], 'total', {as_of: `2000-02-29T00:00:00${fraction}Z`});
  }
  for (const as_of of [null, '0000-01-01T00:00:00Z', '1900-02-29T00:00:00Z', '2024-04-31T00:00:00Z',
    '2024-01-01T24:00:00Z', '2024-01-01T00:00Z', '2024-01-01T00:00:00.1234567Z', '2024-01-01T00:00:00+00:00']) {
    assert.throws(() => read([], 'total', {as_of}));
  }
});

test('rollup scope, generation, lag, raw row and IPv4 limits', () => {
  for (const patch of [{vrf: 'lab'}, {group_by: 'using'}, {generation: 0}, {generation: 2 ** 53},
    {generation: 1.5}, {lag_seconds: -1}, {lag_seconds: Infinity}, {lag_seconds: '0'},
    {total: 1}, {total: '0'}, {groups: {}}]) assert.throws(() => read([], 'total', patch));
  assert.throws(() => aggregate({...rollup([]), vrf: ''}, '', 'department'));
  assert.throws(() => read([], 'other'));
  const rows = Array.from({length: 4096}, (_, i) => row(String(i)));
  assert.equal(read(rows, 'using').totals.total, 4096);
  assert.throws(() => read([...rows, row(null)], 'using'));
  assert.equal(read([row(null, 2 ** 32)], 'total').totals.total, 2 ** 32);
  assert.throws(() => read([row(null, 2 ** 32), row('x')], 'department'));
});

test('strict row categories, positive counts and unique typed tuples on every axis', () => {
  for (const count of [0, -1, 0.1, true, '1', 2 ** 53]) assert.throws(() => read([row(null, count)], 'total'));
  for (const bad of [row(null, 1, 'SEEN'), row(null, 1, '__proto__'), row(null, 1, 'FREE', 'ASSIGNED'),
    row(null, 1, 'FREE', ['QUIET']), row('null')]) assert.throws(() => read([bad], 'total'));
  for (const axis of ['department', 'managing', 'using', 'block', 'total']) {
    const key = axis === 'block' ? '192.0.2.0/24' : null;
    assert.throws(() => read([row(key), row(key, 2)], axis));
  }
});

test('canonical aligned /24 keys and cumulative 256-address ceiling', () => {
  for (const key of [null, '10.10.0.1/24', '10.10.0.0/25', '10.010.0.0/24', '256.0.0.0/24', '10.0.0/24']) {
    assert.throws(() => read([row(key)], 'block'));
  }
  const key = '255.255.255.0/24';
  assert.throws(() => read([row(key, 256), row(key, 1, 'BLOCKED')], 'block'));
});

test('department codes preserve printable Unicode, punctuation, null and literal null', () => {
  const code = '🧭'.repeat(128);
  const rows = [null, 'null', '__proto__', '연구: 개발/1', code].map(k => row(k));
  for (const axis of ['department', 'managing', 'using']) {
    const {groups, names} = read(rows, axis, {department_names: [{code, name: '연구소'}]});
    assert.equal(groups.size, rows.length);
    assert.deepEqual(names, new Map([[code, '연구소']]));
  }
  for (const key of [1, {}, '', ' x', 'a\nb', '\u200b', code + 'Z']) assert.throws(() => read([row(key)], 'department'));
});

test('present names must be unique, well-formed and refer to visible department codes', () => {
  const good = {code: 'A', name: '연구소'};
  for (const department_names of [null, undefined, {}, [null], [good, good], [{...good, code: null}],
    [{...good, code: 'hidden'}], [{...good, extra: 1}], ...['', ' ', 1, 'a\nb'].map(name => [{...good, name}])]) {
    assert.throws(() => read([row(null), row('A')], 'department', {department_names}));
  }
  const code = '192.0.2.0/24';
  assert.throws(() => read([row(code)], 'block', {department_names: [{...good, code}]}));
});

const plan = Object.freeze({freeQuiet: 4, assignedQuiet: 2, FREE: 24, freeSeen: 8, freeUnknown: 12});
test('only quiet free addresses and hypothetical returns enter the pool', () => {
  assert.deepEqual(project(plan, 0, 0), {pool: 4, after: 4, shortage: 0});
  assert.deepEqual(project(plan, 5, 1), {pool: 5, after: 0, shortage: 0});
  assert.deepEqual(project(plan, 20_000_000, 2), {pool: 6, after: 0, shortage: 19_999_994});
});

test('projection rejects invalid counts, excess demand and excess returns', () => {
  for (const n of [-1, 0.5, '1', true, null, undefined, NaN, Infinity, 2 ** 53]) {
    assert.throws(() => project(plan, n, 0));
    assert.throws(() => project(plan, 0, n));
    assert.throws(() => project({...plan, freeQuiet: n}, 0, 0));
    assert.throws(() => project({...plan, assignedQuiet: n}, 0, 0));
  }
  assert.throws(() => project(plan, 20_000_001, 0));
  assert.throws(() => project(plan, 0, 3));
  assert.throws(() => project({...plan, freeQuiet: Number.MAX_SAFE_INTEGER}, 0, 1));
});
