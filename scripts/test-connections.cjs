const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const context = vm.createContext({ URLSearchParams });
vm.runInContext(fs.readFileSync('ui/connections.js', 'utf8'), context);
const pages = vm.runInContext('connectionPages', context);
const query = pages.params({tab:'history', page:2, proto:'transparent', q:'example.org'});
assert.equal(query.get('page'), '2');
assert.equal(query.get('proto'), 'transparent');
assert.equal(query.get('q'), 'example.org');
assert.equal(query.get('tab'), 'history');
for (const [total, count] of [[0,1],[50,1],[51,2],[120,3]]) assert.equal(pages.count(total), count);

// Drive the actual page through a shrinking history and a filter change.
const nodes = new Map();
function element() {
  return { dataset: {}, append() {}, replaceChildren(...rows) { this.rows = rows; },
    addEventListener(event, fn) { this[event] = fn; } };
}
function get(id) {
  if (!nodes.has(id)) nodes.set(id, element());
  return nodes.get(id);
}
let total = 120;
let queryText = 'first';
const requests = [];
context.document = { body: { dataset: { page: 'ssh-gate' } },
  getElementById: get, createElement: element, querySelector: () => null };
context.FormData = class {
  *[Symbol.iterator]() {
    yield ['tab', 'history'];
    yield ['proto', 'transparent'];
    yield ['q', queryText];
  }
};
context.fetch = async path => {
  if (path.includes('/admin/')) requests.push(new URL(path, 'https://example.org').searchParams);
  return { ok: true, json: async () => ({ total, items: [] }) };
};
vm.runInContext(fs.readFileSync('stats_ui/stats.js', 'utf8'), context);
const settled = () => new Promise(resolve => setImmediate(resolve));
async function exercise() {
  await settled();
  assert.equal(get('prev').disabled, true);
  queryText = 'second';
  await get('next').onclick();
  assert.equal(requests.at(-1).get('q'), 'first');
  assert.equal(requests.at(-1).get('page'), '2');
  await get('next').onclick();
  assert.equal(get('next').disabled, true);
  total = 12;
  await get('prev').onclick();
  assert.equal(requests.at(-1).get('page'), '1');
  get('connection-filters').submit({ preventDefault() {} });
  await settled();
  assert.equal(requests.at(-1).get('q'), 'second');
  assert.equal(requests.at(-1).get('page'), '1');
}
exercise().catch(error => { console.error(error); process.exitCode = 1; });
