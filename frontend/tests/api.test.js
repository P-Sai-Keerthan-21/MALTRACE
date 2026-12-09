// The dashboard's API client against a recorded fake server. Runs with Node's own test
// runner (`npm test`), so it needs no extra packages.
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';

const calls = [];
let answer = () => ({ status: 200, body: {} });
const store = new Map();
const events = new EventTarget();

globalThis.localStorage = {
  getItem: (k) => (store.has(k) ? store.get(k) : null),
  setItem: (k, v) => store.set(k, String(v)),
  removeItem: (k) => store.delete(k),
};
globalThis.window = events;
globalThis.fetch = async (url, options = {}) => {
  calls.push({ url, options });
  const { status, body } = answer(url, options);
  return new Response(typeof body === 'string' ? body : JSON.stringify(body), { status });
};

const api = await import('../src/api.js');

beforeEach(() => {
  calls.length = 0;
  store.clear();
  store.set('soc_auth_token', 'test-token');
  answer = () => ({ status: 200, body: {} });
});

test('requests carry the session token', async () => {
  await api.fetchModules();
  assert.equal(calls[0].url, '/api/modules');
  assert.equal(calls[0].options.headers.Authorization, 'Bearer test-token');
});

test('an upload sends the file, case and kind as a form', async () => {
  await api.uploadEvidence(new File(['abc'], 'trace.pcap'), { caseId: 'c1', kind: 'pcap' });
  const { url, options } = calls[0];
  assert.equal(url, '/api/evidence');
  assert.equal(options.method, 'POST');
  assert.equal(options.body.get('case_id'), 'c1');
  assert.equal(options.body.get('kind'), 'pcap');
  assert.equal(options.body.get('file').name, 'trace.pcap');
});

test('dynamic analysis is confirmed only when asked to be', async () => {
  await api.requestJob('s1', 'network');
  await api.requestJob('s1', 'dynamic', true);
  assert.deepEqual(JSON.parse(calls[0].options.body), { submission_id: 's1', module: 'network' });
  assert.deepEqual(JSON.parse(calls[1].options.body), { submission_id: 's1', module: 'dynamic', confirm_execution: true });
});

test('query values are encoded and empty ones left out', async () => {
  await api.fetchIocs({ q: 'a&b=c', type: '', limit: 50, offset: 0 });
  assert.equal(calls[0].url, '/api/iocs?q=a%26b%3Dc&limit=50&offset=0');
});

test("the server's error message is what the view shows", async () => {
  answer = () => ({ status: 409, body: { detail: 'The dynamic module is not available.' } });
  await assert.rejects(api.fetchCase('x'), (error) => error.message === 'The dynamic module is not available.' && error.status === 409);
  answer = () => ({ status: 500, body: 'not json' });
  await assert.rejects(api.fetchCase('x'), /HTTP 500/);
});

test('an expired session signs the user out', async () => {
  let signedOut = false;
  window.addEventListener('soc-unauthorized', () => { signedOut = true; }, { once: true });
  answer = () => ({ status: 401, body: { detail: 'expired' } });
  await assert.rejects(api.fetchReports({}));
  assert.equal(signedOut, true);
  assert.equal(localStorage.getItem('soc_auth_token'), null);
});

test('a report is saved under the name the server chose, not one from the evidence', async () => {
  const clicked = [];
  globalThis.document = {
    createElement: () => ({ click() { clicked.push(this.download); }, remove() {} }),
    body: { appendChild() {} },
  };
  answer = () => ({ status: 200, body: '<html></html>' });
  await api.downloadReport('abc123', 'html');
  assert.equal(calls[0].url, '/api/reports/abc123/download?format=html');
  assert.deepEqual(clicked, ['maltrace-report-abc123.html']);
});

test('path parts are encoded', async () => {
  await api.fetchJob('../../etc');
  assert.equal(calls[0].url, '/api/jobs/..%2F..%2Fetc');
});
