// Isolated dashboard tests: no browser, network, disk or process actions are started.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const startup = 'applyTheme(state.theme);\nfetchStatus();\nfetchVolumes();\nstartAutoRefresh();';
const appSource = fs.readFileSync(path.join(__dirname, '../web/app.js'), 'utf8');
assert.ok(appSource.includes(startup), 'app.js startup block changed; update the tests');
const source = appSource.replace(startup, '');

class Element {
  constructor() {
    this.children = [];
    this.selectors = new Map();
    this.listeners = new Map();
    this.style = {};
    this.dataset = {};
    this.attributes = {};
    this.textContent = '';
    const classes = new Set();
    this.classList = {
      add: name => classes.add(name), remove: name => classes.delete(name),
      contains: name => classes.has(name),
      toggle: (name, force = !classes.has(name)) => { classes[force ? 'add' : 'delete'](name); return force; },
    };
  }
  setAttribute(name, value) { this.attributes[name] = value; }
  showModal() { this.open = true; }
  close() { this.open = false; }
  focus() { Element.focused = this; }
  set innerHTML(value) { this.html = value; this.children = []; this.selectors.clear(); }
  get innerHTML() { return this.html || ''; }
  appendChild(child) { this.children.push(child); }
  prepend(child) { this.children.unshift(child); }
  addEventListener(type, callback) { this.listeners.set(type, callback); }
  querySelector(selector) {
    if (!this.selectors.has(selector)) this.selectors.set(selector, new Element());
    return this.selectors.get(selector);
  }
  // As many elements as the class appears in the markup
  querySelectorAll(selector) {
    const count = this.innerHTML.split(`class="${selector.slice(1)}"`).length - 1;
    return Array.from({ length: count }, (_, i) => this.querySelector(`${selector}[${i}]`));
  }
}

const volumeA = { name: 'A', mount_point: '/Volumes/A', is_external: true, is_ejectable: true, used_percent: 50 };
const volumeB = { ...volumeA, name: 'B', mount_point: '/Volumes/B' };
const lock = { pid: 99999, name: 'node', user: 'test', files: [{ path: '/Volumes/A/test.txt', kind: 'file' }],
  kinds: ['file'], origin: {}, category_id: 'dev', category_label: 'Developer tool', file_count: 1, is_system: false };
const systemLock = { ...lock, pid: 389, name: 'mds_stores', category_id: 'system', category_label: 'macOS service', is_system: true };

function response(data, status = 200) {
  return { ok: status >= 200 && status < 300, status, json: async () => data };
}

function app({ hash = '#test-token', saved = {}, light = false } = {}) {
  const elements = new Map();
  const get = id => {
    if (!elements.has(id)) elements.set(id, new Element());
    return elements.get(id);
  };
  const documentListeners = new Map();
  const timeouts = [];
  const scheme = { matches: light, addEventListener: (type, callback) => { scheme.changed = callback; } };
  const context = vm.createContext({
    document: { getElementById: get, querySelectorAll: () => [], querySelector: get,
      createElement: () => new Element(), documentElement: new Element(), hidden: false,
      addEventListener: (type, callback) => documentListeners.set(type, callback) },
    localStorage: { getItem: key => saved[key] ?? null, setItem: (key, value) => { saved[key] = value; },
      removeItem: key => { delete saved[key]; } },
    location: { hash, pathname: '/' },
    history: { replaceState: (state, title, url) => { context.location.hash = ''; context.shownUrl = url; } },
    matchMedia: () => scheme,
    fetch: () => { throw new Error('Real network request blocked'); },
    AbortController, setInterval: () => 1, clearInterval() {},
    setTimeout: (callback, ms) => { timeouts.push({ callback, ms }); return 1; },
  });
  vm.runInContext(source, context);
  const run = code => vm.runInContext(code, context);
  function ready(locks = []) {
    context.testVolume = volumeA;
    context.testLocks = locks;
    run(`state.selectedVolume = testVolume; state.locks = testLocks; state.lockStatus = 'ready';
      state.isLocksLoading = false; state.actionInProgress = false; updateLockStats(); renderLocks();`);
  }
  function deferredFetch() {
    const requests = [];
    context.fetch = (url, options = {}) => new Promise(resolve => {
      requests.push({ url, options, resolve: (data, status) => resolve(response(data, status)) });
    });
    return requests;
  }
  // Answers each URL prefix with a canned response; anything else fails the test
  function routes(table) {
    const calls = [];
    context.fetch = async (url, options = {}) => {
      calls.push({ url, body: options.body ? JSON.parse(options.body) : null });
      for (const [prefix, handler] of Object.entries(table)) {
        if (url.startsWith(prefix)) return handler(calls.filter(call => call.url.startsWith(prefix)).length, options);
      }
      if (url.startsWith('/api/spotlight?')) return response({ indexing: null });
      throw new Error('Unexpected request: ' + url);
    };
    return calls;
  }
  return { context, run, get, ready, deferredFetch, routes, documentListeners, timeouts, scheme, saved };
}

// Lets everything that isn't waiting for a response run
const settle = async () => { for (let i = 0; i < 30; i++) await Promise.resolve(); };
const click = (a, id) => a.get(id).listeners.get('click')();
const toasts = a => a.get('toast-container').children.map(toast => toast.innerHTML).join('\n');
const scanResult = (...locks) => ({ volume: volumeA.mount_point, locks });
const copyLock = { ...lock, pid: 502, name: 'rsync', category_id: 'copy', category_label: 'Copy or backup',
  advice: 'rsync (PID 502) is still copying. Let it finish first.' };

const lockRequests = requests => requests.filter(r => r.url.startsWith('/api/locks?'));

const tests = [];
const test = (name, callback) => tests.push({ name, callback });

test('File, process, disk and toast text is never rendered as HTML', () => {
  const a = app();
  const malicious = '"><img src=x onerror=alert(1)>';
  a.ready([{ ...lock, name: malicious, user: malicious, executable: malicious,
    origin: { app: malicious, parent: malicious }, kinds: [malicious],
    files: [{ path: '/Volumes/A/' + malicious, kind: malicious }] }]);
  let markup = a.get('locks-container').children[0].innerHTML;
  assert.ok(!markup.includes('<img'));
  assert.ok(markup.includes('&lt;img'));
  assert.ok(markup.includes('&quot;'));
  a.context.message = malicious;
  a.run("showToast(message, 'error')");
  assert.ok(!a.get('toast-container').children[0].innerHTML.includes('<img'));
  a.context.testVolumes = [{ ...volumeA, name: malicious, bus_protocol: malicious }];
  a.run('state.volumes = testVolumes; renderVolumes()');
  markup = a.get('volume-list').children.map(child => child.innerHTML + child.textContent).join('');
  assert.ok(markup.includes('&lt;img'));
  assert.ok(!markup.includes('<img'));
});

test("An old disk's scan can't replace the new disk's processes", async () => {
  const a = app();
  const requests = a.deferredFetch();
  a.context.volumeA = volumeA;
  a.context.volumeB = volumeB;
  const oldScan = a.run('selectVolume(volumeA)');
  const newScan = a.run('selectVolume(volumeB)');
  const [oldRequest, newRequest] = lockRequests(requests);
  assert.equal(oldRequest.options.signal.aborted, true);
  newRequest.resolve({ volume: volumeB.mount_point, locks: [{ ...lock, pid: 222 }] });
  await newScan;
  oldRequest.resolve({ volume: volumeA.mount_point, locks: [{ ...lock, pid: 111 }] });
  await oldScan;
  assert.equal(a.run('state.selectedVolume.mount_point'), volumeB.mount_point);
  assert.equal(a.run('state.locks[0].pid'), 222);
});

test('A late, older scan of the same disk is ignored', async () => {
  const a = app();
  a.ready();
  const requests = a.deferredFetch();
  const oldScan = a.run('fetchLocks()');
  const newScan = a.run('fetchLocks()');
  requests[1].resolve({ volume: volumeA.mount_point, locks: [{ ...lock, pid: 222 }] });
  await newScan;
  requests[0].resolve({ volume: volumeA.mount_point, locks: [{ ...lock, pid: 111 }] });
  await oldScan;
  assert.equal(a.run('state.locks[0].pid'), 222);
});

test("Live mode doesn't keep cancelling a slow scan", async () => {
  const a = app();
  a.ready();
  const requests = a.deferredFetch();
  const first = a.run('fetchLocks(true)');
  assert.equal(await a.run('fetchLocks(true)'), false);
  assert.equal(requests.length, 1);
  assert.equal(requests[0].options.signal.aborted, false);
  requests[0].resolve({ volume: volumeA.mount_point, locks: [] });
  await first;
  assert.equal(a.run('state.lockStatus'), 'ready');
});

test('Picking a disk clears old processes and any open dialog right away', async () => {
  const a = app();
  a.ready([lock]);
  a.run('openModal({title: "test", onConfirm: () => {}})');
  a.context.volumeB = volumeB;
  const requests = a.deferredFetch();
  const scan = a.run('selectVolume(volumeB)');
  assert.equal(a.run('state.locks.length'), 0);
  assert.equal(a.run('modalAction'), null);
  assert.equal(a.get('btn-kill-all').disabled, true);
  assert.equal(a.get('btn-safe-eject').disabled, true);
  lockRequests(requests)[0].resolve({ volume: volumeB.mount_point, locks: [] });
  await scan;
});

test("A failed scan doesn't look like a clean disk and disables actions", async () => {
  const a = app();
  a.ready([lock]);
  a.context.fetch = async () => response({ error: '<img src=x onerror=alert(1)>' }, 503);
  assert.equal(await a.run('fetchLocks()'), false);
  assert.equal(a.run('state.lockStatus'), 'error');
  assert.equal(a.get('btn-safe-eject').disabled, true);
  assert.equal(a.get('btn-kill-all').disabled, true);
  assert.match(a.get('status-title').textContent, /couldn't finish/);
  assert.equal(a.get('status-message').textContent, '<img src=x onerror=alert(1)>');
  assert.equal(a.get('locks-container').innerHTML, '');
  assert.ok(a.get('btn-safe-eject').classList.contains('hidden'));
});

test('A response for another disk is treated as an error', async () => {
  const a = app();
  a.ready();
  a.context.fetch = async () => response({ volume: volumeB.mount_point, locks: [lock] });
  assert.equal(await a.run('fetchLocks()'), false);
  assert.equal(a.run('state.lockStatus'), 'error');
});

test('Quit all and eject stay off for the system disk', () => {
  const a = app();
  a.ready();
  a.run("state.selectedVolume = {name:'System',mount_point:'/',is_system_root:true}; updateLockStats();renderLocks()");
  assert.equal(a.get('btn-safe-eject').disabled, true);
  assert.equal(a.get('btn-kill-all').disabled, true);
  assert.ok(a.get('btn-safe-eject').classList.contains('hidden'));
  assert.match(a.get('status-title').textContent, /system disk/);
});

test('The token comes from the address, which then no longer shows it', () => {
  const saved = {};
  const a = app({ hash: '#new_token-1', saved: Object.assign(saved, { safeeject_token: 'old' }) });
  assert.equal(a.run('sessionToken'), 'new_token-1');
  assert.equal(a.context.shownUrl, '/');
  assert.equal(saved.safeeject_token, 'new_token-1');
  // A reload or a second tab has no token in its address
  assert.equal(app({ hash: '', saved }).run('sessionToken'), 'new_token-1');
  assert.equal(app({ hash: '#<img src=x>' }).run('sessionToken'), '');
});

test('A page without a valid token says so once', async () => {
  const a = app({ hash: '' });
  a.ready([lock]);
  a.context.fetch = async () => response({ error: "This page isn't connected to SafeEject." }, 403);
  await a.run('fetchLocks()');
  assert.match(a.get('modal-message').textContent, /isn't connected to SafeEject/);
  a.run('closeModal()');
  await a.run('fetchLocks()');
  assert.equal(a.run('modalAction'), null);
  assert.equal(a.get('btn-safe-eject').disabled, true);
});

test('Only the system disk is called the system disk', () => {
  const a = app();
  for (const [mount, title] of [['/', 'This is your system disk'], ['/Volumes/Work', 'This is an internal disk']]) {
    a.context.internal = { ...volumeA, mount_point: mount, is_external: false, is_ejectable: false, is_system_root: mount === '/' };
    a.run("state.selectedVolume = internal; state.lockStatus = 'ready'; updateLockStats()");
    assert.equal(a.get('status-title').textContent, title);
    assert.match(a.get('status-message').textContent, /can't be ejected/);
  }
});

test('SafeEject can be stopped from the page, but not in the middle of an action', async () => {
  const a = app();
  a.ready([lock]);
  a.run('state.actionInProgress = true');
  click(a, 'btn-quit');
  assert.match(toasts(a), /Another action is still running/);
  a.run('state.actionInProgress = false');
  let timers = 0;
  a.context.setInterval = () => ++timers;
  a.routes({ '/api/quit': count => count === 1 ? response({ error: 'mock failure' }, 400) : response({ success: true }) });
  await click(a, 'btn-quit');
  assert.match(toasts(a), /mock failure/);
  assert.equal(timers, 1);
  await click(a, 'btn-quit');
  assert.match(a.get('.window').innerHTML, /SafeEject has stopped/);
  assert.equal(timers, 1, 'must not keep asking a server that is gone');
});

test('Every request carries the session token', async () => {
  const a = app();
  const calls = [];
  a.context.fetch = async (url, options) => {
    calls.push({ url, options });
    return response({ success: true, volumes: [] });
  };
  await a.run("postJson('/api/kill', {pid:99999,force:false})");
  await a.run('fetchVolumes()');
  assert.deepEqual(calls.map(call => call.url), ['/api/kill', '/api/volumes']);
  for (const call of calls) assert.equal(call.options.headers['X-SafeEject-Token'], 'test-token');
  assert.equal(calls[0].options.headers['Content-Type'], 'application/json');
});

test("Quit & eject doesn't eject when a process refuses or the scan fails", async () => {
  for (const result of [
    { success: false, killed_count: 0, failed_count: 1, skipped_count: 0, failed: [{ name: 'node', pid: 99999 }] },
    { success: false, killed_count: 0, failed_count: 0, skipped_count: 0, message: 'scan failed' },
  ]) {
    const a = app();
    a.ready([lock]);
    const calls = a.routes({
      '/api/kill_all': () => response(result),
      '/api/locks?': () => response({ volume: volumeA.mount_point, locks: [lock] }),
    });
    a.run('handleSafeEjectClick()');
    await a.run('modalAction()');
    assert.ok(!calls.some(call => call.url === '/api/eject'));
    assert.equal(a.run('state.actionInProgress'), false);
  }
});

test('Quit & eject ejects the same disk after everything quits', async () => {
  const a = app();
  a.ready([lock, systemLock]);
  const calls = a.routes({
    '/api/kill_all': () => response({ success: true, killed_count: 1, failed_count: 0, skipped_count: 1, failed: [] }),
    '/api/locks?': () => response({ volume: volumeA.mount_point, locks: [systemLock] }),
    '/api/eject': () => response({ success: true, message: 'mock ejected' }),
    '/api/volumes': () => response({ volumes: [] }),
  });
  a.run('handleSafeEjectClick()');
  await a.run('modalAction()');
  const urls = calls.map(call => call.url);
  assert.equal(urls.filter(url => url === '/api/eject').length, 1);
  assert.ok(urls.indexOf('/api/kill_all') < urls.indexOf('/api/eject'));
  assert.equal(a.run('state.selectedVolume'), null);
  assert.equal(a.run('state.actionInProgress'), false);
  assert.equal(a.get('btn-safe-eject').disabled, true);
});

test('Processes that refuse to quit are force quit only after a second confirmation', async () => {
  const a = app();
  a.ready([lock]);
  const calls = a.routes({
    '/api/kill_all': count => response(count === 1
      ? { success: false, killed_count: 0, failed_count: 1, skipped_count: 0, failed: [{ name: 'node', pid: 99999 }] }
      : { success: true, killed_count: 1, failed_count: 0, skipped_count: 0, failed: [] }),
    '/api/locks?': () => response({ volume: volumeA.mount_point,
      locks: calls.filter(call => call.url === '/api/kill_all').length < 2 ? [lock] : [] }),
    '/api/eject': () => response({ success: true, message: 'mock ejected' }),
    '/api/volumes': () => response({ volumes: [] }),
  });
  a.run('handleSafeEjectClick()');
  await a.run('modalAction()');
  assert.ok(!calls.some(call => call.url === '/api/eject'));
  assert.match(a.get('modal-confirm').textContent, /Force Quit/);
  await a.run('modalAction()');
  const killAll = calls.filter(call => call.url === '/api/kill_all');
  assert.deepEqual(killAll.map(call => call.body.force), [false, true]);
  // Only what ignored the request is force quit, not what was opened since
  assert.deepEqual(killAll.map(call => call.body.pids), [[99999], [99999]]);
  assert.equal(calls.filter(call => call.url === '/api/eject').length, 1);
});

test('When only macOS services are left, Eject ejects right away', async () => {
  const a = app();
  a.ready([systemLock]);
  assert.equal(a.get('btn-kill-all').disabled, true);
  assert.equal(a.get('btn-safe-eject').disabled, false);
  assert.equal(a.get('status-title').textContent, 'Ready to eject');
  assert.ok(a.get('btn-kill-all').classList.contains('hidden'));
  const calls = a.routes({
    '/api/eject': () => response({ success: true, message: 'mock ejected' }),
    '/api/volumes': () => response({ volumes: [] }),
  });
  await a.run('handleSafeEjectClick()');
  assert.equal(a.run('modalAction'), null);
  assert.equal(calls.filter(call => call.url === '/api/eject').length, 1);
});

test('Each process shows why it holds the disk and where it came from', () => {
  const a = app();
  const shell = { ...lock, name: 'zsh', category_id: 'terminal', kinds: ['cwd'],
    files: [{ path: '/Volumes/A/photos', kind: 'cwd' }], origin: { app: 'iTerm', parent: null } };
  const python = { ...lock, pid: 3, name: 'python3.12', kinds: ['cwd', 'database'],
    origin: { app: 'iTerm', parent: 'claude' } };
  a.ready([shell, python]);
  const [shellCard, pythonCard] = a.get('locks-container').children.map(card => card.innerHTML);
  assert.ok(shellCard.includes('<code>cd ~</code>'));
  assert.ok(shellCard.includes('in iTerm'));
  assert.ok(pythonCard.includes('Open database'));
  assert.ok(pythonCard.includes('started by claude · in iTerm'));
});

test('The first process opens by itself and paths are shown relative to the disk', () => {
  const a = app();
  a.ready([lock, { ...lock, pid: 2 }]);
  const [first, second] = a.get('locks-container').children;
  assert.ok(first.className.includes('expanded'));
  assert.ok(!second.className.includes('expanded'));
  assert.ok(first.innerHTML.includes('<span class="path-root">/Volumes/A/</span>test.txt'));
});

test('The status card tells how many processes keep the disk busy', () => {
  const a = app();
  a.ready([lock, { ...lock, pid: 2 }, systemLock]);
  assert.equal(a.get('status-title').textContent, '2 processes are keeping this disk busy');
  assert.ok(a.get('btn-safe-eject').innerHTML.includes('Quit &amp; Eject') || a.get('btn-safe-eject').innerHTML.includes('Quit & Eject'));
  assert.equal(a.get('btn-kill-all').classList.contains('hidden'), false);
});

test('Turning off Spotlight asks first and sends enabled: false', async () => {
  const a = app();
  a.ready([lock]);
  a.run('state.spotlight = true; renderSpotlight()');
  assert.equal(a.get('spotlight-row').classList.contains('hidden'), false);
  const calls = a.routes({
    '/api/spotlight': () => response({ success: true, indexing: false, message: 'off' }),
    '/api/locks?': () => response({ volume: volumeA.mount_point, locks: [lock] }),
  });
  a.get('btn-spotlight').listeners.get('click')();
  assert.equal(calls.length, 0);
  await a.run('modalAction()');
  const post = calls.find(call => call.url === '/api/spotlight');
  assert.deepEqual(post.body, { volume: volumeA.mount_point, enabled: false });
  assert.equal(a.run('state.spotlight'), false);
});

test('Live mode stops while the tab is hidden', () => {
  const a = app();
  let timers = 0;
  a.context.setInterval = () => ++timers;
  a.run('state.autoRefresh = true; document.hidden = true; startAutoRefresh()');
  assert.equal(timers, 0);
  a.run('document.hidden = false');
  a.context.fetch = () => new Promise(() => {});
  a.documentListeners.get('visibilitychange')();
  assert.equal(timers, 1);
});

test('Clearing the selection drops pending scan results and disables actions', async () => {
  const a = app();
  a.ready([lock]);
  const requests = a.deferredFetch();
  const scan = a.run('fetchLocks()');
  a.run('selectVolume(null)');
  requests[0].resolve({ volume: volumeA.mount_point, locks: [lock] });
  await scan;
  assert.equal(a.run('state.selectedVolume'), null);
  assert.equal(a.run('state.locks.length'), 0);
  assert.equal(a.get('btn-safe-eject').disabled, true);
  assert.equal(a.get('btn-kill-all').disabled, true);
});

test('An action confirmed during a scan waits for the scan instead of being dropped', async () => {
  const cases = [
    ['btn-safe-eject', [lock], '/api/kill_all'], ['btn-kill-all', [lock], '/api/kill_all'],
  ];
  for (const [button, locks, expected] of cases) {
    const a = app();
    a.ready(locks);
    const requests = a.deferredFetch();
    click(a, button);
    const scan = a.run('fetchLocks(true)');
    click(a, 'modal-confirm');
    await settle();
    assert.ok(!requests.some(r => r.url === expected), 'must not act on a half-finished scan');
    lockRequests(requests)[0].resolve(scanResult(...locks));
    await scan;
    await settle();
    assert.equal(requests.filter(r => r.url === expected).length, 1, `${button} was dropped`);
  }
});

test('Buttons stay usable during a background scan, and an unchanged list is not redrawn', async () => {
  const a = app();
  a.ready([lock]);
  const card = a.get('locks-container').children[0];
  const requests = a.deferredFetch();
  const scan = a.run('fetchLocks(true)');
  assert.equal(a.get('btn-safe-eject').disabled, false);
  click(a, 'btn-safe-eject');
  assert.match(a.get('modal-title').textContent, /Quit 1 process and eject/);
  requests[0].resolve(scanResult(lock));
  await scan;
  assert.equal(a.get('locks-container').children[0], card);
});

test('An action that cannot start says why', async () => {
  const a = app();
  a.ready([lock]);
  const requests = a.deferredFetch();
  click(a, 'btn-safe-eject');
  const scan = a.run('fetchLocks(true)');
  click(a, 'modal-confirm');
  requests[0].resolve({ error: 'mock failure' }, 503);
  await scan;
  await settle();
  assert.match(toasts(a), /Nothing was done.*mock failure/);
  assert.equal(requests.length, 1);

  a.ready([lock]);
  a.run('state.actionInProgress = true');
  await a.run("killAllProcesses('/Volumes/A')");
  assert.match(toasts(a), /Another action is still running/);
});

test('The sidebar eject button waits for the first scan and never stays silent', async () => {
  const a = app();
  const requests = a.deferredFetch();
  a.context.volumeA = volumeA;
  a.run('selectVolume(volumeA)');
  const done = a.run('ejectFromSidebar(volumeA)');
  await settle();
  assert.equal(a.run('modalAction'), null);
  lockRequests(requests)[0].resolve(scanResult(lock));
  await done;
  assert.match(a.get('modal-title').textContent, /Quit 1 process and eject/);

  a.run('closeModal(); state.actionInProgress = true');
  await a.run('ejectFromSidebar(volumeA)');
  assert.match(toasts(a), /Another action is still running/);
});

test('Live mode holds still while a dialog is open', () => {
  const a = app();
  let tick;
  a.context.setInterval = callback => { tick = callback; return 1; };
  a.ready([lock]);
  const requests = a.deferredFetch();
  a.run('startAutoRefresh()');
  click(a, 'btn-safe-eject');
  tick();
  assert.equal(requests.length, 0);
  click(a, 'modal-cancel');
  tick();
  assert.equal(requests.length, 1);
});

test('A disk that was only unmounted gets a lasting warning, not a success message', async () => {
  const a = app();
  a.ready([]);
  a.routes({
    '/api/eject': () => response({ success: false, stage: 'unmounted_only', detail: 'dissented',
      message: "Don't unplug the cable yet. Still mounted from the same disk: 'Photos'." }),
    '/api/volumes': () => response({ volumes: [volumeB] }),
    '/api/locks?': () => response({ volume: volumeB.mount_point, locks: [] }),
  });
  assert.equal(await a.run('handleSafeEjectClick()'), false);
  assert.ok(!toasts(a).includes('unplug'));
  assert.match(a.get('modal-title').textContent, /Don't unplug/);
  assert.match(a.get('modal-message').textContent, /'Photos'/);
  assert.match(a.get('modal-details').textContent, /dissented/);
  assert.ok(a.get('confirm-modal').classList.contains('notice'));
  assert.ok(a.get('modal-cancel').classList.contains('hidden'));
  a.run("openModal({title: 'next', onConfirm: () => {}})");
  assert.ok(!a.get('modal-cancel').classList.contains('hidden'));
});

test('A running copy stops the eject before anything is quit', async () => {
  const a = app();
  a.ready([copyLock, lock]);
  const calls = a.routes({});
  assert.ok(!a.get('btn-safe-eject').innerHTML.includes('Quit'));
  a.run('handleSafeEjectClick()');
  assert.match(a.get('modal-title').textContent, /can't be ejected yet/);
  assert.match(a.get('modal-details').textContent, /rsync \(PID 502\) is still copying/);
  await a.run('modalAction()');
  assert.equal(calls.length, 0);
});

test('Quit All leaves unfinished work and what runs it out', () => {
  const a = app();
  const shell = { ...lock, pid: 501, name: 'zsh', runs_work: 'rsync', advice: 'zsh is running rsync.' };
  a.ready([copyLock, shell, lock]);
  click(a, 'btn-kill-all');
  assert.match(a.get('modal-title').textContent, /Quit 1 process\?/);
  assert.equal(a.get('modal-details').textContent, 'node (PID 99999)');
  a.ready([copyLock, shell]);
  assert.equal(a.get('btn-kill-all').disabled, true);
});

test('Quitting a copy or what runs it needs a confirmation, but stays possible', async () => {
  for (const item of [copyLock, { ...lock, pid: 502, runs_work: 'rsync', advice: 'node is running rsync.' }]) {
    const a = app();
    a.ready([item]);
    const calls = a.routes({
      '/api/kill': () => response({ success: true, message: 'mock quit' }),
      '/api/locks?': count => response(count === 1 ? scanResult(item) : scanResult()),
    });
    a.get('locks-container').children[0].querySelector('.btn-action-terminate').listeners.get('click')();
    assert.equal(calls.length, 0);
    assert.match(a.get('modal-message').textContent, /incomplete files/);
    await a.run('modalAction()');
    assert.deepEqual(calls.find(call => call.url === '/api/kill').body, { volume: '/Volumes/A', pid: 502, force: false });
  }
});

test('Work reported by macOS itself has no quit button', () => {
  const a = app();
  a.ready([{ ...copyLock, pid: 0, name: 'Time Machine', can_quit: false, advice: '<img src=x>' }]);
  const markup = a.get('locks-container').children[0].innerHTML;
  assert.ok(!markup.includes('btn-action-terminate') && !markup.includes('btn-action-force'));
  assert.ok(!markup.includes('PID 0') && !markup.includes('<img'));
});

test('An app that may be asking to save is never offered a force quit', async () => {
  const waiting = { name: 'TextEdit', pid: 99999, reason: 'waiting', error: 'It may be asking whether to save your work.' };
  const a = app();
  a.ready([lock]);
  const calls = a.routes({
    '/api/kill_all': () => response({ success: false, killed_count: 0, failed_count: 3, skipped_count: 0, held_count: 0,
      failed: [waiting, { ...waiting, name: 'TextEdit Helper', pid: 4, app: 'TextEdit' }, { name: 'node', pid: 3, reason: 'timeout', error: 'too slow' }] }),
    '/api/locks?': () => response(scanResult(lock)),
  });
  a.run('handleSafeEjectClick()');
  await a.run('modalAction()');
  assert.equal(a.get('modal-title').textContent, 'TextEdit is still open');
  assert.match(a.get('modal-details').textContent, /asking whether to save/);
  assert.equal(a.get('modal-confirm').textContent, 'Try Again');
  await a.run('modalAction()');
  assert.deepEqual(calls.filter(call => call.url === '/api/kill_all').map(call => call.body.force), [false, false]);
  assert.ok(!calls.some(call => call.url === '/api/eject'));
});

test('Only a process that ignored the request is offered a force quit', async () => {
  const cases = { timeout: 'Force Quit', waiting: 'Try Again', refused: 'OK', not_allowed: 'OK' };
  for (const [reason, button] of Object.entries(cases)) {
    const a = app();
    const helper = { ...lock, quits_app: 'Cursor' };
    a.ready([helper]);
    assert.ok(a.get('locks-container').children[0].innerHTML.includes('>Quit Cursor</button>'));
    a.routes({
      '/api/kill': () => response({ success: false, message: 'mock message', reason }, 400),
      '/api/locks?': () => response(scanResult(lock)),
    });
    a.get('locks-container').children[0].querySelector('.btn-action-terminate').listeners.get('click')();
    for (let i = 0; i < 5; i++) await settle();
    assert.equal(a.get('modal-confirm').textContent, button, reason);
  }
});

test('Confirming twice while a scan is running acts once and shows that it is waiting', async () => {
  for (const [action, url] of [["ejectVolume('/Volumes/A')", '/api/eject'],
    ["killAllProcesses('/Volumes/A', false, [testLock])", '/api/kill_all'],
    ["killProcess('/Volumes/A', testLock, false)", '/api/kill']]) {
    const a = app();
    a.context.testLock = lock;
    a.ready([lock]);
    const requests = a.deferredFetch();
    a.run('fetchLocks(true)');
    a.run(action);
    assert.equal(a.run('state.actionInProgress'), true, 'busy before the scan is done');
    assert.equal(a.get('btn-safe-eject').disabled, true);
    assert.equal(a.get('btn-kill-all').disabled, true);
    assert.match(toasts(a), /Finishing the scan first/);
    a.run(action);
    assert.match(toasts(a), /Another action is still running/);
    // Answer whatever comes until the action itself has been sent
    for (let i = 0; i < 6; i++) {
      await settle();
      requests.filter(r => r.url.startsWith('/api/locks?')).forEach(r => r.resolve(scanResult(lock)));
    }
    assert.equal(requests.filter(r => r.url === url).length, 1, url);
  }
});

test('A process that is gone or replaced since the dialog opened gets nothing', async () => {
  const running = { ...lock, started: 'Mon' };
  for (const now of [[], [{ ...running, name: 'postgres' }], [{ ...running, started: 'Tue' }]]) {
    for (const button of ['.btn-action-force', '.btn-action-terminate']) {
      const a = app();
      a.ready([running]);
      const calls = a.routes({ '/api/locks?': () => response(scanResult(...now)) });
      a.get('locks-container').children[0].querySelector(button).listeners.get('click')();
      if (button === '.btn-action-force') click(a, 'modal-confirm');
      for (let i = 0; i < 5; i++) await settle();
      assert.ok(!calls.some(call => call.url === '/api/kill'));
      assert.match(toasts(a), /Nothing was done.*isn&#39;t using this disk anymore/);
      assert.equal(a.run('state.actionInProgress'), false);
    }
  }
});

test('Requests name the exact processes the user saw', async () => {
  const running = { ...lock, started: 'Mon' };
  const a = app();
  a.ready([running, systemLock]);
  const calls = a.routes({
    '/api/kill_all': () => response({ success: true, killed_count: 1, failed_count: 0, skipped_count: 1, failed: [] }),
    '/api/kill': () => response({ success: true, message: 'mock quit' }),
    '/api/locks?': () => response(scanResult(running)),
  });
  click(a, 'btn-kill-all');
  await a.run('modalAction()');
  assert.deepEqual(calls.find(call => call.url === '/api/kill_all').body,
    { volume: '/Volumes/A', force: false, pids: [99999], started: { 99999: 'Mon' } });
  await a.run('killProcess("/Volumes/A", state.locks[0], true)');
  assert.deepEqual(calls.find(call => call.url === '/api/kill').body,
    { volume: '/Volumes/A', pid: 99999, force: true, started: 'Mon' });
});

test('Something that started using the disk after the dialog is asked about, not quit', async () => {
  const late = { ...lock, pid: 7, name: 'TextEdit' };
  const a = app();
  a.ready([lock]);
  const calls = a.routes({
    '/api/kill_all': () => response({ success: false, killed_count: 1, failed_count: 0, skipped_count: 0, failed: [],
      unapproved_count: 1, unapproved: [{ pid: 7, name: 'TextEdit' }] }),
    '/api/locks?': () => response(scanResult(late)),
  });
  click(a, 'btn-safe-eject');
  await a.run('modalAction()');
  assert.ok(!calls.some(call => call.url === '/api/eject'));
  assert.match(a.get('modal-details').textContent, /TextEdit \(PID 7\)/);
  assert.match(toasts(a), /Left alone.*TextEdit/);
});

test('A scan that never answers ends the wait with a reason', async () => {
  const a = app();
  a.ready([]);
  const requests = a.deferredFetch();
  a.run('fetchLocks(true)');
  click(a, 'btn-safe-eject');
  const limit = a.timeouts.find(timeout => timeout.ms === 45000);
  assert.ok(limit, 'the scan needs a time limit');
  limit.callback();
  await settle();
  assert.match(toasts(a), /Nothing was done.*took too long/);
  assert.equal(a.run('state.actionInProgress'), false);
  assert.equal(a.run('state.isLocksLoading'), false);
  assert.ok(!requests.some(r => r.url === '/api/eject'));
});

test('A check that could not be done is shown instead of a clean disk', async () => {
  const a = app();
  a.ready([]);
  a.context.fetch = async () => response({ ...scanResult(), warnings: ["Couldn't check for attached disk images."] });
  await a.run('fetchLocks()');
  assert.notEqual(a.get('status-title').textContent, 'Ready to eject');
  assert.match(a.get('status-message').textContent, /attached disk images/);
});

test('Quit All does not promise to spare whatever runs a virtual machine', () => {
  const a = app();
  a.ready([{ ...copyLock, category_id: 'vm', name: 'com.apple.Virtualization.VirtualMachine' }, lock]);
  click(a, 'btn-kill-all');
  assert.ok(!a.get('modal-message').textContent.includes('what runs it'));
  assert.match(a.get('modal-message').textContent, /shut that down first/);
});

test('Whatever was confirmed for one disk never reaches a disk selected later', async () => {
  const bulk = { success: false, killed_count: 1, failed_count: 0, skipped_count: 0, failed: [], held: [] };
  const late = { unapproved_count: 1, unapproved: [{ pid: 7, name: 'TextEdit' }] };
  const other = { ...volumeB, is_external: false, is_ejectable: false };
  for (const next of [volumeB, other]) {
    for (const answer of [bulk, { ...bulk, ...late }]) {
      for (const forced of [false, true]) {
        const a = app();
        a.context.next = next;
        a.ready([lock]);
        let release;
        const gate = new Promise(resolve => { release = resolve; });
        const calls = a.routes({
          '/api/kill_all': async count => {
            if (forced && count === 1) {
              return response({ ...bulk, killed_count: 0, failed_count: 1, failed: [{ name: 'node', pid: 99999, reason: 'timeout' }] });
            }
            await gate;
            return response(answer);
          },
          '/api/locks?': () => response({ volume: calls[calls.length - 1].url.includes('%2FB') ? '/Volumes/B' : '/Volumes/A',
            locks: calls[calls.length - 1].url.includes('%2FB') ? [] : [lock] }),
          '/api/eject': () => response({ success: true, message: 'mock ejected' }),
          '/api/volumes': () => response({ volumes: [volumeA, next] }),
        });
        click(a, 'btn-safe-eject');
        click(a, 'modal-confirm');
        for (let i = 0; i < 5; i++) await settle();
        if (forced) click(a, 'modal-confirm');
        await settle();
        a.run('selectVolume(next)');
        await settle();
        release();
        for (let i = 0; i < 6; i++) await settle();
        assert.ok(!calls.some(call => call.url === '/api/eject'), 'no disk may be ejected');
        assert.equal(calls.filter(call => call.url === '/api/kill_all').length, forced ? 2 : 1);
        assert.equal(a.run('modalAction'), null);
        assert.match(toasts(a), /&#39;A&#39; wasn&#39;t ejected.*no longer selected/);
        assert.equal(a.run('state.actionInProgress'), false);
      }
    }
  }
});

test('Selecting another disk while an action waits for the scan stops that action', async () => {
  for (const action of ["ejectVolume('/Volumes/A')", "killAllProcesses('/Volumes/A', false, [testLock])",
    "killProcess('/Volumes/A', testLock, true)", 'ejectFromSidebar(testVolume)']) {
    const a = app();
    a.context.testLock = lock;
    a.context.next = { ...volumeB, is_external: false, is_ejectable: false };
    a.ready([lock]);
    if (action.startsWith('ejectFromSidebar')) a.run("state.lockStatus = 'loading'");
    const requests = a.deferredFetch();
    a.run('fetchLocks(true)');
    a.run(action);
    a.run('selectVolume(next)');
    lockRequests(requests).forEach(r => r.resolve({ volume: '/Volumes/B', locks: [lock] }));
    for (let i = 0; i < 5; i++) await settle();
    assert.ok(!requests.some(r => r.options.method === 'POST'), action);
    assert.match(toasts(a), /Nothing was done.*no longer selected/, action);
    assert.equal(a.run('state.actionInProgress'), false);
  }
});

test('A rescan started by hand is waited for before a process is closed', async () => {
  const a = app();
  a.context.testLock = lock;
  a.ready([lock]);
  const requests = a.deferredFetch();
  a.run("killProcess('/Volumes/A', testLock, true)");
  await settle();
  a.run('fetchLocks()');
  lockRequests(requests)[0].resolve(scanResult(lock));
  await settle();
  assert.ok(!requests.some(r => r.options.method === 'POST'));
  lockRequests(requests)[1].resolve(scanResult());
  await settle();
  assert.match(toasts(a), /isn&#39;t using this disk anymore/);
});

test('An action without an answer frees the page and says the result is not known', async () => {
  for (const [action, url] of [["ejectVolume('/Volumes/A')", '/api/eject'],
    ["killAllProcesses('/Volumes/A', false, [testLock])", '/api/kill_all']]) {
    const a = app();
    a.context.testLock = lock;
    a.ready([]);
    const calls = a.routes({
      [url]: () => new Promise(() => {}),
      '/api/locks?': () => response(scanResult()),
    });
    a.run(action);
    await settle();
    assert.ok(calls.some(call => call.url === url));
    assert.equal(a.run('state.actionInProgress'), true);
    a.timeouts.find(timeout => timeout.ms === 330000).callback();
    await settle();
    assert.equal(a.run('state.actionInProgress'), false);
    if (url === '/api/eject') {
      assert.match(a.get('modal-title').textContent, /Don't unplug/);
      assert.match(a.get('modal-message').textContent, /isn't known whether 'A' was ejected/);
    } else {
      assert.match(toasts(a), /result isn&#39;t known/);
    }
  }
});

test('An eject the server refused is not called unknown, a lost connection is', async () => {
  for (const [handler, unknown] of [[() => response({ message: 'still busy' }, 400), false],
    [() => { throw new TypeError('Failed to fetch'); }, true]]) {
    const a = app();
    a.ready([]);
    a.routes({ '/api/eject': handler, '/api/locks?': () => response(scanResult()) });
    await a.run("ejectVolume('/Volumes/A')");
    assert.equal(/isn't known/.test(a.get('modal-message').textContent), unknown);
  }
});

test('An ejected disk stays on the page until it is dismissed or another disk is picked', async () => {
  const system = { name: 'Mac', mount_point: '/', is_system_root: true };
  for (const leave of ["el.btnStatus.listeners.get('click')()", 'selectVolume(state.volumes[0])']) {
    const a = app();
    a.ready([]);
    a.run('state.volumes = [testVolume]');
    a.routes({
      '/api/eject': () => response({ success: true, message: 'mock ejected' }),
      '/api/volumes': () => response({ volumes: [system] }),
      '/api/locks?': () => response({ volume: '/', locks: [] }),
    });
    assert.equal(await a.run('handleSafeEjectClick()'), true);
    await a.run('fetchVolumes(true)');
    assert.equal(a.get('status-title').textContent, "'A' was ejected");
    assert.match(a.get('status-message').textContent, /unplug the cable now/);
    assert.match(a.get('status-card').className, /tone-ready/);
    a.run(leave);
    await settle();
    assert.equal(a.run('state.selectedVolume.mount_point'), '/');
    assert.match(a.get('status-title').textContent, /system disk/);
    assert.ok(a.get('btn-status').classList.contains('hidden'));
  }
});

test('A disk ejected while another one is on the page is announced in a dialog', async () => {
  const a = app();
  a.context.volumeB = volumeB;
  a.ready([]);
  a.routes({
    '/api/eject': async () => { a.run('selectVolume(volumeB)'); return response({ success: true, message: 'mock ejected' }); },
    '/api/volumes': () => response({ volumes: [volumeB] }),
    '/api/locks?': () => response({ volume: volumeB.mount_point, locks: [] }),
  });
  await a.run('handleSafeEjectClick()');
  assert.equal(a.run('state.selectedVolume.name'), 'B');
  assert.equal(a.get('modal-title').textContent, "'A' was ejected");
  assert.ok(a.get('confirm-modal').open);
});

// Ejects disk A next to the given disks. "tick" runs one refresh with a new disk list.
async function ejected({ others = [], alsoEjected = [], during = '', paused = false, volume = volumeA } = {}) {
  const a = app();
  let refresh;
  a.context.setInterval = callback => { refresh = callback; return 1; };
  let volumes = [volume, ...others];
  a.context.known = volumes;
  a.context.volumeB = volumeB;
  a.ready([]);
  a.run('state.volumes = known; state.selectedVolume = known[0]; startAutoRefresh()');
  if (paused) click(a, 'btn-auto-refresh');
  a.routes({
    '/api/eject': () => {
      volumes = others.filter(v => !alsoEjected.includes(v.mount_point));
      a.run(during);
      return response({ success: true, message: 'You can unplug it now.', also_ejected: alsoEjected });
    },
    '/api/volumes': () => typeof volumes === 'function' ? volumes() : response({ volumes }),
    '/api/locks?': () => response({ volume: a.run('state.selectedVolume.mount_point'), locks: [] }),
  });
  await a.run("ejectVolume('/Volumes/A')");
  const tick = async list => { volumes = list; refresh(); await settle(); };
  return { a, tick, card: () => a.get('status-title').textContent + ' ' + a.get('status-message').textContent };
}
const PROMISE = /unplug the cable now/;

test('A disk that comes back is no longer called safe to unplug', async () => {
  const photos = { ...volumeB, name: 'Photos', mount_point: '/Volumes/Photos' };
  const volume = { ...volumeA, uuid: 'UUID-A' };
  const cases = [
    // The same path, another path, and another volume of the same disk
    [{}, volumeA], [{ volume }, { ...volume, name: 'A 2', mount_point: '/Volumes/A 2' }],
    [{ others: [photos], alsoEjected: ['/Volumes/Photos'] }, photos],
  ];
  for (const paused of [false, true]) {
    for (const [options, back] of cases) {
      const { a, tick, card } = await ejected({ ...options, paused });
      assert.match(card(), PROMISE);
      await tick([back]);
      assert.equal(a.run('state.selectedVolume.mount_point'), back.mount_point);
      assert.match(card(), /Ready to eject/);
      assert.equal(a.run('state.autoRefresh'), !paused);
    }
  }
});

test('A new disk that may be the ejected one ends the promise, a known one does not', async () => {
  // Copies of a disk can have the same UUID
  const copy = { ...volumeB, uuid: 'UUID-A' };
  const { a, tick, card } = await ejected({ others: [copy], volume: { ...volumeA, uuid: 'UUID-A' } });
  await tick([copy]);
  assert.match(card(), PROMISE);
  await tick([copy, { ...volumeB, name: 'C', mount_point: '/Volumes/C' }]);
  assert.doesNotMatch(card(), PROMISE);
  assert.match(card(), /'A' was ejected Another disk is connected that wasn't in the list before/);
  assert.equal(a.run('state.selectedVolume'), null);

  // The disk gets the path of another one that was removed first
  const next = await ejected({ others: [volumeB] });
  await next.tick([]);
  await next.tick([volumeB]);
  assert.doesNotMatch(next.card(), PROMISE);
});

test('The dialog about an ejected disk notices that it is back', async () => {
  for (const [back, expected] of [[volumeA, /'A' is connected again.*Eject it again/],
    [{ ...volumeA, mount_point: '/Volumes/A 2' }, /'A' was ejected.*Another disk is connected that wasn't in the list before/]]) {
    for (const paused of [false, true]) {
      const { a, tick } = await ejected({ others: [volumeB], during: 'selectVolume(volumeB)', paused });
      const dialog = () => a.get('modal-title').textContent + ' ' + a.get('modal-message').textContent;
      await tick([volumeB]);
      assert.match(dialog(), PROMISE);
      await tick([volumeB, back]);
      assert.ok(a.get('confirm-modal').open);
      assert.match(dialog(), expected);
      assert.doesNotMatch(dialog(), PROMISE);
      assert.equal(a.run('state.selectedVolume.name'), 'B');
    }
  }
});

test('Without a current disk list the page does not promise that a disk is still disconnected', async () => {
  const failures = {
    stopped: () => Promise.reject(new TypeError('Failed to fetch')),
    failed: () => response({ error: 'mock failure' }, 500),
    // SafeEject was started again, and this page still has the old token
    refused: () => response({ error: "This page isn't connected to SafeEject." }, 403),
    silent: () => new Promise(() => {}),
  };
  for (const [name, failure] of Object.entries(failures)) {
    const { a, tick, card } = await ejected();
    // After the limit of the list request, which is shorter than usual here
    const fail = async (page, how) => {
      page.a.timeouts.length = 0;
      await page.tick(how);
      if (how === failures.silent) page.a.timeouts.find(timer => timer.ms === 10000).callback();
      await settle();
    };
    await fail({ a, tick }, failure);
    assert.match(card(), /'A' was ejected SafeEject doesn't answer, so this page can't tell/, name);
    assert.equal(a.get('btn-status').textContent, 'Try Again');
    // An answer that isn't a list doesn't bring the promise back
    await fail({ a, tick }, failures.refused);
    assert.match(card(), /can't tell/, name);
    a.saved.safeeject_token = 'new-token';
    await tick([]);
    assert.match(card(), PROMISE);
    assert.equal(a.run('sessionToken'), 'new-token');

    const behind = await ejected({ others: [volumeB], during: 'selectVolume(volumeB)' });
    behind.a.run('accessNoticeShown = true');
    await fail(behind, failure);
    assert.match(behind.a.get('modal-message').textContent, /can't tell/, name);
  }
});

test('A paused page only refreshes for an ejected disk', async () => {
  const { a, tick } = await ejected({ paused: true, others: [volumeB] });
  a.run('selectVolume(volumeB)');
  await settle();
  a.context.fetch = async url => { throw new Error('Unexpected request: ' + url); };
  for (let i = 0; i < 4; i++) await tick([]);
  assert.equal(a.run('state.volumes.length'), 1);
  assert.equal(a.run('state.offline'), false);
});

test('Only a clear success counts as ejected, and the log makes no promise', async () => {
  const { a } = await ejected();
  assert.equal(a.get('last-action-text').textContent, "'A' was ejected.");
  const unclear = app();
  unclear.ready([]);
  unclear.routes({ '/api/eject': () => response({ message: 'no result' }), '/api/volumes': () => response({ volumes: [volumeA] }),
    '/api/locks?': () => response(scanResult()) });
  assert.equal(await unclear.run('handleSafeEjectClick()'), false);
  assert.match(unclear.get('modal-title').textContent, /Don't unplug/);
});

test('Connected and removed disks show up by themselves', async () => {
  const a = app();
  let tick;
  a.context.setInterval = callback => { tick = callback; return 1; };
  a.ready([]);
  a.run('state.volumes = [testVolume]; startAutoRefresh()');
  let volumes = [volumeA, volumeB];
  a.routes({ '/api/volumes': () => response({ volumes }), '/api/locks?': () => response(scanResult()) });
  const ticks = async count => { for (let i = 0; i < count; i++) { tick(); await settle(); } };
  await ticks(4);
  assert.equal(a.run('state.volumes.length'), 2);
  assert.equal(a.run('state.selectedVolume.name'), 'A');
  volumes = [volumeB];
  await ticks(4);
  assert.equal(a.run('state.selectedVolume'), null);
  assert.match(a.get('status-title').textContent, /'A' is no longer connected/);
  assert.ok(!/unplug the cable now/.test(a.get('status-message').textContent));
});

test('A list that arrives while a disk is being ejected is ignored', async () => {
  const a = app();
  a.ready([]);
  const requests = a.deferredFetch();
  a.run('state.volumes = [testVolume]; fetchVolumes(true); state.actionInProgress = true');
  requests[0].resolve({ volumes: [] });
  await settle();
  assert.equal(a.run('state.selectedVolume.name'), 'A');
});

test('A tab without changes scans less often, and a system disk only on request', async () => {
  const a = app();
  let tick;
  a.context.setInterval = callback => { tick = callback; return 1; };
  a.ready([lock]);
  a.run('state.volumes = [testVolume]; startAutoRefresh()');
  let locks = [lock];
  const calls = a.routes({ '/api/volumes': () => response({ volumes: a.run('state.volumes') }),
    '/api/locks?': () => response(scanResult(...locks)) });
  const scansIn = async count => {
    const before = lockRequests(calls).length;
    for (let i = 0; i < count; i++) { tick(); await settle(); }
    return lockRequests(calls).length - before;
  };
  assert.equal(await scansIn(8), 6);
  assert.equal(await scansIn(8), 2);
  locks = [];
  await scansIn(4);
  assert.equal(await scansIn(4), 4, 'a change makes it scan often again');
  a.run("state.selectedVolume = state.volumes[0] = { name: 'Mac', mount_point: '/', is_system_root: true }");
  assert.equal(await scansIn(8), 0);
});

test('When SafeEject cannot be reached the page says so and recovers', async () => {
  const a = app();
  a.context.fetch = async () => { throw new TypeError('Failed to fetch'); };
  await a.run('fetchVolumes()');
  assert.equal(a.get('status-title').textContent, "SafeEject isn't running");
  assert.equal(a.get('btn-status').textContent, 'Try Again');
  assert.ok(!a.get('volume-list').innerHTML.includes('Looking for disks'));
  a.routes({ '/api/volumes': () => response({ volumes: [volumeA] }), '/api/locks?': () => response(scanResult()) });
  await click(a, 'btn-status');
  await settle();
  assert.equal(a.get('status-title').textContent, 'Ready to eject');

  // Stopped later, with a disk on the page; the new server has a new token
  const routed = a.context.fetch;
  a.context.fetch = async () => { throw new TypeError('Failed to fetch'); };
  await a.run('fetchLocks(true)');
  assert.equal(a.get('status-title').textContent, "SafeEject isn't running");
  assert.ok(!a.get('status-message').textContent.includes('Failed to fetch'));
  assert.match(a.get('last-action-dot').className, /error/);
  a.context.fetch = routed;
  a.saved.safeeject_token = 'new-token';
  await a.run('fetchVolumes(true)');
  await settle();
  assert.equal(a.get('status-title').textContent, 'Ready to eject');
  assert.equal(a.run('sessionToken'), 'new-token');
});

test('A disk list that fails for another reason shows that reason', async () => {
  const a = app();
  a.context.fetch = async () => response({ error: 'mock reason' }, 500);
  await a.run('fetchVolumes()');
  assert.match(a.get('status-title').textContent, /disk list couldn't be loaded/);
  assert.equal(a.get('status-message').textContent, 'mock reason');
});

test('A scan error stays readable while the next background scan runs', async () => {
  const a = app();
  a.ready([]);
  a.run("state.volumes = [testVolume]; state.lockStatus = 'error'; state.lockError = 'mock reason'");
  const requests = a.deferredFetch();
  const scan = a.run('fetchLocks(true)');
  assert.equal(a.get('status-message').textContent, 'mock reason');
  requests[0].resolve(scanResult());
  await scan;
  assert.equal(a.get('status-title').textContent, 'Ready to eject');
  a.run("state.lockStatus = 'error'; fetchLocks()");
  assert.match(a.get('status-title').textContent, /Scanning/);
});

test('A force quit dialog warns about an open database and offers to keep waiting', async () => {
  const postgres = { ...lock, name: 'postgres' };
  const sqlite = { ...lock, kinds: ['database'] };
  for (const [item, warns] of [[postgres, true], [sqlite, true], [lock, false], [{ ...lock, name: 'postgresql-client' }, false]]) {
    for (const button of ['quit', 'force', 'eject']) {
      const a = app();
      a.ready([item]);
      a.routes({
        '/api/kill_all': () => response({ success: false, killed_count: 0, failed_count: 1, skipped_count: 0,
          failed: [{ name: item.name, pid: item.pid, reason: 'timeout' }] }),
        '/api/kill': () => response({ success: false, message: 'mock', reason: 'timeout' }, 400),
        '/api/locks?': () => response(scanResult(item)),
      });
      const card = a.get('locks-container').children[0];
      if (button === 'eject') { click(a, 'btn-safe-eject'); click(a, 'modal-confirm'); }
      else card.querySelector(button === 'quit' ? '.btn-action-terminate' : '.btn-action-force').listeners.get('click')();
      for (let i = 0; i < 5; i++) await settle();
      assert.match(a.get('modal-confirm').textContent, /^Force Quit/);
      assert.equal(/can corrupt it/.test(a.get('modal-warning').textContent), warns, `${item.name} ${button}`);
      assert.equal(a.get('modal-warning').classList.contains('hidden'), !warns);
      if (button !== 'force') assert.equal(a.get('modal-cancel').textContent, warns ? 'Keep Waiting' : 'Cancel');
    }
  }
  const a = app();
  a.ready([postgres]);
  assert.ok(a.get('locks-container').children[0].innerHTML.includes('Open database'));
});

test('Enter does not confirm a dialog that can lose work', () => {
  const a = app();
  a.run("openModal({ title: 'x', onConfirm: () => {} })");
  assert.equal(Element.focused, a.get('modal-cancel'));
  a.run("closeModal(); openModal({ title: 'x', isDanger: false, onConfirm: () => {} })");
  assert.equal(Element.focused, a.get('modal-confirm'));
  // Escape closes the dialog in the browser, without closeModal()
  a.get('confirm-modal').open = false;
  a.get('confirm-modal').listeners.get('close')();
  assert.equal(a.run('modalAction'), null);
});

test('A force quit that does not work leaves a lasting message', async () => {
  const failed = { success: false, killed_count: 0, failed_count: 1, skipped_count: 0,
    failed: [{ name: 'node', pid: 99999, reason: 'timeout', error: 'mock error' }] };
  for (const button of ['btn-safe-eject', 'btn-kill-all', 'row']) {
    for (const stillThere of [true, false]) {
      const a = app();
      a.ready([lock]);
      let kills = 0;
      const calls = a.routes({
        '/api/kill_all': () => { kills++; return response(failed); },
        '/api/kill': () => { kills += 2; return response({ success: false, message: 'mock error', reason: 'timeout' }, 400); },
        '/api/locks?': () => response(scanResult(...(kills > 1 && !stillThere ? [] : [lock]))),
        '/api/eject': () => response({ success: true, message: 'mock ejected' }),
        '/api/volumes': () => response({ volumes: [] }),
      });
      if (button === 'row') a.get('locks-container').children[0].querySelector('.btn-action-force').listeners.get('click')();
      else { click(a, button); click(a, 'modal-confirm'); }
      for (let i = 0; i < 5; i++) await settle();
      click(a, 'modal-confirm');
      for (let i = 0; i < 6; i++) await settle();
      assert.equal(a.get('confirm-modal').open, stillThere, `${button} ${stillThere}`);
      if (stillThere) {
        assert.equal(a.get('modal-title').textContent, 'node is still running');
        assert.match(a.get('modal-message').textContent, /wasn't ejected. Don't unplug it yet/);
        assert.match(a.get('modal-details').textContent, /mock error/);
      }
      assert.equal(calls.some(call => call.url === '/api/eject'), button === 'btn-safe-eject' && !stillThere);
    }
  }
});

test('The processes of one app share a row, and Quit asks that app', async () => {
  const bundle = '/Applications/Cursor.app/Contents';
  const helper = { ...lock, pid: 11, name: 'Cursor Helper', executable: `${bundle}/Frameworks/Cursor Helper.app/Contents/MacOS/Cursor Helper`, quits_app: 'Cursor' };
  const main = { ...lock, pid: 10, name: 'Cursor', executable: `${bundle}/MacOS/Cursor`, quits_app: null };
  const rows = a => a.get('locks-container').children;
  const a = app();
  a.ready([helper, { ...helper, pid: 12, kinds: ['database'] }, lock, main]);
  assert.equal(rows(a).length, 2);
  assert.ok(rows(a)[0].innerHTML.includes('3 processes'));
  assert.ok(rows(a)[0].innerHTML.includes('Open database'));
  assert.ok(rows(a)[0].innerHTML.includes('Cursor Helper · PID 12'));
  assert.equal(a.get('count-all').textContent, 4);
  const calls = a.routes({
    '/api/kill': () => response({ success: true, message: 'mock quit' }),
    '/api/locks?': () => response(scanResult(helper, main)),
  });
  rows(a)[0].querySelectorAll('.proc-member')[1].querySelector('.btn-action-force').listeners.get('click')();
  assert.match(a.get('modal-details').textContent, /PID 12/);
  a.run('closeModal()');
  rows(a)[0].querySelector('.btn-action-terminate').listeners.get('click')();
  for (let i = 0; i < 5; i++) await settle();
  assert.deepEqual(calls.filter(call => call.url === '/api/kill').map(call => call.body), [{ volume: '/Volumes/A', pid: 10, force: false }]);

  // Separate programs from one bundle, or two open copies of an app, are not mixed up
  a.ready([main, { ...main, pid: 20 }]);
  assert.equal(rows(a).length, 2);
  a.ready([main, { ...main, pid: 20 }, helper]);
  assert.equal(rows(a).length, 3);
});

test('The theme follows macOS until one is picked with the button', () => {
  const root = a => a.run('document.documentElement.className');
  const a = app({ light: true });
  a.run('applyTheme(state.theme)');
  assert.equal(root(a), 'light-theme');
  assert.equal(a.saved.safeeject_theme_choice, undefined);
  a.scheme.matches = false;
  a.scheme.changed();
  assert.equal(root(a), 'dark-theme');
  click(a, 'btn-theme-toggle');
  assert.equal(root(a), 'light-theme');
  a.scheme.changed();
  assert.equal(root(a), 'light-theme');

  // The script in the page's head picks the same theme before the first paint
  const html = fs.readFileSync(path.join(__dirname, '../web/index.html'), 'utf8');
  const [, early] = /<script>([\s\S]*?)<\/script>/.exec(html);
  for (const options of [{ light: true }, { light: false }, { light: false, saved: a.saved }, { light: true, saved: { ...a.saved } }]) {
    const b = app(options);
    b.run('applyTheme(state.theme)');
    const expected = root(b);
    b.run("document.documentElement.className = ''");
    b.run(early);
    assert.equal(root(b), expected);
  }
});

test('The dot next to the last action shows errors and warnings', () => {
  const a = app();
  for (const type of ['error', 'warning', 'success']) {
    a.run(`addLog('x', '${type}')`);
    assert.equal(a.get('last-action-dot').className, `status-dot ${type}`);
  }
});

test('Disk rows are two separate buttons', async () => {
  const a = app();
  a.ready([]);
  a.context.volumeB = volumeB;
  a.run('state.volumes = [testVolume, volumeB]; renderVolumes()');
  const [, first, second] = a.get('volume-list').children;
  assert.match(first.innerHTML, /<button class="volume-select"[^>]*aria-current="true"/);
  assert.match(first.innerHTML, /<\/button>\s*<button class="[^"]*volume-eject"/);
  a.deferredFetch();
  second.querySelector('.volume-select').listeners.get('click')();
  assert.equal(a.run('state.selectedVolume.name'), 'B');
});

test('An empty scan is not called proof that nothing uses the disk', async () => {
  const a = app();
  a.ready([]);
  assert.match(a.get('status-message').textContent, /found nothing/);
  assert.match(a.get('locks-container').innerHTML, /sudo safe-eject --scan &#39;\/Volumes\/A&#39;/);
  a.routes({ '/api/locks?': () => response({ ...scanResult(), warnings: ['mock warning'], notes: ["'/Volumes/NAS' doesn't respond."] }) });
  await a.run('fetchLocks()');
  assert.ok(!/Nothing is using/.test(a.get('locks-container').innerHTML + a.get('status-message').textContent));
  assert.match(a.get('scan-notes').textContent, /NAS/);
  assert.ok(!a.get('status-message').textContent.includes('NAS'));
});

test('The other volumes of a disk are named before and after an eject', async () => {
  const projects = { ...volumeA, name: 'Projects', mount_point: '/Volumes/Projects 1' };
  const also = { also_ejects: ['/Volumes/Projects 1'] };
  for (const locks of [[], [{ ...lock, volumes: ['/Volumes/Projects 1'] }]]) {
    const a = app();
    a.context.known = [volumeA, projects];
    a.run('state.volumes = known');
    a.ready(locks);
    let volumes = [volumeA, projects];
    const calls = a.routes({
      '/api/locks?': () => response({ ...scanResult(...(calls.some(c => c.url === '/api/kill_all') ? [] : locks)), ...also }),
      '/api/kill_all': () => response({ success: true, killed_count: 1, failed_count: 0, skipped_count: 0, failed: [] }),
      '/api/eject': () => { volumes = []; return response({ success: true, message: 'mock ejected', also_ejected: also.also_ejects }); },
      '/api/volumes': () => response({ volumes }),
    });
    await a.run('fetchLocks()');
    assert.match(a.get('scan-notes').textContent, /'Projects' is on the same disk/);
    click(a, 'btn-safe-eject');
    assert.ok(!calls.some(call => call.url === '/api/eject'), 'asks first');
    assert.match(a.get('modal-message').textContent, /'Projects' is on the same disk and will be ejected too/);
    if (locks.length) {
      assert.match(a.get('modal-details').textContent, /uses 'Projects'/);
      assert.ok(a.get('locks-container').children[0].innerHTML.includes('uses &#39;Projects&#39; on the same disk'));
    }
    click(a, 'modal-confirm');
    for (let i = 0; i < 6; i++) await settle();
    assert.equal(a.get('status-title').textContent, "'A' and 'Projects' were ejected");
  }
});

test('The program SafeEject runs in is never offered to be closed', () => {
  const shell = { ...lock, runs_work: 'SafeEject', advice: 'SafeEject was started from zsh.' };
  const a = app();
  a.ready([shell, { ...lock, pid: 5 }]);
  const markup = a.get('locks-container').children[0].innerHTML;
  assert.ok(markup.includes('Runs SafeEject') && !markup.includes('Still copying'));
  assert.ok(!markup.includes('btn-action-terminate') && !markup.includes('btn-action-force'));
  assert.ok(!a.get('btn-safe-eject').innerHTML.includes('Quit'));
  const calls = a.routes({});
  click(a, 'btn-safe-eject');
  assert.match(a.get('modal-details').textContent, /started from zsh/);
  click(a, 'modal-confirm');
  assert.equal(calls.length, 0);
  click(a, 'btn-kill-all');
  assert.match(a.get('modal-message').textContent, /The program SafeEject runs in and macOS services are left alone/);
});

test('Quitting the browser that may show this page is announced', () => {
  const browser = { ...lock, name: 'Google Chrome', is_browser: true, advice: 'If this page is open in Google Chrome, it closes.' };
  const a = app();
  a.ready([browser]);
  for (const button of ['btn-safe-eject', 'btn-kill-all']) {
    click(a, button);
    assert.match(a.get('modal-warning').textContent, /page is open in Google Chrome/);
  }
  a.run('closeModal()');
  const calls = a.routes({});
  a.get('locks-container').children[0].querySelector('.btn-action-terminate').listeners.get('click')();
  assert.match(a.get('modal-message').textContent, /page is open in Google Chrome/);
  assert.equal(calls.length, 0);
});

test('A service that starts again shows how to stop it', async () => {
  const result = { name: 'postgres', pid: 99999, reason: 'restarted', error: 'Stop it with: brew services stop postgresql' };
  for (const button of ['.btn-action-terminate', '.btn-action-force', 'btn-safe-eject']) {
    const a = app();
    a.ready([{ ...lock, name: 'postgres' }]);
    let killed = false;
    a.routes({
      '/api/kill_all': () => { killed = true; return response({ success: false, killed_count: 0, failed_count: 1, skipped_count: 0, failed: [result] }); },
      '/api/kill': () => { killed = true; return response({ success: false, message: result.error, reason: 'restarted' }, 400); },
      '/api/locks?': () => response(scanResult({ ...lock, name: 'postgres', pid: killed ? 7 : 99999 })),
    });
    if (button.startsWith('.')) a.get('locks-container').children[0].querySelector(button).listeners.get('click')();
    else click(a, button);
    if (button !== '.btn-action-terminate') click(a, 'modal-confirm');
    for (let i = 0; i < 6; i++) await settle();
    assert.ok(a.get('confirm-modal').open);
    assert.match(a.get('modal-details').textContent, /brew services stop/);
  }
});

test('A disk that may still be written to gets the lasting warning', async () => {
  const a = app();
  a.ready([]);
  a.routes({
    '/api/eject': () => response({ success: false, stage: 'still_writing', message: "Don't unplug the cable yet. It may still be writing." }),
    '/api/volumes': () => response({ volumes: [volumeA] }),
    '/api/locks?': () => response(scanResult()),
  });
  assert.equal(await a.run('handleSafeEjectClick()'), false);
  assert.match(a.get('modal-title').textContent, /Don't unplug/);
  assert.match(a.get('modal-message').textContent, /still be writing/);
  assert.notEqual(a.run('state.gone?.ejected'), true);
});

test('Finder keeps its own advice, because a copy may be running', () => {
  const a = app();
  a.ready([{ ...systemLock, name: 'Finder', advice: 'Check that no copy is running.' }]);
  assert.match(a.get('status-message').textContent, /Check that no copy is running/);
  const markup = a.get('locks-container').children[0].innerHTML;
  assert.ok(markup.includes('Check that no copy is running.') && !markup.includes('you can leave it alone'));
});

(async () => {
  for (const { name, callback } of tests) {
    await callback();
    console.log('OK:', name);
  }
  console.log(`${tests.length} dashboard tests passed.`);
})().catch(error => { console.error(error); process.exitCode = 1; });
