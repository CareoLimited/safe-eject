/**
 * SafeEject dashboard
 * Shows what keeps a disk busy, why, and lets the user quit it and eject.
 */

// Only a theme picked with the button is saved. index.html reads the same key.
const THEME_KEY = 'safeeject_theme_choice';

// App state
const state = {
  volumes: [],
  selectedVolume: null,
  locks: [],
  lockStatus: 'idle',
  lockError: '',
  isLocksLoading: false,
  scan: null,
  warnings: [],
  // Remarks that don't change the result, and the other volumes of the same disk
  notes: [],
  alsoEjects: [],
  locksRequestId: 0,
  locksController: null,
  volumesRequestId: 0,
  volumesLoading: false,
  volumesError: '',
  // The server can't be reached at all
  offline: false,
  // The last disk list didn't arrive, for whatever reason
  listFailed: false,
  // The disk that was just ejected, or that disappeared; shown until it is dismissed
  gone: null,
  actionInProgress: false,
  activeCategory: 'all',
  searchQuery: '',
  spotlight: null,
  expanded: new Set(),
  autoExpanded: false,
  autoRefresh: true,
  refreshTimer: null,
  refreshIntervalMs: 3000,
  refreshTicks: 0,
  unchangedScans: 0,
  // The server gives up on each of its commands sooner than this
  scanLimitMs: 45000,
  // A disk list that decides whether a cable can be unplugged has to be recent
  promiseLimitMs: 10000,
  // Longer than the slowest eject, and than macOS waits for an administrator password
  actionLimitMs: 330000,
  theme: readSavedTheme() || systemTheme(),
};

// DOM elements
const el = {
  volumeList: document.getElementById('volume-list'),
  toolbarTitle: document.getElementById('toolbar-title'),
  diskIcon: document.getElementById('disk-icon'),
  currentVolumeName: document.getElementById('current-volume-name'),
  diskMeta: document.getElementById('disk-meta'),
  diskUsage: document.getElementById('disk-usage'),
  usageFill: document.getElementById('usage-fill'),
  usageText: document.getElementById('usage-text'),
  statusCard: document.getElementById('status-card'),
  statusIcon: document.getElementById('status-icon'),
  statusTitle: document.getElementById('status-title'),
  statusMessage: document.getElementById('status-message'),
  scanNotes: document.getElementById('scan-notes'),
  spotlightRow: document.getElementById('spotlight-row'),
  spotlightText: document.getElementById('spotlight-text'),
  btnSpotlight: document.getElementById('btn-spotlight'),
  locksContainer: document.getElementById('locks-container'),
  btnRefreshVolumes: document.getElementById('btn-refresh-volumes'),
  btnRefreshLocks: document.getElementById('btn-refresh-locks'),
  btnStatus: document.getElementById('btn-status'),
  btnKillAll: document.getElementById('btn-kill-all'),
  btnSafeEject: document.getElementById('btn-safe-eject'),
  btnAutoRefresh: document.getElementById('btn-auto-refresh'),
  statusText: document.getElementById('status-text'),
  btnThemeToggle: document.getElementById('btn-theme-toggle'),
  themeIcon: document.getElementById('theme-icon'),
  versionTag: document.getElementById('version-tag'),
  demoBadge: document.getElementById('demo-badge'),
  filterSearch: document.getElementById('filter-search'),
  categoryFilters: document.querySelectorAll('.filter-pill'),
  counts: {
    all: document.getElementById('count-all'),
    work: document.getElementById('count-work'),
    ai: document.getElementById('count-ai'),
    dev: document.getElementById('count-dev'),
    terminal: document.getElementById('count-terminal'),
    app: document.getElementById('count-app'),
    system: document.getElementById('count-system'),
  },
  logToggle: document.getElementById('log-toggle'),
  logContent: document.getElementById('log-content'),
  lastActionDot: document.getElementById('last-action-dot'),
  lastActionText: document.getElementById('last-action-text'),
  drawerArrow: document.querySelector('.drawer-arrow'),
  modal: document.getElementById('confirm-modal'),
  modalIcon: document.querySelector('.modal-icon'),
  modalTitle: document.getElementById('modal-title'),
  modalMessage: document.getElementById('modal-message'),
  modalWarning: document.getElementById('modal-warning'),
  modalDetails: document.getElementById('modal-details'),
  modalConfirm: document.getElementById('modal-confirm'),
  modalCancel: document.getElementById('modal-cancel'),
  modalClose: document.getElementById('modal-close'),
  toastContainer: document.getElementById('toast-container'),
};

// Line icons drawn on a 24px grid; they take the text color
const svg = body => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${body}</svg>`;
const ICONS = {
  eject: svg('<path d="M12 5.5 5.5 14h13L12 5.5Z" fill="currentColor"/><path d="M5.5 18h13" stroke-width="2.4"/>'),
  refresh: svg('<path d="M19.5 10.5A7.5 7.5 0 0 0 6 6.8L4.5 8.5"/><path d="M4.5 4.5v4h4"/><path d="M4.5 13.5A7.5 7.5 0 0 0 18 17.2l1.5-1.7"/><path d="M19.5 19.5v-4h-4"/>'),
  search: svg('<circle cx="11" cy="11" r="6.5"/><path d="m20 20-4.2-4.2"/>'),
  sun: svg('<circle cx="12" cy="12" r="4"/><path d="M12 2.5v2M12 19.5v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2.5 12h2M19.5 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>'),
  moon: svg('<path d="M20 14.6A8 8 0 1 1 9.4 4a6.5 6.5 0 0 0 10.6 10.6Z"/>'),
  chevron: svg('<path d="m9 5.5 6.5 6.5L9 18.5"/>'),
  chevronUp: svg('<path d="m5.5 15 6.5-6.5 6.5 6.5"/>'),
  close: svg('<path d="M6.5 6.5l11 11M17.5 6.5l-11 11"/>'),
  drive: svg('<rect x="2.5" y="7" width="19" height="10" rx="2.5"/><path d="M6 12h6"/><circle cx="17.2" cy="12" r="1.1" fill="currentColor" stroke="none"/>'),
  internal: svg('<rect x="4" y="5" width="16" height="11" rx="1.8"/><path d="M2.5 19h19"/>'),
  ai: svg('<path d="M10.5 3.5 12.3 8l4.5 1.8-4.5 1.8-1.8 4.5-1.8-4.5L4.2 9.8 8.7 8l1.8-4.5Z"/><path d="M18 14.5l.9 2.1 2.1.9-2.1.9-.9 2.1-.9-2.1-2.1-.9 2.1-.9.9-2.1Z"/>'),
  dev: svg('<path d="m8.5 8-4 4 4 4"/><path d="m15.5 8 4 4-4 4"/><path d="m13.5 5.5-3 13"/>'),
  terminal: svg('<rect x="3" y="4.5" width="18" height="15" rx="2.5"/><path d="m7 9.5 3 2.5-3 2.5"/><path d="M12.5 15H17"/>'),
  app: svg('<rect x="4" y="4" width="7" height="7" rx="2"/><rect x="13" y="4" width="7" height="7" rx="2"/><rect x="4" y="13" width="7" height="7" rx="2"/><rect x="13" y="13" width="7" height="7" rx="2"/>'),
  system: svg('<circle cx="12" cy="12" r="2.8"/><path d="M12 3.5v2.2M12 18.3v2.2M20.5 12h-2.2M5.7 12H3.5M18 6l-1.6 1.6M7.6 16.4 6 18M18 18l-1.6-1.6M7.6 7.6 6 6"/><circle cx="12" cy="12" r="6.2"/>'),
  check: svg('<circle cx="12" cy="12" r="8.5"/><path d="m8.3 12.3 2.5 2.5 5-5.3"/>'),
  alert: svg('<path d="M10.4 4.3 2.9 17.4A1.9 1.9 0 0 0 4.5 20.2h15a1.9 1.9 0 0 0 1.6-2.8L13.6 4.3a1.9 1.9 0 0 0-3.2 0Z"/><path d="M12 9.5v4.2"/><path d="M12 17h.01"/>'),
  lock: svg('<rect x="5" y="10.5" width="14" height="10" rx="2.5"/><path d="M8.2 10.5V8a3.8 3.8 0 0 1 7.6 0v2.5"/>'),
  info: svg('<circle cx="12" cy="12" r="8.5"/><path d="M12 11v5"/><path d="M12 8h.01"/>'),
  copy: svg('<rect x="8.5" y="8.5" width="11" height="11" rx="2.5"/><path d="M15.5 8.5V6.5a2 2 0 0 0-2-2h-7a2 2 0 0 0-2 2v7a2 2 0 0 0 2 2h2"/>'),
  folder: svg('<path d="M3.5 7.5a2 2 0 0 1 2-2h3.8l2 2h7.2a2 2 0 0 1 2 2v7.5a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2v-9.5Z"/>'),
  stop: svg('<circle cx="12" cy="12" r="8.5"/><path d="m9 9 6 6M15 9l-6 6"/>'),
};

const TRANSFER_ICON = svg('<path d="M4 8.5h11.5"/><path d="m12.5 5 3.5 3.5-3.5 3.5"/><path d="M20 15.5H8.5"/><path d="m11.5 12-3.5 3.5 3.5 3.5"/>');

// Work that breaks when it is cut short. It is never quit in bulk and blocks an eject.
const WORK_ICONS = { copy: TRANSFER_ICON, vm: ICONS.internal, image: ICONS.drive };
const CATEGORY_ICONS = { ...WORK_ICONS, ai: ICONS.ai, dev: ICONS.dev, terminal: ICONS.terminal, app: ICONS.app, system: ICONS.system };

// How a process holds the disk, from the most to the least serious
const KIND_PRIORITY = ['database', 'program', 'mapped', 'file', 'directory', 'cwd'];

const KIND_LABELS = {
  cwd: 'Working directory',
  program: 'Runs from this disk',
  mapped: 'Loaded in memory',
  database: 'Open database',
  directory: 'Open folder',
  file: 'Open file',
  system: 'macOS service',
  copy: 'Still copying',
  vm: 'Running VM',
  image: 'Attached image',
  self: 'Runs SafeEject',
};

const KIND_SHORT = {
  cwd: 'folder in use', program: 'program', mapped: 'mapped', database: 'database', directory: 'folder', file: 'file',
};

// Static, trusted markup: these strings never contain data from the scan
const HINTS = {
  cwdTerminal: 'This shell is sitting in a folder on this disk. Run <code>cd ~</code> in that tab, or close the tab. No need to quit anything.',
  cwd: 'It was started from a folder on this disk and holds that folder until it exits. Quit it when you are done, or start it from another folder.',
  program: 'The program itself runs from this disk, so it has to quit before the disk can be ejected.',
  mapped: 'It has a file from this disk loaded in memory. Quitting it frees the disk.',
  database: 'It has a database open on this disk. Quit it normally so it can finish writing. Force quitting can corrupt the database.',
  directory: 'It is watching or reading a folder on this disk, which is usually an editor, file watcher or indexer. Quitting it frees the disk.',
  file: 'It has a file open on this disk. Close the file in the app, or quit the app.',
  system: 'A macOS service. It lets go of the disk by itself when you eject, so you can leave it alone.',
  copy: 'Stopping it now leaves incomplete files behind.',
  vm: 'Stopping it from here is like pulling the plug on that computer.',
  image: 'Its file is stored on this disk, so this disk stays busy until the image is ejected.',
};

// --- HELPERS ---

function readSavedTheme() {
  try {
    const theme = localStorage.getItem(THEME_KEY);
    return theme === 'light' || theme === 'dark' ? theme : null;
  } catch {
    return null;
  }
}

function systemTheme() {
  return globalThis.matchMedia?.('(prefers-color-scheme: light)')?.matches ? 'light' : 'dark';
}

// A screen reader reads the status again whenever its text is replaced
function setText(node, text) {
  if (node.textContent !== text) node.textContent = text;
}

function escapeHtml(value) {
  const replacements = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
  return String(value).replace(/[&<>"']/g, char => replacements[char]);
}

function plural(count, word, ending = 'es') {
  return `${count} ${word}${count === 1 ? '' : ending}`;
}

function canEject(vol) {
  return vol && !vol.is_system_root && vol.mount_point !== '/' && (vol.is_ejectable || vol.is_external);
}

// Why nothing can be done with a disk right now, or '' when it can
function diskProblem(volumePath) {
  if (!state.selectedVolume || state.selectedVolume.mount_point !== volumePath) return 'That disk is no longer selected.';
  if (state.lockStatus === 'error') return `The scan couldn't finish: ${state.lockError}`;
  if (state.lockStatus !== 'ready') return "The disk hasn't been scanned yet.";
  return '';
}

function blockedReason(volumePath) {
  if (state.actionInProgress) return 'Another action is still running. Try again when it finishes.';
  return diskProblem(volumePath);
}

// A background rescan doesn't get in the way: actions wait for it in startAction()
function canAct(volumePath = state.selectedVolume?.mount_point) {
  return blockedReason(volumePath) === '';
}

function sayNothingDone(reason, outcome = 'Nothing was done.') {
  const message = `${outcome} ${reason}`;
  showToast(message, 'warning');
  addLog(message, 'warning');
}

// Every action starts here and ends with setActionInProgress(false). The page is marked
// busy before anything is awaited, so a second click can't start the same action twice.
// A running scan is finished first; if the action can't start after it, the reason is shown.
async function startAction(volumePath) {
  if (state.actionInProgress) {
    sayNothingDone(blockedReason(volumePath));
    return false;
  }
  setActionInProgress(true);
  if (state.isLocksLoading) {
    showToast('Finishing the scan first…', 'info');
    addLog('Finishing the scan first…');
    while (state.isLocksLoading) await state.scan;
  }
  const problem = diskProblem(volumePath);
  if (!problem) return true;
  setActionInProgress(false);
  sayNothingDone(problem);
  return false;
}

function sameProcess(a, b) {
  return a.pid === b.pid && a.name === b.name && a.started === b.started;
}

function blockingLocks() {
  return state.locks.filter(lock => !lock.is_system);
}

function isWork(lock) {
  return lock.category_id in WORK_ICONS;
}

// Database servers keep their data in files with all kinds of names
const DATABASE_SERVERS = /^(postgres|mysqld|mariadbd|mongod|redis-server)(?![\w-])/i;

function holdsDatabase(lock) {
  return (lock.kinds || []).includes('database') || DATABASE_SERVERS.test(lock.name);
}

// The extra warning in a force quit dialog, or '' when no database is involved
function databaseWarning(locks) {
  const names = [...new Set(locks.filter(holdsDatabase).map(lock => lock.name))];
  if (names.length === 0) return '';
  return `${names.join(', ')} ${names.length === 1 ? 'has' : 'have'} a database open. A force quit can corrupt it.`;
}

// The program SafeEject was started from: closing it would stop SafeEject as well
function runsThisTool(lock) {
  return lock.runs_work === 'SafeEject';
}

const nfc = path => path.normalize('NFC');

function volumeName(path) {
  const same = v => nfc(v.mount_point) === nfc(path);
  return state.volumes.find(same)?.name || path.split('/').pop();
}

function listNames(names) {
  const quoted = names.map(name => `'${name}'`);
  return quoted.length < 2 ? quoted.join('') : `${quoted.slice(0, -1).join(', ')} and ${quoted[quoted.length - 1]}`;
}

// Names the volume a program uses when that is only another volume of the same disk
function otherVolume(lock) {
  const paths = lock.volumes || [];
  const selected = state.selectedVolume && nfc(state.selectedVolume.mount_point);
  return paths.length === 0 || paths.some(path => nfc(path) === selected) ? '' : volumeName(paths[0]);
}

function alsoEjectsText() {
  const count = state.alsoEjects.length;
  if (count === 0) return '';
  return `${listNames(state.alsoEjects.map(volumeName))} ${count === 1 ? 'is' : 'are'} on the same disk and will be ejected too.`;
}

// Quitting the browser that shows this page would hide how the eject went
function browserWarning(locks) {
  return [...new Set(locks.filter(lock => lock.is_browser && lock.advice && !lock.runs_work).map(lock => lock.advice))].join(' ');
}

// What "Quit All" closes: not the unfinished work, nor what would take it down
function closableLocks() {
  return blockingLocks().filter(lock => !isWork(lock) && !lock.runs_work);
}

function describeLock(lock) {
  const other = otherVolume(lock);
  return `${lock.name} (PID ${lock.pid})${lock.quits_app ? `, quits ${lock.quits_app}` : ''}${other ? `, uses '${other}'` : ''}`;
}

function setActionInProgress(active) {
  state.actionInProgress = active;
  if (active) stopAutoRefresh();
  else startAutoRefresh();
  updateLockStats();
  renderSpotlight();
  renderLocks();
}

function formatBytes(bytes) {
  if (!bytes || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1000)));
  return `${(bytes / Math.pow(1000, i)).toFixed(1)} ${units[i]}`;
}

function originText(lock) {
  const origin = lock.origin || {};
  const parts = [];
  if (origin.parent) parts.push(`started by ${origin.parent}`);
  if (origin.app && origin.app !== lock.name) parts.push(origin.own_app ? `part of ${origin.app}` : `in ${origin.app}`);
  return parts.join(' · ');
}

function lockHint(lock) {
  if (lock.is_system) return { kind: 'system', html: lock.advice ? escapeHtml(lock.advice) : HINTS.system };
  if (isWork(lock)) {
    return { kind: lock.category_id, html: `${escapeHtml(lock.advice || '')} ${HINTS[lock.category_id]}` };
  }
  if (lock.runs_work) {
    return { kind: runsThisTool(lock) ? 'self' : 'copy', html: escapeHtml(lock.advice || '') };
  }
  const kinds = lock.kinds || [];
  let kind = KIND_PRIORITY.find(k => kinds.includes(k)) || 'file';
  // A server that only runs from this disk can keep its data somewhere else
  if (holdsDatabase(lock) && kinds.some(k => k !== 'program')) kind = 'database';
  if (kind === 'cwd') return { kind, html: lock.category_id === 'terminal' ? HINTS.cwdTerminal : HINTS.cwd };
  return { kind, html: `${HINTS[kind]} ${escapeHtml(browserWarning([lock]))}`.trim() };
}

// Dims the volume's own mount path so the part that matters stands out
function pathHtml(path, mountPoint) {
  const root = mountPoint && mountPoint !== '/' ? `${mountPoint}/` : '';
  if (root && path.startsWith(root)) {
    return `<span class="path-root">${escapeHtml(root)}</span>${escapeHtml(path.slice(root.length))}`;
  }
  return escapeHtml(path);
}

function showToast(message, type = 'info') {
  const icons = { success: ICONS.check, error: ICONS.alert, warning: ICONS.alert, info: ICONS.info };
  const toast = document.createElement('div');
  toast.className = `toast ${type}`;
  toast.innerHTML = `<span class="toast-icon">${icons[type] || ICONS.info}</span><div>${escapeHtml(message)}</div>`;
  el.toastContainer.appendChild(toast);

  setTimeout(() => {
    toast.style.opacity = '0';
    toast.style.transform = 'translateY(8px)';
    setTimeout(() => toast.remove(), 300);
  }, 4000);
}

function addLog(message, type = 'info') {
  const time = new Date().toLocaleTimeString();
  const entry = document.createElement('div');
  entry.className = `log-entry ${type}`;
  entry.textContent = `[${time}] ${message}`;
  el.logContent.prepend(entry);
  el.lastActionText.textContent = message;
  el.lastActionDot.className = `status-dot ${type}`;
}

// Alert dialog
let modalAction = null;
// The disk an open dialog says can be unplugged, as made by departed()
let modalGone = null;
function openModal({ title, message, warning, details, confirmText, cancelText, isDanger = true, isNotice = false,
  isSuccess = false, gone = null, onConfirm }) {
  modalGone = gone;
  el.modal.classList.toggle('notice', isNotice);
  el.modal.classList.toggle('success', isSuccess);
  el.modalIcon.innerHTML = isSuccess ? ICONS.check : isNotice ? ICONS.alert : ICONS.eject;
  el.modalCancel.classList.toggle('hidden', isNotice);
  el.modalCancel.textContent = cancelText || 'Cancel';
  el.modalTitle.textContent = title;
  el.modalMessage.textContent = message;
  el.modalWarning.textContent = warning || '';
  el.modalWarning.classList.toggle('hidden', !warning);
  el.modalDetails.textContent = details || '';
  el.modalDetails.style.display = details ? 'block' : 'none';
  el.modalConfirm.textContent = confirmText || 'Confirm';
  el.modalConfirm.className = isDanger ? 'btn btn-danger' : 'btn btn-primary';
  modalAction = onConfirm;
  if (!el.modal.open) el.modal.showModal();
  // Pressing Enter out of habit must not lose anyone's work
  (isDanger ? el.modalCancel : el.modalConfirm).focus();
}

// A message that stays until it is dismissed, unlike a toast
function openNotice({ title, message, details, isSuccess, gone }) {
  openModal({ title, message, details, confirmText: 'OK', isDanger: false, isNotice: true, isSuccess, gone, onConfirm: () => {} });
}

function closeModal() {
  modalAction = null;
  modalGone = null;
  if (el.modal.open) el.modal.close();
}

// --- THEME ---

function applyTheme(theme) {
  state.theme = theme;
  document.documentElement.className = `${theme}-theme`;
  el.themeIcon.innerHTML = theme === 'light' ? ICONS.moon : ICONS.sun;
}

el.btnThemeToggle.addEventListener('click', () => {
  applyTheme(state.theme === 'light' ? 'dark' : 'light');
  try {
    // Going back to the system's own theme also means following it again
    if (state.theme === systemTheme()) localStorage.removeItem(THEME_KEY);
    else localStorage.setItem(THEME_KEY, state.theme);
  } catch {
    // The theme just won't be remembered
  }
});

globalThis.matchMedia?.('(prefers-color-scheme: light)')?.addEventListener?.('change', () => {
  if (!readSavedTheme()) applyTheme(systemTheme());
});

// --- API ---

// SafeEject opens the page with the token of this launch after the "#". It is kept for this
// browser, so a reload or a second tab works too, and taken out of the address bar.
function readSessionToken() {
  const token = /^#([\w-]+)$/.exec(globalThis.location?.hash || '')?.[1];
  try {
    if (!token) return localStorage.getItem('safeeject_token') || '';
    localStorage.setItem('safeeject_token', token);
    history.replaceState(null, '', location.pathname);
  } catch {
    // Without storage the token has to stay in the address
  }
  return token || '';
}

let sessionToken = readSessionToken();
let accessNoticeShown = false;
// Pasting the current address into an old tab only changes the "#" part
globalThis.addEventListener?.('hashchange', () => location.reload());

// Nothing on the page may wait forever for an answer
function withLimit(promise, ms, message, onLimit) {
  const limit = new Promise((_, reject) => {
    setTimeout(() => {
      reject(new Error(message));
      onLimit?.();
    }, ms);
  });
  return Promise.race([promise, limit]);
}

async function requestJson(path, options = {}) {
  // When SafeEject was started again, the tab it opened has saved the new token
  if (state.offline || state.listFailed) sessionToken = readSessionToken() || sessionToken;
  let res;
  try {
    res = await fetch(path, { ...options, headers: { ...options.headers, 'X-SafeEject-Token': sessionToken } });
  } catch (err) {
    if (err.name === 'AbortError') throw err;
    throw Object.assign(new Error("SafeEject isn't running. Start it again in Terminal."), { unreachable: true });
  }
  state.offline = false;
  const data = await res.json();
  if (!res.ok) {
    if (res.status === 403 && !accessNoticeShown) {
      accessNoticeShown = true;
      openNotice({ title: "This page can't use SafeEject", message: data.error });
    }
    throw Object.assign(new Error(data.message || data.error || `HTTP ${res.status}`), { data });
  }
  return data;
}

// An error without an answer from the server gets "unknown": the action may still have
// happened, or still be running.
async function postJson(path, payload) {
  try {
    return await withLimit(requestJson(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }), state.actionLimitMs, "SafeEject didn't answer in time, so the result isn't known. Rescan before you try again.");
  } catch (err) {
    throw Object.assign(err, { unknown: !err.data });
  }
}

async function fetchStatus() {
  try {
    const data = await requestJson('/api/status');
    el.versionTag.textContent = `Version ${data.version}`;
    el.demoBadge.classList.toggle('hidden', !data.demo);
  } catch {
    // The version label is optional
  }
}

function goOffline(err) {
  if (!state.offline) addLog(err.message, 'error');
  state.offline = true;
}

async function fetchVolumes(isBackground = false) {
  // While a disk is being ejected, the list is about to change anyway
  if (isBackground && (state.volumesLoading || state.actionInProgress)) return false;
  const requestId = ++state.volumesRequestId;
  const wasOffline = state.offline;
  state.volumesLoading = true;
  const controller = new AbortController();
  try {
    const data = await withLimit(requestJson('/api/volumes', { signal: controller.signal }),
      unplugPromise() ? state.promiseLimitMs : state.scanLimitMs, "SafeEject didn't answer.", () => controller.abort());
    if (requestId !== state.volumesRequestId || (isBackground && state.actionInProgress)) return false;
    state.volumesError = '';
    state.listFailed = false;
    showVolumes(data.volumes || []);
    if (wasOffline && state.lockStatus === 'error') fetchLocks();
    return true;
  } catch (err) {
    if (requestId !== state.volumesRequestId) return false;
    state.listFailed = true;
    if (modalGone) openNotice({ title: ejectedTitle(modalGone.names), message: CANT_TELL });
    if (state.volumes.length === 0) state.volumesError = err.message;
    if (err.unreachable) {
      goOffline(err);
    } else if (!isBackground) {
      addLog(`Couldn't load disks: ${err.message}`, 'error');
      if (state.volumes.length > 0) showToast("Couldn't load the disk list.", 'error');
    }
    if (state.volumes.length === 0) renderVolumes();
    updateLockStats();
    return false;
  } finally {
    if (requestId === state.volumesRequestId) state.volumesLoading = false;
  }
}

function defaultVolume() {
  return state.volumes.find(v => v.is_external) || state.volumes[0] || null;
}

// Puts a new disk list on the page. The selected disk stays selected; when it is gone,
// the page says so instead of quietly moving on to another disk.
function showVolumes(volumes) {
  const changed = JSON.stringify(volumes) !== JSON.stringify(state.volumes);
  state.volumes = volumes;
  if (modalGone) {
    const { back, isNew } = connectedSince(modalGone, volumes);
    if (back) openNotice({ title: `'${back.name}' is connected again`, message: 'Eject it again before you unplug the cable.' });
    else if (isNew) openNotice({ title: ejectedTitle(modalGone.names), message: MAY_BE_BACK });
  }
  if (state.selectedVolume) {
    const current = volumes.find(v => v.mount_point === state.selectedVolume.mount_point);
    if (!current) {
      showGone(departed([state.selectedVolume], volumes));
    } else if (changed) {
      state.selectedVolume = current;
      renderVolumes();
      renderDiskHeader();
    }
    updateLockStats();
  } else if (state.gone) {
    // Connected again: it's no longer true that it can be unplugged
    const { back, isNew } = connectedSince(state.gone, volumes);
    if (back) {
      addLog(`'${back.name}' is connected again.`);
      return selectVolume(back);
    }
    if (isNew) state.gone.mayBeBack = true;
    renderVolumes();
    updateLockStats();
  } else {
    selectVolume(defaultVolume());
  }
}

function ejectedTitle(names) {
  return `${listNames(names)} ${names.length === 1 ? 'was' : 'were'} ejected`;
}

const UNPLUG_NOW = 'You can unplug the cable now. If another disk uses the same cable, eject that one first.';
const MAY_BE_BACK = "Another disk is connected that wasn't in the list before. If it's the same one, eject it again before you unplug the cable.";
const CANT_TELL = "SafeEject doesn't answer, so this page can't tell whether the disk was connected again.";

// Remembers the volumes of a disk that is gone, by the names they had then, together with
// what else is connected. That is how the disk is noticed when it comes back, even when
// macOS gives it another name because the old one is taken.
function departed(volumes, connected) {
  const paths = volumes.map(v => nfc(v.mount_point));
  return {
    name: volumes[0].name,
    names: volumes.map(v => v.name),
    paths,
    uuids: volumes.map(v => v.uuid).filter(Boolean),
    connected: new Map(connected.filter(v => !paths.includes(nfc(v.mount_point))).map(v => [nfc(v.mount_point), v.uuid])),
  };
}

// Compares a new disk list with what was connected when a disk left. "back" is a volume of
// that disk. Any other new volume can still be on it, such as a partition that wasn't mounted.
function connectedSince(gone, volumes) {
  const isKnown = v => gone.connected.has(nfc(v.mount_point)) && gone.connected.get(nfc(v.mount_point)) === v.uuid;
  const added = volumes.filter(v => !v.is_system_root && !isKnown(v));
  // A path that is free now can be given to the disk that left
  gone.connected = new Map(volumes.filter(v => !added.includes(v)).map(v => [nfc(v.mount_point), v.uuid]));
  const back = added.find(v => gone.paths.includes(nfc(v.mount_point)) || gone.uuids.includes(v.uuid));
  return { back, isNew: added.length > 0 };
}

// The disk the page says can be unplugged right now, or null. As long as there is one, the
// disk list is kept up to date, because the disk can be connected again at any moment.
function unplugPromise() {
  if (modalGone) return modalGone;
  return state.gone?.ejected && !state.gone.mayBeBack && !state.selectedVolume ? state.gone : null;
}

function showGone(gone, ejected = false) {
  state.gone = { ...gone, ejected };
  selectVolume(null);
  el.statusCard.scrollIntoView?.({ block: 'nearest' });
}

function fetchLocks(isBackground = false) {
  if (!state.selectedVolume || (isBackground && state.isLocksLoading)) return Promise.resolve(false);
  state.scan = scanLocks(isBackground);
  return state.scan;
}

async function scanLocks(isBackground) {
  const vol = state.selectedVolume;
  const requestId = ++state.locksRequestId;
  state.locksController?.abort();
  const controller = new AbortController();
  state.locksController = controller;
  state.isLocksLoading = true;
  if (!isBackground) state.unchangedScans = 0;
  // An error stays readable until a background scan has something new to say
  const failedBefore = isBackground && state.lockStatus === 'error' ? state.lockError : null;
  if (state.lockStatus !== 'ready' && failedBefore === null) state.lockStatus = 'loading';
  // Redrawing an unchanged list would swallow a click that is just being made
  const shown = state.lockStatus === 'ready' ? JSON.stringify(state.locks) : null;
  updateLockStats();
  if (shown === null && failedBefore === null) renderLocks();
  const isCurrent = () => requestId === state.locksRequestId
    && state.selectedVolume?.mount_point === vol.mount_point;

  try {
    // Actions wait for the scan, so it must not hang forever
    const data = await withLimit(
      requestJson(`/api/locks?volume=${encodeURIComponent(vol.mount_point)}`, { signal: controller.signal }),
      state.scanLimitMs, 'It took too long. Check that the disk responds, then rescan.', () => controller.abort());
    if (!isCurrent()) return false;
    if (data.volume !== vol.mount_point || !Array.isArray(data.locks)) {
      throw new Error("The scan result doesn't match the selected disk.");
    }
    state.unchangedScans = JSON.stringify(data.locks) === shown ? state.unchangedScans + 1 : 0;
    state.locks = data.locks;
    state.warnings = data.warnings || [];
    state.notes = data.notes || [];
    state.alsoEjects = data.also_ejects || [];
    state.lockStatus = 'ready';
    state.lockError = '';

    if (!isBackground) {
      addLog(`Scanned '${vol.name}': found ${plural(state.locks.length, 'process')}.`);
    }
    return true;
  } catch (err) {
    if (!isCurrent() || err.name === 'AbortError') return false;
    state.locks = [];
    state.lockStatus = 'error';
    state.lockError = err.message;
    state.unchangedScans = err.message === failedBefore ? state.unchangedScans + 1 : 0;
    if (err.unreachable) {
      goOffline(err);
    } else if (!isBackground) {
      addLog(`Scan failed: ${err.message}`, 'error');
    }
    // The disk may have been ejected in Finder or unplugged
    if (failedBefore === null && !err.unreachable) fetchVolumes(true);
    return false;
  } finally {
    if (isCurrent()) {
      state.isLocksLoading = false;
      state.locksController = null;
      updateLockStats();
      if (state.lockStatus !== 'ready' || JSON.stringify(state.locks) !== shown) renderLocks();
    }
  }
}

async function fetchSpotlight(vol) {
  state.spotlight = null;
  renderSpotlight();
  if (!canEject(vol)) return;
  try {
    const data = await requestJson(`/api/spotlight?volume=${encodeURIComponent(vol.mount_point)}`);
    if (state.selectedVolume?.mount_point !== vol.mount_point) return;
    state.spotlight = typeof data.indexing === 'boolean' ? data.indexing : null;
  } catch {
    if (state.selectedVolume?.mount_point !== vol.mount_point) return;
    state.spotlight = null;
  }
  renderSpotlight();
}

async function setSpotlight(vol, enabled) {
  if (state.selectedVolume?.mount_point !== vol.mount_point || state.actionInProgress) {
    sayNothingDone(state.actionInProgress ? blockedReason(vol.mount_point) : diskProblem(vol.mount_point));
    return false;
  }
  setActionInProgress(true);
  try {
    if (enabled === false) addLog(`Turning off Spotlight for '${vol.name}'. macOS may ask for your password.`);
    const data = await postJson('/api/spotlight', { volume: vol.mount_point, enabled });
    if (state.selectedVolume?.mount_point === vol.mount_point) state.spotlight = data.indexing;
    showToast(data.message, 'success');
    addLog(data.message, 'success');
    return true;
  } catch (err) {
    showToast(err.message, 'error');
    addLog(err.message, 'error');
    return false;
  } finally {
    setActionInProgress(false);
  }
}

// Closing the tab leaves SafeEject running in its terminal window; this stops it
async function quitSafeEject() {
  if (state.actionInProgress) return sayNothingDone(blockedReason());
  setActionInProgress(true);
  try {
    await postJson('/api/quit', {});
  } catch (err) {
    showToast(err.message, 'error');
    setActionInProgress(false);
    return;
  }
  // The page stays marked as busy, so it doesn't ask the stopped server for anything
  document.querySelector('.window').innerHTML = listEmpty(ICONS.check, 'SafeEject has stopped', 'You can close this tab now.');
}

async function revealFile(path) {
  try {
    const data = await postJson('/api/reveal', { path });
    addLog(data.message);
  } catch (err) {
    showToast(err.message, 'error');
  }
}

// Returns the server's result, or null when nothing was sent or the request itself failed
async function killProcess(volumePath, lock, force = false) {
  const { pid, started } = lock;
  if (!(await startAction(volumePath))) return null;
  try {
    // The list can be as old as the dialog. By now the program may have let go of the
    // disk, or its PID may belong to something else.
    await fetchLocks(true);
    while (state.isLocksLoading) await state.scan;
    const problem = diskProblem(volumePath)
      || (state.locks.some(l => sameProcess(l, lock)) ? '' : `${lock.name} (PID ${pid}) isn't using this disk anymore.`);
    if (problem) {
      sayNothingDone(problem);
      return null;
    }
    const data = await postJson('/api/kill', { volume: volumePath, pid, force, started });
    showToast(data.message, 'success');
    addLog(data.message, 'success');
    await fetchLocks(true);
    return data;
  } catch (err) {
    showToast(err.message, 'error');
    addLog(`Couldn't close PID ${pid}: ${err.message}`, 'error');
    await fetchLocks(true);
    return err.data?.reason ? err.data : null;
  } finally {
    setActionInProgress(false);
  }
}

const KEEP_WAITING = ' It may still be finishing its work. If you wait, it leaves the list once it has quit.';

async function forceQuitProcess(volumePath, lock) {
  const vol = state.selectedVolume;
  const result = await killProcess(volumePath, lock, true);
  if (result && !result.success) showStuck(vol, [{ ...lock, reason: result.reason, error: result.message }]);
}

// A background service comes back with a new PID each time; its error says how to stop it
function showRestarted(vol, items) {
  openNotice({
    title: items.length === 1 ? `${items[0].name} started again` : `${items.length} programs started again`,
    message: `macOS starts it again each time it quits, so '${vol.name}' is still in use and wasn't ejected.`,
    details: items.map(item => item.error).join('\n'),
  });
}

// Even a force quit can fail, for example when a program waits for a disk that stopped
// responding. Returns false when they have quit after all.
function showStuck(vol, failed) {
  const stuck = diskProblem(vol.mount_point) ? failed
    : failed.filter(item => state.locks.some(lock => lock.pid === item.pid));
  const restarted = failed.filter(item => item.reason === 'restarted');
  if (restarted.length > 0) {
    showRestarted(vol, restarted);
    return true;
  }
  if (stuck.length === 0) return false;
  openNotice({
    title: stuck.length === 1 ? `${stuck[0].name} is still running` : `${stuck.length} programs are still running`,
    message: `The force quit didn't work, so '${vol.name}' wasn't ejected. Don't unplug it yet. `
      + 'If this keeps happening, shut down the Mac and unplug the disk after that.',
    details: stuck.map(item => `${item.name} (PID ${item.pid})${item.error ? `: ${item.error}` : ''}`).join('\n'),
  });
  return true;
}

// Quits one process. A force quit is only offered when it ignored the request; an
// app that is still open may be waiting for an answer about unsaved work.
async function quitProcess(volumePath, lock) {
  const vol = state.selectedVolume;
  const result = await killProcess(volumePath, lock, false);
  if (result?.reason === 'restarted') return showRestarted(vol, [{ name: lock.name, error: result.message }]);
  if (!result || result.success || !state.locks.some(l => l.pid === lock.pid)) return;
  const name = lock.quits_app || lock.name;
  if (result.reason === 'timeout') {
    openModal({
      title: `${lock.name} didn't quit`,
      message: `It ignored the normal quit request. Force quit it? Unsaved work in it will be lost.${holdsDatabase(lock) ? KEEP_WAITING : ''}`,
      warning: databaseWarning([lock]),
      details: `PID ${lock.pid}`,
      confirmText: 'Force Quit',
      cancelText: holdsDatabase(lock) ? 'Keep Waiting' : '',
      onConfirm: () => forceQuitProcess(volumePath, lock),
    });
  } else if (result.reason === 'waiting') {
    openModal({
      title: `${name} hasn't quit yet`,
      message: result.message,
      confirmText: 'Try Again',
      isDanger: false,
      onConfirm: () => quitProcess(volumePath, lock),
    });
  } else {
    openNotice({ title: `${name} is still open`, message: result.message });
  }
}

// Closes the given processes and nothing else: those are the ones the user agreed to.
// Returns the server's result, or null when the request itself failed.
async function killAllProcesses(volumePath, force, locks) {
  if (volumePath === '/' || !(await startAction(volumePath))) return null;
  try {
    addLog(`${force ? 'Force quitting' : 'Quitting'} ${plural(locks.length, 'process')} on '${state.selectedVolume.name}'...`, 'warning');
    const data = await postJson('/api/kill_all', {
      volume: volumePath,
      force,
      pids: locks.map(lock => lock.pid),
      started: Object.fromEntries(locks.filter(lock => lock.started !== undefined).map(lock => [lock.pid, lock.started])),
    });

    if (!data.success && data.message) throw new Error(data.message);

    if (data.killed_count > 0) {
      showToast(`Closed ${plural(data.killed_count, 'process')}.`, 'success');
      addLog(`Closed ${plural(data.killed_count, 'process')}, left ${data.skipped_count} macOS service${data.skipped_count === 1 ? '' : 's'} alone.`, 'success');
    } else if (data.failed_count === 0 && !data.held_count && !data.unapproved_count) {
      showToast('There was nothing to quit.', 'info');
    }
    if (data.unapproved_count > 0) {
      const names = data.unapproved.map(item => `${item.name} (PID ${item.pid})`).join(', ');
      showToast(`Left alone, because it only started using the disk just now: ${names}`, 'warning');
      addLog(`Left alone, not in the list you confirmed: ${names}`, 'warning');
    }
    (data.held || []).forEach(item => addLog(`Left running: ${item.reason}`, 'warning'));
    if (data.failed_count > 0) {
      addLog(`${plural(data.failed_count, 'process')} didn't quit.`, 'warning');
    }

    await fetchLocks(true);
    return data;
  } catch (err) {
    showToast(`Couldn't quit everything: ${err.message}`, 'error');
    await fetchLocks(true);
    return null;
  } finally {
    setActionInProgress(false);
  }
}

async function ejectVolume(volumePath) {
  if (!(await startAction(volumePath))) return false;
  // From here on the selected disk is the one to eject; it was checked just now
  const vol = state.selectedVolume;
  const before = state.volumes;
  try {
    if (!canEject(vol)) {
      sayNothingDone("This disk can't be ejected.");
      return false;
    }
    addLog(`Ejecting '${vol.name}'...`, 'info');
    const data = await postJson('/api/eject', { volume: volumePath });
    // The volume can be gone from the list while the disk itself is still in use
    const ejected = data.success === true;
    const others = data.also_ejected || [];
    const gone = departed([vol, ...others.map(path => before.find(v => nfc(v.mount_point) === nfc(path))
      || { name: volumeName(path), mount_point: path })], before);
    // The log stays, so it doesn't say that the cable can be unplugged
    addLog(ejected ? `${ejectedTitle(gone.names)}.` : data.message, ejected ? 'success' : 'warning');
    const movedOn = state.selectedVolume && ![volumePath, ...others].includes(state.selectedVolume.mount_point);
    if (ejected && !movedOn) showGone(gone, true);
    else if (!movedOn) selectVolume(null);
    if (ejected && movedOn) {
      openNotice({ title: ejectedTitle(gone.names), message: UNPLUG_NOW, isSuccess: true, gone });
    }
    await fetchVolumes();
    if (!ejected) {
      openNotice({
        title: "Don't unplug the disk yet",
        message: data.message,
        details: data.detail ? `macOS said: ${data.detail}` : '',
      });
    }
    return ejected;
  } catch (err) {
    addLog(`Eject failed: ${err.message}`, 'error');
    if (err.unknown) {
      openNotice({
        title: "Don't unplug the disk yet",
        message: `SafeEject got no answer, so it isn't known whether '${vol.name}' was ejected. Don't unplug the cable until the disk is gone from Finder and Disk Utility.`,
        details: err.message,
      });
    }
    await fetchLocks(true);
    if (err.unknown) return false;
    if (err.data?.stage === 'work_in_progress') showWorkNotice(err.data.remaining_locks.filter(isWork));
    else showToast(err.message, 'error');
  } finally {
    setActionInProgress(false);
  }
  return false;
}

function showWorkNotice(work) {
  openNotice({
    title: "The disk can't be ejected yet",
    message: 'Cutting this off could damage files, so SafeEject waits for you to finish it.',
    details: work.map(lock => lock.advice).join('\n'),
  });
}

// After a bulk quit: offers a force quit only for processes that ignored the request.
// Apps that are still open may be asking about unsaved work, so those are never forced,
// and neither is anything that started using the disk in the meantime.
function showUnfinished(result, locks, retry, forceQuit, forceText) {
  const open = result.failed.filter(item => item.reason && item.reason !== 'timeout');
  if (open.length > 0) {
    // Several helpers of one app share a single answer
    const names = [...new Set(open.map(item => item.app || item.name))];
    openModal({
      title: names.length === 1 ? `${names[0]} is still open` : `${names.length} programs are still open`,
      message: 'Nothing was forced. Take care of the following, then try again.',
      details: [...new Set(open.map(item => item.error))].join('\n'),
      confirmText: 'Try Again',
      isDanger: false,
      onConfirm: retry,
    });
    return;
  }
  const pids = result.failed.map(item => item.pid);
  const warning = databaseWarning(locks.filter(lock => pids.includes(lock.pid)));
  openModal({
    title: `${plural(result.failed_count, 'process')} didn't quit`,
    message: `They ignored the normal quit request. ${forceText}? Unsaved work in them will be lost.${warning ? KEEP_WAITING : ''}`,
    warning,
    details: result.failed.map(item => `${item.name} (PID ${item.pid})`).join('\n'),
    confirmText: forceText.includes('eject') ? 'Force Quit & Eject' : 'Force Quit',
    cancelText: warning ? 'Keep Waiting' : '',
    onConfirm: () => forceQuit(pids),
  });
}

async function quitAll(vol, locks) {
  const result = await killAllProcesses(vol.mount_point, false, locks);
  if (result?.failed_count > 0) {
    showUnfinished(result, locks, () => quitAll(vol, locks), async pids => {
      const forced = await killAllProcesses(vol.mount_point, true, locks.filter(lock => pids.includes(lock.pid)));
      if (forced?.failed_count > 0) showStuck(vol, forced.failed);
    }, 'Force quit them');
  }
}

// Ejects after a bulk quit. Something that only just started using the disk was left
// alone, so the user is asked again, now with that in the list. All of this is about the
// disk that was confirmed, even if another one has been selected in the meantime.
function ejectOrAskAgain(vol, result) {
  const problem = diskProblem(vol.mount_point);
  if (problem) {
    sayNothingDone(problem, `'${vol.name}' wasn't ejected.`);
    return false;
  }
  return result.unapproved_count > 0 ? offerEject(vol) : ejectVolume(vol.mount_point);
}

// Quits the given processes, offers a force quit for what's left, then ejects
async function quitAndEject(vol, locks) {
  const result = await killAllProcesses(vol.mount_point, false, locks);
  if (!result) return false;
  if (result.failed_count > 0) {
    showUnfinished(result, locks, () => quitAndEject(vol, locks), async pids => {
      const forced = await killAllProcesses(vol.mount_point, true, locks.filter(lock => pids.includes(lock.pid)));
      if (!forced || (forced.failed_count > 0 && showStuck(vol, forced.failed))) return;
      await ejectOrAskAgain(vol, forced);
    }, 'Force quit them and eject');
    return false;
  }
  return ejectOrAskAgain(vol, result);
}

// The eject button next to a disk in the sidebar, like in Finder
async function ejectFromSidebar(vol) {
  const path = vol.mount_point;
  if (state.actionInProgress) return sayNothingDone(blockedReason(path));
  if (state.selectedVolume?.mount_point !== path) selectVolume(vol);
  // The first scan of a disk has to finish before there is anything to act on
  while (state.selectedVolume?.mount_point === path && state.lockStatus === 'loading' && state.isLocksLoading) {
    await state.scan;
  }
  if (!canAct(path)) return sayNothingDone(blockedReason(path));
  return offerEject(vol);
}

// --- RENDERING ---

function renderVolumes() {
  if (state.volumes.length === 0) {
    el.volumeList.innerHTML = `<div class="sidebar-placeholder">${state.volumesError ? "The disk list couldn't be loaded." : 'No disks found.'}</div>`;
    return;
  }

  // Redrawing the list must not throw a keyboard user back to the top of the page
  const focused = document.activeElement?.dataset?.disk;
  const focusedButton = document.activeElement?.classList.contains('volume-eject') ? '.volume-eject' : '.volume-select';
  el.volumeList.innerHTML = '';
  const groups = [
    ['External', state.volumes.filter(v => v.is_external)],
    ['Internal', state.volumes.filter(v => !v.is_external)],
  ];
  groups.forEach(([label, volumes]) => {
    if (volumes.length === 0) return;
    const heading = document.createElement('div');
    heading.className = 'volume-group';
    heading.textContent = label;
    el.volumeList.appendChild(heading);

    volumes.forEach(vol => {
      const row = document.createElement('div');
      const isSelected = state.selectedVolume?.mount_point === vol.mount_point;
      const percent = Math.max(0, Math.min(100, Number(vol.used_percent) || 0));
      row.className = `volume-row${isSelected ? ' active' : ''}`;
      row.title = vol.mount_point;
      row.innerHTML = `
        <button class="volume-select" data-disk="${escapeHtml(vol.mount_point)}" aria-current="${isSelected}">
          <span class="volume-icon">${vol.is_external ? ICONS.drive : ICONS.internal}</span>
          <span class="volume-info">
            <span class="volume-name">${escapeHtml(vol.name)}</span>
            <span class="volume-bar"><span class="volume-bar-fill${percent > 85 ? ' high' : ''}" style="width: ${percent}%"></span></span>
            <span class="volume-sub">${formatBytes(vol.used_space)} of ${formatBytes(vol.total_size)}</span>
          </span>
        </button>
        ${canEject(vol) ? `<button class="icon-btn small volume-eject" data-disk="${escapeHtml(vol.mount_point)}" title="Eject ${escapeHtml(vol.name)}" aria-label="Eject ${escapeHtml(vol.name)}">${ICONS.eject}</button>` : ''}
      `;

      row.querySelector('.volume-select').addEventListener('click', () => selectVolume(vol));
      row.querySelector('.volume-eject')?.addEventListener('click', () => ejectFromSidebar(vol));
      el.volumeList.appendChild(row);
      if (focused === vol.mount_point) row.querySelector(focusedButton)?.focus();
    });
  });
}

function selectVolume(vol) {
  const changed = state.selectedVolume?.mount_point !== vol?.mount_point;
  if (vol) state.gone = null;
  if (changed || !vol) {
    state.unchangedScans = 0;
    state.locksRequestId++;
    state.locksController?.abort();
    state.locksController = null;
    state.isLocksLoading = false;
    state.locks = [];
    state.notes = [];
    state.alsoEjects = [];
    state.lockStatus = vol ? 'loading' : 'idle';
    state.lockError = '';
    state.warnings = [];
    state.spotlight = null;
    state.expanded = new Set();
    state.autoExpanded = false;
    // A warning such as "Don't unplug the disk yet" stays until it is dismissed
    if (!el.modal.classList.contains('notice')) closeModal();
  }
  state.selectedVolume = vol;
  renderVolumes();
  renderDiskHeader();
  updateLockStats();
  renderSpotlight();
  renderLocks();
  if (vol && changed) {
    const scan = fetchLocks();
    fetchSpotlight(vol);
    return scan;
  }
}

function renderDiskHeader() {
  const vol = state.selectedVolume;
  const { gone } = state;
  el.toolbarTitle.textContent = vol?.name || '';
  el.currentVolumeName.textContent = vol?.name || gone?.name || 'No disk selected';
  el.diskIcon.innerHTML = vol && !vol.is_external ? ICONS.internal : ICONS.drive;
  el.diskMeta.textContent = vol
    ? [vol.is_external ? vol.bus_protocol : 'Internal', vol.fs_type, vol.mount_point].filter(Boolean).join(' · ')
    : gone ? (gone.ejected ? 'Ejected' : 'Not connected') : 'Pick a disk from the list.';
  el.diskUsage.classList.toggle('hidden', !vol);
  if (vol) {
    const percent = Math.max(0, Math.min(100, Number(vol.used_percent) || 0));
    el.usageFill.style.width = `${percent}%`;
    el.usageFill.className = `usage-fill${percent > 85 ? ' high' : ''}`;
    el.usageText.textContent = `${formatBytes(vol.used_space)} of ${formatBytes(vol.total_size)} used`;
  }
}

function renderSpotlight() {
  const indexing = state.spotlight;
  el.spotlightRow.classList.toggle('hidden', typeof indexing !== 'boolean');
  el.spotlightText.textContent = indexing
    ? 'Spotlight is indexing this disk, a common reason it stays busy.'
    : "Spotlight doesn't index this disk.";
  el.btnSpotlight.textContent = indexing ? 'Turn Off Spotlight…' : 'Turn On Spotlight…';
  el.btnSpotlight.disabled = state.actionInProgress;
}

function updateLockStats() {
  const counts = { all: state.locks.length, work: 0, ai: 0, dev: 0, terminal: 0, app: 0, system: 0 };
  state.locks.forEach(lock => {
    const group = isWork(lock) ? 'work' : lock.category_id;
    if (counts[group] !== undefined) {
      counts[group]++;
    }
  });

  Object.entries(counts).forEach(([key, value]) => {
    el.counts[key].textContent = value;
  });
  el.categoryFilters.forEach(btn => btn.classList.toggle('is-empty', counts[btn.dataset.cat] === 0));

  const vol = state.selectedVolume;
  const blocking = blockingLocks().length;
  const closable = closableLocks().length;
  const working = blockingLocks().some(isWork);
  const self = blockingLocks().some(runsThisTool);
  const ejectable = canEject(vol);
  el.btnKillAll.disabled = !canAct() || closable === 0 || vol?.mount_point === '/';
  el.btnSafeEject.disabled = !canAct() || !ejectable;
  el.btnKillAll.classList.toggle('hidden', !ejectable || state.lockStatus !== 'ready' || closable === 0);
  el.btnSafeEject.classList.toggle('hidden', !ejectable || state.lockStatus === 'error');
  el.btnSafeEject.innerHTML = `${ICONS.eject}<span>${blocking > 0 && !working && !self ? 'Quit & Eject' : 'Eject'}</span>`;

  let tone;
  let icon;
  let title;
  let message;
  let button = '';
  if (state.gone?.ejected && !vol) {
    [tone, icon, title, message, button] = state.offline || state.listFailed ? ['neutral', ICONS.drive, ejectedTitle(state.gone.names), CANT_TELL, 'Try Again']
      : state.gone.mayBeBack ? ['neutral', ICONS.drive, ejectedTitle(state.gone.names), MAY_BE_BACK, 'Done']
      : ['ready', ICONS.check, ejectedTitle(state.gone.names), UNPLUG_NOW, 'Done'];
  } else if (state.offline) {
    [tone, icon, title, message, button] = ['error', ICONS.alert, "SafeEject isn't running",
      'Start it again in Terminal. This page needs it to see your disks.', 'Try Again'];
  } else if (!vol && state.volumesError) {
    [tone, icon, title, message, button] = ['error', ICONS.alert, "The disk list couldn't be loaded", state.volumesError, 'Try Again'];
  } else if (!vol && state.gone) {
    [tone, icon, title, message, button] = ['neutral', ICONS.drive, `'${state.gone.name}' is no longer connected`,
      'It was ejected, unmounted or unplugged outside SafeEject.', 'Done'];
  } else if (!vol) {
    [tone, icon, title, message] = ['neutral', ICONS.drive, 'No disk selected', "Pick a disk to see what's keeping it busy."];
  } else if (state.lockStatus === 'error') {
    [tone, icon, title, message] = ['error', ICONS.alert, "The scan couldn't finish", state.lockError];
  } else if (state.lockStatus !== 'ready') {
    [tone, icon, title, message] = ['loading', '<div class="spinner"></div>', `Scanning ${vol.name}…`, 'Looking for apps and processes that use this disk.'];
  } else if (!ejectable) {
    const isSystemDisk = vol.is_system_root || vol.mount_point === '/';
    [tone, icon, title, message] = ['neutral', ICONS.internal, isSystemDisk ? 'This is your system disk' : 'This is an internal disk',
      `It can't be ejected. ${plural(state.locks.length, 'process')} found using it.`];
  } else if (blocking > 0) {
    [tone, icon, title, message] = ['busy', ICONS.lock,
      `${plural(blocking, 'process')} ${blocking === 1 ? 'is' : 'are'} keeping this disk busy`,
      working ? 'Unfinished work is still running from this disk. Finish that before you eject.'
        : self ? 'SafeEject was started from a program that uses this disk. The list says how to free it.'
        : 'Quit them all at once, or use the tip under each one.'];
    if (state.warnings.length > 0) message += ` ${state.warnings.join(' ')}`;
  } else if (state.warnings.length > 0) {
    [tone, icon, title, message] = ['busy', ICONS.alert, 'Nothing found, but not everything could be checked', state.warnings.join(' ')];
  } else {
    [tone, icon, title, message] = ['ready', ICONS.check, 'Ready to eject',
      state.locks.length === 0 ? 'SafeEject found nothing that is using this disk.'
        : `Only macOS services are left. ${state.locks.find(lock => lock.advice)?.advice || 'They let go by themselves.'}`];
  }
  const notes = vol && ejectable && state.lockStatus === 'ready' ? [alsoEjectsText(), ...state.notes].filter(Boolean) : [];
  setText(el.scanNotes, notes.join('\n'));
  el.scanNotes.classList.toggle('hidden', notes.length === 0);
  el.statusCard.className = `status-card tone-${tone}`;
  el.statusIcon.innerHTML = icon;
  setText(el.statusTitle, title);
  setText(el.statusMessage, message);
  setText(el.btnStatus, button);
  el.btnStatus.classList.toggle('hidden', !button);
}

// "Done" on a disk that is gone, "Try Again" when SafeEject doesn't answer
el.btnStatus.addEventListener('click', async () => {
  if (state.gone && !state.selectedVolume && el.btnStatus.textContent === 'Done') {
    state.gone = null;
    selectVolume(defaultVolume());
    return;
  }
  el.btnStatus.disabled = true;
  await fetchVolumes();
  el.btnStatus.disabled = false;
});

function listEmpty(icon, title, message) {
  return `<div class="list-empty"><div class="empty-icon">${icon}</div><h3>${escapeHtml(title)}</h3><p>${escapeHtml(message)}</p></div>`;
}

// The .app bundle a process runs from, or '' when it isn't part of an app
function bundleOf(lock) {
  return /^.*?\/[^/]+\.app(?=\/)/.exec(lock.executable || '')?.[0] || '';
}

// Puts the helpers of one app together, with the app itself when it is in the list too:
// quitting any of them means quitting that app. Returns lists of processes, in order.
function groupLocks(locks) {
  const canJoin = lock => !lock.is_system && !isWork(lock) && lock.can_quit !== false && bundleOf(lock);
  const helped = new Set(locks.filter(lock => canJoin(lock) && lock.quits_app).map(bundleOf));
  const mains = {};
  const isMain = lock => /^\/Contents\/MacOS\/[^/]+$/.test(lock.executable.slice(bundleOf(lock).length));
  locks.filter(lock => canJoin(lock) && !lock.quits_app && isMain(lock))
    .forEach(lock => (mains[bundleOf(lock)] ||= []).push(lock));
  const groups = new Map();
  locks.forEach(lock => {
    const bundle = canJoin(lock) && bundleOf(lock);
    // With two copies of an app open, it isn't clear whose helpers these are
    const joins = helped.has(bundle) && (mains[bundle] || []).length <= 1
      && (lock.quits_app || mains[bundle]?.[0] === lock);
    const key = joins ? bundle : lock;
    groups.set(key, [...(groups.get(key) || []), lock]);
  });
  return [...groups.values()];
}

// What a row stands for: a single process, or an app with its helpers
function rowFor(members) {
  const [first] = members;
  if (members.length === 1) return { ...first, key: first.pid, target: first };
  const target = members.find(lock => !lock.quits_app) || first;
  const app = members.find(lock => lock.quits_app).quits_app;
  return {
    ...target, target, name: app, quits_app: app, key: bundleOf(first),
    kinds: members.flatMap(lock => lock.kinds || []),
    runs_work: members.find(lock => lock.runs_work)?.runs_work,
    advice: (members.find(lock => lock.runs_work) || target).advice,
    volumes: members.flatMap(lock => lock.volumes || []),
  };
}

// The files of one process and what can be done with just that process
function memberMarkup(lock, isGroup, volumePath) {
  const filesHtml = lock.files.map((f, index) => `
    <div class="file-row">
      <span class="file-kind kind-${escapeHtml(f.kind)}">${escapeHtml(KIND_SHORT[f.kind] || f.kind)}</span>
      <span class="file-path" title="${escapeHtml(f.path)}">${pathHtml(f.path, volumePath)}</span>
      <button class="icon-btn small btn-reveal" data-index="${index}" title="Show in Finder" aria-label="Show in Finder">${ICONS.folder}</button>
    </div>`).join('');
  const extraCount = lock.file_count - lock.files.length;
  const extraText = extraCount > 0 ? `<div class="file-more">…and ${extraCount} more</div>` : '';
  return `
    <div class="proc-member">
      ${isGroup ? `<h3 class="member-title">${escapeHtml(lock.name)} · PID ${lock.pid}</h3>` : ''}
      <div class="file-list">
        ${filesHtml}
        ${extraText}
      </div>
      <div class="detail-actions">
        ${lock.pid ? `<button class="link-btn process-pid">${ICONS.copy}Copy PID</button>` : ''}
        ${lock.can_quit === false || runsThisTool(lock) ? '' : lock.is_system
          // macOS services let go by themselves, so quitting them stays out of the way
          ? `<button class="link-btn danger btn-action-terminate" ${canAct() ? '' : 'disabled'}>${ICONS.stop}Quit Anyway…</button>`
          : `<button class="link-btn danger btn-action-force" ${canAct() ? '' : 'disabled'}>${ICONS.stop}Force Quit…</button>`}
      </div>
    </div>`;
}

function renderLocks() {
  if (!state.selectedVolume || state.lockStatus === 'error' || state.lockStatus === 'idle') {
    el.locksContainer.innerHTML = '';
    return;
  }
  if (state.lockStatus !== 'ready') {
    const skeleton = '<div class="skeleton"><div class="skeleton-icon"></div><div class="skeleton-lines"><div class="skeleton-line"></div><div class="skeleton-line short"></div></div></div>';
    el.locksContainer.innerHTML = skeleton.repeat(3);
    return;
  }
  const volumePath = state.selectedVolume.mount_point;
  const query = state.searchQuery.toLowerCase().trim();
  const matches = lock => {
    if (state.activeCategory !== 'all' && (isWork(lock) ? 'work' : lock.category_id) !== state.activeCategory) {
      return false;
    }
    if (query) {
      const matchName = lock.name.toLowerCase().includes(query);
      const matchPid = String(lock.pid).includes(query);
      const matchUser = lock.user.toLowerCase().includes(query);
      const matchFile = lock.files && lock.files.some(f => f.path.toLowerCase().includes(query));
      return matchName || matchPid || matchUser || matchFile;
    }
    return true;
  };
  const groups = groupLocks(state.locks);
  const filtered = groups.filter(members => members.some(matches));

  if (state.locks.length === 0) {
    const path = volumePath.replace(/'/g, "'\\''");
    el.locksContainer.innerHTML = listEmpty(state.warnings.length ? ICONS.alert : ICONS.check, 'No programs found',
      canEject(state.selectedVolume)
        ? `Programs of macOS and of other users may not show up here. To include them, run this in Terminal: sudo safe-eject --scan '${path}'`
        : 'The last scan found no process with files open on it.');
    return;
  }
  if (filtered.length === 0) {
    el.locksContainer.innerHTML = listEmpty(ICONS.search, 'No matches', 'Nothing matches your search or filter.');
    return;
  }

  // Open the first row once per disk, so the reason and tip are visible right away
  if (!state.autoExpanded) {
    const first = groups.find(([lock]) => !lock.is_system) || groups[0];
    state.expanded.add(rowFor(first).key);
    state.autoExpanded = true;
  }

  el.locksContainer.innerHTML = '';
  filtered.forEach(members => {
    const card = document.createElement('div');
    const isGroup = members.length > 1;
    const lock = rowFor(members);
    const expanded = state.expanded.has(lock.key);
    card.className = `proc${expanded ? ' expanded' : ''}`;

    const hint = lockHint(lock);
    const origin = originText(lock);
    const category = CATEGORY_ICONS[lock.category_id] ? lock.category_id : 'app';
    const canQuit = lock.can_quit !== false && !runsThisTool(lock);
    const closesPage = browserWarning([lock]);
    const needsConfirm = isWork(lock) || lock.runs_work || closesPage;
    const quitLabel = `Quit${lock.quits_app ? ` ${lock.quits_app}` : ''}${needsConfirm ? '…' : ''}`;
    const other = otherVolume(lock);
    const sub = (isGroup ? [plural(members.length, 'process'), lock.category_label, lock.user]
      : [origin, lock.category_label, lock.pid ? `PID ${lock.pid}` : '', lock.user])
      .concat(other ? `uses '${other}' on the same disk` : '').filter(Boolean).join(' · ');
    const memberHtml = members.map(member => memberMarkup(member, isGroup, volumePath)).join('');

    card.innerHTML = `
      <div class="proc-row">
        <button class="proc-disclosure" aria-expanded="${expanded}" aria-label="Show details">${ICONS.chevron}</button>
        <div class="proc-icon cat-${category}">${CATEGORY_ICONS[category]}</div>
        <div class="proc-main">
          <div class="proc-title">
            <span class="proc-name" title="${escapeHtml(lock.executable || lock.name)}">${escapeHtml(lock.name)}</span>
            <span class="reason-tag kind-${hint.kind}">${KIND_LABELS[hint.kind]}</span>
          </div>
          <div class="proc-sub">${escapeHtml(sub)}</div>
        </div>
        <div class="proc-actions">
          ${lock.is_system || !canQuit ? '' : `<button class="btn btn-secondary btn-small btn-action-terminate" ${canAct() ? '' : 'disabled'}>${escapeHtml(quitLabel)}</button>`}
        </div>
      </div>
      <div class="proc-detail">
        <p class="proc-hint">${hint.html}</p>
        ${memberHtml}
      </div>
    `;

    const row = card.querySelector('.proc-row');
    const disclosure = card.querySelector('.proc-disclosure');
    const toggle = () => {
      const open = !state.expanded.has(lock.key);
      if (open) state.expanded.add(lock.key);
      else state.expanded.delete(lock.key);
      card.classList.toggle('expanded', open);
      disclosure.setAttribute?.('aria-expanded', String(open));
    };
    row.addEventListener('click', event => {
      if (event.target.closest?.('.proc-actions')) return;
      toggle();
    });

    card.querySelector('.btn-action-terminate')?.addEventListener('click', () => {
      if (!canAct(volumePath)) return sayNothingDone(blockedReason(volumePath));
      if (lock.is_system) {
        openModal({
          title: 'Quit a macOS service?',
          message: `'${lock.name}' is part of macOS, and quitting it can cause brief glitches. ${lock.advice || 'It lets go of the disk by itself when you eject.'}`,
          details: `PID ${lock.pid}`,
          confirmText: 'Quit Anyway',
          onConfirm: () => killProcess(volumePath, lock.target, false),
        });
      } else if (closesPage) {
        openModal({
          title: `Quit ${lock.quits_app || lock.name}?`,
          message: closesPage,
          confirmText: 'Quit',
          onConfirm: () => quitProcess(volumePath, lock.target),
        });
      } else if (needsConfirm) {
        openModal({
          title: `Quit ${lock.quits_app || lock.name} before it's done?`,
          message: isWork(lock) ? `${lock.advice} ${HINTS[lock.category_id]}`
            : `${lock.advice} Stopping it now can leave incomplete files behind.`,
          details: `PID ${lock.pid}`,
          confirmText: 'Quit Anyway',
          onConfirm: () => quitProcess(volumePath, lock.target),
        });
      } else {
        quitProcess(volumePath, lock.target);
      }
    });

    const parts = isGroup ? card.querySelectorAll('.proc-member') : [card];
    members.forEach((member, index) => {
      const part = parts[index];
      part.querySelector('.file-list').addEventListener('click', event => {
        const button = event.target.closest?.('.btn-reveal');
        const file = button && member.files[Number(button.dataset.index)];
        if (file) revealFile(file.path);
      });

      part.querySelector('.process-pid')?.addEventListener('click', async () => {
        try {
          await globalThis.navigator.clipboard.writeText(String(member.pid));
          showToast(`Copied PID ${member.pid}.`, 'info');
        } catch {
          showToast("Couldn't copy to the clipboard.", 'error');
        }
      });

      part.querySelector('.btn-action-force')?.addEventListener('click', () => {
        if (!canAct(volumePath)) return sayNothingDone(blockedReason(volumePath));
        openModal({
          title: `Force quit ${member.name}?`,
          message: `It will be stopped immediately. ${isWork(member) ? HINTS[member.category_id] : 'Unsaved work in it will be lost.'}`,
          warning: databaseWarning([member]),
          details: `PID ${member.pid}`,
          confirmText: 'Force Quit',
          onConfirm: () => forceQuitProcess(volumePath, member),
        });
      });
    });

    el.locksContainer.appendChild(card);
  });
}

// --- ACTIONS ---

// Ejects a disk nothing is using, or asks first. The disk is always named by the caller:
// after waiting for something, the selected disk can be a different one.
function offerEject(vol) {
  if (!canEject(vol)) return;
  if (!canAct(vol.mount_point)) return sayNothingDone(blockedReason(vol.mount_point));
  const blocking = blockingLocks();
  const work = blocking.filter(isWork);

  if (work.length > 0) return showWorkNotice(work);

  const own = blocking.filter(runsThisTool);
  if (own.length > 0) {
    return openNotice({
      title: "The disk can't be ejected yet",
      message: 'SafeEject itself would stop if it closed this, so nothing was closed.',
      details: own.map(lock => lock.advice).join('\n'),
    });
  }

  if (blocking.length === 0) {
    if (state.alsoEjects.length === 0) return ejectVolume(vol.mount_point);
    return openModal({
      title: `Eject ${plural(state.alsoEjects.length + 1, 'volume', 's')}?`,
      message: alsoEjectsText(),
      details: [vol.name, ...state.alsoEjects.map(volumeName)].join('\n'),
      confirmText: 'Eject All',
      isDanger: false,
      onConfirm: () => ejectVolume(vol.mount_point),
    });
  }
  openModal({
    title: `Quit ${plural(blocking.length, 'process')} and eject?`,
    message: `These are still using '${vol.name}'. SafeEject will ask them to quit, then eject the disk. Apps can still ask you to save your work. ${alsoEjectsText()}`.trim(),
    warning: browserWarning(blocking),
    details: blocking.map(describeLock).join('\n'),
    confirmText: 'Quit & Eject',
    isDanger: false,
    onConfirm: () => quitAndEject(vol, blocking),
  });
}

function handleSafeEjectClick() {
  return offerEject(state.selectedVolume);
}

el.btnSafeEject.addEventListener('click', handleSafeEjectClick);

el.btnKillAll.addEventListener('click', () => {
  const vol = state.selectedVolume;
  const closable = closableLocks();
  if (!vol || vol.mount_point === '/' || closable.length === 0) return;
  if (!canAct()) return sayNothingDone(blockedReason(vol.mount_point));
  const spared = blockingLocks().filter(lock => !closable.includes(lock));
  const leftAlone = [spared.some(lock => !runsThisTool(lock)) && 'unfinished work',
    spared.some(runsThisTool) && 'the program SafeEject runs in', 'macOS services'].filter(Boolean).join(', ')
    .replace(/, ([^,]*)$/, ' and $1').replace(/^[ut]/, letter => letter.toUpperCase()) + ' are left alone.';
  // macOS doesn't always tell which program a virtual machine belongs to
  const vmNote = blockingLocks().some(lock => lock.category_id === 'vm')
    ? ' If one of these runs the virtual machine, shut that down first.' : '';

  openModal({
    title: `Quit ${plural(closable.length, 'process')}?`,
    message: `These will be asked to quit so '${vol.name}' is free. ${leftAlone}${vmNote}`,
    warning: browserWarning(closable),
    details: closable.map(describeLock).join('\n'),
    confirmText: 'Quit All',
    onConfirm: () => quitAll(vol, closable),
  });
});

el.btnSpotlight.addEventListener('click', () => {
  const vol = state.selectedVolume;
  if (!vol || typeof state.spotlight !== 'boolean' || state.actionInProgress) return;
  const turnOff = state.spotlight;
  openModal({
    title: turnOff ? `Turn off Spotlight for '${vol.name}'?` : `Turn Spotlight back on for '${vol.name}'?`,
    message: turnOff
      ? "Spotlight indexing often keeps a disk busy. Turning it off stops macOS from indexing this disk, so its files won't show up in Spotlight search. macOS may ask for your password."
      : 'macOS will index this disk again so its files show up in Spotlight search. macOS may ask for your password.',
    confirmText: turnOff ? 'Turn Off' : 'Turn On',
    isDanger: false,
    onConfirm: () => setSpotlight(vol, !turnOff),
  });
});

document.getElementById('btn-quit').addEventListener('click', quitSafeEject);

el.btnRefreshVolumes.addEventListener('click', async () => {
  if (await fetchVolumes()) showToast('Disks reloaded.', 'info');
});

el.btnRefreshLocks.addEventListener('click', async () => {
  if (await fetchLocks()) showToast('Rescanned.', 'info');
});

el.filterSearch.addEventListener('input', (e) => {
  state.searchQuery = e.target.value;
  renderLocks();
});

el.categoryFilters.forEach(btn => {
  btn.addEventListener('click', () => {
    el.categoryFilters.forEach(b => {
      b.classList.toggle('active', b === btn);
      b.setAttribute('aria-pressed', String(b === btn));
    });
    state.activeCategory = btn.dataset.cat;
    renderLocks();
  });
});

// Live mode
function renderLiveStatus() {
  const paused = !state.autoRefresh;
  el.statusText.textContent = paused ? 'Paused' : 'Live';
  el.btnAutoRefresh.classList.toggle('paused', paused);
  el.btnAutoRefresh.title = paused ? 'Resume rescanning' : 'Rescanning every few seconds. Click to pause.';
}

el.btnAutoRefresh.addEventListener('click', () => {
  state.autoRefresh = !state.autoRefresh;
  renderLiveStatus();
  if (state.autoRefresh) startAutoRefresh();
  showToast(state.autoRefresh ? 'Live mode on.' : 'Live mode paused.', 'info');
});

function startAutoRefresh() {
  stopAutoRefresh();
  // Don't run lsof every few seconds for a tab nobody is looking at
  if (state.actionInProgress || document.hidden) return;
  state.unchangedScans = 0;
  state.refreshTimer = setInterval(refreshTick, state.refreshIntervalMs);
}

// Every 4th tick looks for connected and removed disks. The selected disk is scanned on
// every tick, but only on those once nothing has changed for a while. A disk that can't
// be ejected is only scanned when it is selected or by hand.
function refreshTick() {
  // Even when paused or behind a dialog: this one is about pulling a cable
  if (unplugPromise()) return fetchVolumes(true);
  // An open dialog lists what it is about to act on, so that list has to hold still
  if (!state.autoRefresh || modalAction) return;
  state.refreshTicks++;
  const isSlowTick = state.refreshTicks % 4 === 0;
  if (isSlowTick) fetchVolumes(true);
  if (canEject(state.selectedVolume) && !state.offline && (isSlowTick || state.unchangedScans < 5)) fetchLocks(true);
}

function stopAutoRefresh() {
  if (state.refreshTimer) {
    clearInterval(state.refreshTimer);
    state.refreshTimer = null;
  }
}

document.addEventListener('visibilitychange', () => {
  if (document.hidden) {
    stopAutoRefresh();
  } else if (!state.actionInProgress) {
    startAutoRefresh();
    if (unplugPromise()) {
      fetchVolumes(true);
    } else if (state.autoRefresh && !modalAction) {
      fetchVolumes(true);
      if (canEject(state.selectedVolume)) fetchLocks(true);
    }
  }
});

el.logToggle.addEventListener('click', () => {
  const open = el.logContent.classList.toggle('open');
  el.logToggle.setAttribute('aria-expanded', String(open));
  el.drawerArrow.classList.toggle('open');
});

el.modalConfirm.addEventListener('click', () => {
  const action = modalAction;
  closeModal();
  if (action) action();
});
el.modalCancel.addEventListener('click', closeModal);
el.modalClose.addEventListener('click', closeModal);
// The browser closes the dialog itself when Escape is pressed
el.modal.addEventListener('close', () => {
  if (!el.modal.open) modalAction = modalGone = null;
});
el.modal.addEventListener('click', event => {
  if (event.target === el.modal) closeModal();
});

// Static icons in the page markup
document.querySelectorAll('[data-icon]').forEach(node => {
  node.innerHTML = ICONS[node.dataset.icon] || '';
});

// --- START ---

applyTheme(state.theme);
fetchStatus();
fetchVolumes();
startAutoRefresh();
