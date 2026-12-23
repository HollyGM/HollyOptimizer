const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, '..', 'gui', 'app.js'), 'utf8');

function sourceBetween(start, end) {
    const from = source.indexOf(start);
    const to = source.indexOf(end, from);
    assert.ok(from >= 0 && to > from, `GUI functions must exist: ${start}`);
    return source.slice(from, to);
}

const functionsUnderTest = [
    sourceBetween('function startOperationTracking(', 'async function reportScanIssues('),
    sourceBetween('async function scanLargeFiles(', 'async function cleanSelectedLargeFiles('),
    sourceBetween('async function scanDuplicates(', 'async function cleanSelectedDuplicates('),
].join('\n');

function deferred() {
    let resolve;
    let reject;
    const promise = new Promise((ok, fail) => { resolve = ok; reject = fail; });
    return { promise, resolve, reject };
}

function makeHarness(operation, apiScan) {
    const elements = new Map();
    const intervals = new Map();
    let nextInterval = 0;
    let progress = { active: false, cancelled: false, processed: 17, message: 'Concluído' };
    const element = id => {
        if (!elements.has(id)) {
            elements.set(id, {
                disabled: false,
                hidden: true,
                value: '100',
                innerHTML: '',
                textContent: '',
                classList: { add() {}, remove() {} },
                setAttribute(name, value) { this[name] = value; },
            });
        }
        return elements.get(id);
    };
    const buttonId = operation === 'large_files' ? 'btn-scan-large' : 'btn-scan-duplicates';
    const context = vm.createContext({
        document: {
            getElementById: element,
            querySelector: element,
        },
        loaderProgress: element('loader-progress'),
        cancelOperationBtn: element('btn-cancel-operation'),
        window: { pywebview: { api: {
            get_operation_progress: async () => ({ ...progress }),
            scan_large_files: apiScan,
            scan_duplicates: apiScan,
        } } },
        setInterval(callback) {
            intervals.set(++nextInterval, callback);
            return nextInterval;
        },
        clearInterval(id) { intervals.delete(id); },
        showLoader() {},
        hideLoader() {},
        reportScanIssues: async () => {},
        showToast() {},
        escapeHtml: value => String(value),
    });
    vm.runInContext(`
        let activeOperation = null;
        let operationProgressTimer = null;
        let trackedOperationButton = null;
        let scannedLargeFiles = [];
        let scannedDuplicates = [];
        ${functionsUnderTest}
    `, context);
    return {
        element,
        buttonId,
        intervals,
        active: () => vm.runInContext('activeOperation', context),
        run: () => vm.runInContext(
            operation === 'large_files' ? 'scanLargeFiles()' : 'scanDuplicates()', context
        ),
        setProgress(next) { progress = next; },
        async poll() { await Promise.all([...intervals.values()].map(callback => callback())); },
    };
}

// Allow the initial progress request to settle while the scan remains pending.
const settle = () => new Promise(resolve => setImmediate(resolve));

for (const operation of ['large_files', 'duplicates']) {
    test(`${operation}: previous completion cannot finish the new scan`, async () => {
        const scan = deferred();
        const harness = makeHarness(operation, () => scan.promise);
        const running = harness.run();
        await settle();

        assert.equal(harness.active(), operation);
        assert.equal(harness.element(harness.buttonId).disabled, true);
        assert.equal(harness.element('loader-progress').hidden, false);
        assert.equal(harness.element('loader-progress').textContent, 'Iniciando varredura…');
        assert.equal(harness.element('btn-cancel-operation').hidden, false);
        assert.equal(harness.intervals.size, 1);

        harness.setProgress({ active: true, cancelled: false, processed: 42, message: 'Examinando arquivos' });
        await harness.poll();
        assert.equal(harness.element('loader-progress').textContent, 'Examinando arquivos · 42');

        // Polling completion can arrive before the main API promise resolves.
        harness.setProgress({ active: false, cancelled: false, processed: 42, message: 'Concluído' });
        await harness.poll();
        assert.equal(harness.active(), operation);
        assert.equal(harness.element(harness.buttonId).disabled, true);
        assert.equal(harness.element('btn-cancel-operation').hidden, false);

        scan.resolve([]);
        await running;
        assert.equal(harness.active(), null);
        assert.equal(harness.element(harness.buttonId).disabled, false);
        assert.equal(harness.element('loader-progress').hidden, true);
        assert.equal(harness.element('btn-cancel-operation').hidden, true);
        assert.equal(harness.intervals.size, 0);
    });

    test(`${operation}: a fast scan releases tracking without observing active progress`, async () => {
        const harness = makeHarness(operation, async () => []);
        await harness.run();
        assert.equal(harness.active(), null);
        assert.equal(harness.element(harness.buttonId).disabled, false);
        assert.equal(harness.element('btn-cancel-operation').hidden, true);
        assert.equal(harness.intervals.size, 0);
    });

    test(`${operation}: a rejected scan releases tracking`, async () => {
        const scan = deferred();
        const harness = makeHarness(operation, () => scan.promise);
        const running = harness.run();
        await settle();
        scan.reject(new Error('Simulated scan failure'));
        await running;
        assert.equal(harness.active(), null);
        assert.equal(harness.element(harness.buttonId).disabled, false);
        assert.equal(harness.element('btn-cancel-operation').hidden, true);
        assert.equal(harness.intervals.size, 0);
    });
}

function makeDuplicateTable() {
    const groups = [
        { id: 'large', name: 'Bravo.txt', size: 2 * 1024 * 1024 },
        { id: 'tiny', name: 'Zulu.txt', size: 100 },
        { id: 'medium', name: 'Alpha.txt', size: 10 * 1024 },
    ];
    const rows = [];
    for (const group of groups) {
        rows.push({
            id: `${group.id}:header`,
            dataset: { groupName: group.name, groupSize: String(group.size) },
            classList: { contains: name => name === 'dup-header-row' },
            // Hash headers have only two cells because their cells span columns.
            children: [{ textContent: 'Conjunto Duplicado' }, { textContent: `SHA-256: ${group.id}` }],
        });
        for (const [index, name] of [group.name, `Copy-${group.name}`].entries()) {
            rows.push({
                id: `${group.id}:copy${index}`,
                dataset: {},
                classList: { contains: () => false },
                keeper: index === 0,
                checkboxValue: `${group.id}:${index}`,
                children: [
                    { textContent: '' },
                    { textContent: name },
                    { textContent: `${group.size} B` },
                ],
            });
        }
    }
    const tbody = {
        children: rows,
        querySelectorAll: () => rows,
        appendChild(row) {
            const index = rows.indexOf(row);
            if (index >= 0) rows.splice(index, 1);
            rows.push(row);
        },
    };
    const table = { id: 'duplicates-table', querySelector: () => tbody };
    const headers = ['name', 'size'].map(type => {
        const listeners = new Map();
        return {
            dataset: { sort: type },
            icon: { textContent: '▼' },
            closest: () => table,
            querySelector() { return this.icon; },
            addEventListener(name, listener) { listeners.set(name, listener); },
            click() { listeners.get('click')(); },
        };
    });
    const parentNode = {
        children: headers,
        querySelectorAll: () => headers.map(header => header.icon),
    };
    headers.forEach(header => { header.parentNode = parentNode; });
    const context = vm.createContext({ document: {
        querySelectorAll: selector => selector === 'th[data-sort]' ? headers : [],
    } });
    vm.runInContext(sourceBetween('function sortDuplicateGroups(', "document.addEventListener('DOMContentLoaded', setupTableInteractions);"), context);
    vm.runInContext('setupTableInteractions()', context);
    return { rows, headers, groups };
}

for (const [type, ascending] of [
    ['name', ['medium', 'large', 'tiny']],
    ['size', ['tiny', 'medium', 'large']],
]) {
    test(`duplicates: ${type} sorting keeps each hash and preserved copy together`, () => {
        const { rows, headers } = makeDuplicateTable();
        const header = headers.find(item => item.dataset.sort === type);
        const initialCopies = new Map(rows.filter(row => row.checkboxValue).map(row => [row.id, {
            value: row.checkboxValue,
            keeper: row.keeper,
        }]));
        const assertGroups = order => {
            assert.deepEqual(rows.map(row => row.id), order.flatMap(id => [
                `${id}:header`, `${id}:copy0`, `${id}:copy1`,
            ]));
            rows.filter(row => row.checkboxValue).forEach(row => {
                assert.equal(row.checkboxValue, initialCopies.get(row.id).value);
                assert.equal(row.keeper, initialCopies.get(row.id).keeper);
            });
        };

        header.click();
        assertGroups(ascending);
        assert.equal(header.dataset.dir, 'asc');
        assert.equal(header.icon.textContent, '▲');
        header.click();
        assertGroups([...ascending].reverse());
        assert.equal(header.dataset.dir, 'desc');
        assert.equal(header.icon.textContent, '▼');
    });
}

test('junk: a category blocked by its running tool renders disabled with the usage badge', async () => {
    const tbody = { innerHTML: '' };
    const selectAll = { checked: true };
    const cleanButton = { disabled: false, classList: { toggle() {} } };
    const context = vm.createContext({
        document: {
            querySelector: selector => (selector === '#junk-table tbody' ? tbody : null),
            getElementById: id => (id === 'junk-select-all' ? selectAll : cleanButton),
            querySelectorAll: () => [],
        },
        window: { pywebview: { api: { scan_junk: async () => ({
            xcode: {
                name: 'Xcode DerivedData', description: 'Builds', size_bytes: 10, size_human: '10 B',
                count: 1, cleanable: true, blocked: true, blocked_hint: 'Xcode está aberto agora.',
                usage: { state: 'running', label: 'aberto agora', detail: 'Xcode está em execução' },
                skipped: 0, deferred_hint: '',
            },
            npm: {
                name: 'Cache do NPM', description: 'Pacotes', size_bytes: 20, size_human: '20 B',
                count: 2, cleanable: true, blocked: false,
                usage: { state: 'idle', label: 'parado há 5 dias', detail: '' },
                skipped: 0, deferred_hint: '',
            },
            docker: {
                name: 'Docker Data', description: 'Inventário', size_bytes: 30, size_human: '30 B',
                count: 3, cleanable: false, blocked: false, usage: null, skipped: 0, deferred_hint: '',
            },
        }) } } },
        showLoader() {},
        hideLoader() {},
        reportScanIssues: async () => {},
        escapeHtml: value => String(value),
        updateJunkCleanButton() {},
    });
    vm.runInContext(`
        let scannedJunk = {};
        ${sourceBetween('function renderSkippedItems(', 'function updateJunkCleanButton(')}
    `, context);
    await vm.runInContext('scanJunk()', context);

    const rows = tbody.innerHTML.split('<tr>').slice(1);
    assert.equal(rows.length, 3);
    assert.match(rows[0], /value="xcode"[^>]*disabled/);
    assert.match(rows[0], /usage-badge running/);
    assert.match(rows[0], /Xcode está aberto agora\./);
    assert.doesNotMatch(rows[1], /checkbox"[^>]*disabled/);
    assert.match(rows[1], /usage-badge idle/);
    assert.match(rows[2], /value="docker"[^>]*disabled/);
    assert.match(rows[2], /Revisão manual/);
    assert.equal(selectAll.checked, false);
});

test('preserved items are listed with size, reason and escaped names', () => {
    const context = vm.createContext({});
    vm.runInContext([
        sourceBetween('function escapeHtml(', '\n}\n') + '\n}',
        sourceBetween('function renderSkippedItems(', 'async function eraseSimulators('),
        'globalThis.render = renderSkippedItems;',
    ].join('\n'), context);
    assert.equal(context.render({ skipped_items: [] }), '');
    const html = context.render({
        skipped_human: '194.00 GB',
        skipped_items: [
            { name: '<b>x</b>', path: '/a"b', size_human: '194.00 GB', size_known: true, reason: 'contém um aplicativo' },
            { name: 'y', path: '/y', size_human: 'tamanho desconhecido', size_known: false, reason: 'o macOS bloqueou o acesso' },
        ],
    });
    assert.ok(html.includes('194.00 GB, 1 sem tamanho conhecido'));
    assert.ok(html.includes('contém um aplicativo') && html.includes('tamanho desconhecido'));
    assert.ok(!html.includes('<b>x</b>') && !html.includes('/a"b'));
});

test('space map explains the unidentified space and never offers to delete', () => {
    const context = vm.createContext({ formatDateTime: () => '23/12/2026 10:00', formatBytes: value => `${value / 1024 ** 3} GB` });
    vm.runInContext([
        sourceBetween('function escapeHtml(', '\n}\n') + '\n}',
        sourceBetween('const SPACE_ACTIONS', 'function showSpaceMap('),
        'globalThis.render = renderSpaceMap;',
    ].join('\n'), context);
    const html = context.render({
        ts: 1, used_human: '242 GB', system_human: '41 GB', measured_human: '124 GB',
        unidentified_human: '77 GB', denied: 3,
        items: [
            { id: 'ios_install_cache', name: 'Instalações', group_name: 'Categoria', size_human: '9 GB', folders: 1, path: '/a' },
            { id: 'app:x', name: '<i>X</i>', group_name: 'Aplicativo', size_human: '2 GB', folders: 3, path: '/x' },
        ],
    });
    assert.ok(!html.includes('A soma passa'));
    const withCopies = context.render({ ts: 1, items: [{ id: 'x', name: 'X', group_name: 'G', path: '/x', folders: 1, size_human: '9 GB', freeable_human: '<1 GB' }] });
    assert.ok(withCopies.includes('libera &lt;1 GB'));
    const macos = context.render({ ts: 1, items: [{ id: 'system:/System/Volumes/Data/System', name: 'M', group_name: 'G', path: '/x', folders: 1, size_human: '9 GB', freeable_human: '9 GB' }] });
    assert.ok(macos.includes('não apague') && !macos.includes('libera 9 GB'));
    const GB = 1024 ** 3;
    const overlapping = context.render({ ts: 1, items: [], system_bytes: 42 * GB, measured_bytes: 246 * GB, used_bytes: 248 * GB });
    assert.ok(overlapping.includes('A soma passa do espaço em uso em 40 GB'));
    assert.ok(html.includes('Não identificado: 77 GB') && html.includes('3 pasta(s)'));
    assert.ok(html.includes('data-nav="junk-panel"') && html.includes('data-nav="permissions-panel"'));
    assert.ok(html.includes('soma de 3 pastas') && html.includes('data-path="/x"'));
    assert.ok(!html.includes('<i>X</i>') && !/apagar|excluir/i.test(html));
});

test('one-click cleanup never includes blocked, inventory or hand-picked categories', () => {
    const context = vm.createContext({});
    vm.runInContext(sourceBetween('function isAutoFixable(', 'async function runCompleteScan(') + '\nglobalThis.check = isAutoFixable;', context);
    assert.equal(context.check({ cleanable: true, blocked: false, manual_only: false }), true);
    assert.equal(context.check({ cleanable: true, blocked: false, manual_only: true }), false);
    assert.equal(context.check({ cleanable: true, blocked: true }), false);
    assert.equal(context.check({ cleanable: false }), false);
    assert.equal(source.split('isAutoFixable(scannedJunk').length - 1, 3);
    // "Select all" must leave the hand-picked rows alone.
    assert.ok(source.includes('.junk-checkbox:not(:disabled):not([data-manual])'));
    assert.ok(source.includes("data.manual_only ? 'data-manual' : ''"));
});

test('watcher card explains what is missing and alerts can be muted', () => {
    const context = vm.createContext({ formatDateTime: () => '23/12/2026 10:00' });
    vm.runInContext([
        sourceBetween('function escapeHtml(', '\n}\n') + '\n}',
        sourceBetween('function renderWatchAlerts(', 'async function loadWatch('),
        'globalThis.alerts = renderWatchAlerts; globalThis.status = renderWatchStatus;',
    ].join('\n'), context);
    const alerts = context.alerts({ alerts: [
        { item_id: 'goal', name: 'Meta', title: 'Meta', detail: '', nav: '', ts: 1 },
        { item_id: 'app:"x"', name: '<b>X</b>', title: '<b>X</b> cresceu', detail: 'd', nav: '', ts: 1 },
    ] });
    assert.equal(alerts.split('watch-mute').length - 1, 1);
    assert.ok(!alerts.includes('<b>X</b>') && !alerts.includes('data-id="app:"x"'));

    const off = context.status({ enabled: false, supported: false, message: 'Mova o app' });
    assert.ok(off.includes('Desligado') && off.includes('Mova o app'));
    const on = context.status({
        enabled: true, supported: true, last_full: 1, overdue: true, full_disk_access: false,
        notifications: 'denied', muted: [{ id: 'a', name: '<i>A</i>' }],
    });
    for (const text of ['mais de 3 dias', 'Acesso Total ao Disco', 'Notificações', 'Voltar a avisar']) {
        assert.ok(on.includes(text), text);
    }
    assert.ok(!on.includes('<i>A</i>'));
    const blocked = context.status({ enabled: true, blocked: true, last_full: 1 });
    assert.ok(blocked.includes('Itens de Início') && !blocked.includes('Ligado.'));
    const good = context.status({ enabled: true, last_full: 1, full_disk_access: true, notifications: 'allowed' });
    assert.ok(!good.includes('color-warning'));
});

test('the watcher question is asked only once and never when it cannot work', async () => {
    const calls = [];
    const context = vm.createContext({
        showConfirm: async () => { calls.push('ask'); return false; },
        setWatch: async () => calls.push('on'),
        window: { pywebview: { api: { dismiss_watch_question: async () => calls.push('dismiss') } } },
    });
    vm.runInContext('let watchStatus = {};\n'
        + sourceBetween('async function askAboutWatch(', 'async function setWatch(')
        + '\nglobalThis.ask = async status => { watchStatus = status; await askAboutWatch(); };', context);
    for (const status of [
        {}, { asked: true, supported: true }, { asked: false, supported: false },
        { asked: false, supported: true, enabled: true },
    ]) await context.ask(status);
    assert.deepEqual(calls, []);
    await context.ask({ asked: false, supported: true, enabled: false });
    assert.deepEqual(calls, ['ask', 'dismiss']);
});
