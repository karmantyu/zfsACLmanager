(function () {
    'use strict';
    // Webmin themes may replace form IDs or insert the page as a fragment.
    function init() {
        const tabs = document.querySelectorAll('.zam .zam-tabs:not([data-ready])');
        tabs.forEach(nav => {
            nav.dataset.ready = '1';
            setup(nav.closest('.zam'), nav);
        });
    }
    function setup(root, nav) {
    const el = key => root.querySelector('#zam-' + key);
    const tabs = Array.from(nav.querySelectorAll('button[aria-controls]'));
    function show(tab) {
        tabs.forEach(b => {
            const panel = root.querySelector('#' + b.getAttribute('aria-controls'));
            if (panel) panel.hidden = b !== tab;
            b.setAttribute('aria-pressed', String(b === tab));
        });
        if (el('controls')) el('controls').hidden = tab.value === 'History';
    }
    tabs.forEach(b => b.addEventListener('click', event => {
        event.preventDefault();
        show(b);
    }));
    show(tabs.find(b => b.value === location.hash.slice(1)) ||
         tabs.find(b => b.getAttribute('aria-pressed') === 'true') || tabs[0]);
    const dataset = root.querySelector('[name="target_dataset"]');
    const path = root.querySelector('[name="target_path"]');
    if (dataset && path) {
        dataset.addEventListener('change', () => { path.value = ''; });
        path.addEventListener('change', () => { if (path.value) dataset.value = ''; });
    }
    const form = el('matrix') && el('matrix').closest('form');
    if (!form) return;
    const f = form.elements;
    const modes = JSON.parse(f.profile.dataset.modes);
    function defaults(reset) {
        const [dirMode, fileMode] = modes[f.profile.value];
        if (reset || !f.custom_mode_dir.value) f.custom_mode_dir.value = dirMode;
        if (reset || !f.custom_mode_file.value) f.custom_mode_file.value = fileMode;
    }
    let previous = f.profile.value;
    function changeTemplate() {
        if (previous === f.profile.value) return;
        previous = f.profile.value;
        defaults(true);
    }
    f.profile.addEventListener('change', changeTemplate);
    if (window.jQuery) window.jQuery(f.profile).on('change.zam',changeTemplate);
    defaults(false);
    const order = 'rwxpDdaARWcCos', flags = 'fdinSFI';
    const rows = new Map();
    function check(cell, label, value, title) {
        const wrap = document.createElement('label');
        const box = document.createElement('input');
        box.type = 'checkbox';
        box.checked = value;
        box.setAttribute('aria-label', title || label);
        wrap.append(box, label);
        cell.append(wrap);
        return box;
    }
    function addRow(rule, selected) {
        const key = rule.kind + ':' + rule.name;
        if (rows.has(key)) { rows.get(key).active.checked = true; return; }
        if (el('empty')) el('empty').parentNode.remove();
        const tr = el('matrix').tBodies[0].insertRow();
        const active = check(tr.insertCell(), '', selected, 'Apply ' + key);
        tr.insertCell().textContent = key;
        const groups = ['r','wpAW','x','Dd','fd'].map(bits => ({
            bits, box:check(tr.insertCell(), '', false, key + ' ' + bits)
        }));
        const details = document.createElement('details');
        const summary = document.createElement('summary');
        details.append(summary);
        tr.insertCell().append(details);
        const bits = {};
        for (const [letters, val] of [[order,rule.perms],[flags,rule.flags]]) {
            const line = document.createElement('div');
            for (const bit of letters) {
                bits[bit] = check(line, bit, val.includes(bit));
                if ('SFI'.includes(bit)) bits[bit].disabled = true;
            }
            details.append(line);
        }
        const remove = check(tr.insertCell(), '', !!rule.remove, 'Remove ' + key);
        const mask = letters => Array.from(letters, c => bits[c].checked ? c : '-').join('');
        function refresh() {
            summary.textContent = mask(order) + ':' + mask(flags);
            for (const g of groups) {
                const state = mask(g.bits);
                g.box.checked = state === g.bits;
                g.box.indeterminate = !g.box.checked && /[^-]/.test(state);
            }
        }
        groups.forEach(g => g.box.onchange = () => {
            for (const c of g.bits) bits[c].checked = g.box.checked;
        });
        tr.onchange = e => {
            if (e.target !== active) active.checked = true;
            if (active.checked) { f.mode.value = 'matrix'; operation(); }
            refresh();
        };
        refresh();
        rows.set(key, {tr, active, read: () => ({kind:rule.kind,name:rule.name,perms:mask(order),flags:mask(flags),remove:remove.checked ? 1 : 0})});
    }
    const current = JSON.parse(el('current').value);
    function populate(rules) {
        rows.clear();
        el('matrix').tBodies[0].textContent = '';
        current.forEach(r => { if (!rules.some(s => s.kind === r.kind && s.name === r.name)) addRow(r,false); });
        rules.forEach(r => addRow(r,true));
        el('filter').value = '';
    }
    populate([]);
    if (!current.length) {
        const empty = el('matrix').tBodies[0].insertRow().insertCell();
        empty.colSpan = 9;
        empty.id = 'zam-empty';
        empty.textContent = 'No named allow entries found. Add a user or group above.';
    }
    el('kind').onchange = () => el('name').setAttribute('list', 'zam-' + el('kind').value + 's');
    el('row').onclick = () => {
        const name = el('name').value.trim();
        if (!/^[\w.-]+$/.test(name)) return alert('Enter a user or group name.');
        addRow({kind:el('kind').value,name,perms:'r-----a-R-c--s',flags:'-------'},true);
        f.mode.value = 'matrix';
        operation();
    };
    el('filter').oninput = () => rows.forEach((v,k) => {v.tr.hidden = !k.toLowerCase().includes(el('filter').value.toLowerCase());});
    const available = el('account');
    const chosen = el('selected');
    const allUsers = Array.from(el('users').options, option => option.value);
    const sambaCount = Number(available.dataset.sambaCount);
    const sambaUsers = allUsers.slice(0, sambaCount);
    const policy = () => new Set(f.users.value.split(/[\s,]+/).filter(Boolean));
    function fillList(select, names) {
        const fragment = document.createDocumentFragment();
        for (const name of names) fragment.appendChild(new Option(name,name));
        select.textContent = '';
        select.appendChild(fragment);
    }
    function refreshAvailable() {
        const includeSystem = el('system').checked;
        const accounts = includeSystem ? allUsers : sambaUsers;
        const needle = el('search').value.trim().toLowerCase();
        const selected = policy();
        const matches = accounts.filter(name => !selected.has(name) && name.toLowerCase().includes(needle));
        fillList(available, matches);
        el('source').textContent = includeSystem ? 'Samba and system users' : 'Samba users';
        el('available').textContent = matches.length ? matches.length + ' available' :
            !includeSystem && !sambaCount ? 'No Samba users found. Enable Include system users.' :
            needle ? 'No matching users.' : 'No more available users.';
        el('add').disabled = true;
    }
    function refreshPolicy() {
        fillList(chosen, policy());
        el('remove').disabled = true;
        refreshAvailable();
    }
    function moveUsers(add) {
        const names = policy();
        const source = add ? available : chosen;
        for (const option of source.selectedOptions) {
            if (add) names.add(option.value);
            else names.delete(option.value);
        }
        f.users.value = Array.from(names).join(' ');
        refreshPolicy();
    }
    available.onchange = () => { el('add').disabled = !available.selectedOptions.length; };
    chosen.onchange = () => { el('remove').disabled = !chosen.selectedOptions.length; };
    el('add').onclick = available.ondblclick = () => moveUsers(true);
    el('remove').onclick = chosen.ondblclick = () => moveUsers(false);
    el('system').onchange = refreshAvailable;
    el('search').oninput = refreshAvailable;
    el('search').onkeydown = event => { if (event.key === 'Enter') event.preventDefault(); };
    f.users.oninput = refreshPolicy;
    refreshPolicy();
    el('templates').onchange = function () {
        if (!this.value) return;
        const preset = JSON.parse(el('presets').value)[this.value];
        for (const key of Object.keys(preset)) if (key !== 'matrix') f[key].value = preset[key];
        f.preset_name.value = this.value;
        refreshPolicy();
        populate(preset.matrix);
        previous = f.profile.value;
        defaults(false);
        if (preset.matrix.length) {f.mode.value = 'matrix'; operation();}
    };
    function operation() {
        const mode = f.mode.value;
        el('rights').hidden = mode !== 'user_rights';
        f.dryrun.hidden = ['inspect','backup'].includes(mode);
        el('start').textContent = ({inspect:'Run audit',backup:'Back up ACLs'})[mode] || 'Apply changes';
        if (f.snapshot) f.snapshot.disabled = f.dryrun.hidden;
        el('note').textContent = ({
            inspect:'Read-only comparison against the POSIX modes, owner and user policy. The baseline excludes named groups and matrix overrides. An empty user policy falls back to mount-point users when available.',
            matrix:'Applies checked rows only. Existing file and directory permissions are replaced for those accounts.',
            backup:'Save the ordered ACLs for this path in History. File contents and ownership are excluded.',
            reset:'Removes all named ACL entries, including groups.',
            audit_acl:'Rebuilds nonmatching ACLs. Entries outside the policy, including groups and denies, may be removed.',
            audit_posix:'Changes ownership and modes and rebuilds nonmatching ACLs. Groups and denies outside the policy may be removed.'
        })[mode] || 'Uses the users listed under Permissions.';
    }
    f.mode.onchange = operation;
    operation();
    form.onsubmit = e => {
        const selected = Array.from(rows.values()).filter(r => r.active.checked).map(r => r.read());
        f.matrix.value = JSON.stringify(selected);
        const action = e.submitter && e.submitter.name;
        if (action === 'delete_preset') return confirm('Delete this saved profile?');
        if (action === 'save_settings') return confirm('Write these settings to the dataset?');
        if (action === 'save_preset') {
            const profiles = JSON.parse(el('presets').value);
            return !Object.prototype.hasOwnProperty.call(profiles,f.preset_name.value) || confirm('Overwrite the existing profile?');
        }
        if (f.mode.value === 'matrix' && !selected.length) {alert('Select at least one matrix row.');return false;}
        if (!action) return false;
        return action === 'dryrun' || ['backup','inspect'].includes(f.mode.value) ||
            confirm(f.mode.options[f.mode.selectedIndex].text + ' on ' + f.target.value + (f.recursive.checked ? ' and descendants' : '') + '?\n' + el('note').textContent);
    };
    }
    init();
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded',init,{once:true});
    // A theme can evaluate inline scripts just before attaching its fragment.
    setTimeout(init, 0);
})();
