(function () {
    'use strict';
    const root = document.getElementById('zam-job');
    if (!root || root.dataset.polling) return;
    root.dataset.polling = '1';
    const result = root.parentNode.querySelector('#zam-result');
    const cancel = result.querySelector('#zam-cancel');
    const active = () => root.isConnected && document.getElementById('zam-job') === root;
    const job = encodeURIComponent(root.dataset.job);
    const status = root.querySelector('[role=status]');
    const bar = root.querySelector('progress');
    const cards = root.querySelector('.zam-grid');
    const clock = seconds => [Math.floor(seconds/3600), Math.floor(seconds/60)%60, Math.floor(seconds)%60]
        .map(n => String(n).padStart(2,'0')).join(':');
    function card(key,value) {
        const div = document.createElement('div');
        div.className = 'zam-card';
        const label = document.createElement('small');
        label.textContent = key;
        const strong = document.createElement('strong');
        strong.textContent = value;
        div.append(label,strong);
        cards.append(div);
    }
    function request(action) {
        return fetch('apply.cgi', {method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},
            body:action + '=1&job=' + job + (action === 'poll' && cancel ? '&include_result=1' : '')});
    }
    if (cancel) cancel.onclick = async () => {
        if (!confirm('Stop after the current operation? Completed changes will remain.')) return;
        try {
            const response = await request('cancel');
            if ((await response.text()).trim() !== 'OK') throw new Error();
            cancel.disabled = true;
            cancel.textContent = 'Stopping…';
        } catch (_) {if (active() && cancel.isConnected) alert('Could not request cancellation.');}
    };
    async function poll() {
        if (!active()) return;
        try {
            const data = await (await request('poll')).json();
            if (!active()) return;
            const p = data.progress;
            status.textContent = (data.status || p.phase || 'Starting') + '  ' + (p.path || '');
            const count = p.count || 0;
            if (p.total) {
                bar.max = p.total;
                bar.value = count;
                status.textContent += '  ' + Math.min(100,count*100/p.total).toFixed(1) + '%';
            }
            else if (data.done) bar.hidden = true;
            cards.textContent = '';
            card('Objects',count.toLocaleString() + (p.total ? ' / ' + p.total.toLocaleString() : ''));
            card('Throughput',(p.rate || 0).toLocaleString() + ' objects/s');
            card('Elapsed',clock(p.elapsed || 0));
            if (!data.done && p.total && p.rate) card('Estimated remaining', clock(Math.max(0,p.total-count)/p.rate));
            card('Changed or planned',p.changed || 0);
            card('Errors',p.errors || 0);
            card('Report rows',p.details || 0);
            if (!cancel) return;
            if (data.done) {
                if (data.result_html) {
                    result.innerHTML = data.result_html;
                } else {
                    const link = document.createElement('a');
                    link.href = 'apply.cgi?view=1&job=' + job;
                    link.textContent = 'Open full result';
                    const summary = document.createElement('pre');
                    summary.textContent = data.output;
                    result.replaceChildren(summary,link);
                }
                return;
            }
            result.querySelector('pre').textContent = data.output.split('\n').slice(-6).join('\n');
        } catch (_) {
            if (!active()) return;
            status.textContent = 'Unable to refresh progress. Retrying…';
        }
        setTimeout(poll,1000);
    }
    poll();
})();
