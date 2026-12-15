/* CRUXTRAP dashboard behaviour: theme, navigation, relative times, table
   search, clickable rows, copy buttons, tabs and live counters. No deps. */
(function () {
    'use strict';
    var $$ = function (sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); };

    // Theme ---------------------------------------------------------------
    function syncThemeButton() {
        var light = document.documentElement.getAttribute('data-theme') === 'light';
        $$('.theme-dark').forEach(function (el) { el.hidden = light; });
        $$('.theme-light').forEach(function (el) { el.hidden = !light; });
    }
    $$('[data-theme-toggle]').forEach(function (btn) {
        btn.addEventListener('click', function () {
            var next = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
            document.documentElement.setAttribute('data-theme', next);
            localStorage.setItem('cruxtrap-theme', next);
            syncThemeButton();
        });
    });
    syncThemeButton();

    // Mobile navigation ---------------------------------------------------
    $$('[data-nav-toggle]').forEach(function (btn) {
        btn.addEventListener('click', function (e) { e.stopPropagation(); document.body.classList.toggle('nav-open'); });
    });
    document.addEventListener('click', function (e) {
        if (document.body.classList.contains('nav-open') && !e.target.closest('.sidebar')) {
            document.body.classList.remove('nav-open');
        }
    });
    document.addEventListener('keydown', function (e) {
        if (e.key === 'Escape') document.body.classList.remove('nav-open');
    });

    // Relative times ------------------------------------------------------
    var fmt = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'medium' });
    function ago(date) {
        var s = Math.round((Date.now() - date.getTime()) / 1000);
        if (s < 45) return 'just now';
        var m = Math.round(s / 60); if (m < 60) return m + 'm ago';
        var h = Math.round(m / 60); if (h < 24) return h + 'h ago';
        var d = Math.round(h / 24); if (d < 30) return d + 'd ago';
        return date.toLocaleDateString();
    }
    function refreshTimes() {
        $$('time[datetime]').forEach(function (el) {
            var d = new Date(el.getAttribute('datetime'));
            if (isNaN(d)) return;
            el.title = fmt.format(d);
            if (el.hasAttribute('data-rel')) el.textContent = ago(d);
        });
    }
    refreshTimes();
    setInterval(refreshTimes, 30000);

    // Clickable table rows (links and buttons inside keep working) ---------
    $$('tr[data-href]').forEach(function (row) {
        row.addEventListener('click', function (e) {
            if (e.target.closest('a, button, input, label') || window.getSelection().toString()) return;
            if (e.metaKey || e.ctrlKey) window.open(row.dataset.href, '_blank');
            else window.location = row.dataset.href;
        });
    });

    // Client-side table filter ---------------------------------------------
    $$('input[data-filter]').forEach(function (input) {
        var table = document.getElementById(input.dataset.filter);
        if (!table) return;
        var rows = $$('tbody tr', table);
        var emptyEl = document.querySelector('[data-filter-empty="' + input.dataset.filter + '"]');
        input.addEventListener('input', function () {
            var q = input.value.trim().toLowerCase(), shown = 0;
            rows.forEach(function (r) {
                var hit = !q || r.textContent.toLowerCase().indexOf(q) !== -1;
                r.hidden = !hit; if (hit) shown++;
            });
            if (emptyEl) emptyEl.hidden = shown !== 0;
            table.closest('.table-wrap').hidden = shown === 0;
        });
    });
    // "/" focuses the page's search box, like most consoles.
    document.addEventListener('keydown', function (e) {
        var box = document.querySelector('input[data-filter]');
        if (e.key === '/' && box && !/input|textarea/i.test(document.activeElement.tagName)) {
            e.preventDefault(); box.focus();
        }
    });

    // Copy buttons ---------------------------------------------------------
    $$('[data-copy]').forEach(function (btn) {
        btn.addEventListener('click', function (e) {
            e.stopPropagation();
            var done = function () {
                btn.classList.add('is-done');
                var use = btn.querySelector('use'); var prev = use && use.getAttribute('href');
                if (use) use.setAttribute('href', '#i-check');
                setTimeout(function () { btn.classList.remove('is-done'); if (use) use.setAttribute('href', prev); }, 1400);
            };
            if (navigator.clipboard && window.isSecureContext) {
                navigator.clipboard.writeText(btn.dataset.copy).then(done);
            } else {
                var ta = document.createElement('textarea');
                ta.value = btn.dataset.copy; document.body.appendChild(ta); ta.select();
                try { document.execCommand('copy'); done(); } finally { ta.remove(); }
            }
        });
    });

    // Tabs (WAI-ARIA tabs pattern) -----------------------------------------
    $$('[role="tablist"]').forEach(function (list) {
        var tabs = $$('[role="tab"]', list);
        function select(tab, focus) {
            tabs.forEach(function (t) {
                var on = t === tab;
                t.setAttribute('aria-selected', on);
                t.tabIndex = on ? 0 : -1;
                document.getElementById(t.getAttribute('aria-controls')).hidden = !on;
            });
            if (focus) tab.focus();
            history.replaceState(null, '', '#' + tab.id.replace('tab-', ''));
        }
        tabs.forEach(function (tab, i) {
            tab.addEventListener('click', function () { select(tab); });
            tab.addEventListener('keydown', function (e) {
                var j = e.key === 'ArrowRight' ? i + 1 : e.key === 'ArrowLeft' ? i - 1 : null;
                if (j !== null) { e.preventDefault(); select(tabs[(j + tabs.length) % tabs.length], true); }
            });
        });
        var initial = location.hash && document.getElementById('tab-' + location.hash.slice(1));
        if (initial) select(initial);
    });

    // Session timeline: hide connect/disconnect noise ------------------------
    $$('[data-hide-lifecycle]').forEach(function (box) {
        box.addEventListener('change', function () {
            $$('.tl-item.kind-lifecycle').forEach(function (el) { el.hidden = box.checked; });
        });
    });

    // Live counters on the overview ----------------------------------------
    var stats = $$('[data-stat]');
    if (stats.length) {
        var updated = document.querySelector('[data-updated]'), last = Date.now();
        var nf = new Intl.NumberFormat();
        setInterval(function () {
            fetch('/api/stats').then(function (r) { return r.json(); }).then(function (d) {
                stats.forEach(function (el) {
                    var v = d[el.dataset.stat];
                    if (v !== undefined) el.textContent = nf.format(v);
                });
                last = Date.now();
            }).catch(function () {});
        }, 30000);
        if (updated) setInterval(function () {
            var s = Math.round((Date.now() - last) / 1000);
            updated.textContent = s < 5 ? 'just now' : s + 's ago';
        }, 5000);
    }
})();
