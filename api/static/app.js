/* CRUXTRAP dashboard behaviour. No dependencies, no build step.
   Sections: helpers · theme · navigation · times · tables · copy & toasts ·
   tabs · counters & live data · spotlight · command palette · session replay */
(function () {
    'use strict';

    // ---------------------------------------------------------------- helpers
    var $ = function (sel, root) { return (root || document).querySelector(sel); };
    var $$ = function (sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); };
    var root = document.documentElement;
    var reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)');
    var animate = function () { return !reducedMotion.matches; };
    var nf = new Intl.NumberFormat();
    var easeOut = function (t) { return 1 - Math.pow(1 - t, 3); };
    var isMac = /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent);

    function el(tag, attrs, children) {
        var node = document.createElement(tag);
        Object.keys(attrs || {}).forEach(function (k) {
            if (k === 'text') node.textContent = attrs[k];
            else if (k === 'class') node.className = attrs[k];
            else node.setAttribute(k, attrs[k]);
        });
        (children || []).forEach(function (c) { if (c) node.appendChild(c); });
        return node;
    }
    function svgIcon(name, cls) {
        var svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
        svg.setAttribute('class', 'icon ' + (cls || ''));
        svg.setAttribute('aria-hidden', 'true');
        var use = document.createElementNS('http://www.w3.org/2000/svg', 'use');
        use.setAttribute('href', '#i-' + name);
        svg.appendChild(use);
        return svg;
    }

    // ------------------------------------------------------------------ theme
    function syncThemeButton() {
        var light = root.getAttribute('data-theme') === 'light';
        $$('.theme-dark').forEach(function (n) { n.hidden = light; });
        $$('.theme-light').forEach(function (n) { n.hidden = !light; });
    }
    function toggleTheme(originEl) {
        var next = root.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
        var apply = function () {
            root.setAttribute('data-theme', next);
            localStorage.setItem('cruxtrap-theme', next);
            syncThemeButton();
        };
        var notRevealed = 'onpagereveal' in window && !root.hasAttribute('data-revealed');
        if (!document.startViewTransition || !animate() || notRevealed || root.classList.contains('vt-running')) { apply(); return; }
        // Circular reveal from the button that was pressed.
        var r = originEl ? originEl.getBoundingClientRect() : { left: innerWidth / 2, top: 0, width: 0, height: 0 };
        var x = r.left + r.width / 2, y = r.top + r.height / 2;
        var radius = Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y));
        root.classList.add('theme-switching');
        var t;
        try { t = document.startViewTransition(apply); } catch (err) { root.classList.remove('theme-switching'); apply(); return; }
        // A page-to-page transition still running can abort this one: the theme
        // still changes (apply runs regardless), only the reveal animation is skipped.
        t.updateCallbackDone.catch(function () {});
        t.ready.then(function () {
            root.animate(
                { clipPath: ['circle(0px at ' + x + 'px ' + y + 'px)', 'circle(' + radius + 'px at ' + x + 'px ' + y + 'px)'] },
                { duration: 560, easing: 'cubic-bezier(0.16, 1, 0.3, 1)', pseudoElement: '::view-transition-new(root)' }
            );
        }).catch(function () {});
        t.finished.catch(function () {}).then(function () { root.classList.remove('theme-switching'); });
    }
    $$('[data-theme-toggle]').forEach(function (btn) {
        btn.addEventListener('click', function () { toggleTheme(btn); });
    });
    syncThemeButton();

    // ------------------------------------------------------------- navigation
    $$('[data-nav-toggle]').forEach(function (btn) {
        btn.addEventListener('click', function (e) { e.stopPropagation(); document.body.classList.toggle('nav-open'); });
    });
    document.addEventListener('click', function (e) {
        if (document.body.classList.contains('nav-open') && !e.target.closest('.sidebar')) {
            document.body.classList.remove('nav-open');
        }
    });

    // Thin progress bar while the next page loads.
    var progress = $('.nav-progress');
    function startProgress() {
        if (!progress) return;
        progress.classList.remove('is-active');
        void progress.offsetWidth;  // restart the transition
        progress.classList.add('is-active');
    }
    document.addEventListener('click', function (e) {
        var a = e.target.closest('a[href]');
        if (!a || e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || a.target === '_blank') return;
        var url = new URL(a.href, location.href);
        if (url.origin !== location.origin || (url.pathname === location.pathname && url.search === location.search)) return;
        startProgress();
    });
    window.addEventListener('pageshow', function () { if (progress) progress.classList.remove('is-active'); });

    // ------------------------------------------------------------------ times
    var fmt = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'medium' });
    function ago(date) {
        var s = Math.round((Date.now() - date.getTime()) / 1000);
        if (s < 45) return 'just now';
        var m = Math.round(s / 60); if (m < 60) return m + 'm ago';
        var h = Math.round(m / 60); if (h < 24) return h + 'h ago';
        var d = Math.round(h / 24); if (d < 30) return d + 'd ago';
        return date.toLocaleDateString();
    }
    function refreshTimes(scope) {
        $$('time[datetime]', scope).forEach(function (n) {
            var d = new Date(n.getAttribute('datetime'));
            if (isNaN(d)) return;
            n.title = fmt.format(d);
            if (n.hasAttribute('data-rel')) n.textContent = ago(d);
        });
    }
    refreshTimes();
    setInterval(refreshTimes, 30000);

    // Clock times (chart axes, timelines) in the visitor's local time zone, with
    // the day added when it isn't today. Daily buckets are UTC days: label in UTC.
    function clock(d, kind) {
        if (kind === 'day') return d.toLocaleDateString(undefined, { weekday: 'short', day: 'numeric', timeZone: 'UTC' });
        var opts = { hour: '2-digit', minute: '2-digit' };
        if (kind === 'hms') opts.second = '2-digit';
        var t = d.toLocaleTimeString(undefined, opts);
        return d.toDateString() === new Date().toDateString() ? t : d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' }) + ' ' + t;
    }
    function localizeClocks(scope) {
        $$('time[data-clock][datetime]', scope).forEach(function (n) {
            var d = new Date(n.getAttribute('datetime'));
            if (!isNaN(d)) n.textContent = clock(d, n.getAttribute('data-clock'));
        });
    }
    localizeClocks();

    // ----------------------------------------------------------------- tables
    $$('tr[data-href]').forEach(function (row) {
        row.addEventListener('click', function (e) {
            if (e.target.closest('a, button, input, label') || window.getSelection().toString()) return;
            if (e.metaKey || e.ctrlKey) window.open(row.dataset.href, '_blank');
            else { startProgress(); window.location = row.dataset.href; }
        });
    });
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

    // --------------------------------------------------------- copy & toasts
    var toastRegion = $('.toasts');
    function toast(message, icon) {
        if (!toastRegion) return;
        var t = el('div', { class: 'toast' }, [svgIcon(icon || 'check', 'icon-sm'), el('span', { text: message })]);
        toastRegion.appendChild(t);
        setTimeout(function () {
            t.classList.add('is-leaving');
            setTimeout(function () { t.remove(); }, animate() ? 220 : 0);
        }, 2200);
    }
    $$('[data-copy]').forEach(function (btn) {
        btn.addEventListener('click', function (e) {
            e.stopPropagation();
            var done = function () {
                btn.classList.add('is-done');
                var use = btn.querySelector('use'), prev = use && use.getAttribute('href');
                if (use) use.setAttribute('href', '#i-check');
                toast('Copied to clipboard');
                setTimeout(function () { btn.classList.remove('is-done'); if (use) use.setAttribute('href', prev); }, 1400);
            };
            if (navigator.clipboard && window.isSecureContext) {
                navigator.clipboard.writeText(btn.dataset.copy).then(done);
            } else {
                var ta = el('textarea'); ta.value = btn.dataset.copy; document.body.appendChild(ta); ta.select();
                try { document.execCommand('copy'); done(); } finally { ta.remove(); }
            }
        });
    });

    // ------------------------------------------------------------------- tabs
    $$('[role="tablist"]').forEach(function (list) {
        var tabs = $$('[role="tab"]', list);
        var ink = $('.tab-ink', list);
        function moveInk(tab) {
            if (!ink) return;
            list.classList.add('has-ink');
            ink.style.width = tab.offsetWidth + 'px';
            ink.style.transform = 'translateX(' + tab.offsetLeft + 'px)';
        }
        function select(tab, focus) {
            tabs.forEach(function (t) {
                var on = t === tab;
                t.setAttribute('aria-selected', on);
                t.tabIndex = on ? 0 : -1;
                document.getElementById(t.getAttribute('aria-controls')).hidden = !on;
            });
            moveInk(tab);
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
        if (initial) select(initial); else moveInk(tabs.filter(function (t) { return t.getAttribute('aria-selected') === 'true'; })[0] || tabs[0]);
        window.addEventListener('resize', function () {
            moveInk(tabs.filter(function (t) { return t.getAttribute('aria-selected') === 'true'; })[0]);
        });
    });

    $$('[data-hide-lifecycle]').forEach(function (box) {
        box.addEventListener('change', function () {
            $$('.tl-item.kind-lifecycle').forEach(function (n) { n.hidden = box.checked; });
        });
    });

    // ---------------------------------------------------- counters & live data
    function parseNum(text) { return parseInt(String(text).replace(/[^\d-]/g, ''), 10) || 0; }
    function countTo(node, to, from, duration) {
        if (!animate() || to === from) { node.textContent = nf.format(to); return; }
        var start = null;
        function step(ts) {
            if (start === null) start = ts;
            var p = Math.min(1, (ts - start) / duration);
            node.textContent = nf.format(Math.round(from + (to - from) * easeOut(p)));
            if (p < 1) requestAnimationFrame(step);
        }
        requestAnimationFrame(step);
    }
    // Headline numbers count up as the page appears.
    if (root.classList.contains('motion')) {
        $$('[data-count]').forEach(function (node, i) {
            var to = parseNum(node.textContent);
            if (to <= 0) return;
            node.textContent = '0';
            setTimeout(function () { countTo(node, to, 0, 900); }, 150 + i * 40);
        });
    }

    var stats = $$('[data-stat]');
    var updated = $('[data-updated]');
    var lastUpdate = Date.now();
    function pollStats() {
        return fetch('/api/stats').then(function (r) { return r.json(); }).then(function (d) {
            stats.forEach(function (node) {
                var v = d[node.dataset.stat];
                if (v === undefined) return;
                var old = parseNum(node.textContent);
                if (old !== v) {
                    countTo(node, v, old, 700);
                    var flashTarget = node.classList.contains('kpi-value') ? node : null;
                    if (flashTarget && animate()) {
                        flashTarget.classList.remove('is-updated'); void flashTarget.offsetWidth; flashTarget.classList.add('is-updated');
                    }
                }
            });
            lastUpdate = Date.now();
        }).catch(function () {});
    }

    var feed = $('[data-live-feed]');
    function feedItem(h) {
        var meta = el('span', { class: 'feed-meta' }, [
            el('span', { class: 'badge ' + h.protocol, text: String(h.protocol || '?').toUpperCase() }),
            el('span', { class: 'ip', text: h.src_ip }),
            h.pattern && h.pattern !== 'none' ? el('span', { text: h.pattern.replace(/_/g, ' ') }) : null,
            el('span', {}, [el('time', { class: 'nowrap', datetime: h.created_at, 'data-rel': '', text: 'just now' })]),
        ]);
        return el('a', { class: 'feed-item is-new', href: '/sessions/' + encodeURIComponent(h.session_id) }, [
            el('span', { class: 'feed-icon' }, [svgIcon('alert', 'icon-sm')]),
            el('span', { class: 'feed-main' }, [el('code', { class: 'cmd', title: h.command || '', text: h.command || h.action_type }), meta]),
        ]);
    }
    function pollFeed() {
        if (!feed) return Promise.resolve();
        var after = feed.dataset.latest || '';
        return fetch('/api/feed' + (after ? '?after=' + encodeURIComponent(after) : ''))
            .then(function (r) { return r.json(); })
            .then(function (items) {
                if (!items.length) return;
                feed.dataset.latest = items[0].created_at;
                items.slice().reverse().forEach(function (h) { feed.insertBefore(feedItem(h), feed.firstChild); });
                $$('.feed-item', feed).slice(8).forEach(function (n) { n.remove(); });
                refreshTimes(feed);
                var empty = $('[data-feed-empty]');
                if (empty) empty.hidden = true;
                if (after) toast(items.length + ' new hostile event' + (items.length === 1 ? '' : 's'), 'alert');
            }).catch(function () {});
    }
    if (stats.length || feed) {
        setInterval(function () {
            if (document.hidden) return;  // don't poll from background tabs
            pollStats(); pollFeed();
        }, 15000);
        document.addEventListener('visibilitychange', function () {
            if (!document.hidden && Date.now() - lastUpdate > 15000) { pollStats(); pollFeed(); }
        });
        if (updated) setInterval(function () {
            var s = Math.round((Date.now() - lastUpdate) / 1000);
            updated.textContent = s < 5 ? 'just now' : s + 's ago';
        }, 5000);
    }

    // -------------------------------------------------------------- spotlight
    $$('.spotlight').forEach(function (card) {
        card.addEventListener('pointermove', function (e) {
            var r = card.getBoundingClientRect();
            card.style.setProperty('--mx', (e.clientX - r.left) + 'px');
            card.style.setProperty('--my', (e.clientY - r.top) + 'px');
        });
    });

    // -------------------------------------------------------- command palette
    var palette = $('dialog.palette');
    if (palette) {
        var input = $('[data-palette-input]', palette);
        var list = $('[data-palette-list]', palette);
        $$('[data-shortcut]').forEach(function (k) { k.textContent = isMac ? '⌘K' : 'Ctrl K'; });

        var PAGES = [
            { label: 'Overview', href: '/', icon: 'grid', group: 'Pages' },
            { label: 'Alerts', href: '/alerts', icon: 'bell', group: 'Pages' },
            { label: 'Critical alerts', href: '/alerts?severity=critical', icon: 'bell', group: 'Pages' },
            { label: 'Campaigns', href: '/campaigns', icon: 'link', group: 'Pages' },
            { label: 'Attacker origins (GeoIP)', href: '/geo', icon: 'globe', group: 'Pages' },
            { label: 'MITRE ATT&CK matrix', href: '/attack', icon: 'matrix', group: 'Pages' },
            { label: 'Decoy infrastructure', href: '/infrastructure', icon: 'network', group: 'Pages' },
            { label: 'Sessions', href: '/sessions', icon: 'terminal', group: 'Pages' },
            { label: 'Attackers', href: '/attackers', icon: 'crosshair', group: 'Pages' },
            { label: 'Credentials', href: '/credentials', icon: 'key', group: 'Pages' },
            { label: 'Captures', href: '/captures', icon: 'inbox', group: 'Pages' },
            { label: 'Captured emails', href: '/captures#mail', icon: 'mail', group: 'Pages' },
            { label: 'Malicious SQL', href: '/captures#sql', icon: 'database', group: 'Pages' },
            { label: 'RL agent', href: '/rl', icon: 'cpu', group: 'Pages' },
        ];
        ['ssh', 'telnet', 'ftp', 'smtp', 'rdp', 'mysql'].forEach(function (p) {
            PAGES.push({ label: p.toUpperCase() + ' sessions', href: '/sessions?protocol=' + p, icon: 'terminal', group: 'Filters' });
            PAGES.push({ label: p.toUpperCase() + ' credentials', href: '/credentials?protocol=' + p, icon: 'key', group: 'Filters' });
        });
        PAGES.push({ label: 'Toggle light / dark theme', action: 'theme', icon: 'sun', group: 'Actions' });

        var IPV4 = /^(\d{1,3}\.){3}\d{1,3}$/, IPV6 = /^[0-9a-f:]+:[0-9a-f:]*$/i, SID = /^[0-9a-f-]{6,36}$/i;
        var results = [], active = 0;

        // Subsequence match, so "crd" finds "Credentials"; earlier, tighter matches rank first.
        function score(label, q) {
            label = label.toLowerCase();
            var at = label.indexOf(q);
            if (at !== -1) return 1000 - at;
            var i = 0, last = -1, gaps = 0;
            for (var c = 0; c < q.length; c++) {
                var found = label.indexOf(q[c], last + 1);
                if (found === -1) return -1;
                gaps += found - last - 1; last = found; i++;
            }
            return 500 - gaps;
        }
        function build(q) {
            q = q.trim();
            var lower = q.toLowerCase();
            results = [];
            if (IPV4.test(q) || (IPV6.test(q) && q.length > 2)) {
                results.push({ label: 'Open attacker ' + q, href: '/attackers/' + encodeURIComponent(q), icon: 'crosshair', group: 'Go to' });
            }
            if (SID.test(q) && !IPV4.test(q)) {
                results.push({ label: 'Open session ' + q, href: '/sessions/' + encodeURIComponent(lower), icon: 'terminal', group: 'Go to' });
            }
            var matches = PAGES.map(function (p) { return { p: p, s: lower ? score(p.label, lower) : 0 }; })
                .filter(function (m) { return m.s >= 0 && (lower || m.p.group !== 'Filters'); })
                .sort(function (a, b) { return b.s - a.s; })
                .slice(0, 9)
                .map(function (m) { return m.p; });
            results = results.concat(matches);
            active = 0;
            render();
        }
        function render() {
            list.textContent = '';
            if (!results.length) {
                list.appendChild(el('li', { class: 'palette-empty', text: 'No matches. Try a page name, an IP address or a session id.' }));
                return;
            }
            var group = null;
            results.forEach(function (r, i) {
                if (r.group !== group) {
                    group = r.group;
                    list.appendChild(el('li', { class: 'palette-group', role: 'presentation', text: group }));
                }
                var item = el('li', {
                    class: 'palette-item', role: 'option', id: 'palette-opt-' + i,
                    'aria-selected': String(i === active),
                }, [svgIcon(r.icon), el('span', { text: r.label }), el('span', { class: 'hint', text: r.action ? 'Action' : '↵' })]);
                item.addEventListener('mousemove', function () { if (active !== i) { active = i; highlight(); } });
                item.addEventListener('click', function () { run(r); });
                list.appendChild(item);
            });
            highlight();
        }
        function highlight() {
            $$('.palette-item', list).forEach(function (n, i) { n.setAttribute('aria-selected', String(i === active)); });
            var cur = document.getElementById('palette-opt-' + active);
            if (cur) { cur.scrollIntoView({ block: 'nearest' }); input.setAttribute('aria-activedescendant', cur.id); }
        }
        function run(r) {
            close();
            if (r.action === 'theme') { toggleTheme(); return; }
            startProgress();
            window.location = r.href;
        }
        function open() {
            if (palette.open) return;
            input.value = '';
            build('');
            palette.showModal();
            input.focus();
        }
        function close() {
            if (!palette.open) return;
            if (!animate()) { palette.close(); return; }
            palette.classList.add('is-closing');
            setTimeout(function () { palette.classList.remove('is-closing'); palette.close(); }, 120);
        }
        input.addEventListener('input', function () { build(input.value); });
        input.addEventListener('keydown', function (e) {
            if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
                e.preventDefault();
                if (!results.length) return;
                active = (active + (e.key === 'ArrowDown' ? 1 : -1) + results.length) % results.length;
                highlight();
            } else if (e.key === 'Enter' && results[active]) {
                e.preventDefault(); run(results[active]);
            }
        });
        palette.addEventListener('cancel', function (e) { e.preventDefault(); close(); });
        palette.addEventListener('click', function (e) { if (e.target === palette) close(); });  // backdrop
        $$('[data-palette-open]').forEach(function (b) { b.addEventListener('click', open); });
        document.addEventListener('keydown', function (e) {
            if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); palette.open ? close() : open(); }
        });
    }

    // "/" focuses the page's table filter, like most consoles.
    document.addEventListener('keydown', function (e) {
        var box = document.querySelector('input[data-filter]');
        if (e.key === '/' && box && !/input|textarea/i.test(document.activeElement.tagName) && !(palette && palette.open)) {
            e.preventDefault(); box.focus();
        }
        if (e.key === 'Escape') document.body.classList.remove('nav-open');
    });


    // ------------------------------------------------------- live network map
    var netmap = $('[data-netmap]');
    if (netmap) {
        var SVGNS = 'http://www.w3.org/2000/svg';
        var linksG = $('[data-links]', netmap), packetsG = $('[data-packets]', netmap), quiet = $('[data-quiet]', netmap);
        var nodes = {};
        $$('[data-node]', netmap).forEach(function (n, i) {
            nodes[n.dataset.node] = { el: n, x: +n.dataset.x, y: +n.dataset.y };
            n.style.setProperty('--k', i);
        });
        var gw = nodes['gw-edge-01'];
        var paths = {}, seen = {}, firstLoad = true;

        function curve(a, b) {
            var mx = (a.x + b.x) / 2;
            return 'M' + a.x + ' ' + a.y + ' C' + mx + ' ' + a.y + ' ' + mx + ' ' + b.y + ' ' + b.x + ' ' + b.y;
        }
        function routeD(from, to) {
            var a = nodes[from], b = nodes[to];
            if (!a || !b) return null;
            // Internet traffic always enters through the edge gateway.
            if (from === 'internet' && gw && to !== 'gw-edge-01') return curve(a, gw) + ' ' + curve(gw, b).replace(/^M[^C]+/, '');
            return curve(a, b);
        }
        function linkPath(key, d, cls) {
            var p = paths[key];
            if (!p) {
                p = document.createElementNS(SVGNS, 'path');
                p.setAttribute('d', d);
                p.setAttribute('pathLength', '1');
                linksG.appendChild(p);
                paths[key] = p;
                requestAnimationFrame(function () { requestAnimationFrame(function () { p.classList.add('is-drawn'); }); });
            }
            p.setAttribute('class', cls + (p.classList.contains('is-drawn') ? ' is-drawn' : ''));
            return p;
        }
        function ping(name) {
            var n = nodes[name];
            if (!n || !animate()) return;
            n.el.classList.remove('is-ping'); void n.el.getBoundingClientRect(); n.el.classList.add('is-ping');
        }
        function packet(fromKey, toKey, hostile, delay) {
            var d = routeD(fromKey, toKey);
            if (!d || !animate()) { ping(toKey); return; }
            var guide = document.createElementNS(SVGNS, 'path');
            guide.setAttribute('d', d);
            var len = guide.getTotalLength();
            var dot = document.createElementNS(SVGNS, 'circle');
            dot.setAttribute('r', 4.5);
            if (hostile) dot.setAttribute('class', 'is-hostile');
            setTimeout(function () {
                packetsG.appendChild(dot);
                var start = null, dur = 1500;
                (function step(ts) {
                    if (start === null) start = ts;
                    var t = Math.min(1, (ts - start) / dur), pt = guide.getPointAtLength(len * easeOut(t));
                    dot.setAttribute('cx', pt.x); dot.setAttribute('cy', pt.y);
                    dot.setAttribute('opacity', t > 0.9 ? (1 - t) * 10 : 1);
                    if (t < 1) requestAnimationFrame(step); else { dot.remove(); ping(toKey); }
                })(performance.now());
            }, delay || 0);
        }
        function renderMap(data) {
            var active = 0;
            data.hosts.forEach(function (h) {
                var n = nodes[h.name];
                if (!n) return;
                n.el.classList.toggle('is-hit', h.hits > 0);
                n.el.classList.toggle('is-hostile', h.hostile > 0);
                var label = $('[data-hits]', n.el);
                if (label) label.textContent = h.hits > 99 ? "99+" : String(h.hits || "");
                active += h.hits;
            });
            var label = $('[data-count-label]', netmap);
            if (label) label.textContent = data.recent.length ? new Set(data.recent.map(function (r) { return r.src_ip; })).size + ' attacker' + (data.recent.length === 1 ? '' : 's') : 'attackers';
            var keep = {};
            data.links.forEach(function (l) {
                var key = l.from + '>' + l.to, d = routeD(l.from, l.to);
                if (!d) return;
                keep[key] = true;
                var lateral = l.from !== 'internet';
                var hostile = !lateral && data.hosts.some(function (h) { return h.name === l.to && h.hostile > 0; });
                linkPath(key, d, lateral ? 'is-lateral' + (l.success ? '' : ' is-failed') : (hostile ? 'is-hostile' : ''));
            });
            Object.keys(paths).forEach(function (k) { if (!keep[k]) { paths[k].remove(); delete paths[k]; } });
            if (quiet) quiet.hidden = active > 0 || data.links.length > 0;
            // New sessions travel across the map; on first load replay the latest few.
            var fresh = data.recent.filter(function (r) { var k = r.at + r.src_ip + r.protocol; if (seen[k]) return false; seen[k] = 1; return true; });
            if (firstLoad) fresh = fresh.slice(0, 6);
            fresh.reverse().forEach(function (r, i) { if (r.host) packet('internet', r.host, r.hostile, i * 280); });
            firstLoad = false;
        }
        function pollMap() {
            return fetch('/api/map?minutes=15').then(function (r) { return r.json(); }).then(renderMap).catch(function () {});
        }
        pollMap();
        setInterval(function () { if (!document.hidden) pollMap(); }, 5000);
    }

    // ------------------------------------------------------ activity ranges
    var chart = $('[data-chart]');
    if (chart) {
        var bars = $('[data-bars]', chart), axis = $('[data-axis]', chart);
        var rangeLabel = $('[data-range-label]');
        var LABELS = { '1h': 'last hour', '24h': 'last 24 hours', '7d': 'last 7 days' };
        var tick = function (iso, range) { return clock(new Date(iso), range === '7d' ? 'day' : 'hm'); };
        function drawBars(data) {
            bars.textContent = '';
            bars.style.setProperty('--cols', data.buckets.length);
            data.buckets.forEach(function (b, i) {
                var fill = el('div', { class: 'bar-fill' });
                if (b.hostile) fill.appendChild(el('i'));
                var bar = el('div', { class: 'bar' + (b.sessions ? '' : ' is-empty'), tabindex: '-1' }, [
                    fill,
                    el('span', { class: 'tip', text: tick(b.t, data.range) + ' · ' + b.sessions + ' session' + (b.sessions === 1 ? '' : 's') + (b.hostile ? ', ' + b.hostile + ' hostile' : '') }),
                ]);
                bar.style.cssText = '--n:' + i + ';--v:' + b.sessions + ';--max:' + data.max + ';--h:' + b.hostile;
                if (!b.sessions) fill.style.setProperty('--v', 0);
                bars.appendChild(bar);
            });
            axis.textContent = '';
            var n = data.buckets.length, step = Math.max(1, Math.floor(n / 4));
            for (var i = 0; i < n; i += step) axis.appendChild(el('span', { text: tick(data.buckets[i].t, data.range) }));
            axis.style.setProperty('--ticks', axis.children.length);
            if (rangeLabel) rangeLabel.textContent = LABELS[data.range];
        }
        $$('[data-range]').forEach(function (btn) {
            btn.addEventListener('click', function () {
                $$('[data-range]').forEach(function (b) { b.setAttribute('aria-pressed', String(b === btn)); });
                bars.classList.add('is-loading');
                fetch('/api/activity?range=' + encodeURIComponent(btn.dataset.range))
                    .then(function (r) { return r.json(); })
                    .then(drawBars)
                    .catch(function () { toast('Could not load activity', 'alert'); })
                    .then(function () { bars.classList.remove('is-loading'); });
            });
        });
    }

    // Expand / collapse every session group on the attacker page.
    $$('[data-expand-all]').forEach(function (btn) {
        var groups = $$('details.sgroup'), label = $('span', btn);
        function sync() { label.textContent = groups.every(function (g) { return g.open; }) ? 'Collapse all' : 'Expand all'; }
        btn.addEventListener('click', function () {
            var open = !groups.every(function (g) { return g.open; });
            groups.forEach(function (g) { g.open = open; });
            sync();
        });
        groups.forEach(function (g) { g.addEventListener('toggle', sync); });
    });

    // ------------------------------------------------------ keyboard shortcuts
    var help = $('[data-shortcuts-dialog]');
    function openHelp() {
        if (!help || help.open) return;
        if (palette && palette.open) palette.close();
        help.showModal();
    }
    function closeHelp() {
        if (!help || !help.open) return;
        if (!animate()) { help.close(); return; }
        help.classList.add('is-closing');
        setTimeout(function () { help.classList.remove('is-closing'); help.close(); }, 120);
    }
    if (help) {
        help.addEventListener('cancel', function (e) { e.preventDefault(); closeHelp(); });
        help.addEventListener('click', function (e) { if (e.target === help) closeHelp(); });
        $$('[data-shortcuts-open]').forEach(function (b) { b.addEventListener('click', openHelp); });
    }
    var GO = { o: '/', a: '/alerts', s: '/sessions', t: '/attackers', c: '/campaigns', w: '/geo', m: '/attack', i: '/infrastructure', r: '/rl' };
    var pendingG = 0;
    document.addEventListener('keydown', function (e) {
        var typing = /input|textarea|select/i.test(document.activeElement.tagName) || document.activeElement.isContentEditable;
        if (typing || e.metaKey || e.ctrlKey || e.altKey || (palette && palette.open)) return;
        if (e.key === '?') { e.preventDefault(); help && help.open ? closeHelp() : openHelp(); return; }
        if (help && help.open) return;
        if (e.key === 'T' && e.shiftKey) { e.preventDefault(); toggleTheme(); return; }
        if (e.key === 'g') { pendingG = Date.now(); return; }
        if (pendingG && Date.now() - pendingG < 1200 && GO[e.key]) {
            e.preventDefault();
            pendingG = 0;
            if (location.pathname !== GO[e.key]) { startProgress(); window.location = GO[e.key]; }
            return;
        }
        pendingG = 0;
    });

    // ----------------------------------------------------------- scroll reveal
    // Sections below the fold fade up as they scroll into view (not all at load).
    if (animate() && 'IntersectionObserver' in window && !root.classList.contains('vt')) {
        var io = new IntersectionObserver(function (entries) {
            entries.forEach(function (en) {
                if (en.isIntersecting) { en.target.classList.add('in'); io.unobserve(en.target); }
            });
        }, { rootMargin: '0px 0px -8% 0px' });
        $$('.main > .section, .main > section').forEach(function (sec) {
            if (sec.getBoundingClientRect().top > innerHeight) { sec.classList.add('reveal'); io.observe(sec); }
        });
    }

    // --------------------------------------------------------- session replay
    var replayBtn = $('[data-replay]');
    var timeline = $('[data-timeline]');
    if (replayBtn && timeline) {
        var label = $('[data-replay-label]', replayBtn);
        var items = $$('.tl-item', timeline);
        var originals = new Map();
        var timer = null, playing = false;
        items.forEach(function (it) {
            var term = $('.term', it);
            if (term) originals.set(term, term.innerHTML);
        });
        function stamp(it) {
            var t = $('time[datetime]', it);
            return t ? new Date(t.getAttribute('datetime')).getTime() : NaN;
        }
        function finish() {
            clearTimeout(timer);
            playing = false;
            originals.forEach(function (html, term) { term.innerHTML = html; });
            items.forEach(function (it) { it.classList.remove('is-pending', 'is-current'); });
            timeline.classList.remove('is-replaying');
            label.textContent = 'Replay session';
            replayBtn.querySelector('use').setAttribute('href', '#i-play');
        }
        function typeOut(term, done) {
            var prompt = $('.prompt', term);
            var text = term.textContent.slice(prompt ? prompt.textContent.length : 0);
            term.textContent = '';
            if (prompt) term.appendChild(prompt);
            var span = el('span'), caret = el('span', { class: 'caret' });
            term.appendChild(span); term.appendChild(caret);
            var i = 0, perChar = Math.max(8, Math.min(35, 900 / Math.max(text.length, 1)));
            (function tick() {
                if (!playing) return;
                span.textContent = text.slice(0, ++i);
                if (i < text.length) timer = setTimeout(tick, perChar);
                else { caret.remove(); done(); }
            })();
        }
        function play() {
            playing = true;
            timeline.classList.add('is-replaying');
            items.forEach(function (it) { it.classList.add('is-pending'); it.classList.remove('is-current'); });
            label.textContent = 'Skip';
            replayBtn.querySelector('use').setAttribute('href', '#i-skip');
            var idx = 0;
            (function next() {
                if (!playing) return;
                if (idx >= items.length) { finish(); toast('Replay finished'); return; }
                var it = items[idx];
                if (idx > 0) items[idx - 1].classList.remove('is-current');
                it.classList.remove('is-pending');
                it.classList.add('is-current');
                it.scrollIntoView({ block: 'nearest', behavior: animate() ? 'smooth' : 'auto' });
                // Real pacing, compressed: gaps between events map to 250–1400 ms.
                var gap = idx + 1 < items.length ? stamp(items[idx + 1]) - stamp(it) : 0;
                var wait = isNaN(gap) ? 500 : Math.max(250, Math.min(1400, gap / 4));
                idx++;
                var term = $('.term', it);
                if (term && animate()) typeOut(term, function () { timer = setTimeout(next, wait); });
                else timer = setTimeout(next, animate() ? wait : 0);
            })();
        }
        replayBtn.addEventListener('click', function () { playing ? finish() : play(); });
    }
})();
