// Auto-refresh the headline counters on the homepage every 30s
if (window.location.pathname === '/') {
    setInterval(() => {
        fetch('/api/stats')
            .then(r => r.json())
            .then(d => {
                document.querySelectorAll('[data-stat]').forEach(el => {
                    const v = d[el.dataset.stat];
                    if (v !== undefined) el.textContent = v;
                });
            })
            .catch(() => {});
    }, 30000);
}
