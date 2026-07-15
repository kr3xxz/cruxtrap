// Auto-refresh stats on the homepage every 30s
if (window.location.pathname === '/') {
    setInterval(() => {
        fetch('/api/stats')
            .then(r => r.json())
            .then(d => {
                document.querySelectorAll('.big').forEach(el => {
                    if (el.closest('.card')?.querySelector('h3')?.textContent === 'Total Attackers')
                        el.textContent = d.total_attackers;
                    if (el.closest('.card')?.querySelector('h3')?.textContent === 'Total Sessions')
                        el.textContent = d.total_sessions;
                    if (el.closest('.card')?.querySelector('h3')?.textContent === 'Total Commands')
                        el.textContent = d.total_commands;
                });
            })
            .catch(() => {});
    }, 30000);
}
