/* JSIntel Dashboard v2 — Interactive Frontend */

document.addEventListener('DOMContentLoaded', () => {

    // ========== Scan Form (URL Input) ==========
    const scanForm = document.getElementById('scan-form');
    if (scanForm) {
        scanForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const textarea = document.getElementById('url-textarea');
            const btn = scanForm.querySelector('button[type="submit"]');
            const urls = textarea.value.split('\n').map(u => u.trim()).filter(u => u && !u.startsWith('#'));

            if (urls.length === 0) { showToast('Enter at least one URL', 'error'); return; }

            btn.disabled = true;
            btn.innerHTML = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/></svg> Scanning...';
            showScanProgress(true, `Starting scan for ${urls.length} URL(s)...`);

            try {
                const res = await fetch('/api/scans', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ urls }),
                });
                const data = await res.json();
                showToast(`Scan started: ${data.url_count} URL(s)`, 'success');
                textarea.value = '';
                pollScanStatus();
            } catch (err) {
                showToast('Scan failed: ' + err.message, 'error');
                showScanProgress(false);
            } finally {
                btn.disabled = false;
                btn.innerHTML = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg> Scan URLs';
            }
        });
    }

    // ========== Clear URLs Button ==========
    const clearUrlsBtn = document.getElementById('clear-urls-btn');
    if (clearUrlsBtn) {
        clearUrlsBtn.addEventListener('click', () => {
            const textarea = document.getElementById('url-textarea');
            if (textarea) { textarea.value = ''; textarea.focus(); updateUrlCounter(); }
        });
    }

    // ========== URL Counter ==========
    function updateUrlCounter() {
        const textarea = document.getElementById('url-textarea');
        const counter = document.getElementById('url-counter');
        if (!textarea || !counter) return;
        const urls = textarea.value.split('\n').map(u => u.trim()).filter(u => u && !u.startsWith('#'));
        const count = urls.length;
        counter.textContent = count === 0 ? '0 URLs' : count === 1 ? '1 URL' : `${count} URLs`;
        counter.classList.toggle('has-urls', count > 0);
    }

    const urlTextarea = document.getElementById('url-textarea');
    if (urlTextarea) {
        urlTextarea.addEventListener('input', updateUrlCounter);
        urlTextarea.addEventListener('paste', () => setTimeout(updateUrlCounter, 50));
        updateUrlCounter();

        // Ctrl+Enter to submit
        urlTextarea.addEventListener('keydown', (e) => {
            if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
                e.preventDefault();
                const form = document.getElementById('scan-form');
                if (form) form.dispatchEvent(new Event('submit', { cancelable: true }));
            }
        });
    }

    // ========== File Upload ==========
    const uploadZone = document.getElementById('upload-zone');
    const uploadInput = document.getElementById('upload-input');

    if (uploadZone && uploadInput) {
        uploadZone.addEventListener('dragover', (e) => { e.preventDefault(); uploadZone.classList.add('dragover'); });
        uploadZone.addEventListener('dragleave', () => uploadZone.classList.remove('dragover'));
        uploadZone.addEventListener('drop', (e) => {
            e.preventDefault();
            uploadZone.classList.remove('dragover');
            if (e.dataTransfer.files.length > 0) handleFileUpload(e.dataTransfer.files[0]);
        });
        uploadInput.addEventListener('change', () => {
            if (uploadInput.files.length > 0) handleFileUpload(uploadInput.files[0]);
        });
    }

    async function handleFileUpload(file) {
        if (!file.name.endsWith('.txt')) {
            showToast('Please upload a .txt file', 'error');
            return;
        }

        const formData = new FormData();
        formData.append('file', file);

        showScanProgress(true, `Uploading ${file.name} (${(file.size / 1024).toFixed(1)} KB)...`);

        try {
            const res = await fetch('/api/scans/upload', { method: 'POST', body: formData });
            const data = await res.json();

            if (res.ok) {
                showToast(`Scan started: ${data.url_count} URLs from ${data.filename}`, 'success');
                pollScanStatus();
            } else {
                showToast(data.error || 'Upload failed', 'error');
                showScanProgress(false);
            }
        } catch (err) {
            showToast('Upload error: ' + err.message, 'error');
            showScanProgress(false);
        }
    }

    // ========== Scan Progress Polling ==========
    function showScanProgress(active, text) {
        const el = document.getElementById('scan-progress');
        if (!el) return;
        if (active) {
            el.classList.add('active');
            const textEl = el.querySelector('.progress-text');
            if (textEl && text) textEl.textContent = text;
            const fill = el.querySelector('.progress-fill');
            if (fill) fill.style.width = '30%';
        } else {
            el.classList.remove('active');
        }
    }

    function pollScanStatus() {
        let attempts = 0;
        const maxAttempts = 120;
        const interval = setInterval(async () => {
            attempts++;
            try {
                const res = await fetch('/api/stats');
                const stats = await res.json();
                const progressText = document.querySelector('#scan-progress .progress-text');
                const fill = document.querySelector('#scan-progress .progress-fill');

                if (progressText) progressText.textContent = `Scanning... ${stats.total_findings} findings found so far`;
                if (fill) fill.style.width = Math.min(30 + (attempts / maxAttempts) * 70, 95) + '%';

                if (attempts >= maxAttempts) {
                    clearInterval(interval);
                    showScanProgress(false);
                    location.reload();
                }
            } catch (e) { /* ignore polling errors */ }
        }, 1000);

        setTimeout(() => {
            clearInterval(interval);
            location.reload();
        }, 15000);
    }

    // ========== Search ==========
    const searchInput = document.getElementById('search-input');
    const searchClear = document.getElementById('search-clear');

    if (searchInput) {
        let searchTimeout;
        searchInput.addEventListener('input', () => {
            clearTimeout(searchTimeout);
            searchTimeout = setTimeout(() => applyFilters(), 200);
            // Show/hide clear button
            if (searchClear) searchClear.style.display = searchInput.value ? 'flex' : 'none';
        });
    }

    if (searchClear) {
        searchClear.addEventListener('click', () => {
            searchInput.value = '';
            searchClear.style.display = 'none';
            applyFilters();
            searchInput.focus();
        });
    }

    // ========== Filters ==========
    document.querySelectorAll('.filter-select').forEach(sel => {
        sel.addEventListener('change', () => applyFilters());
    });

    // Clear Filters button
    const clearFiltersBtn = document.getElementById('clear-filters-btn');
    if (clearFiltersBtn) {
        clearFiltersBtn.addEventListener('click', () => {
            if (searchInput) { searchInput.value = ''; }
            if (searchClear) { searchClear.style.display = 'none'; }
            document.querySelectorAll('.filter-select').forEach(sel => { sel.value = ''; });
            applyFilters();
        });
    }

    // ========== Source Filter State ==========
    let activeSourceFilter = '';

    function applyFilters() {
        const search = (document.getElementById('search-input')?.value || '').toLowerCase();
        const category = document.getElementById('filter-category')?.value || '';
        const risk = document.getElementById('filter-risk')?.value || '';
        const findingsTable = document.getElementById('findings-table');
        const rows = findingsTable ? findingsTable.querySelectorAll('tbody tr') : document.querySelectorAll('.data-table tbody tr[data-href]');
        let visible = 0;

        rows.forEach(row => {
            if (!row.dataset.href) return;
            let show = true;
            const rowText = row.textContent.toLowerCase();

            if (search && !rowText.includes(search)) show = false;
            if (category) {
                const cell = row.querySelector('[data-category]');
                if (cell && cell.dataset.category !== category) show = false;
            }
            if (risk) {
                const cell = row.querySelector('[data-risk]');
                if (cell && cell.dataset.risk !== risk) show = false;
            }
            if (activeSourceFilter) {
                if (row.dataset.source !== activeSourceFilter) show = false;
            }

            row.style.display = show ? '' : 'none';
            if (show) visible++;
        });

        const countEl = document.getElementById('filter-count');
        if (countEl) countEl.textContent = `${visible} findings`;
    }

    // ========== Source Row Click -> Filter Findings ==========
    document.querySelectorAll('.source-row[data-source-filter]').forEach(row => {
        row.addEventListener('click', (e) => {
            if (e.target.closest('.copy-value-btn')) return;
            const sourceUrl = row.dataset.sourceFilter;

            // Toggle: if already active, clear
            if (activeSourceFilter === sourceUrl) {
                clearSourceFilter();
                return;
            }

            // Set active source
            activeSourceFilter = sourceUrl;

            // Highlight active row
            document.querySelectorAll('.source-row').forEach(r => r.classList.remove('active'));
            row.classList.add('active');

            // Show filter indicator
            const filterBar = document.getElementById('source-filter-bar');
            const filterName = document.getElementById('source-filter-name');
            if (filterBar && filterName) {
                filterName.textContent = sourceUrl;
                filterName.title = sourceUrl;
                filterBar.style.display = 'flex';
            }

            // Apply filters and scroll to findings
            applyFilters();
            const findingsCard = document.getElementById('findings-table')?.closest('.card');
            if (findingsCard) {
                findingsCard.scrollIntoView({ behavior: 'smooth', block: 'start' });
            }
        });
    });

    // Clear source filter
    function clearSourceFilter() {
        activeSourceFilter = '';
        document.querySelectorAll('.source-row').forEach(r => r.classList.remove('active'));
        const filterBar = document.getElementById('source-filter-bar');
        if (filterBar) filterBar.style.display = 'none';
        applyFilters();
    }

    const clearSourceBtn = document.getElementById('clear-source-filter');
    if (clearSourceBtn) {
        clearSourceBtn.addEventListener('click', clearSourceFilter);
    }

    // ========== Delete Scan ==========
    document.querySelectorAll('.delete-scan-btn').forEach(btn => {
        btn.addEventListener('click', async (e) => {
            e.preventDefault();
            e.stopPropagation();
            const scanId = btn.dataset.scanId;
            const shouldRedirect = btn.dataset.redirect === 'true';

            if (!confirm('Delete this scan and all its findings? This cannot be undone.')) return;

            try {
                const res = await fetch(`/api/scans/${scanId}`, { method: 'DELETE' });
                if (res.ok) {
                    showToast('Scan deleted', 'success');
                    if (shouldRedirect) {
                        window.location.href = '/';
                    } else {
                        // Remove the row from the table
                        const row = btn.closest('tr');
                        if (row) row.remove();
                    }
                } else {
                    showToast('Failed to delete scan', 'error');
                }
            } catch (err) {
                showToast('Error: ' + err.message, 'error');
            }
        });
    });

    // ========== Clear All Data ==========
    const clearAllBtn = document.getElementById('clear-all-btn');
    if (clearAllBtn) {
        clearAllBtn.addEventListener('click', async () => {
            if (!confirm('Delete ALL scans, files, and findings? This cannot be undone.')) return;

            try {
                const res = await fetch('/api/clear', { method: 'POST' });
                if (res.ok) {
                    showToast('All data cleared', 'success');
                    setTimeout(() => location.reload(), 500);
                } else {
                    showToast('Failed to clear data', 'error');
                }
            } catch (err) {
                showToast('Error: ' + err.message, 'error');
            }
        });
    }

    // ========== Row Click -> Finding Detail ==========
    document.querySelectorAll('.data-table tbody tr[data-href]').forEach(row => {
        row.addEventListener('click', (e) => {
            // Don't navigate if clicking a delete button
            if (e.target.closest('.delete-scan-btn') || e.target.closest('.btn-icon')) return;
            window.location.href = row.dataset.href;
        });
    });

    // ========== Copy ==========
    document.querySelectorAll('.copy-btn').forEach(btn => {
        btn.addEventListener('click', (e) => {
            e.stopPropagation();
            const originalHTML = btn.innerHTML;
            navigator.clipboard.writeText(btn.dataset.copy).then(() => {
                btn.classList.add('copied');
                btn.innerHTML = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg> Copied';
                setTimeout(() => { btn.classList.remove('copied'); btn.innerHTML = originalHTML; }, 1500);
            });
        });
    });

    // ========== Code Context Highlighting ==========
    document.querySelectorAll('.code-context').forEach(block => {
        const raw = block.textContent;
        const lines = raw.split('\n').map(line => {
            const isHighlighted = line.trimStart().startsWith('>');
            const escaped = escapeHtml(line);
            if (isHighlighted) {
                return `<span class="hl">${escaped}</span>`;
            }
            return escaped;
        });
        block.innerHTML = lines.join('\n');
    });

    // ========== Copy Value Buttons (inline in tables) ==========
    document.querySelectorAll('.copy-value-btn').forEach(btn => {
        btn.addEventListener('click', async (e) => {
            e.preventDefault();
            e.stopPropagation();
            const text = btn.getAttribute('data-copy');
            try {
                await navigator.clipboard.writeText(text);
                btn.classList.add('copied');
                const origHTML = btn.innerHTML;
                btn.innerHTML = `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>`;
                setTimeout(() => {
                    btn.innerHTML = origHTML;
                    btn.classList.remove('copied');
                }, 1500);
            } catch { /* ignore */ }
        });
    });

    // ========== Copy Code Context Button ==========
    const copyCodeBtn = document.getElementById('copy-code-btn');
    const codeBlock = document.getElementById('code-context-block');
    if (copyCodeBtn && codeBlock) {
        copyCodeBtn.addEventListener('click', async () => {
            try {
                await navigator.clipboard.writeText(codeBlock.textContent);
                const origText = copyCodeBtn.textContent.trim();
                copyCodeBtn.innerHTML = `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg> Copied!`;
                setTimeout(() => {
                    copyCodeBtn.innerHTML = `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg> Copy Code`;
                }, 1500);
            } catch { /* ignore */ }
        });
    }

    // ========== Tabs ==========
    document.querySelectorAll('.tab').forEach(tab => {
        tab.addEventListener('click', () => {
            const group = tab.closest('.tabs').dataset.group;
            document.querySelectorAll(`.tab[data-group="${group}"]`).forEach(t => t.classList.remove('active'));
            document.querySelectorAll(`.tab-content[data-group="${group}"]`).forEach(c => c.classList.remove('active'));
            tab.classList.add('active');
            document.getElementById(tab.dataset.target)?.classList.add('active');
        });
    });

    // ========== Toast ==========
    function showToast(message, type = 'info') {
        let toast = document.getElementById('toast');
        if (!toast) {
            toast = document.createElement('div');
            toast.id = 'toast';
            toast.className = 'toast';
            document.body.appendChild(toast);
        }
        toast.textContent = message;
        toast.style.borderColor = type === 'error' ? 'var(--risk-critical)' : type === 'success' ? 'var(--accent-green)' : 'var(--accent-cyan)';
        toast.classList.add('show');
        setTimeout(() => toast.classList.remove('show'), 3500);
    }
    window.showToast = showToast;

    // ========== Risk Bar Chart ==========
    document.querySelectorAll('.bar-fill').forEach(bar => {
        const width = bar.dataset.width;
        if (width) setTimeout(() => { bar.style.width = width + '%'; }, 100);
    });

    // ========== Initial filter count ==========
    applyFilters();

    // ========== Theme Toggle ==========
    const savedTheme = localStorage.getItem('jsintel-theme') || 'dark';
    document.documentElement.setAttribute('data-theme', savedTheme);

    const themeToggle = document.getElementById('theme-toggle');
    if (themeToggle) {
        themeToggle.textContent = savedTheme === 'dark' ? '☀️' : '🌙';
        themeToggle.addEventListener('click', () => {
            const current = document.documentElement.getAttribute('data-theme') || 'dark';
            const next = current === 'dark' ? 'light' : 'dark';
            document.documentElement.setAttribute('data-theme', next);
            localStorage.setItem('jsintel-theme', next);
            themeToggle.textContent = next === 'dark' ? '☀️' : '🌙';
        });
    }

    // ========== Keyboard Navigation ==========
    let kbFocusIndex = -1;
    const getVisibleRows = () => {
        const table = document.querySelector('.findings-table-scroll tbody, .data-table tbody');
        if (!table) return [];
        return Array.from(table.querySelectorAll('tr')).filter(r => r.style.display !== 'none');
    };

    const setKbFocus = (index) => {
        const rows = getVisibleRows();
        if (rows.length === 0) return;

        // Remove old focus
        rows.forEach(r => r.classList.remove('kb-focus'));

        // Clamp index
        kbFocusIndex = Math.max(0, Math.min(rows.length - 1, index));
        const row = rows[kbFocusIndex];
        row.classList.add('kb-focus');
        row.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
    };

    document.addEventListener('keydown', (e) => {
        // Don't hijack when typing in inputs
        if (e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA' || e.target.tagName === 'SELECT') return;

        const rows = getVisibleRows();
        if (rows.length === 0) return;

        switch (e.key) {
            case 'j': // Next row
                e.preventDefault();
                setKbFocus(kbFocusIndex + 1);
                break;
            case 'k': // Previous row
                e.preventDefault();
                setKbFocus(kbFocusIndex - 1);
                break;
            case 'Enter': // Open finding
                if (kbFocusIndex >= 0 && kbFocusIndex < rows.length) {
                    const link = rows[kbFocusIndex].querySelector('a[href]');
                    const href = rows[kbFocusIndex].dataset.href;
                    if (link) link.click();
                    else if (href) window.location.href = href;
                }
                break;
            case 'Escape': // Go back
                if (window.history.length > 1) window.history.back();
                break;
        }
    });

    // ========== Copy as Markdown ==========
    const copyMdBtn = document.getElementById('copy-md-btn');
    if (copyMdBtn) {
        copyMdBtn.addEventListener('click', async () => {
            const findingId = copyMdBtn.dataset.findingId;
            if (!findingId) return;
            try {
                const res = await fetch(`/api/findings/${findingId}/markdown`);
                const data = await res.json();
                await navigator.clipboard.writeText(data.markdown);
                copyMdBtn.textContent = '✓ Copied';
                setTimeout(() => { copyMdBtn.textContent = '📋 Copy as Markdown'; }, 2000);
            } catch (err) {
                showToast('Copy failed', 'error');
            }
        });
    }

    // ========== Utility ==========
    function escapeHtml(t) { const d = document.createElement('div'); d.textContent = t; return d.innerHTML; }
});
