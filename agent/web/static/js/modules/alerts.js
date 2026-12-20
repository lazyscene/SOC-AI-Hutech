// ================= ALERTS TRIAGE WORKSPACE (SPLIT-PANE + TABLE MODE) =================

const ALERT_QUICK_TAGS = ['verified', 'false-positive', 'escalate', 'ioc-confirmed'];
const _alertFilterValueRegistry = Object.create(null);
let _alertFilterValueCounter = 0;

function _registerAlertFilterValue(val) {
    const key = `af_${++_alertFilterValueCounter}`;
    _alertFilterValueRegistry[key] = String(val ?? '');
    return key;
}

function filterAlertsByRegisteredKey(key) {
    const query = _alertFilterValueRegistry[key];
    if (query === undefined) return;
    filterAlertsByIndicator(query);
}

function getFlattenedAlertsFromCache() {
    const cases = cachedCasesData.cases || [];
    const list = [];
    cases.forEach(c => {
        const incAlerts = c.incident_alerts || [];
        incAlerts.forEach((a, idx) => {
            if (!a || typeof a !== 'object') return;
            const alertId = a.alert_id || `${c.id}#${idx + 1}`;
            list.push({
                ...a,
                alert_id: alertId,
                case_id: c.id,
                case_title: c.title || '',
                case_domain: c.domain || 'NETWORK',
                case_status: c.status || 'OPEN',
                case_severity: c.severity || 'LOW',
                case_verdict: c.verdict || 'UNKNOWN',
                parent_incident_id: c.parent_incident_id || null,
            });
        });
    });
    return list;
}

function _sortAlertsList(list) {
    const arr = list.slice();
    if (alertSortBy === 'time_asc') {
        arr.sort((a, b) => Number(a.captured_at_ts || 0) - Number(b.captured_at_ts || 0));
    } else if (alertSortBy === 'level_desc') {
        arr.sort((a, b) => {
            const lvlDiff = Number(b.level || 0) - Number(a.level || 0);
            if (lvlDiff !== 0) return lvlDiff;
            return Number(b.captured_at_ts || 0) - Number(a.captured_at_ts || 0);
        });
    } else {
        arr.sort((a, b) => Number(b.captured_at_ts || 0) - Number(a.captured_at_ts || 0));
    }
    return arr;
}

function _getFilteredGlobalAlerts() {
    const all = _sortAlertsList(getFlattenedAlertsFromCache());
    const statusFilter = (document.getElementById('alert-filter-status')?.value || '').toUpperCase();
    const levelFilter = parseInt(document.getElementById('alert-filter-level')?.value || '0', 10) || 0;
    const domainFilter = (document.getElementById('alert-filter-domain')?.value || '').toUpperCase();
    const searchQuery = (document.getElementById('alert-search')?.value || '').trim().toLowerCase();

    const baseFiltered = all.filter(a => {
        if (levelFilter > 0 && Number(a.level || 0) < levelFilter) return false;
        if (domainFilter && String(a.case_domain || '').toUpperCase() !== domainFilter) return false;
        if (searchQuery) {
            const hay = [
                a.alert_id, a.title, a.rule_id, a.source,
                a.src_ip, a.victim_ip, a.dest_ip, a.agent, a.agent_id,
                a.file_path, a.primary_hash, a.process_name, a.note,
                ...(a.tags || []), a.case_id
            ].join(' ').toLowerCase();
            if (!hay.includes(searchQuery)) return false;
        }
        return true;
    });

    const queueCounts = {
        OPEN: 0,
        NEW: 0,
        INVESTIGATING: 0,
        CONFIRMED_TP: 0,
        ALL: baseFiltered.length,
    };

    baseFiltered.forEach(a => {
        const st = String(a.triage_status || 'NEW').toUpperCase();
        if (st !== 'CLOSED' && st !== 'FALSE_POSITIVE') queueCounts.OPEN++;
        if (st === 'NEW') queueCounts.NEW++;
        else if (st === 'INVESTIGATING') queueCounts.INVESTIGATING++;
        else if (st === 'CONFIRMED_TP') queueCounts.CONFIRMED_TP++;
    });

    const filtered = baseFiltered.filter(a => {
        const st = String(a.triage_status || 'NEW').toUpperCase();
        if (statusFilter) return st === statusFilter;
        if (alertQuickQueue === 'OPEN') return st !== 'CLOSED' && st !== 'FALSE_POSITIVE';
        if (alertQuickQueue === 'NEW' || alertQuickQueue === 'INVESTIGATING' || alertQuickQueue === 'CONFIRMED_TP') {
            return st === alertQuickQueue;
        }
        return true;
    });

    return {
        all,
        filtered,
        queueCounts,
        filters: { statusFilter, levelFilter, domainFilter, searchQuery },
    };
}

function findAlertInCache(alertId) {
    const cases = cachedCasesData.cases || [];
    let foundCase = null;
    let foundAlert = null;

    for (const c of cases) {
        const inc = c.incident_alerts || [];
        for (let idx = 0; idx < inc.length; idx++) {
            const item = inc[idx];
            const idCandidate = item?.alert_id || `${c.id}#${idx + 1}`;
            if (idCandidate === alertId) {
                foundCase = c;
                foundAlert = {
                    ...item,
                    alert_id: idCandidate,
                    case_id: c.id,
                    case_title: c.title || '',
                    case_domain: c.domain || 'NETWORK',
                    case_status: c.status || 'OPEN',
                    case_severity: c.severity || 'LOW',
                    case_verdict: c.verdict || 'UNKNOWN',
                    parent_incident_id: c.parent_incident_id || null,
                };
                break;
            }
        }
        if (foundAlert) break;
    }

    if (!foundAlert || !foundCase) {
        return { alert: null, caseObj: null, siblingAlerts: [], indexInSiblings: -1 };
    }

    let siblingAlerts = [];
    if (alertBackContext?.view === 'cases' && alertBackContext.caseId === foundCase.id) {
        siblingAlerts = (foundCase.incident_alerts || []).slice().reverse().map((item, rIdx, arr) => ({
            ...item,
            alert_id: item.alert_id || `${foundCase.id}#${arr.length - rIdx}`,
            case_id: foundCase.id,
        }));
    } else {
        siblingAlerts = _getFilteredGlobalAlerts().filtered;
    }

    const indexInSiblings = siblingAlerts.findIndex(s => s.alert_id === foundAlert.alert_id);
    return { alert: foundAlert, caseObj: foundCase, siblingAlerts, indexInSiblings };
}

function _computeSeenBeforeStats(alert, allAlerts) {
    if (!alert || !Array.isArray(allAlerts) || allAlerts.length === 0) return [];
    const ruleId = alert.rule_id ? String(alert.rule_id) : '';
    const srcIp = (alert.src_ip && !['unknown', 'n/a', '—', 'none'].includes(String(alert.src_ip).toLowerCase()))
        ? String(alert.src_ip)
        : '';
    const filePath = alert.file_path ? String(alert.file_path) : '';
    const hash = alert.primary_hash ? String(alert.primary_hash) : '';

    const trackers = {
        rule: { label: 'Rule', value: ruleId ? `Rule ${ruleId}` : '', query: ruleId, match: a => ruleId && String(a.rule_id || '') === ruleId, count: 0, cases: new Set() },
        srcIp: { label: 'Source IP', value: srcIp, query: srcIp, match: a => srcIp && String(a.src_ip || '') === srcIp, count: 0, cases: new Set() },
        file: { label: 'File Path', value: filePath, query: filePath, match: a => filePath && String(a.file_path || '') === filePath, count: 0, cases: new Set() },
        hash: { label: 'Hash', value: hash, query: hash, match: a => hash && String(a.primary_hash || '') === hash, count: 0, cases: new Set() },
    };

    for (let i = 0; i < allAlerts.length; i++) {
        const a = allAlerts[i];
        if (!a || a.alert_id === alert.alert_id) continue;
        if (trackers.rule.match(a)) {
            trackers.rule.count++;
            if (a.case_id) trackers.rule.cases.add(a.case_id);
        }
        if (trackers.srcIp.match(a)) {
            trackers.srcIp.count++;
            if (a.case_id) trackers.srcIp.cases.add(a.case_id);
        }
        if (trackers.file.match(a)) {
            trackers.file.count++;
            if (a.case_id) trackers.file.cases.add(a.case_id);
        }
        if (trackers.hash.match(a)) {
            trackers.hash.count++;
            if (a.case_id) trackers.hash.cases.add(a.case_id);
        }
    }

    return [trackers.srcIp, trackers.file, trackers.hash, trackers.rule]
        .filter(t => t.value && t.count > 0)
        .map(t => ({
            label: t.label,
            value: t.value,
            query: t.query,
            count: t.count,
            caseCount: t.cases.size,
        }));
}

function filterAlertsByIndicator(query) {
    const searchEl = document.getElementById('alert-search');
    if (searchEl) searchEl.value = String(query || '').trim();
    const statusEl = document.getElementById('alert-filter-status');
    if (statusEl) statusEl.value = '';
    alertQuickQueue = 'ALL';
    alertPage = 1;
    lastAlertsQueueSignature = '';
    lastAlertsRenderSignature = '';
    lastAlertDetailRenderSignature = '';
    renderAlertsFromCache(true);
}

function setAlertViewMode(mode) {
    alertViewMode = (mode === 'table') ? 'table' : 'split';
    if (alertViewMode === 'table' && !alertBackContext) {
        selectedAlertId = '';
    }
    lastAlertsRenderSignature = '';
    lastAlertsQueueSignature = '';
    lastAlertDetailRenderSignature = '';
    renderAlertsFromCache(true);
}

function setAlertQuickQueue(queueKey) {
    const allowed = ['OPEN', 'NEW', 'INVESTIGATING', 'CONFIRMED_TP', 'ALL'];
    alertQuickQueue = allowed.includes(queueKey) ? queueKey : 'OPEN';
    const statusEl = document.getElementById('alert-filter-status');
    if (statusEl) {
        statusEl.value = (alertQuickQueue === 'NEW' || alertQuickQueue === 'INVESTIGATING' || alertQuickQueue === 'CONFIRMED_TP')
            ? alertQuickQueue
            : '';
    }
    alertPage = 1;
    lastAlertsQueueSignature = '';
    lastAlertsRenderSignature = '';
    renderAlertsFromCache(true);
}

function toggleAlertFilterPanel() {
    alertFilterPanelOpen = !alertFilterPanelOpen;
    const panelEl = document.getElementById('alert-advanced-filters');
    if (panelEl) panelEl.classList.toggle('hidden', !alertFilterPanelOpen);
    const toggleBtn = document.getElementById('btn-alert-filter-toggle');
    if (toggleBtn) toggleBtn.classList.toggle('bg-muted', alertFilterPanelOpen);
}

function resetAlertFilters() {
    const statusEl = document.getElementById('alert-filter-status');
    const levelEl = document.getElementById('alert-filter-level');
    const domainEl = document.getElementById('alert-filter-domain');
    const searchEl = document.getElementById('alert-search');
    if (statusEl) statusEl.value = '';
    if (levelEl) levelEl.value = '';
    if (domainEl) domainEl.value = '';
    if (searchEl) searchEl.value = '';
    alertQuickQueue = 'OPEN';
    alertPage = 1;
    lastAlertsQueueSignature = '';
    lastAlertsRenderSignature = '';
    renderAlertsFromCache(true);
}

function clearAlertSearch() {
    const searchEl = document.getElementById('alert-search');
    if (searchEl) {
        searchEl.value = '';
        searchEl.focus();
    }
    alertPage = 1;
    lastAlertsQueueSignature = '';
    lastAlertsRenderSignature = '';
    renderAlertsFromCache(true);
}

function cycleAlertSort() {
    if (alertSortBy === 'time_desc') alertSortBy = 'level_desc';
    else if (alertSortBy === 'level_desc') alertSortBy = 'time_asc';
    else alertSortBy = 'time_desc';
    alertPage = 1;
    lastAlertsQueueSignature = '';
    lastAlertsRenderSignature = '';
    renderAlertsFromCache(true);
}

async function refreshAlertsNow() {
    const btn = document.getElementById('btn-alert-refresh');
    if (btn) btn.disabled = true;
    try {
        if (typeof refresh === 'function') {
            await refresh({ force: true });
        }
        renderAlertsFromCache(true);
    } finally {
        if (btn) btn.disabled = false;
    }
}

function setAlertDetailTab(tabName) {
    const valid = ['overview', 'assets', 'iocs', 'raw', 'notes'];
    activeAlertDetailTab = valid.includes(tabName) ? tabName : 'overview';
    lastAlertDetailRenderSignature = '';
    renderAlertsFromCache(true);
}

function setAlertRawMode(mode) {
    alertRawMode = (mode === 'json') ? 'json' : 'raw';
    lastAlertDetailRenderSignature = '';
    renderAlertsFromCache(true);
}

function selectAlertInQueue(alertId) {
    if (!alertId) return;
    selectedAlertId = alertId;
    if (alertBackContext?.view === 'cases') {
        alertBackContext = { view: 'alerts' };
    }
    lastAlertDetailRenderSignature = '';
    lastAlertsQueueSignature = '';
    const topTitle = document.getElementById('topbar-view-title');
    if (topTitle && activeView === 'alerts') topTitle.textContent = `Alerts / ${alertId}`;
    renderAlertsFromCache(true);
}

function openAlertDetail(alertId, backCtx = null) {
    if (!alertId) return;
    selectedAlertId = alertId;
    alertBackContext = backCtx || { view: 'alerts' };
    lastAlertDetailRenderSignature = '';
    lastAlertsQueueSignature = '';

    // Ensure alert is reachable inside left Split Queue if currently filtered out
    const { all, filtered } = _getFilteredGlobalAlerts();
    if (!filtered.some(a => a.alert_id === alertId)) {
        alertQuickQueue = 'ALL';
        const statusEl = document.getElementById('alert-filter-status');
        const levelEl = document.getElementById('alert-filter-level');
        const domainEl = document.getElementById('alert-filter-domain');
        const searchEl = document.getElementById('alert-search');
        if (statusEl) statusEl.value = '';
        if (levelEl) levelEl.value = '';
        if (domainEl) domainEl.value = '';
        if (searchEl) searchEl.value = '';
        const idxAll = all.findIndex(a => a.alert_id === alertId);
        if (idxAll >= 0) {
            alertPage = Math.floor(idxAll / alertPageSize) + 1;
        }
    } else {
        const idxFilt = filtered.findIndex(a => a.alert_id === alertId);
        if (idxFilt >= 0) {
            alertPage = Math.floor(idxFilt / alertPageSize) + 1;
        }
    }

    if (activeView !== 'alerts') {
        switchView('alerts', { preserveDetail: true });
    } else {
        const topTitle = document.getElementById('topbar-view-title');
        if (topTitle) topTitle.textContent = `Alerts / ${alertId}`;
        renderAlertsFromCache(true);
    }
}

function goBackFromAlertDetail() {
    const ctx = alertBackContext;
    if (ctx && ctx.view === 'cases' && ctx.caseId) {
        selectedAlertId = '';
        alertBackContext = null;
        openCaseDetail(ctx.caseId, ctx.tab || 'alerts');
        return;
    }
    selectedAlertId = '';
    alertBackContext = null;
    lastAlertDetailRenderSignature = '';
    const topTitle = document.getElementById('topbar-view-title');
    if (topTitle && activeView === 'alerts') topTitle.textContent = VIEW_META.alerts.title;
    renderAlertsFromCache(false);
}

function stepAdjacentAlert(delta) {
    if (!selectedAlertId) return;
    if (alertDrafts[selectedAlertId]?.dirty) {
        if (!confirm('Bạn có thay đổi Ghi chú / Tags chưa lưu trên Alert hiện tại. Chuyển sang Alert khác?')) {
            return;
        }
    }
    const { siblingAlerts, indexInSiblings } = findAlertInCache(selectedAlertId);
    if (indexInSiblings < 0) return;
    const nextIdx = indexInSiblings + delta;
    if (nextIdx < 0 || nextIdx >= siblingAlerts.length) return;
    const nextAlertId = siblingAlerts[nextIdx].alert_id;
    selectedAlertId = nextAlertId;
    if (!(alertBackContext?.view === 'cases')) {
        alertPage = Math.floor(nextIdx / alertPageSize) + 1;
    }
    lastAlertDetailRenderSignature = '';
    lastAlertsQueueSignature = '';
    const topTitle = document.getElementById('topbar-view-title');
    if (topTitle && activeView === 'alerts') topTitle.textContent = `Alerts / ${nextAlertId}`;
    renderAlertsFromCache(true);

    setTimeout(() => {
        const itemEl = document.getElementById(`alert-queue-item-${nextAlertId}`);
        if (itemEl && typeof itemEl.scrollIntoView === 'function') {
            itemEl.scrollIntoView({ block: 'nearest' });
        }
    }, 0);
}

function onAlertFilterChange() {
    const statusFilter = (document.getElementById('alert-filter-status')?.value || '').toUpperCase();
    if (statusFilter === 'NEW' || statusFilter === 'INVESTIGATING' || statusFilter === 'CONFIRMED_TP') {
        alertQuickQueue = statusFilter;
    } else if (statusFilter === 'FALSE_POSITIVE' || statusFilter === 'CLOSED') {
        alertQuickQueue = 'ALL';
    }
    alertPage = 1;
    lastAlertsQueueSignature = '';
    lastAlertsRenderSignature = '';
    renderAlertsFromCache(true);
}

function onAlertPageSizeChange(val) {
    const parsed = parseInt(val, 10);
    alertPageSize = (!isNaN(parsed) && parsed > 0) ? parsed : 25;
    alertPage = 1;
    lastAlertsQueueSignature = '';
    lastAlertsRenderSignature = '';
    renderAlertsFromCache(true);
}

function setAlertPage(page) {
    alertPage = Math.max(1, parseInt(page, 10) || 1);
    lastAlertsQueueSignature = '';
    lastAlertsRenderSignature = '';
    renderAlertsFromCache(true);
}

function toggleAlertRawLog(alertId) {
    alertRawExpanded[alertId] = !alertRawExpanded[alertId];
    lastAlertDetailRenderSignature = '';
    renderAlertsFromCache(true);
}

function _ensureAlertDraft(alert) {
    if (!alertDrafts[alert.alert_id]) {
        alertDrafts[alert.alert_id] = {
            note: String(alert.note || ''),
            tags: Array.isArray(alert.tags) ? [...alert.tags] : [],
            dirty: false,
            saving: false,
            savedAt: '',
            error: ''
        };
    }
    return alertDrafts[alert.alert_id];
}

function _refreshAlertDraftUiInPlace(alertId) {
    const draft = alertDrafts[alertId];
    if (!draft) return;

    const statusBadge = document.getElementById('alert-draft-status');
    if (statusBadge) {
        if (draft.error) {
            statusBadge.className = 'inline-flex items-center gap-1 rounded-full bg-rose-500/15 px-2 py-0.5 text-[11px] text-rose-700 dark:text-rose-300 border border-rose-500/30';
            statusBadge.textContent = draft.error;
        } else if (draft.dirty) {
            statusBadge.className = 'inline-flex items-center gap-1 rounded-full bg-amber-500/15 px-2 py-0.5 text-[11px] font-medium text-amber-700 dark:text-amber-300 border border-amber-500/30';
            statusBadge.innerHTML = `${renderIcon('pencil', 'w-3 h-3')}<span>Chưa lưu thay đổi</span>`;
        } else if (draft.savedAt) {
            statusBadge.className = 'inline-flex items-center gap-1 rounded-full bg-emerald-500/15 px-2 py-0.5 text-[11px] text-emerald-700 dark:text-emerald-300 border border-emerald-500/30';
            statusBadge.innerHTML = `${renderIcon('check', 'w-3 h-3')}<span>Đã lưu lúc ${escapeHtml(draft.savedAt)}</span>`;
        }
    }

    const pillsWrap = document.getElementById('alert-tags-pills');
    if (pillsWrap) {
        pillsWrap.innerHTML = _renderAlertDraftTagPillsHtml(alertId, draft.tags);
    }

    const saveBtn = document.getElementById('btn-save-alert-meta');
    if (saveBtn) saveBtn.disabled = false;
}

function onAlertNoteInput(alertId, val) {
    const { alert } = findAlertInCache(alertId);
    const draft = alert ? _ensureAlertDraft(alert) : (alertDrafts[alertId] || { note: '', tags: [] });
    draft.note = val;
    draft.dirty = true;
    draft.error = '';
    alertDrafts[alertId] = draft;
    _refreshAlertDraftUiInPlace(alertId);
}

function addAlertDraftTag(alertId, explicitTag = null) {
    const inputEl = document.getElementById('alert-tag-input');
    const raw = explicitTag !== null ? String(explicitTag) : (inputEl ? inputEl.value : '');
    const parts = raw.split(',').map(s => s.trim().slice(0, 40)).filter(Boolean);
    if (parts.length === 0) return;

    const { alert } = findAlertInCache(alertId);
    const draft = alert ? _ensureAlertDraft(alert) : (alertDrafts[alertId] || { note: '', tags: [] });
    const seen = new Set(draft.tags.map(t => t.toLowerCase()));
    let changed = false;
    parts.forEach(p => {
        if (!seen.has(p.toLowerCase()) && draft.tags.length < 20) {
            seen.add(p.toLowerCase());
            draft.tags.push(p);
            changed = true;
        }
    });
    if (explicitTag === null && inputEl) inputEl.value = '';
    if (changed) {
        draft.dirty = true;
        draft.error = '';
        alertDrafts[alertId] = draft;
        _refreshAlertDraftUiInPlace(alertId);
    }
}

function onAlertTagKeydown(e, alertId) {
    if (e.key === 'Enter') {
        e.preventDefault();
        addAlertDraftTag(alertId, null);
    }
}

function removeAlertDraftTag(alertId, tagIdx) {
    const draft = alertDrafts[alertId];
    if (!draft || !Array.isArray(draft.tags)) return;
    const idx = Number(tagIdx);
    if (isNaN(idx) || idx < 0 || idx >= draft.tags.length) return;
    draft.tags.splice(idx, 1);
    draft.dirty = true;
    draft.error = '';
    _refreshAlertDraftUiInPlace(alertId);
}

function _applyAlertUpdateToLocalCache(updatedAlert) {
    if (!updatedAlert || !updatedAlert.alert_id) return;
    const cases = cachedCasesData.cases || [];
    for (const c of cases) {
        if (updatedAlert.case_id && c.id !== updatedAlert.case_id) continue;
        const inc = c.incident_alerts || [];
        const target = inc.find(a => a && a.alert_id === updatedAlert.alert_id);
        if (target) {
            target.note = updatedAlert.note ?? target.note;
            target.tags = Array.isArray(updatedAlert.tags) ? updatedAlert.tags : target.tags;
            target.triage_status = updatedAlert.triage_status || target.triage_status;
            target.updated_at = updatedAlert.updated_at || target.updated_at;
            if (updatedAlert.updated_at) c.updated_at = updatedAlert.updated_at;
            break;
        }
    }
}

async function updateAlertTriageStatus(alertId, newStatus) {
    try {
        const res = await fetch(`/api/alerts/${encodeURIComponent(alertId)}`, {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ triage_status: newStatus })
        });
        const data = await res.json();
        if (!data.success) {
            alert(data.message || 'Không thể cập nhật trạng thái triage Alert');
            return;
        }
        _applyAlertUpdateToLocalCache(data.alert);
        if (typeof updateSidebarBadges === 'function') updateSidebarBadges();
        lastAlertDetailRenderSignature = '';
        lastAlertsQueueSignature = '';
        lastAlertsRenderSignature = '';
        lastCaseDetailRenderSignature = '';
        renderAlertsFromCache(true);
    } catch (e) {
        alert('Lỗi kết nối khi cập nhật Alert: ' + e);
    }
}

async function saveAlertNoteAndTags(alertId) {
    const { alert: currentAlert } = findAlertInCache(alertId);
    const draft = currentAlert ? _ensureAlertDraft(currentAlert) : (alertDrafts[alertId] || { note: '', tags: [] });
    const textarea = document.getElementById('alert-note-input');
    const noteVal = textarea ? textarea.value : draft.note;

    const tagInput = document.getElementById('alert-tag-input');
    if (tagInput && tagInput.value.trim()) {
        addAlertDraftTag(alertId, null);
    }

    draft.note = noteVal;
    draft.saving = true;
    draft.error = '';

    const saveBtn = document.getElementById('btn-save-alert-meta');
    if (saveBtn) {
        saveBtn.disabled = true;
        saveBtn.innerHTML = `${renderIcon('loader-2', 'w-3.5 h-3.5 animate-spin')}<span>Đang lưu...</span>`;
    }

    try {
        const res = await fetch(`/api/alerts/${encodeURIComponent(alertId)}`, {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ note: draft.note, tags: draft.tags })
        });
        const data = await res.json();
        if (!data.success) {
            draft.saving = false;
            draft.error = data.message || 'Không thể lưu thông tin Alert';
            lastAlertDetailRenderSignature = '';
            renderAlertsFromCache(true);
            return;
        }
        _applyAlertUpdateToLocalCache(data.alert);
        alertDrafts[alertId] = {
            note: data.alert?.note ?? draft.note,
            tags: Array.isArray(data.alert?.tags) ? [...data.alert.tags] : [...draft.tags],
            dirty: false,
            saving: false,
            savedAt: new Date().toLocaleTimeString('vi-VN', { hour12: false }),
            error: ''
        };
        lastAlertDetailRenderSignature = '';
        lastAlertsQueueSignature = '';
        lastAlertsRenderSignature = '';
        lastCaseDetailRenderSignature = '';
        renderAlertsFromCache(true);
    } catch (e) {
        draft.saving = false;
        draft.error = 'Lỗi kết nối: ' + e;
        lastAlertDetailRenderSignature = '';
        renderAlertsFromCache(true);
    }
}

function _getSeverityLeftBorderClass(level) {
    const lvl = Number(level || 0);
    if (lvl >= 12) return 'border-l-red-500';
    if (lvl >= 10) return 'border-l-amber-500';
    if (lvl >= 7) return 'border-l-yellow-500';
    return 'border-l-blue-500';
}

function _syncAlertsCommandChrome(all, queueCounts, filters) {
    const headingEl = document.getElementById('alert-total-heading');
    if (headingEl) {
        headingEl.textContent = `${all.length} Alerts`;
    }
    const newCount = all.filter(a => String(a.triage_status || 'NEW').toUpperCase() === 'NEW').length;
    const summaryEl = document.getElementById('alert-summary-count');
    if (summaryEl) {
        summaryEl.textContent = `${newCount} mới (NEW)`;
    }

    const activeFilterCount = [filters.statusFilter, filters.levelFilter ? String(filters.levelFilter) : '', filters.domainFilter].filter(Boolean).length;
    const filterBadge = document.getElementById('alert-filter-active-badge');
    if (filterBadge) {
        filterBadge.textContent = String(activeFilterCount);
        filterBadge.classList.toggle('hidden', activeFilterCount === 0);
    }

    const clearSearchBtn = document.getElementById('btn-alert-search-clear');
    if (clearSearchBtn) {
        clearSearchBtn.classList.toggle('hidden', !filters.searchQuery);
    }

    const splitBtn = document.getElementById('btn-alert-mode-split');
    const tableBtn = document.getElementById('btn-alert-mode-table');
    const activeModeCls = 'inline-flex items-center justify-center h-7 w-7 rounded-md bg-slate-900 text-white dark:bg-cyan-600 shadow-sm transition';
    const idleModeCls = 'inline-flex items-center justify-center h-7 w-7 rounded-md text-muted-foreground hover:text-foreground transition';
    if (splitBtn) splitBtn.className = alertViewMode === 'split' ? activeModeCls : idleModeCls;
    if (tableBtn) tableBtn.className = alertViewMode === 'table' ? activeModeCls : idleModeCls;

    const sortBtn = document.getElementById('btn-alert-sort');
    if (sortBtn) {
        const sortLabel = alertSortBy === 'level_desc'
            ? 'LEVEL ▼'
            : (alertSortBy === 'time_asc' ? 'EVENT TIME ▲' : 'EVENT TIME ▼');
        sortBtn.innerHTML = `<span>${sortLabel}</span>`;
    }

    const quickTabsEl = document.getElementById('alerts-quick-tabs');
    if (quickTabsEl) {
        const tabDefs = [
            { id: 'OPEN', label: 'All Open', count: queueCounts.OPEN },
            { id: 'NEW', label: 'Mới', count: queueCounts.NEW },
            { id: 'INVESTIGATING', label: 'Điều tra', count: queueCounts.INVESTIGATING },
            { id: 'CONFIRMED_TP', label: 'TP', count: queueCounts.CONFIRMED_TP },
            { id: 'ALL', label: 'Tất cả', count: queueCounts.ALL },
        ];
        quickTabsEl.innerHTML = tabDefs.map(t => {
            const isActive = !filters.statusFilter && alertQuickQueue === t.id;
            return `
                <button type="button" onclick="setAlertQuickQueue('${t.id}')" class="iris-queue-tab ${isActive ? 'active' : ''}">
                    <span>${escapeHtml(t.label)}</span>
                    <span class="font-mono text-[10px] opacity-80">${t.count}</span>
                </button>
            `;
        }).join('');
    }
}

function renderAlertsFromCache(force = false) {
    const splitWrap = document.getElementById('alerts-split-view');
    const tableWrap = document.getElementById('alerts-table-view');
    const detailWrap = document.getElementById('alert-detail-view');
    if (!splitWrap || !tableWrap || !detailWrap) return;

    const { all, filtered, queueCounts, filters } = _getFilteredGlobalAlerts();
    _syncAlertsCommandChrome(all, queueCounts, filters);

    if (alertViewMode === 'table') {
        splitWrap.classList.add('hidden');
        if (selectedAlertId) {
            const found = findAlertInCache(selectedAlertId);
            if (found.alert && found.caseObj) {
                tableWrap.classList.add('hidden');
                tableWrap.classList.remove('flex');
                detailWrap.classList.remove('hidden');
                detailWrap.classList.add('flex');
                _renderAlertDetailWorkspace(found, all, detailWrap, force);
                return;
            }
            selectedAlertId = '';
            alertBackContext = null;
        }
        detailWrap.classList.add('hidden');
        detailWrap.classList.remove('flex');
        tableWrap.classList.remove('hidden');
        tableWrap.classList.add('flex');
        _renderAlertsTableView(filtered, filters, force);
        return;
    }

    // Split Master-Detail Mode (Default)
    tableWrap.classList.add('hidden');
    tableWrap.classList.remove('flex');
    detailWrap.classList.add('hidden');
    detailWrap.classList.remove('flex');
    splitWrap.classList.remove('hidden');

    const totalFiltered = filtered.length;
    const totalPages = Math.max(1, Math.ceil(totalFiltered / alertPageSize));
    if (alertPage > totalPages) alertPage = totalPages;
    const startIdx = (alertPage - 1) * alertPageSize;
    const paged = filtered.slice(startIdx, startIdx + alertPageSize);

    // Auto-select first alert in Split mode so detail pane is immediately actionable
    if (totalFiltered > 0) {
        const isStillInFiltered = selectedAlertId && filtered.some(a => a.alert_id === selectedAlertId);
        const isCaseContextValid = selectedAlertId && alertBackContext?.view === 'cases' && findAlertInCache(selectedAlertId).alert;
        if (!isStillInFiltered && !isCaseContextValid) {
            selectedAlertId = (paged[0] || filtered[0]).alert_id;
        }
    } else if (!(selectedAlertId && alertBackContext?.view === 'cases' && findAlertInCache(selectedAlertId).alert)) {
        selectedAlertId = '';
    }

    _renderAlertsSplitQueue(paged, totalFiltered, startIdx, totalPages, filters, force);

    const splitPaneEl = document.getElementById('alert-split-detail-pane');
    if (splitPaneEl) {
        if (!selectedAlertId) {
            const emptySig = `SPLIT_EMPTY|${alertQuickQueue}|${filters.searchQuery}|${totalFiltered}`;
            if (force || emptySig !== lastAlertDetailRenderSignature) {
                lastAlertDetailRenderSignature = emptySig;
                splitPaneEl.innerHTML = `
                    <div class="flex-1 flex flex-col items-center justify-center p-10 text-center space-y-2 text-muted-foreground">
                        <div class="flex h-11 w-11 items-center justify-center rounded-xl border border-border bg-card">
                            ${renderIcon('bell-off', 'w-5 h-5')}
                        </div>
                        <div class="text-sm font-semibold text-foreground">Không có Alert nào khớp bộ lọc hiện tại</div>
                        <div class="text-xs max-w-sm">Thử chuyển sang tab <b>Tất cả</b> hoặc xóa bớt điều kiện tìm kiếm để xem lại các Alert đã xử lý.</div>
                        ${(alertQuickQueue !== 'ALL' || filters.searchQuery || filters.levelFilter || filters.domainFilter || filters.statusFilter)
                            ? `<button type="button" onclick="resetAlertFilters(); setAlertQuickQueue('ALL');" class="mt-2 inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-border bg-card hover:bg-muted text-xs font-medium text-foreground transition">Hiển thị tất cả Alerts</button>`
                            : ''}
                    </div>
                `;
            }
        } else {
            const found = findAlertInCache(selectedAlertId);
            if (found.alert && found.caseObj) {
                _renderAlertDetailWorkspace(found, all, splitPaneEl, force);
            }
        }
    }
}

function _renderAlertsSplitQueue(paged, totalFiltered, startIdx, totalPages, filters, force = false) {
    const queueEl = document.getElementById('alerts-queue-list');
    const pagEl = document.getElementById('alerts-queue-pagination');
    if (!queueEl) return;

    const queueSig = JSON.stringify({
        q: alertQuickQueue,
        sort: alertSortBy,
        sel: selectedAlertId,
        st: filters.statusFilter,
        lv: filters.levelFilter,
        dm: filters.domainFilter,
        sq: filters.searchQuery,
        pg: alertPage,
        ps: alertPageSize,
        total: totalFiltered,
        items: paged.map(a => `${a.alert_id}:${a.triage_status}:${a.level}:${a.captured_at_ts}:${Boolean(a.note)}:${(a.tags || []).length}`)
    });

    if (force || (queueSig !== lastAlertsQueueSignature && !hasActiveTextSelection(queueEl))) {
        lastAlertsQueueSignature = queueSig;
        preserveScrollTop(queueEl, () => {
            if (paged.length === 0) {
                queueEl.innerHTML = '<div class="px-4 py-10 text-center text-xs text-muted-foreground">Không có Alert nào khớp hàng đợi.</div>';
            } else {
                queueEl.innerHTML = paged.map(a => {
                    const isSelected = a.alert_id === selectedAlertId;
                    const lvlMeta = getLevelMeta(a.level);
                    const triageMeta = getTriageStatusMeta(a.triage_status);
                    const borderCls = _getSeverityLeftBorderClass(a.level);
                    const tagsHtml = (a.tags || []).slice(0, 2).map(t =>
                        `<span class="px-1.5 py-0.2 rounded bg-muted text-foreground/85 border border-border text-[10px] font-mono">${escapeHtml(t)}</span>`
                    ).join('');
                    const noteIcon = a.note
                        ? `<span title="Có ghi chú" class="inline-flex items-center text-amber-600 dark:text-amber-300">${renderIcon('file-text', 'w-3 h-3')}</span>`
                        : '';
                    const shortSrc = a.src_ip && a.src_ip !== 'unknown'
                        ? a.src_ip
                        : (a.agent_id && a.agent_id !== '000' ? `#${a.agent_id}` : (a.source || 'SIEM'));

                    return `
                        <div id="alert-queue-item-${escapeHtml(a.alert_id)}" onclick="selectAlertInQueue('${escapeHtml(a.alert_id)}')" class="iris-alert-queue-item ${borderCls} ${isSelected ? 'selected' : ''} px-3.5 py-2.5 space-y-1">
                            <div class="flex items-center justify-between gap-2 text-[10px]">
                                <div class="flex items-center gap-1.5 min-w-0 truncate">
                                    <span class="font-bold uppercase tracking-wider px-1.5 py-0.2 rounded border ${lvlMeta.chipClass}">${escapeHtml(lvlMeta.tier)}</span>
                                    <span class="font-mono text-cyan-700 dark:text-cyan-300 truncate">${escapeHtml(a.case_id)}</span>
                                    <span class="font-mono text-muted-foreground truncate">· ${escapeHtml(shortSrc)}</span>
                                </div>
                                <span class="font-mono text-muted-foreground shrink-0">${escapeHtml(a.captured_at || '')}</span>
                            </div>

                            <div class="text-xs font-semibold text-foreground line-clamp-2 leading-snug">
                                ${escapeHtml(a.title || 'Security Alert')}
                            </div>

                            <div class="flex items-center justify-between gap-2 pt-0.5">
                                <div class="flex items-center gap-1 min-w-0 flex-wrap">
                                    <span class="px-1.5 py-0.2 rounded bg-muted/70 text-muted-foreground border border-border font-mono text-[10px]">Rule ${escapeHtml(a.rule_id || '?')}</span>
                                    ${noteIcon}
                                    ${tagsHtml}
                                </div>
                                <span class="shrink-0 px-1.5 py-0.2 rounded-full text-[10px] font-medium border ${triageMeta.chipClass}">${escapeHtml(triageMeta.label)}</span>
                            </div>
                        </div>
                    `;
                }).join('');
            }
        });
    }

    if (pagEl) {
        const showFrom = totalFiltered === 0 ? 0 : startIdx + 1;
        const showTo = Math.min(totalFiltered, startIdx + paged.length);
        pagEl.innerHTML = `
            <button type="button" onclick="setAlertPage(${alertPage - 1})" ${alertPage <= 1 ? 'disabled' : ''} class="px-2 py-0.5 rounded border border-border bg-card hover:bg-muted disabled:opacity-40 disabled:cursor-not-allowed transition">Prev</button>
            <span class="font-mono text-[10px]">${showFrom}–${showTo} / ${totalFiltered}</span>
            <button type="button" onclick="setAlertPage(${alertPage + 1})" ${alertPage >= totalPages ? 'disabled' : ''} class="px-2 py-0.5 rounded border border-border bg-card hover:bg-muted disabled:opacity-40 disabled:cursor-not-allowed transition">Next</button>
        `;
    }
}

function _renderAlertsTableView(filtered, filters, force = false) {
    const totalFiltered = filtered.length;
    const totalPages = Math.max(1, Math.ceil(totalFiltered / alertPageSize));
    if (alertPage > totalPages) alertPage = totalPages;
    const startIdx = (alertPage - 1) * alertPageSize;
    const paged = filtered.slice(startIdx, startIdx + alertPageSize);

    const sig = JSON.stringify({
        q: alertQuickQueue,
        sort: alertSortBy,
        st: filters.statusFilter,
        lv: filters.levelFilter,
        dm: filters.domainFilter,
        sq: filters.searchQuery,
        pg: alertPage,
        ps: alertPageSize,
        total: totalFiltered,
        items: paged.map(a => `${a.alert_id}:${a.triage_status}:${a.note || ''}:${(a.tags || []).join(',')}`)
    });

    const tableViewEl = document.getElementById('alerts-table-view');
    if (!force && sig === lastAlertsRenderSignature) return;
    if (!force && hasActiveTextSelection(tableViewEl)) return;
    lastAlertsRenderSignature = sig;

    const tbody = document.getElementById('alerts-table-body');
    if (tbody) {
        const scrollWrap = tbody.closest('.overflow-x-auto, .overflow-auto, .overflow-y-auto');
        preserveScrollTop(scrollWrap, () => {
            if (paged.length === 0) {
                tbody.innerHTML = '<tr><td colspan="7" class="px-4 py-10 text-center text-muted-foreground">Chưa có Alert nào khớp bộ lọc.</td></tr>';
            } else {
                tbody.innerHTML = paged.map(a => {
                    const lvlMeta = getLevelMeta(a.level);
                    const triageMeta = getTriageStatusMeta(a.triage_status);
                    const tagsHtml = (a.tags || []).slice(0, 3).map(t =>
                        `<span class="px-1.5 py-0.5 rounded bg-muted text-foreground/85 border border-border text-[10px] font-mono">${escapeHtml(t)}</span>`
                    ).join('');
                    const mitreHtml = (a.mitre || a.mitre_ids || []).slice(0, 2).map(m =>
                        `<span class="px-1.5 py-0.5 rounded bg-purple-500/10 text-purple-700 dark:text-purple-300 border border-purple-500/25 text-[10px] font-mono">${escapeHtml(m)}</span>`
                    ).join('');
                    const noteIcon = a.note
                        ? `<span title="${escapeHtml(a.note)}" class="inline-flex items-center text-amber-600 dark:text-amber-300">${renderIcon('file-text', 'w-3 h-3')}</span>`
                        : '';
                    const targetDisp = a.file_path
                        ? a.file_path
                        : ((a.src_ip && a.src_ip !== 'unknown') ? `${a.src_ip} -> ${a.victim_ip || a.dest_ip || 'N/A'}` : (a.victim_ip || a.agent_ip || 'N/A'));

                    return `
                        <tr onclick="openAlertDetail('${escapeHtml(a.alert_id)}', { view: 'alerts' })">
                            <td class="min-w-[180px] max-w-[260px]">
                                <div class="flex flex-wrap items-center gap-1">
                                    <span class="font-mono font-semibold text-blue-600 dark:text-cyan-300">${escapeHtml(a.alert_id)}</span>
                                    <span class="px-1.5 py-0.5 rounded bg-muted text-muted-foreground border border-border font-mono text-[10px]">Rule ${escapeHtml(a.rule_id || '?')}</span>
                                    ${noteIcon}
                                </div>
                                <div class="text-xs font-medium text-foreground mt-0.5 line-clamp-1">${escapeHtml(a.title || 'Security Alert')}</div>
                                ${(mitreHtml || tagsHtml) ? `<div class="mt-1 flex flex-wrap gap-1">${mitreHtml}${tagsHtml}</div>` : ''}
                            </td>
                            <td class="whitespace-nowrap">
                                <span class="px-2 py-0.5 rounded-full text-[11px] font-medium border ${lvlMeta.chipClass}">${escapeHtml(lvlMeta.label)}</span>
                            </td>
                            <td class="text-xs text-muted-foreground whitespace-nowrap max-w-[120px] truncate">${escapeHtml(a.source || 'Wazuh SIEM')}</td>
                            <td class="whitespace-nowrap">
                                <span class="px-2 py-0.5 rounded-full text-[11px] font-medium border ${triageMeta.chipClass}">${escapeHtml(triageMeta.label)}</span>
                            </td>
                            <td class="whitespace-nowrap">
                                <button type="button" onclick="event.stopPropagation(); openCaseDetail('${escapeHtml(a.case_id)}', 'alerts')" class="inline-flex items-center gap-1 px-2 py-0.5 rounded-md border border-border bg-muted/40 hover:bg-muted font-mono text-[11px] text-cyan-700 dark:text-cyan-300 transition">
                                    <span>${escapeHtml(a.case_id)}</span>
                                </button>
                            </td>
                            <td class="font-mono text-[11px] text-muted-foreground max-w-[170px] truncate" title="${escapeHtml(targetDisp)}">${escapeHtml(targetDisp)}</td>
                            <td class="whitespace-nowrap font-mono text-[11px] text-muted-foreground">${escapeHtml(a.captured_at || '')}</td>
                        </tr>
                    `;
                }).join('');
            }
        });
    }

    const pagEl = document.getElementById('alerts-pagination');
    if (pagEl) {
        const showFrom = totalFiltered === 0 ? 0 : startIdx + 1;
        const showTo = Math.min(totalFiltered, startIdx + paged.length);
        pagEl.innerHTML = `
            <div>Hiển thị <span class="font-mono font-semibold text-foreground">${showFrom}-${showTo}</span> / <span class="font-mono">${totalFiltered}</span> Alerts</div>
            <div class="flex items-center gap-1.5">
                <button type="button" onclick="setAlertPage(${alertPage - 1})" ${alertPage <= 1 ? 'disabled' : ''} class="px-2.5 py-1 rounded-md border border-border bg-card hover:bg-muted disabled:opacity-40 disabled:cursor-not-allowed transition">Trước</button>
                <span class="px-2 font-mono">Trang ${alertPage}/${totalPages}</span>
                <button type="button" onclick="setAlertPage(${alertPage + 1})" ${alertPage >= totalPages ? 'disabled' : ''} class="px-2.5 py-1 rounded-md border border-border bg-card hover:bg-muted disabled:opacity-40 disabled:cursor-not-allowed transition">Sau</button>
            </div>
        `;
    }
}

function _renderAlertDraftTagPillsHtml(alertId, tags) {
    if (!tags || tags.length === 0) {
        return '<span class="text-[11px] text-muted-foreground italic">Chưa gắn tag nào</span>';
    }
    return tags.map((t, idx) => `
        <span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-muted text-foreground border border-border text-[11px] font-mono">
            <span>${escapeHtml(t)}</span>
            <button type="button" onclick="removeAlertDraftTag('${escapeHtml(alertId)}', ${idx})" class="text-muted-foreground hover:text-rose-500 transition" title="Xóa tag">
                ${renderIcon('x', 'w-3 h-3')}
            </button>
        </span>
    `).join('');
}

function _kvRowWithCopy(label, value, mono = true) {
    const clean = (value === null || value === undefined || value === '') ? '—' : String(value);
    const hasCopy = clean !== '—' && clean.toLowerCase() !== 'unknown' && clean.toLowerCase() !== 'none';
    const cpKey = hasCopy ? registerCopyValue(clean) : '';
    const copyBtn = hasCopy
        ? `<button type="button" onclick="copyRegisteredValue('${cpKey}', this)" class="shrink-0 p-1 rounded hover:bg-muted text-muted-foreground hover:text-foreground transition" title="Copy">${renderIcon('copy', 'w-3 h-3')}</button>`
        : '';
    return `
        <div class="text-muted-foreground whitespace-nowrap">${escapeHtml(label)}</div>
        <div class="flex items-start justify-between gap-2 min-w-0">
            <span class="${mono ? 'font-mono' : ''} text-foreground break-all">${escapeHtml(clean)}</span>
            ${copyBtn}
        </div>
    `;
}

function _renderAlertNoteEditorCardHtml(a, draft, rows = 4) {
    let draftStatusHtml = '<span id="alert-draft-status" class="inline-flex items-center gap-1 rounded-full bg-muted px-2 py-0.5 text-[11px] text-muted-foreground border border-border">Đồng bộ</span>';
    if (draft.error) {
        draftStatusHtml = `<span id="alert-draft-status" class="inline-flex items-center gap-1 rounded-full bg-rose-500/15 px-2 py-0.5 text-[11px] text-rose-700 dark:text-rose-300 border border-rose-500/30">${escapeHtml(draft.error)}</span>`;
    } else if (draft.dirty) {
        draftStatusHtml = `<span id="alert-draft-status" class="inline-flex items-center gap-1 rounded-full bg-amber-500/15 px-2 py-0.5 text-[11px] font-medium text-amber-700 dark:text-amber-300 border border-amber-500/30">${renderIcon('pencil', 'w-3 h-3')}<span>Chưa lưu thay đổi</span></span>`;
    } else if (draft.savedAt) {
        draftStatusHtml = `<span id="alert-draft-status" class="inline-flex items-center gap-1 rounded-full bg-emerald-500/15 px-2 py-0.5 text-[11px] text-emerald-700 dark:text-emerald-300 border border-emerald-500/30">${renderIcon('check', 'w-3 h-3')}<span>Đã lưu lúc ${escapeHtml(draft.savedAt)}</span></span>`;
    }

    const quickTagBtnsHtml = ALERT_QUICK_TAGS.map(qt =>
        `<button type="button" onclick="addAlertDraftTag('${escapeHtml(a.alert_id)}', '${qt}')" class="px-2 py-0.5 rounded-full border border-border bg-muted/40 hover:bg-muted text-[10px] font-mono text-muted-foreground hover:text-foreground transition">+ ${qt}</button>`
    ).join('');

    return `
        <div id="alert-note-editor-wrap" class="rounded-lg border border-border bg-card p-4 space-y-3">
            <div class="flex flex-wrap items-center justify-between gap-2">
                <h3 class="text-xs font-semibold uppercase tracking-wider text-muted-foreground inline-flex items-center gap-1.5">
                    ${renderIcon('tag', 'w-3.5 h-3.5')}
                    <span>Alert Note &amp; Tags</span>
                </h3>
                ${draftStatusHtml}
            </div>

            <div id="alert-tags-pills" class="flex flex-wrap items-center gap-1.5">
                ${_renderAlertDraftTagPillsHtml(a.alert_id, draft.tags)}
            </div>

            <div class="flex items-center gap-2">
                <input id="alert-tag-input" type="text" onkeydown="onAlertTagKeydown(event, '${escapeHtml(a.alert_id)}')" placeholder="Thêm tag (Enter hoặc nhấn +)..." class="iris-input flex-1 px-2.5 py-1 text-xs font-mono">
                <button type="button" onclick="addAlertDraftTag('${escapeHtml(a.alert_id)}', null)" class="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-border bg-card hover:bg-muted text-xs font-medium text-foreground transition">
                    ${renderIcon('plus', 'w-3.5 h-3.5')}
                    <span>Thêm</span>
                </button>
            </div>

            <div class="flex flex-wrap items-center gap-1.5">
                <span class="text-[10px] uppercase tracking-wider text-muted-foreground mr-1">Nhanh:</span>
                ${quickTagBtnsHtml}
            </div>

            <textarea id="alert-note-input" rows="${rows}" oninput="onAlertNoteInput('${escapeHtml(a.alert_id)}', this.value)" placeholder="Ghi chú thêm thông tin cho Alert đơn này (nguồn gốc tiến trình, kết quả xác minh thủ công, lý do false positive...)..." class="iris-input w-full px-3 py-2 text-xs leading-relaxed">${escapeHtml(draft.note)}</textarea>

            <div class="flex items-center justify-between gap-2">
                <span class="text-[11px] text-muted-foreground">${a.updated_at ? `Cập nhật lần cuối: ${escapeHtml(a.updated_at)}` : 'Chưa có chỉnh sửa thủ công'}</span>
                <button id="btn-save-alert-meta" type="button" onclick="saveAlertNoteAndTags('${escapeHtml(a.alert_id)}')" class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 dark:bg-cyan-600 dark:hover:bg-cyan-500 text-white text-xs font-semibold transition disabled:opacity-50">
                    ${renderIcon('save', 'w-3.5 h-3.5')}
                    <span>Lưu thông tin</span>
                </button>
            </div>
        </div>
    `;
}

function _extractAlertIocs(a) {
    const items = [];
    const seenValues = new Set();
    const pushIoc = (type, value) => {
        const str = value === null || value === undefined ? '' : String(value).trim();
        if (!str || ['unknown', 'none', 'n/a', '—'].includes(str.toLowerCase())) return;
        const valKey = str.toLowerCase();
        if (seenValues.has(valKey)) return;
        seenValues.add(valKey);
        items.push({ type, value: str });
    };

    pushIoc('Source IP', a.src_ip);
    pushIoc('Victim / Dest IP', a.victim_ip || a.dest_ip);
    pushIoc('File Path', a.file_path);
    pushIoc('Primary Hash', a.primary_hash);
    if (Array.isArray(a.file_hashes)) {
        a.file_hashes.forEach(h => pushIoc('File Hash', h));
    }
    pushIoc('Process', a.process_name);
    if (a.src_port || a.dest_port) {
        pushIoc('Ports', `${a.src_port || '?'} -> ${a.dest_port || '?'}`);
    }
    return items;
}

function _renderAlertDetailWorkspace(found, allAlerts, targetEl, force = false) {
    const { alert: a, caseObj: c, siblingAlerts, indexInSiblings } = found;
    if (!targetEl) return;

    const activeEl = document.activeElement;
    const editorWrap = document.getElementById('alert-note-editor-wrap');
    const isEditing = Boolean(activeEl && editorWrap && editorWrap.contains(activeEl));
    const draft = _ensureAlertDraft(a);
    if (!force && (isEditing || draft.dirty)) {
        return;
    }

    if (!draft.dirty) {
        draft.note = String(a.note || '');
        draft.tags = Array.isArray(a.tags) ? [...a.tags] : [];
    }

    const sig = JSON.stringify({
        id: a.alert_id,
        viewMode: alertViewMode,
        tab: activeAlertDetailTab,
        rawMode: alertRawMode,
        triage: a.triage_status,
        note: a.note || '',
        tags: (a.tags || []).join(','),
        updated: a.updated_at || '',
        savedAt: draft.savedAt || '',
        err: draft.error || '',
        back: alertBackContext,
        sibTotal: siblingAlerts.length,
        sibIdx: indexInSiblings,
        allLen: allAlerts.length,
    });
    if (!force && sig === lastAlertDetailRenderSignature) return;
    if (!force && hasActiveTextSelection(targetEl)) return;

    const prevAlertId = targetEl.dataset.alertId || '';
    const prevTab = targetEl.dataset.alertTab || '';
    const prevScroller = document.getElementById('alert-detail-tab-body');
    const prevTop = (prevAlertId === a.alert_id && prevTab === activeAlertDetailTab && prevScroller)
        ? prevScroller.scrollTop
        : 0;

    lastAlertDetailRenderSignature = sig;

    const topTitle = document.getElementById('topbar-view-title');
    if (topTitle && activeView === 'alerts') topTitle.textContent = `Alerts / ${a.alert_id}`;

    const lvlMeta = getLevelMeta(a.level);
    const triageMeta = getTriageStatusMeta(a.triage_status);
    const triageOptionsHtml = ['NEW', 'INVESTIGATING', 'CONFIRMED_TP', 'FALSE_POSITIVE', 'CLOSED'].map(st => {
        const meta = getTriageStatusMeta(st);
        return `<option value="${st}" ${triageMeta.value === st ? 'selected' : ''}>${escapeHtml(meta.label)}</option>`;
    }).join('');

    const matchedAssets = (cachedAssetsData || []).filter(asset => {
        const ips = new Set([asset.ip, ...(asset.extra_ips || []), ...(asset.all_ips || [])].filter(Boolean));
        const sameAgent = a.agent_id && a.agent_id !== '000' && String(asset.agent_id || '') === String(a.agent_id);
        return sameAgent || ips.has(a.victim_ip) || ips.has(a.agent_ip) || ips.has(a.dest_ip);
    });

    const contextRows = [];
    if (a.file_path) contextRows.push(_kvRowWithCopy('File Path', a.file_path, true));
    if (a.event_type) contextRows.push(_kvRowWithCopy('Event Type', a.event_type, true));
    if (a.primary_hash) contextRows.push(_kvRowWithCopy('Primary Hash', a.primary_hash, true));
    if (Array.isArray(a.file_hashes) && a.file_hashes.length > 1) {
        contextRows.push(_kvRowWithCopy('All Hashes', a.file_hashes.join(', '), true));
    }
    if (a.process_name) contextRows.push(_kvRowWithCopy('Process Name', a.process_name, true));
    if (a.process_id) contextRows.push(_kvRowWithCopy('Process ID', a.process_id, true));
    if (a.src_port || a.dest_port) {
        contextRows.push(_kvRowWithCopy('Ports', `${a.src_port || '?'} -> ${a.dest_port || '?'}`, true));
    }
    if (a.encoded_payload) contextRows.push(_kvRowWithCopy('Encoded Payload', a.encoded_payload, true));

    const mitreList = a.mitre || a.mitre_ids || [];
    const mitreBadges = mitreList.map(m =>
        `<span class="px-2 py-0.5 rounded bg-purple-500/10 text-purple-700 dark:text-purple-300 border border-purple-500/25 text-[11px] font-mono">${escapeHtml(m)}</span>`
    ).join('');
    const headerTagsHtml = (a.tags || []).map(t =>
        `<span class="px-2 py-0.5 rounded bg-muted text-foreground/85 border border-border text-[11px] font-mono">${escapeHtml(t)}</span>`
    ).join('');

    const rawText = a.full_log ? String(a.full_log) : JSON.stringify(a, null, 2);
    const jsonText = JSON.stringify(a, null, 2);
    const activeRawContent = alertRawMode === 'json' ? jsonText : rawText;
    const activeRawCopyKey = registerCopyValue(activeRawContent);
    const alertIdCopyKey = registerCopyValue(a.alert_id);

    const siblingLinksHtml = siblingAlerts
        .filter(s => s.alert_id !== a.alert_id)
        .slice(0, 6)
        .map(s => `
            <button type="button" onclick="selectAlertInQueue('${escapeHtml(s.alert_id)}')" class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border border-border bg-card hover:bg-muted text-[11px] font-mono text-foreground transition">
                <span class="text-blue-600 dark:text-cyan-300 font-semibold">${escapeHtml(s.alert_id)}</span>
                <span class="text-muted-foreground max-w-[180px] truncate">${escapeHtml(s.title || '')}</span>
            </button>
        `).join('');

    const iocItems = _extractAlertIocs(a);
    const seenBeforeRows = _computeSeenBeforeStats(a, allAlerts);

    const showBackStrip = (alertBackContext?.view === 'cases' && alertBackContext.caseId) || alertViewMode === 'table';
    const backLabel = (alertBackContext?.view === 'cases' && alertBackContext.caseId)
        ? `Quay lại ${alertBackContext.caseId} (Alerts)`
        : 'Quay lại bảng Alerts';

    const backStripHtml = showBackStrip ? `
        <div class="iris-filter-strip flex flex-wrap items-center justify-between gap-2 px-4 py-2 shrink-0">
            <button type="button" onclick="goBackFromAlertDetail()" class="inline-flex items-center gap-1.5 text-xs font-medium text-muted-foreground hover:text-foreground transition">
                ${renderIcon('arrow-left', 'w-3.5 h-3.5')}
                <span>${escapeHtml(backLabel)}</span>
            </button>
            <div class="flex items-center gap-1.5 text-xs text-muted-foreground">
                <span class="font-mono">${indexInSiblings >= 0 ? `${indexInSiblings + 1}/${siblingAlerts.length}` : ''}</span>
                <button type="button" onclick="stepAdjacentAlert(-1)" ${indexInSiblings <= 0 ? 'disabled' : ''} class="px-2 py-0.5 rounded-md border border-border bg-card hover:bg-muted text-foreground disabled:opacity-40 disabled:cursor-not-allowed transition">Trước</button>
                <button type="button" onclick="stepAdjacentAlert(1)" ${indexInSiblings < 0 || indexInSiblings >= siblingAlerts.length - 1 ? 'disabled' : ''} class="px-2 py-0.5 rounded-md border border-border bg-card hover:bg-muted text-foreground disabled:opacity-40 disabled:cursor-not-allowed transition">Sau</button>
            </div>
        </div>
    ` : '';

    // Tab Canvas Body
    let tabBodyHtml = '';
    if (activeAlertDetailTab === 'overview') {
        tabBodyHtml = `
            <div class="space-y-4">
                <div class="rounded-lg border border-border bg-card p-4 space-y-3">
                    <h3 class="text-xs font-semibold uppercase tracking-wider text-muted-foreground">General Info</h3>
                    <div class="iris-kv-grid">
                        ${_kvRowWithCopy('Alert ID', a.alert_id, true)}
                        ${_kvRowWithCopy('Source', a.source || 'Wazuh SIEM', false)}
                        ${_kvRowWithCopy('Rule ID & Level', `Rule ${a.rule_id || '?'} (Lv.${a.level || 0})`, true)}
                        ${_kvRowWithCopy('Agent / Host', a.agent_id && a.agent_id !== '000' ? `#${a.agent_id} (${a.agent || 'endpoint'})` : (a.agent || '—'), true)}
                        ${_kvRowWithCopy('Source IP', a.src_ip || 'unknown', true)}
                        ${_kvRowWithCopy('Victim / Dest IP', a.victim_ip || a.dest_ip || 'unknown', true)}
                        ${_kvRowWithCopy('Captured Time', a.captured_at || '—', true)}
                        <div class="text-muted-foreground whitespace-nowrap">Linked Case</div>
                        <div class="flex flex-wrap items-center gap-1.5">
                            <button type="button" onclick="openCaseDetail('${escapeHtml(c.id)}', 'summary')" class="font-mono font-semibold text-cyan-700 dark:text-cyan-300 hover:underline">${escapeHtml(c.id)}</button>
                            <span class="px-2 py-0.5 rounded-full text-[10px] font-mono border ${getVerdictChipClass(c.verdict)}">${escapeHtml(c.verdict || 'UNKNOWN')}</span>
                        </div>
                    </div>
                </div>

                ${_renderAlertNoteEditorCardHtml(a, draft, 4)}

                <div class="rounded-lg border border-border bg-card p-4 space-y-3">
                    <h3 class="text-xs font-semibold uppercase tracking-wider text-muted-foreground">Context</h3>
                    ${contextRows.length > 0 ? `<div class="iris-kv-grid">${contextRows.join('')}</div>` : '<div class="text-xs text-muted-foreground">Không có thông tin artifact bổ sung (file/hash/process).</div>'}
                    ${mitreBadges ? `<div class="pt-2 border-t border-border/70 flex flex-wrap items-center gap-1.5"><span class="text-[11px] text-muted-foreground mr-1">MITRE ATT&amp;CK:</span>${mitreBadges}</div>` : ''}
                </div>

                <div class="rounded-lg border border-border bg-card p-4 space-y-3">
                    <h3 class="text-xs font-semibold uppercase tracking-wider text-muted-foreground">Relationships</h3>
                    <div class="flex flex-wrap items-center gap-2 text-xs">
                        <button type="button" onclick="openCaseDetail('${escapeHtml(c.id)}', 'summary')" class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border border-cyan-500/30 bg-cyan-500/10 hover:bg-cyan-500/20 text-cyan-700 dark:text-cyan-300 font-mono transition">
                            ${renderIcon('layers', 'w-3.5 h-3.5')}
                            <span>Case: ${escapeHtml(c.id)} (${escapeHtml(c.verdict || 'UNKNOWN')})</span>
                        </button>
                        ${c.parent_incident_id ? `
                            <button type="button" onclick="openCaseDetail('${escapeHtml(c.id)}', 'correlation')" class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border border-rose-500/30 bg-rose-500/10 hover:bg-rose-500/20 text-rose-700 dark:text-rose-300 font-mono transition">
                                ${renderIcon('link-2', 'w-3.5 h-3.5')}
                                <span>Parent Incident: ${escapeHtml(c.parent_incident_id)}</span>
                            </button>
                        ` : ''}
                        ${matchedAssets.map(asset => `
                            <button type="button" onclick="switchView('assets')" class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border border-emerald-500/30 bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-700 dark:text-emerald-300 font-mono transition">
                                ${renderIcon('hard-drive', 'w-3.5 h-3.5')}
                                <span>Asset: ${escapeHtml(asset.name || asset.id)}</span>
                            </button>
                        `).join('')}
                    </div>
                    ${siblingLinksHtml ? `
                        <div class="pt-2 border-t border-border/70 space-y-2">
                            <div class="text-[11px] font-medium text-muted-foreground">Alerts liên quan trong hàng đợi hiện tại:</div>
                            <div class="flex flex-wrap gap-2">${siblingLinksHtml}</div>
                        </div>
                    ` : ''}
                </div>
            </div>
        `;
    } else if (activeAlertDetailTab === 'assets') {
        tabBodyHtml = matchedAssets.length === 0
            ? '<div class="rounded-lg border border-dashed border-border bg-card p-8 text-center text-xs text-muted-foreground">Chưa có thiết bị nào trong Asset Manager khớp với IP hoặc Agent ID của Alert này.</div>'
            : `
                <div class="rounded-lg border border-border bg-card overflow-x-auto">
                    <table class="iris-table">
                        <thead>
                            <tr>
                                <th>Asset</th>
                                <th>IP Addresses</th>
                                <th>Agent</th>
                                <th>Owner</th>
                                <th>Containment</th>
                            </tr>
                        </thead>
                        <tbody>
                            ${matchedAssets.map(asset => `
                                <tr onclick="switchView('assets')">
                                    <td>
                                        <div class="font-semibold text-foreground">${escapeHtml(asset.name || asset.id)}</div>
                                        <div class="text-[10px] font-mono text-muted-foreground">${escapeHtml(asset.id)}</div>
                                    </td>
                                    <td class="font-mono text-[11px] text-foreground">${escapeHtml((asset.all_ips || [asset.ip]).filter(Boolean).join(', ') || 'N/A')}</td>
                                    <td class="font-mono text-[11px] text-purple-700 dark:text-purple-300">${asset.agent_id ? `#${escapeHtml(asset.agent_id)}` : '—'}</td>
                                    <td class="text-xs text-muted-foreground">${escapeHtml(asset.owner || 'Unassigned')}</td>
                                    <td>
                                        ${asset.containment_status
                                            ? `<span class="px-2 py-0.5 rounded-full text-[10px] font-mono bg-amber-500/15 text-amber-700 dark:text-amber-300 border border-amber-500/30">${escapeHtml(asset.containment_status)}</span>`
                                            : '<span class="text-[11px] text-muted-foreground">Normal</span>'}
                                    </td>
                                </tr>
                            `).join('')}
                        </tbody>
                    </table>
                </div>
            `;
    } else if (activeAlertDetailTab === 'iocs') {
        tabBodyHtml = iocItems.length === 0
            ? '<div class="rounded-lg border border-dashed border-border bg-card p-8 text-center text-xs text-muted-foreground">Không trích xuất được IOC (IP / File / Hash / Process) nào từ Alert này.</div>'
            : `
                <div class="rounded-lg border border-border bg-card overflow-x-auto">
                    <table class="iris-table">
                        <thead>
                            <tr>
                                <th>Loại IOC</th>
                                <th>Giá trị</th>
                                <th class="text-right">Thao tác</th>
                            </tr>
                        </thead>
                        <tbody>
                            ${iocItems.map(item => {
                                const cpKey = registerCopyValue(item.value);
                                const fltKey = _registerAlertFilterValue(item.value);
                                return `
                                    <tr class="cursor-default">
                                        <td class="whitespace-nowrap font-mono text-[11px] text-muted-foreground">${escapeHtml(item.type)}</td>
                                        <td class="font-mono text-xs text-foreground break-all">${escapeHtml(item.value)}</td>
                                        <td class="text-right whitespace-nowrap space-x-1">
                                            <button type="button" onclick="filterAlertsByRegisteredKey('${fltKey}')" class="inline-flex items-center gap-1 px-2 py-1 rounded border border-border bg-card hover:bg-muted text-[11px] text-foreground transition" title="Lọc các alerts chứa IOC này">
                                                ${renderIcon('search', 'w-3 h-3')}<span>Lọc</span>
                                            </button>
                                            <button type="button" onclick="copyRegisteredValue('${cpKey}', this)" class="inline-flex items-center gap-1 px-2 py-1 rounded border border-border bg-card hover:bg-muted text-[11px] text-foreground transition" title="Copy IOC">
                                                ${renderIcon('copy', 'w-3 h-3')}<span>Copy</span>
                                            </button>
                                        </td>
                                    </tr>
                                `;
                            }).join('')}
                        </tbody>
                    </table>
                </div>
            `;
    } else if (activeAlertDetailTab === 'raw') {
        tabBodyHtml = `
            <div class="rounded-lg border border-border bg-card p-4 space-y-3">
                <div class="flex flex-wrap items-center justify-between gap-2">
                    <div class="inline-flex items-center rounded-lg border border-border bg-muted/30 p-0.5 text-xs">
                        <button type="button" onclick="setAlertRawMode('raw')" class="px-2.5 py-1 rounded-md ${alertRawMode === 'raw' ? 'bg-slate-900 text-white dark:bg-cyan-600 font-semibold' : 'text-muted-foreground hover:text-foreground'} transition">Raw Log</button>
                        <button type="button" onclick="setAlertRawMode('json')" class="px-2.5 py-1 rounded-md ${alertRawMode === 'json' ? 'bg-slate-900 text-white dark:bg-cyan-600 font-semibold' : 'text-muted-foreground hover:text-foreground'} transition">JSON Event</button>
                    </div>
                    <button type="button" onclick="copyRegisteredValue('${activeRawCopyKey}', this)" class="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-border bg-card hover:bg-muted text-xs text-foreground transition">
                        ${renderIcon('copy', 'w-3 h-3')}
                        <span>Copy ${alertRawMode === 'json' ? 'JSON' : 'Raw'}</span>
                    </button>
                </div>
                <pre class="whitespace-pre-wrap break-words rounded-lg bg-muted/40 border border-border p-3 font-mono text-xs leading-relaxed text-foreground max-h-[52vh] overflow-y-auto">${escapeHtml(activeRawContent)}</pre>
            </div>
        `;
    } else if (activeAlertDetailTab === 'notes') {
        tabBodyHtml = _renderAlertNoteEditorCardHtml(a, draft, 8);
    }

    const tabsNavHtml = [
        { id: 'overview', label: 'Overview', count: null },
        { id: 'assets', label: 'Assets', count: matchedAssets.length },
        { id: 'iocs', label: 'IOCs', count: iocItems.length },
        { id: 'raw', label: 'Raw Event', count: null },
        { id: 'notes', label: 'Notes & Tags', count: draft.tags.length > 0 ? draft.tags.length : null },
    ].map(t => `
        <button type="button" onclick="setAlertDetailTab('${t.id}')" class="iris-underline-tab ${activeAlertDetailTab === t.id ? 'active' : ''}">
            <span>${t.label}</span>
            ${t.count !== null ? `<span class="rounded-full bg-muted px-1.5 py-0.2 text-[10px] font-mono text-muted-foreground">${t.count}</span>` : ''}
        </button>
    `).join('');

    const seenBeforeHtml = seenBeforeRows.length > 0
        ? `<div class="space-y-2">
            ${seenBeforeRows.map(sb => {
                const fltKey = _registerAlertFilterValue(sb.query);
                return `
                    <button type="button" onclick="filterAlertsByRegisteredKey('${fltKey}')" class="w-full text-left rounded-lg border border-border/80 bg-card hover:bg-muted/60 px-2.5 py-2 transition group">
                        <div class="flex items-center justify-between gap-2 text-[10px]">
                            <span class="uppercase tracking-wider text-muted-foreground font-semibold">${escapeHtml(sb.label)}</span>
                            <span class="font-mono font-semibold text-blue-600 dark:text-cyan-300 group-hover:underline">+${sb.count} alerts · ${sb.caseCount} cases</span>
                        </div>
                        <div class="font-mono text-[11px] text-foreground truncate mt-0.5" title="${escapeHtml(sb.value)}">${escapeHtml(sb.value)}</div>
                    </button>
                `;
            }).join('')}
           </div>`
        : '<div class="text-xs text-muted-foreground">Chưa ghi nhận lặp lại trong hệ thống.</div>';

    const quickNavHtml = siblingAlerts.length > 1 ? `
        <div class="inline-flex items-center rounded-lg border border-border bg-card overflow-hidden">
            <button type="button" onclick="stepAdjacentAlert(-1)" ${indexInSiblings <= 0 ? 'disabled' : ''} class="px-2 py-1.5 text-muted-foreground hover:text-foreground hover:bg-muted disabled:opacity-40 disabled:cursor-not-allowed transition" title="Alert trước (k)">
                ${renderIcon('chevron-up', 'w-3.5 h-3.5')}
            </button>
            <button type="button" onclick="stepAdjacentAlert(1)" ${indexInSiblings < 0 || indexInSiblings >= siblingAlerts.length - 1 ? 'disabled' : ''} class="px-2 py-1.5 border-l border-border text-muted-foreground hover:text-foreground hover:bg-muted disabled:opacity-40 disabled:cursor-not-allowed transition" title="Alert tiếp theo (j)">
                ${renderIcon('chevron-down', 'w-3.5 h-3.5')}
            </button>
        </div>
    ` : '';

    targetEl.innerHTML = `
        ${backStripHtml}

        <!-- Alert Header Band -->
        <header class="border-b border-border bg-card px-5 py-3.5 space-y-2.5 shrink-0">
            <div class="flex flex-wrap items-center justify-between gap-2">
                <div class="flex flex-wrap items-center gap-2 text-xs font-mono text-muted-foreground min-w-0">
                    <span class="px-2 py-0.5 rounded-md font-sans text-[11px] font-bold border ${lvlMeta.chipClass}">${escapeHtml(lvlMeta.tier)} · Lv.${Number(a.level || 0)}</span>
                    <button type="button" onclick="copyRegisteredValue('${alertIdCopyKey}', this)" class="inline-flex items-center gap-1 font-bold text-blue-600 dark:text-cyan-300 hover:underline" title="Copy Alert ID">
                        <span>#${escapeHtml(a.alert_id)}</span>
                    </button>
                    <span>|</span>
                    <span>Rule ${escapeHtml(a.rule_id || '?')}</span>
                    <span>·</span>
                    <span class="font-sans truncate">${escapeHtml(a.source || 'Wazuh SIEM')}</span>
                </div>

                <div class="flex flex-wrap items-center gap-2">
                    ${quickNavHtml}
                    <button type="button" onclick="openCaseDetail('${escapeHtml(c.id)}', 'alerts')" class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 dark:bg-cyan-600 dark:hover:bg-cyan-500 text-white text-xs font-semibold transition">
                        ${renderIcon('layers', 'w-3.5 h-3.5')}
                        <span>Mở ${escapeHtml(c.id)}</span>
                    </button>
                    <select id="alert-detail-triage-select" onchange="updateAlertTriageStatus('${escapeHtml(a.alert_id)}', this.value)" class="iris-input px-2.5 py-1.5 text-xs font-medium">
                        ${triageOptionsHtml}
                    </select>
                </div>
            </div>

            <div>
                <h2 class="text-base sm:text-lg font-bold text-foreground break-words leading-snug">${escapeHtml(a.title || 'Security Alert')}</h2>
                ${(mitreBadges || headerTagsHtml) ? `<div class="mt-1.5 flex flex-wrap items-center gap-1.5">${mitreBadges}${headerTagsHtml}</div>` : ''}
            </div>
        </header>

        <!-- Underline Tabs -->
        <nav class="flex items-center gap-1 overflow-x-auto border-b border-border bg-card px-4 shrink-0" aria-label="Alert detail sections">
            ${tabsNavHtml}
        </nav>

        <!-- 2-Column Body: Center Evidence Canvas + Right Inspector Rail -->
        <div class="flex-1 min-h-0 flex flex-col xl:flex-row">
            <div id="alert-detail-tab-body" class="flex-1 min-w-0 overflow-y-auto p-5 bg-background/40">
                ${tabBodyHtml}
            </div>

            <aside class="w-full xl:w-[260px] shrink-0 border-t xl:border-t-0 xl:border-l border-border bg-card/50 p-4 space-y-5 overflow-y-auto">
                <section class="space-y-2.5">
                    <h4 class="text-[10px] font-bold uppercase tracking-wider text-muted-foreground">TRIAGE</h4>
                    <div class="iris-kv-grid text-xs">
                        <span class="text-muted-foreground">Status</span>
                        <div><span class="px-2 py-0.5 rounded-full text-[10px] font-medium border ${triageMeta.chipClass}">${escapeHtml(triageMeta.label)}</span></div>
                        <span class="text-muted-foreground">Severity</span>
                        <span class="font-semibold text-foreground">${escapeHtml(lvlMeta.label)}</span>
                        <span class="text-muted-foreground">Domain</span>
                        <span class="font-mono text-foreground">${escapeHtml(c.domain || 'NETWORK')}</span>
                        <span class="text-muted-foreground">Verdict</span>
                        <div><span class="px-2 py-0.5 rounded-full text-[10px] font-mono border ${getVerdictChipClass(c.verdict)}">${escapeHtml(c.verdict || 'UNKNOWN')}</span></div>
                        <span class="text-muted-foreground">Linked Case</span>
                        <button type="button" onclick="openCaseDetail('${escapeHtml(c.id)}', 'summary')" class="text-left font-mono font-semibold text-cyan-700 dark:text-cyan-300 hover:underline">${escapeHtml(c.id)}</button>
                    </div>
                </section>

                <section class="space-y-2.5 pt-4 border-t border-border/80">
                    <div class="flex items-center justify-between gap-2">
                        <h4 class="text-[10px] font-bold uppercase tracking-wider text-muted-foreground">SEEN BEFORE</h4>
                        <span class="text-[10px] font-mono text-muted-foreground">${seenBeforeRows.length > 0 ? 'Bấm để lọc' : ''}</span>
                    </div>
                    ${seenBeforeHtml}
                </section>

                <section class="space-y-2.5 pt-4 border-t border-border/80">
                    <h4 class="text-[10px] font-bold uppercase tracking-wider text-muted-foreground">ACTIVITY</h4>
                    <div class="space-y-2 text-[11px]">
                        <div>
                            <div class="font-medium text-foreground">Alert Captured</div>
                            <div class="font-mono text-muted-foreground">${escapeHtml(a.captured_at || '—')}</div>
                        </div>
                        ${a.updated_at ? `
                            <div>
                                <div class="font-medium text-foreground">Triage / Note Updated</div>
                                <div class="font-mono text-muted-foreground">${escapeHtml(a.updated_at)}</div>
                            </div>
                        ` : ''}
                        <div>
                            <div class="font-medium text-foreground">Case Opened (${escapeHtml(c.id)})</div>
                            <div class="font-mono text-muted-foreground">${escapeHtml(c.created_at || '—')}</div>
                        </div>
                        <div>
                            <div class="font-medium text-foreground">Metadata</div>
                            <div class="text-muted-foreground">${(a.tags || []).length} tags · ${a.note ? 'Có ghi chú' : 'Chưa có ghi chú'}</div>
                        </div>
                    </div>
                </section>
            </aside>
        </div>
    `;

    targetEl.dataset.alertId = a.alert_id;
    targetEl.dataset.alertTab = activeAlertDetailTab;
    const nextScroller = document.getElementById('alert-detail-tab-body');
    if (nextScroller) nextScroller.scrollTop = prevTop;
}

if (typeof document !== 'undefined' && document.addEventListener) {
    document.addEventListener('keydown', function (e) {
        if (typeof activeView === 'undefined' || activeView !== 'alerts') return;
        if (e.ctrlKey || e.metaKey || e.altKey) return;
        const t = e.target;
        const tag = t && t.tagName ? t.tagName.toUpperCase() : '';
        if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || (t && t.isContentEditable)) {
            return;
        }
        if (e.key === 'j' || e.key === 'J') {
            e.preventDefault();
            stepAdjacentAlert(1);
        } else if (e.key === 'k' || e.key === 'K') {
            e.preventDefault();
            stepAdjacentAlert(-1);
        } else if (e.key === '/') {
            e.preventDefault();
            document.getElementById('alert-search')?.focus();
        }
    });
}
