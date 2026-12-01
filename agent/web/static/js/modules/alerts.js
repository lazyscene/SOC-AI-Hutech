// ================= INDIVIDUAL ALERTS QUEUE & DETAIL MODULE =================

const ALERT_QUICK_TAGS = ['verified', 'false-positive', 'escalate', 'ioc-confirmed'];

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
    list.sort((a, b) => Number(b.captured_at_ts || 0) - Number(a.captured_at_ts || 0));
    return list;
}

function _getFilteredGlobalAlerts() {
    const all = getFlattenedAlertsFromCache();
    const statusFilter = (document.getElementById('alert-filter-status')?.value || '').toUpperCase();
    const levelFilter = parseInt(document.getElementById('alert-filter-level')?.value || '0', 10) || 0;
    const domainFilter = (document.getElementById('alert-filter-domain')?.value || '').toUpperCase();
    const searchQuery = (document.getElementById('alert-search')?.value || '').trim().toLowerCase();

    const filtered = all.filter(a => {
        if (statusFilter && String(a.triage_status || 'NEW').toUpperCase() !== statusFilter) return false;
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
    return { all, filtered };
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

function openAlertDetail(alertId, backCtx = null) {
    if (!alertId) return;
    selectedAlertId = alertId;
    alertBackContext = backCtx || { view: 'alerts' };
    lastAlertDetailRenderSignature = '';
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
    lastAlertsRenderSignature = '';
    const topTitle = document.getElementById('topbar-view-title');
    if (topTitle && activeView === 'alerts') topTitle.textContent = VIEW_META.alerts.title;
    renderAlertsFromCache(true);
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
    openAlertDetail(siblingAlerts[nextIdx].alert_id, alertBackContext);
}

function onAlertFilterChange() {
    alertPage = 1;
    renderAlertsFromCache(true);
}

function onAlertPageSizeChange(val) {
    const parsed = parseInt(val, 10);
    alertPageSize = (!isNaN(parsed) && parsed > 0) ? parsed : 25;
    alertPage = 1;
    renderAlertsFromCache(true);
}

function setAlertPage(page) {
    alertPage = Math.max(1, parseInt(page, 10) || 1);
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
        lastAlertDetailRenderSignature = '';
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

function renderAlertsFromCache(force = false) {
    const listWrap = document.getElementById('alerts-list-view');
    const detailWrap = document.getElementById('alert-detail-view');
    if (!listWrap || !detailWrap) return;

    if (selectedAlertId) {
        const found = findAlertInCache(selectedAlertId);
        if (found.alert && found.caseObj) {
            listWrap.classList.add('hidden');
            detailWrap.classList.remove('hidden');
            renderAlertDetail(found, force);
            return;
        }
        selectedAlertId = '';
        alertBackContext = null;
    }

    detailWrap.classList.add('hidden');
    listWrap.classList.remove('hidden');
    renderAlertsList(force);
}

function renderAlertsList(force = false) {
    const { all, filtered } = _getFilteredGlobalAlerts();
    const statusFilter = (document.getElementById('alert-filter-status')?.value || '').toUpperCase();
    const levelFilter = document.getElementById('alert-filter-level')?.value || '';
    const domainFilter = (document.getElementById('alert-filter-domain')?.value || '').toUpperCase();
    const searchQuery = (document.getElementById('alert-search')?.value || '').trim().toLowerCase();

    const sig = JSON.stringify({
        st: statusFilter,
        lv: levelFilter,
        dm: domainFilter,
        sq: searchQuery,
        pg: alertPage,
        ps: alertPageSize,
        items: all.map(a => `${a.alert_id}:${a.triage_status}:${a.note || ''}:${(a.tags || []).join(',')}`)
    });
    if (!force && sig === lastAlertsRenderSignature) return;
    lastAlertsRenderSignature = sig;

    const newCount = all.filter(a => String(a.triage_status || 'NEW').toUpperCase() === 'NEW').length;
    const summaryEl = document.getElementById('alert-summary-count');
    if (summaryEl) {
        summaryEl.textContent = `${all.length} total · ${newCount} mới (NEW)`;
    }

    const totalFiltered = filtered.length;
    const totalPages = Math.max(1, Math.ceil(totalFiltered / alertPageSize));
    if (alertPage > totalPages) alertPage = totalPages;
    const startIdx = (alertPage - 1) * alertPageSize;
    const paged = filtered.slice(startIdx, startIdx + alertPageSize);

    const tbody = document.getElementById('alerts-table-body');
    if (tbody) {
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
                        <td class="min-w-[260px]">
                            <div class="flex flex-wrap items-center gap-1.5">
                                <span class="font-mono font-semibold text-blue-600 dark:text-blue-400">${escapeHtml(a.alert_id)}</span>
                                <span class="px-1.5 py-0.5 rounded bg-muted text-muted-foreground border border-border font-mono text-[10px]">Rule ${escapeHtml(a.rule_id || '?')}</span>
                                ${noteIcon}
                            </div>
                            <div class="text-xs font-medium text-foreground mt-0.5">${escapeHtml(a.title || 'Security Alert')}</div>
                            ${(mitreHtml || tagsHtml) ? `<div class="mt-1 flex flex-wrap gap-1">${mitreHtml}${tagsHtml}</div>` : ''}
                        </td>
                        <td class="whitespace-nowrap">
                            <span class="px-2 py-0.5 rounded-full text-[11px] font-medium border ${lvlMeta.chipClass}">${escapeHtml(lvlMeta.label)}</span>
                        </td>
                        <td class="text-xs text-muted-foreground whitespace-nowrap">${escapeHtml(a.source || 'Wazuh SIEM')}</td>
                        <td class="whitespace-nowrap">
                            <span class="px-2 py-0.5 rounded-full text-[11px] font-medium border ${triageMeta.chipClass}">${escapeHtml(triageMeta.label)}</span>
                        </td>
                        <td class="whitespace-nowrap">
                            <button type="button" onclick="event.stopPropagation(); openCaseDetail('${escapeHtml(a.case_id)}', 'alerts')" class="inline-flex items-center gap-1 px-2 py-0.5 rounded-md border border-border bg-muted/40 hover:bg-muted font-mono text-[11px] text-cyan-700 dark:text-cyan-300 transition">
                                <span>${escapeHtml(a.case_id)}</span>
                            </button>
                        </td>
                        <td class="font-mono text-[11px] text-muted-foreground max-w-[220px] truncate" title="${escapeHtml(targetDisp)}">${escapeHtml(targetDisp)}</td>
                        <td class="whitespace-nowrap font-mono text-[11px] text-muted-foreground">${escapeHtml(a.captured_at || '')}</td>
                    </tr>
                `;
            }).join('');
        }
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

function renderAlertDetail(found, force = false) {
    const { alert: a, caseObj: c, siblingAlerts, indexInSiblings } = found;
    const detailEl = document.getElementById('alert-detail-view');
    if (!detailEl) return;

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

    const isRawOpen = Boolean(alertRawExpanded[a.alert_id]);
    const sig = JSON.stringify({
        id: a.alert_id,
        triage: a.triage_status,
        note: a.note || '',
        tags: (a.tags || []).join(','),
        updated: a.updated_at || '',
        rawOpen: isRawOpen,
        savedAt: draft.savedAt || '',
        err: draft.error || '',
        back: alertBackContext,
        sibTotal: siblingAlerts.length,
        sibIdx: indexInSiblings
    });
    if (!force && sig === lastAlertDetailRenderSignature) return;
    lastAlertDetailRenderSignature = sig;

    const topTitle = document.getElementById('topbar-view-title');
    if (topTitle && activeView === 'alerts') topTitle.textContent = `Alerts / ${a.alert_id}`;

    const backLabel = (alertBackContext?.view === 'cases' && alertBackContext.caseId)
        ? `Quay lại ${alertBackContext.caseId} (Alerts)`
        : 'Quay lại danh sách Alerts';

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

    // Context entries (filtered to populated technical fields)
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

    const mitreBadges = (a.mitre || a.mitre_ids || []).map(m =>
        `<span class="px-2 py-0.5 rounded bg-purple-500/10 text-purple-700 dark:text-purple-300 border border-purple-500/25 text-[11px] font-mono">${escapeHtml(m)}</span>`
    ).join(' ');

    const rawText = a.full_log ? String(a.full_log) : JSON.stringify(a, null, 2);
    const rawCopyKey = registerCopyValue(rawText);

    let draftStatusHtml = '<span id="alert-draft-status" class="inline-flex items-center gap-1 rounded-full bg-muted px-2 py-0.5 text-[11px] text-muted-foreground border border-border">Đồng bộ</span>';
    if (draft.error) {
        draftStatusHtml = `<span id="alert-draft-status" class="inline-flex items-center gap-1 rounded-full bg-rose-500/15 px-2 py-0.5 text-[11px] text-rose-700 dark:text-rose-300 border border-rose-500/30">${escapeHtml(draft.error)}</span>`;
    } else if (draft.savedAt) {
        draftStatusHtml = `<span id="alert-draft-status" class="inline-flex items-center gap-1 rounded-full bg-emerald-500/15 px-2 py-0.5 text-[11px] text-emerald-700 dark:text-emerald-300 border border-emerald-500/30">${renderIcon('check', 'w-3 h-3')}<span>Đã lưu lúc ${escapeHtml(draft.savedAt)}</span></span>`;
    }

    const quickTagBtnsHtml = ALERT_QUICK_TAGS.map(qt =>
        `<button type="button" onclick="addAlertDraftTag('${escapeHtml(a.alert_id)}', '${qt}')" class="px-2 py-0.5 rounded-full border border-border bg-muted/40 hover:bg-muted text-[10px] font-mono text-muted-foreground hover:text-foreground transition">+ ${qt}</button>`
    ).join('');

    const siblingLinksHtml = siblingAlerts
        .filter(s => s.alert_id !== a.alert_id)
        .slice(0, 6)
        .map(s => `
            <button type="button" onclick="openAlertDetail('${escapeHtml(s.alert_id)}', alertBackContext)" class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border border-border bg-card hover:bg-muted text-[11px] font-mono text-foreground transition">
                <span class="text-blue-600 dark:text-blue-400 font-semibold">${escapeHtml(s.alert_id)}</span>
                <span class="text-muted-foreground max-w-[180px] truncate">${escapeHtml(s.title || '')}</span>
            </button>
        `).join('');

    detailEl.innerHTML = `
        <!-- Top Back & Stepper Strip -->
        <div class="iris-filter-strip flex flex-wrap items-center justify-between gap-2 px-5 py-2.5">
            <button type="button" onclick="goBackFromAlertDetail()" class="inline-flex items-center gap-1.5 text-xs font-medium text-muted-foreground hover:text-foreground transition">
                ${renderIcon('arrow-left', 'w-3.5 h-3.5')}
                <span>${escapeHtml(backLabel)}</span>
            </button>
            <div class="flex items-center gap-1.5 text-xs text-muted-foreground">
                <span class="font-mono">${indexInSiblings >= 0 ? `${indexInSiblings + 1}/${siblingAlerts.length}` : ''}</span>
                <button type="button" onclick="stepAdjacentAlert(-1)" ${indexInSiblings <= 0 ? 'disabled' : ''} class="px-2.5 py-1 rounded-md border border-border bg-card hover:bg-muted text-foreground disabled:opacity-40 disabled:cursor-not-allowed transition">Alert trước</button>
                <button type="button" onclick="stepAdjacentAlert(1)" ${indexInSiblings < 0 || indexInSiblings >= siblingAlerts.length - 1 ? 'disabled' : ''} class="px-2.5 py-1 rounded-md border border-border bg-card hover:bg-muted text-foreground disabled:opacity-40 disabled:cursor-not-allowed transition">Alert sau</button>
            </div>
        </div>

        <!-- Header Band (IRIS Alert Detail Header) -->
        <header class="border-b border-border bg-card px-5 py-4 flex flex-wrap items-start justify-between gap-4">
            <div class="flex items-start gap-3 min-w-0">
                <div class="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border ${lvlMeta.tileClass}">
                    ${renderIcon('bell', 'w-5 h-5')}
                </div>
                <div class="min-w-0">
                    <div class="flex flex-wrap items-center gap-2">
                        <span class="font-mono text-xs font-bold text-blue-600 dark:text-blue-400">${escapeHtml(a.alert_id)}</span>
                        <h2 class="text-base font-bold text-foreground break-words">${escapeHtml(a.title || 'Security Alert')}</h2>
                    </div>
                    <div class="mt-1 flex flex-wrap items-center gap-2 text-[11px] font-mono text-muted-foreground">
                        <span class="px-2 py-0.5 rounded-full text-[11px] font-sans font-medium border ${triageMeta.chipClass}">${escapeHtml(triageMeta.label)}</span>
                        <span>Rule ${escapeHtml(a.rule_id || '?')}</span>
                        <span>·</span>
                        <span>${escapeHtml(lvlMeta.label)}</span>
                        <span>·</span>
                        <span>${escapeHtml(c.domain || 'NETWORK')}</span>
                        <span>·</span>
                        <span>Captured ${escapeHtml(a.captured_at || '')}</span>
                    </div>
                </div>
            </div>

            <div class="flex flex-wrap items-center gap-2">
                <button type="button" onclick="openCaseDetail('${escapeHtml(c.id)}', 'alerts')" class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-border bg-card hover:bg-muted text-xs font-mono font-medium text-cyan-700 dark:text-cyan-300 transition">
                    ${renderIcon('layers', 'w-3.5 h-3.5')}
                    <span>Linked ${escapeHtml(c.id)}</span>
                </button>
                <div class="flex items-center gap-1.5">
                    <label for="alert-detail-triage-select" class="text-xs text-muted-foreground">Triage:</label>
                    <select id="alert-detail-triage-select" onchange="updateAlertTriageStatus('${escapeHtml(a.alert_id)}', this.value)" class="iris-input px-2.5 py-1.5 text-xs font-medium">
                        ${triageOptionsHtml}
                    </select>
                </div>
            </div>
        </header>

        <!-- 2-Column Flat Evidence Body -->
        <div class="p-5 space-y-4 bg-background/40">
            <div class="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <!-- Left Column: GENERAL INFO -->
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

                <!-- Right Column: ALERT NOTE & TAGS + CONTEXT -->
                <div class="space-y-4">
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

                        <textarea id="alert-note-input" rows="4" oninput="onAlertNoteInput('${escapeHtml(a.alert_id)}', this.value)" placeholder="Ghi chú thêm thông tin cho Alert đơn này (nguồn gốc tiến trình, kết quả xác minh thủ công, lý do false positive...)..." class="iris-input w-full px-3 py-2 text-xs leading-relaxed">${escapeHtml(draft.note)}</textarea>

                        <div class="flex items-center justify-between gap-2">
                            <span class="text-[11px] text-muted-foreground">${a.updated_at ? `Cập nhật lần cuối: ${escapeHtml(a.updated_at)}` : 'Chưa có chỉnh sửa thủ công'}</span>
                            <button id="btn-save-alert-meta" type="button" onclick="saveAlertNoteAndTags('${escapeHtml(a.alert_id)}')" class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500 text-white text-xs font-semibold transition disabled:opacity-50">
                                ${renderIcon('save', 'w-3.5 h-3.5')}
                                <span>Lưu thông tin</span>
                            </button>
                        </div>
                    </div>

                    <div class="rounded-lg border border-border bg-card p-4 space-y-3">
                        <h3 class="text-xs font-semibold uppercase tracking-wider text-muted-foreground">Context</h3>
                        ${contextRows.length > 0 ? `<div class="iris-kv-grid">${contextRows.join('')}</div>` : '<div class="text-xs text-muted-foreground">Không có thông tin artifact bổ sung (file/hash/process).</div>'}
                        ${mitreBadges ? `<div class="pt-2 border-t border-border/70 flex flex-wrap items-center gap-1.5"><span class="text-[11px] text-muted-foreground mr-1">MITRE ATT&amp;CK:</span>${mitreBadges}</div>` : ''}
                    </div>
                </div>
            </div>

            <!-- RAW LOG / PAYLOAD -->
            <div class="rounded-lg border border-border bg-card p-4 space-y-3">
                <div class="flex flex-wrap items-center justify-between gap-2">
                    <div class="flex items-center gap-2">
                        <h3 class="text-xs font-semibold uppercase tracking-wider text-muted-foreground inline-flex items-center gap-1.5">
                            ${renderIcon('terminal', 'w-3.5 h-3.5')}
                            <span>Raw Log / Alert Payload</span>
                        </h3>
                    </div>
                    <div class="flex items-center gap-2">
                        <button type="button" onclick="copyRegisteredValue('${rawCopyKey}', this)" class="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-border bg-card hover:bg-muted text-xs text-foreground transition">
                            ${renderIcon('copy', 'w-3 h-3')}
                            <span>Copy Raw</span>
                        </button>
                        <button type="button" onclick="toggleAlertRawLog('${escapeHtml(a.alert_id)}')" class="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-border bg-card hover:bg-muted text-xs font-medium text-foreground transition">
                            ${renderIcon(isRawOpen ? 'chevron-up' : 'chevron-down', 'w-3 h-3')}
                            <span>${isRawOpen ? 'Thu gọn Raw Log' : 'Xem Raw Log'}</span>
                        </button>
                    </div>
                </div>
                ${isRawOpen ? `<pre class="whitespace-pre-wrap break-words rounded-lg bg-muted/40 border border-border p-3 font-mono text-xs leading-relaxed text-foreground max-h-80 overflow-y-auto">${escapeHtml(rawText)}</pre>` : `<div class="text-xs font-mono text-muted-foreground truncate">${escapeHtml(rawText)}</div>`}
            </div>

            <!-- RELATIONSHIPS -->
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
                        <div class="text-[11px] font-medium text-muted-foreground">Alerts liên quan trong ngữ cảnh hiện tại:</div>
                        <div class="flex flex-wrap gap-2">${siblingLinksHtml}</div>
                    </div>
                ` : ''}
            </div>
        </div>
    `;
}
