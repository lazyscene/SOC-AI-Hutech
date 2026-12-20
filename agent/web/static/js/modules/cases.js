// ================= CASE MANAGEMENT & IRIS-STYLE DRILL-DOWN MODULE =================

function toggleCaseDetails(caseId) {
    openCaseDetail(caseId, 'alerts');
}

function toggleSavedGraph(caseId) {
    openCaseDetail(caseId, 'correlation');
}

function openCaseDetail(caseId, initialTab = 'summary') {
    if (!caseId) return;
    selectedCaseId = caseId;
    activeCaseTab = initialTab || 'summary';
    lastCaseDetailRenderSignature = '';
    if (activeView !== 'cases') {
        switchView('cases', { preserveDetail: true });
    } else {
        const topTitle = document.getElementById('topbar-view-title');
        if (topTitle) topTitle.textContent = `Cases / ${caseId}`;
        renderCasesFromCache(true);
    }
}

function closeCaseDetail() {
    selectedCaseId = '';
    lastCaseDetailRenderSignature = '';
    const topTitle = document.getElementById('topbar-view-title');
    if (topTitle && activeView === 'cases') topTitle.textContent = VIEW_META.cases.title;
    renderCasesFromCache(false);
}

function setCaseDetailTab(tabName) {
    activeCaseTab = tabName || 'summary';
    lastCaseDetailRenderSignature = '';
    renderCasesFromCache(true);
}

function toggleParentIncidentsBar() {
    showParentIncidentsBar = !showParentIncidentsBar;
    lastCasesRenderSignature = '';
    renderCasesFromCache(true);
}

const CASE_VN_OFFSET_MS = 7 * 60 * 60 * 1000;
const CASE_VN_DOW_LABELS = ['Chủ nhật', 'Thứ 2', 'Thứ 3', 'Thứ 4', 'Thứ 5', 'Thứ 6', 'Thứ 7'];
let lastRenderedCaseDateGroups = [];

function _toVnDateParts(tsSec) {
    const num = Number(tsSec || 0);
    if (!Number.isFinite(num) || num <= 0) {
        return { key: 'unknown', dmy: '', dm: '', hms: '', dow: '' };
    }
    const d = new Date(num * 1000 + CASE_VN_OFFSET_MS);
    const y = d.getUTCFullYear();
    const m = String(d.getUTCMonth() + 1).padStart(2, '0');
    const day = String(d.getUTCDate()).padStart(2, '0');
    const hh = String(d.getUTCHours()).padStart(2, '0');
    const mm = String(d.getUTCMinutes()).padStart(2, '0');
    const ss = String(d.getUTCSeconds()).padStart(2, '0');
    return {
        key: `${y}-${m}-${day}`,
        dmy: `${day}/${m}/${y}`,
        dm: `${day}/${m}`,
        hms: `${hh}:${mm}:${ss}`,
        dow: CASE_VN_DOW_LABELS[d.getUTCDay()] || '',
    };
}

function _getCaseActivityTs(c) {
    return Number((c && (c.last_alert_ts || c.created_at_ts)) || 0);
}

function _extractCaseNum(idStr) {
    const m = String(idStr || '').match(/(\d+)$/);
    return m ? parseInt(m[1], 10) : 0;
}

function _formatCaseDateHeader(dateKey, todayKey, yesterdayKey) {
    if (!dateKey || dateKey === 'unknown') {
        return { primary: 'Không rõ ngày', sub: '', isToday: false };
    }
    const parts = dateKey.split('-');
    const y = Number(parts[0] || 0);
    const m = Number(parts[1] || 1);
    const d = Number(parts[2] || 1);
    const dmy = `${String(d).padStart(2, '0')}/${String(m).padStart(2, '0')}/${y}`;
    if (dateKey === todayKey) {
        return { primary: 'Hôm nay', sub: dmy, isToday: true };
    }
    if (dateKey === yesterdayKey) {
        return { primary: 'Hôm qua', sub: dmy, isToday: false };
    }
    const dowIdx = new Date(Date.UTC(y, m - 1, d)).getUTCDay();
    return { primary: CASE_VN_DOW_LABELS[dowIdx] || dmy, sub: dmy, isToday: false };
}

function onCaseFilterChange() {
    casePage = 1;
    renderCasesFromCache(true);
}

function onCaseDateFilterChange(val) {
    const customInput = document.getElementById('case-filter-date-custom');
    if (customInput) {
        if (val === 'CUSTOM') {
            customInput.classList.remove('hidden');
            if (!customInput.value) {
                customInput.value = _toVnDateParts(Date.now() / 1000).key;
            }
        } else {
            customInput.classList.add('hidden');
        }
    }
    casePage = 1;
    renderCasesFromCache(true);
}

function toggleCaseDateGroup(dateKey, currentExpanded) {
    if (!dateKey) return;
    caseDateGroupToggles[dateKey] = !currentExpanded;
    renderCasesFromCache(true);
}

function toggleAllCaseDateGroups() {
    if (!Array.isArray(lastRenderedCaseDateGroups) || lastRenderedCaseDateGroups.length === 0) return;
    const nowSec = Date.now() / 1000;
    const todayKey = _toVnDateParts(nowSec).key;
    const yesterdayKey = _toVnDateParts(nowSec - 86400).key;
    const hasCollapsed = lastRenderedCaseDateGroups.some(g => !g.expanded);

    if (hasCollapsed) {
        lastRenderedCaseDateGroups.forEach(g => {
            caseDateGroupToggles[g.key] = true;
        });
    } else {
        const hasOlderThanRecent = lastRenderedCaseDateGroups.some(
            g => g.key !== todayKey && g.key !== yesterdayKey
        );
        lastRenderedCaseDateGroups.forEach(g => {
            if (hasOlderThanRecent) {
                caseDateGroupToggles[g.key] = (g.key === todayKey || g.key === yesterdayKey);
            } else {
                caseDateGroupToggles[g.key] = false;
            }
        });
    }
    renderCasesFromCache(true);
}

function onCasePageSizeChange(val) {
    const parsed = parseInt(val, 10);
    casePageSize = (!isNaN(parsed) && parsed > 0) ? parsed : 25;
    casePage = 1;
    renderCasesFromCache(true);
}

function setCasePage(page) {
    casePage = Math.max(1, parseInt(page, 10) || 1);
    renderCasesFromCache(true);
}

function _getOpenRoomsForCase(caseId) {
    const rooms = cachedRoomsData || [];
    return rooms.filter(
        r => String(r.status || 'OPEN').toUpperCase() !== 'ARCHIVED'
            && Array.isArray(r.case_ids)
            && r.case_ids.includes(caseId)
    );
}

function _getRoomForCase(caseId) {
    return _getOpenRoomsForCase(caseId)[0] || null;
}

function openRoomForCase(roomId) {
    if (typeof openRoomDetail === 'function' && roomId) {
        openRoomDetail(roomId, 'board');
        return;
    }
    if (roomId) selectedRoomId = roomId;
    switchView('rooms');
}

function onCaseNoteInput(caseId, value) {
    const draft = caseNoteDrafts[caseId] || {};
    caseNoteDrafts[caseId] = {
        text: value,
        dirty: true,
        saving: false,
        savedAt: draft.savedAt || '',
        error: ''
    };
    const badge = document.getElementById('case-note-status-badge');
    if (badge) {
        badge.className = 'inline-flex items-center gap-1 rounded-full bg-amber-500/15 px-2 py-0.5 text-[11px] font-medium text-amber-700 dark:text-amber-300 border border-amber-500/30';
        badge.innerHTML = `${renderIcon('pencil', 'w-3 h-3')}<span>Chưa lưu thay đổi</span>`;
    }
    const saveBtn = document.getElementById('btn-save-case-note');
    if (saveBtn) saveBtn.disabled = false;
}

async function saveCaseAnalystNote(caseId) {
    const textarea = document.getElementById('case-analyst-note-input');
    const noteText = textarea ? textarea.value : (caseNoteDrafts[caseId]?.text ?? '');
    const draft = caseNoteDrafts[caseId] || { text: noteText };
    draft.saving = true;
    draft.error = '';
    caseNoteDrafts[caseId] = draft;

    const saveBtn = document.getElementById('btn-save-case-note');
    if (saveBtn) {
        saveBtn.disabled = true;
        saveBtn.innerHTML = `${renderIcon('loader-2', 'w-3.5 h-3.5 animate-spin')}<span>Đang lưu...</span>`;
    }

    try {
        const res = await fetch(`/api/cases/${encodeURIComponent(caseId)}/note`, {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ note: noteText })
        });
        const data = await res.json();
        if (!data.success) {
            draft.saving = false;
            draft.error = data.message || 'Không thể lưu ghi chú';
            lastCaseDetailRenderSignature = '';
            renderCasesFromCache(true);
            return;
        }
        const target = (cachedCasesData.cases || []).find(item => item.id === caseId);
        if (target) {
            target.analyst_note = data.case?.analyst_note ?? noteText;
            if (data.case?.updated_at) target.updated_at = data.case.updated_at;
        }
        caseNoteDrafts[caseId] = {
            text: target ? target.analyst_note : noteText,
            dirty: false,
            saving: false,
            savedAt: new Date().toLocaleTimeString('vi-VN', { hour12: false }),
            error: ''
        };
        lastCaseDetailRenderSignature = '';
        renderCasesFromCache(true);
    } catch (e) {
        draft.saving = false;
        draft.error = 'Lỗi kết nối: ' + e;
        lastCaseDetailRenderSignature = '';
        renderCasesFromCache(true);
    }
}

async function quickAddIocToMispByKey(type, valKey, commentKey, btnEl) {
    const value = _copyValueRegistry[valKey];
    const comment = _copyValueRegistry[commentKey] || 'Added from MINI-SOC Case Investigation';
    if (!value) return;

    if (btnEl) {
        btnEl.disabled = true;
        btnEl.dataset.origHtml = btnEl.innerHTML;
        btnEl.innerHTML = `${renderIcon('loader-2', 'w-3 h-3 animate-spin')}<span>Adding</span>`;
    }
    try {
        const res = await fetch('/api/misp', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                type: type || 'ip-src',
                value: String(value).trim(),
                threat_level: 'High',
                comment: String(comment).slice(0, 240)
            })
        });
        const data = await res.json();
        if (data.success && btnEl) {
            btnEl.innerHTML = `${renderIcon('check', 'w-3 h-3 text-emerald-500')}<span>In MISP</span>`;
            btnEl.classList.add('border-emerald-500/40', 'text-emerald-600', 'dark:text-emerald-300');
        } else {
            if (btnEl && btnEl.dataset.origHtml) {
                btnEl.innerHTML = btnEl.dataset.origHtml;
                btnEl.disabled = false;
            }
            alert(data.message || 'Không thể thêm IOC vào MISP Vault');
        }
    } catch (e) {
        if (btnEl && btnEl.dataset.origHtml) {
            btnEl.innerHTML = btnEl.dataset.origHtml;
            btnEl.disabled = false;
        }
        alert('Lỗi kết nối MISP Vault: ' + e);
    }
}

async function generateCaseGraph(caseId) {
    try {
        const res = await fetch(`/api/cases/${encodeURIComponent(caseId)}/graph`, { method: 'POST' });
        const data = await res.json();
        if (!data.success || !data.graph) {
            alert(data.message || 'Không thể dựng sơ đồ tấn công');
            return;
        }
        const target = (cachedCasesData.cases || []).find(item => item.id === caseId);
        if (target) target.attack_graph = data.graph;
        selectedCaseId = caseId;
        activeCaseTab = 'correlation';
        lastCaseDetailRenderSignature = '';
        renderCasesFromCache(true);
    } catch (e) {
        alert('Lỗi kết nối khi dựng Sơ đồ: ' + e);
    }
}

function renderAttackGraphSvg(graph) {
    const nodes = graph.nodes || [];
    const edges = graph.edges || [];
    if (nodes.length === 0) {
        return '<div class="text-xs text-muted-foreground p-4">Chưa đủ thực thể để dựng sơ đồ.</div>';
    }

    const presentCols = [...new Set(nodes.map(n => Number(n.col || 0)))].sort((a, b) => a - b);
    const colToIdx = {};
    presentCols.forEach((col, i) => { colToIdx[col] = i; });

    const nodesByCol = {};
    presentCols.forEach(col => { nodesByCol[col] = []; });
    nodes.forEach(n => { nodesByCol[Number(n.col || 0)].push(n); });

    const maxRows = Math.max(1, ...presentCols.map(c => nodesByCol[c].length));
    const nodeW = 176;
    const nodeH = 54;
    const colGap = 68;
    const rowGap = 24;
    const padX = 18;
    const padY = 24;

    const svgW = Math.max(760, padX * 2 + presentCols.length * nodeW + Math.max(0, presentCols.length - 1) * colGap);
    const svgH = Math.max(200, padY * 2 + maxRows * nodeH + Math.max(0, maxRows - 1) * rowGap);

    const pos = {};
    presentCols.forEach(col => {
        const colNodes = nodesByCol[col];
        const colIdx = colToIdx[col];
        const x = padX + colIdx * (nodeW + colGap);
        const totalColH = colNodes.length * nodeH + Math.max(0, colNodes.length - 1) * rowGap;
        const startY = (svgH - totalColH) / 2;
        colNodes.forEach((n, rIdx) => {
            const y = startY + rIdx * (nodeH + rowGap);
            pos[n.id] = { x, y, cx: x + nodeW / 2, cy: y + nodeH / 2 };
        });
    });

    const styleByType = {
        attacker: { stroke: '#f43f5e', fill: '#4c0519', tag: '#fda4af', badge: 'ATTACKER' },
        trigger: { stroke: '#a855f7', fill: '#3b0764', tag: '#d8b4fe', badge: 'TRIGGER' },
        vector: { stroke: '#8b5cf6', fill: '#2e1065', tag: '#c4b5fd', badge: 'TECHNIQUE' },
        target: { stroke: '#f59e0b', fill: '#451a03', tag: '#fcd34d', badge: 'TARGET' },
        related_case: { stroke: '#ec4899', fill: '#500724', tag: '#f9a8d4', badge: 'LINKED' },
        artifact_file: { stroke: '#06b6d4', fill: '#083344', tag: '#67e8f9', badge: 'FILE' },
        artifact_hash: { stroke: '#0ea5e9', fill: '#0c4a6e', tag: '#7dd3fc', badge: 'HASH / TI' },
        artifact_proc: { stroke: '#22d3ee', fill: '#164e63', tag: '#a5f3fc', badge: 'PROCESS' },
        soar_action: { stroke: '#10b981', fill: '#022c22', tag: '#6ee7b7', badge: 'SOAR DEFENSE' },
    };

    const markerId = `arrow-${escapeHtml(graph.case_id || 'case')}`.replace(/[^a-zA-Z0-9_-]/g, '');

    const edgesSvg = edges.map(e => {
        const s = pos[e.source];
        const t = pos[e.target];
        if (!s || !t) return '';
        const x1 = s.x + nodeW;
        const y1 = s.cy;
        const x2 = t.x;
        const y2 = t.cy;
        const dx = Math.max(30, Math.abs(x2 - x1) * 0.45);
        const d = (x2 >= x1)
            ? `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2 - 4} ${y2}`
            : `M ${s.cx} ${s.y} Q ${(s.cx + t.cx) / 2} ${Math.min(s.y, t.y) - 36}, ${t.cx} ${t.y}`;
        const mx = (x1 + x2) / 2;
        const my = (y1 + y2) / 2 - 6;
        const lbl = escapeHtml(e.label || '');
        const lblSvg = lbl ? `
            <rect x="${mx - Math.min(54, lbl.length * 3.2 + 6)}" y="${my - 9}" width="${Math.min(108, lbl.length * 6.4 + 12)}" height="14" rx="4" fill="#0f172a" stroke="#334155" stroke-width="0.8"/>
            <text x="${mx}" y="${my + 1}" text-anchor="middle" fill="#cbd5e1" font-size="9" font-family="'IBM Plex Mono', ui-monospace, monospace">${lbl}</text>
        ` : '';
        return `<path d="${d}" fill="none" stroke="#64748b" stroke-width="1.6" marker-end="url(#${markerId})" opacity="0.9"/>${lblSvg}`;
    }).join('');

    const nodesSvg = nodes.map(n => {
        const p = pos[n.id];
        if (!p) return '';
        const st = styleByType[n.type] || { stroke: '#64748b', fill: '#1e293b', tag: '#cbd5e1', badge: 'ENTITY' };
        const titleTxt = (n.label || '').length > 23 ? (n.label.slice(0, 22) + '…') : (n.label || '');
        const subTxt = (n.sublabel || '').length > 26 ? (n.sublabel.slice(0, 25) + '…') : (n.sublabel || '');
        return `
            <g transform="translate(${p.x}, ${p.y})">
                <rect width="${nodeW}" height="${nodeH}" rx="8" fill="${st.fill}" stroke="${st.stroke}" stroke-width="1.5"/>
                <text x="10" y="15" fill="${st.tag}" font-size="8.5" font-weight="bold" font-family="'IBM Plex Mono', ui-monospace, monospace">${escapeHtml(st.badge)}</text>
                <text x="10" y="31" fill="#f8fafc" font-size="11" font-weight="bold" font-family="'IBM Plex Sans', system-ui, sans-serif">${escapeHtml(titleTxt)}</text>
                <text x="10" y="45" fill="#94a3b8" font-size="9.5" font-family="'IBM Plex Mono', ui-monospace, monospace">${escapeHtml(subTxt)}</text>
            </g>
        `;
    }).join('');

    return `
        <div class="overflow-x-auto bg-slate-950 border border-border rounded-lg p-3">
            <svg width="${svgW}" height="${svgH}" viewBox="0 0 ${svgW} ${svgH}" class="mx-auto block">
                <defs>
                    <marker id="${markerId}" markerWidth="8" markerHeight="6" refX="7" refY="3" orient="auto">
                        <polygon points="0 0, 8 3, 0 6" fill="#94a3b8"/>
                    </marker>
                </defs>
                ${edgesSvg}
                ${nodesSvg}
            </svg>
        </div>
    `;
}

async function changeCaseStatus(caseId, newStatus) {
    try {
        const res = await fetch(`/api/cases/${encodeURIComponent(caseId)}/status`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ status: newStatus, reason: newStatus === 'CLOSED' ? 'Đóng từ Web UI SOC' : 'Mở lại từ Web UI SOC' })
        });
        const data = await res.json();
        if (!data.success) alert(data.message || 'Lỗi cập nhật trạng thái Case');
        lastCaseDetailRenderSignature = '';
        await refresh();
    } catch (e) {
        alert('Lỗi kết nối: ' + e);
    }
}

async function replayCase(caseId) {
    try {
        const res = await fetch(`/api/cases/${encodeURIComponent(caseId)}/replay`, { method: 'POST' });
        const data = await res.json();
        alert(data.message || (data.success ? 'Đã kích hoạt Replay' : 'Lỗi Replay Case'));
        lastCaseDetailRenderSignature = '';
        await refresh();
    } catch (e) {
        alert('Lỗi Replay Case: ' + e);
    }
}

function renderCasesFromCache(force = false) {
    const cases = cachedCasesData.cases || [];
    const parentIncidents = cachedCasesData.parent_incidents || [];
    const listWrap = document.getElementById('cases-list-view');
    const detailWrap = document.getElementById('case-detail-view');
    if (!listWrap || !detailWrap) return;

    if (selectedCaseId) {
        const targetCase = cases.find(c => c.id === selectedCaseId);
        if (targetCase) {
            listWrap.classList.add('hidden');
            detailWrap.classList.remove('hidden');
            renderCaseDetail(targetCase, parentIncidents, force);
            return;
        }
        selectedCaseId = '';
    }

    detailWrap.classList.add('hidden');
    listWrap.classList.remove('hidden');
    renderCasesList(cases, parentIncidents, force);
}

function renderCasesList(cases, parentIncidents, force = false) {
    const statusFilter = (document.getElementById('case-filter-status')?.value || '').toUpperCase();
    const severityFilter = (document.getElementById('case-filter-severity')?.value || '').toUpperCase();
    const domainFilter = (document.getElementById('case-filter-domain')?.value || '').toUpperCase();
    const dateFilter = (document.getElementById('case-filter-date')?.value || '').toUpperCase();
    const customDate = (document.getElementById('case-filter-date-custom')?.value || '').trim();
    const searchQuery = (document.getElementById('case-search')?.value || '').trim().toLowerCase();

    const nowSec = Date.now() / 1000;
    const todayKey = _toVnDateParts(nowSec).key;
    const yesterdayKey = _toVnDateParts(nowSec - 86400).key;
    const sevenDaysAgoKey = _toVnDateParts(nowSec - 6 * 86400).key;

    const signature = JSON.stringify({
        st: statusFilter,
        sv: severityFilter,
        dm: domainFilter,
        df: dateFilter,
        dc: customDate,
        tk: todayKey,
        gt: caseDateGroupToggles,
        sq: searchQuery,
        pg: casePage,
        ps: casePageSize,
        piOpen: showParentIncidentsBar,
        pis: parentIncidents.map(p => `${p.id}:${p.updated_at}:${p.severity}:${(p.combined_timeline || []).length}`),
        cs: cases.map(c => `${c.id}:${c.status}:${c.verdict}:${c.severity}:${c.alert_count}:${c.slm_calls}:${c.updated_at}:${c.last_alert_ts || ''}:${c.parent_incident_id || ''}:${Boolean(c.analyst_note)}`)
    });
    if (!force && signature === lastCasesRenderSignature) return;
    const casesListEl = document.getElementById('cases-list-view') || document.getElementById('case-panel');
    if (!force && hasActiveTextSelection(casesListEl)) return;
    lastCasesRenderSignature = signature;

    const openCount = cases.filter(c => c.status !== 'CLOSED').length;
    const summaryEl = document.getElementById('case-summary-count');
    if (summaryEl) {
        summaryEl.textContent = `${cases.length} total · ${openCount} đang mở`;
    }

    const piBtn = document.getElementById('btn-toggle-parent-incidents');
    const piLbl = document.getElementById('btn-parent-incidents-label');
    const piSection = document.getElementById('parent-incidents-section');
    const piList = document.getElementById('parent-incidents-list');
    if (piBtn && piLbl) {
        if (parentIncidents.length > 0) {
            piBtn.classList.remove('hidden');
            piLbl.textContent = `Kill-Chain Incidents (${parentIncidents.length})`;
        } else {
            piBtn.classList.add('hidden');
        }
    }
    if (piSection && piList) {
        if (showParentIncidentsBar && parentIncidents.length > 0) {
            piSection.classList.remove('hidden');
            piList.innerHTML = parentIncidents.map(inc => {
                const childChips = (inc.child_case_ids || []).map(cid =>
                    `<button type="button" onclick="openCaseDetail('${escapeHtml(cid)}', 'correlation')" class="px-1.5 py-0.5 rounded bg-card hover:bg-muted text-cyan-700 dark:text-cyan-300 border border-border font-mono text-[10px] transition">${escapeHtml(cid)}</button>`
                ).join(' ');
                return `
                    <div class="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-rose-500/25 bg-card px-3.5 py-2 text-xs">
                        <div class="min-w-0 space-y-0.5">
                            <div class="font-semibold text-rose-700 dark:text-rose-300 inline-flex items-center gap-1.5">
                                ${renderIcon('link-2', 'w-3.5 h-3.5')}
                                <span>${escapeHtml(inc.id)}: ${escapeHtml(inc.title)}</span>
                            </div>
                            <div class="text-[11px] font-mono text-muted-foreground">${escapeHtml(inc.kill_chain_summary || '')}</div>
                        </div>
                        <div class="flex flex-wrap items-center gap-1.5">
                            ${childChips}
                            <span class="px-2 py-0.5 rounded-full text-[10px] font-mono font-semibold border ${getSeverityChipClass(inc.severity)}">${escapeHtml(inc.severity)}</span>
                        </div>
                    </div>
                `;
            }).join('');
        } else {
            piSection.classList.add('hidden');
            piList.innerHTML = '';
        }
    }

    const filtered = cases.filter(c => {
        if (statusFilter && String(c.status || '').toUpperCase() !== statusFilter) return false;
        if (severityFilter && String(c.severity || '').toUpperCase() !== severityFilter) return false;
        if (domainFilter && String(c.domain || '').toUpperCase() !== domainFilter) return false;
        if (dateFilter) {
            const actKey = _toVnDateParts(_getCaseActivityTs(c)).key;
            if (dateFilter === 'TODAY' && actKey !== todayKey) return false;
            if (dateFilter === 'YESTERDAY' && actKey !== yesterdayKey) return false;
            if (dateFilter === 'LAST_7D' && (actKey === 'unknown' || actKey < sevenDaysAgoKey)) return false;
            if (dateFilter === 'CUSTOM' && customDate && actKey !== customDate) return false;
        }
        if (searchQuery) {
            const hay = [
                c.id, c.title, c.src_ip, c.agent_id, c.agent_name,
                ...(c.victim_ips || []), c.verdict, c.parent_incident_id, c.analyst_note
            ].join(' ').toLowerCase();
            if (!hay.includes(searchQuery)) return false;
        }
        return true;
    });

    filtered.sort((a, b) => {
        const diff = _getCaseActivityTs(b) - _getCaseActivityTs(a);
        if (diff !== 0) return diff;
        return _extractCaseNum(b.id) - _extractCaseNum(a.id);
    });

    const dayTotals = Object.create(null);
    filtered.forEach(c => {
        const key = _toVnDateParts(_getCaseActivityTs(c)).key;
        if (!dayTotals[key]) dayTotals[key] = { total: 0, open: 0, critical: 0 };
        dayTotals[key].total += 1;
        if (String(c.status || '').toUpperCase() !== 'CLOSED') dayTotals[key].open += 1;
        if (String(c.severity || '').toUpperCase() === 'CRITICAL') dayTotals[key].critical += 1;
    });

    const totalFiltered = filtered.length;
    const totalPages = Math.max(1, Math.ceil(totalFiltered / casePageSize));
    if (casePage > totalPages) casePage = totalPages;
    const startIdx = (casePage - 1) * casePageSize;
    const paged = filtered.slice(startIdx, startIdx + casePageSize);

    const pagedGroups = [];
    const pagedGroupMap = Object.create(null);
    paged.forEach(c => {
        const key = _toVnDateParts(_getCaseActivityTs(c)).key;
        if (!pagedGroupMap[key]) {
            pagedGroupMap[key] = { key, items: [] };
            pagedGroups.push(pagedGroupMap[key]);
        }
        pagedGroupMap[key].items.push(c);
    });

    const hasTodayOrYesterdayOnPage = pagedGroups.some(g => g.key === todayKey || g.key === yesterdayKey);
    const forceExpandByFilter = Boolean(searchQuery) || ['TODAY', 'YESTERDAY', 'CUSTOM'].includes(dateFilter);
    const groupStates = pagedGroups.map((g, idx) => {
        const defaultExpanded = forceExpandByFilter
            || g.key === todayKey
            || g.key === yesterdayKey
            || (casePage === 1 && !hasTodayOrYesterdayOnPage && idx === 0);
        const expanded = Object.prototype.hasOwnProperty.call(caseDateGroupToggles, g.key)
            ? Boolean(caseDateGroupToggles[g.key])
            : defaultExpanded;
        return { key: g.key, items: g.items, expanded };
    });
    lastRenderedCaseDateGroups = groupStates.map(g => ({ key: g.key, expanded: g.expanded }));

    const toggleAllBtn = document.getElementById('btn-toggle-all-case-dates');
    if (toggleAllBtn) {
        const anyCollapsed = groupStates.some(g => !g.expanded);
        toggleAllBtn.disabled = groupStates.length === 0;
        toggleAllBtn.innerHTML = anyCollapsed
            ? `${renderIcon('chevrons-up-down', 'w-3.5 h-3.5')}<span>Mở hết ngày</span>`
            : `${renderIcon('chevrons-down-up', 'w-3.5 h-3.5')}<span>Thu gọn ngày cũ</span>`;
    }

    const tbody = document.getElementById('cases-table-body');
    if (tbody) {
        const scrollWrap = tbody.closest('.overflow-x-auto, .overflow-auto, .overflow-y-auto');
        preserveScrollTop(scrollWrap, () => {
            if (groupStates.length === 0) {
                tbody.innerHTML = '<tr><td colspan="7" class="px-4 py-10 text-center text-muted-foreground">Không có hồ sơ Case nào khớp bộ lọc.</td></tr>';
            } else {
                tbody.innerHTML = groupStates.map(grp => {
                    const hdr = _formatCaseDateHeader(grp.key, todayKey, yesterdayKey);
                    const totals = dayTotals[grp.key] || { total: grp.items.length, open: 0, critical: 0 };
                    const countLabel = grp.items.length < totals.total
                        ? `hiển thị ${grp.items.length}/${totals.total} Cases`
                        : `${totals.total} Case${totals.total > 1 ? 's' : ''}`;
                    const openBadge = totals.open > 0
                        ? `<span class="px-2 py-0.5 rounded-full text-[10px] font-mono font-semibold bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border border-emerald-500/30">${totals.open} Open</span>`
                        : `<span class="px-2 py-0.5 rounded-full text-[10px] font-mono text-muted-foreground bg-muted/60 border border-border">0 Open</span>`;
                    const critBadge = totals.critical > 0
                        ? `<span class="px-2 py-0.5 rounded-full text-[10px] font-mono font-semibold bg-rose-500/15 text-rose-700 dark:text-rose-300 border border-rose-500/30">${totals.critical} Critical</span>`
                        : '';
                    const todayTag = hdr.isToday
                        ? `<span class="px-1.5 py-0.5 rounded text-[10px] font-semibold bg-cyan-500/15 text-cyan-700 dark:text-cyan-300 border border-cyan-500/30">LIVE</span>`
                        : '';

                    const headerRowHtml = `
                        <tr class="case-date-group-row${hdr.isToday ? ' is-today' : ''}" onclick="toggleCaseDateGroup('${escapeHtml(grp.key)}', ${grp.expanded ? 'true' : 'false'})" title="${grp.expanded ? 'Bấm để thu gọn ngày này' : 'Bấm để mở danh sách Case của ngày này'}">
                            <td colspan="7">
                                <div class="flex flex-wrap items-center justify-between gap-2">
                                    <div class="flex flex-wrap items-center gap-2 min-w-0">
                                        ${renderIcon(grp.expanded ? 'chevron-down' : 'chevron-right', 'w-4 h-4 text-muted-foreground')}
                                        ${renderIcon('calendar', hdr.isToday ? 'w-3.5 h-3.5 text-cyan-600 dark:text-cyan-400' : 'w-3.5 h-3.5 text-muted-foreground')}
                                        <span class="text-xs font-semibold text-foreground">${escapeHtml(hdr.primary)}</span>
                                        ${hdr.sub && hdr.sub !== hdr.primary ? `<span class="font-mono text-[11px] text-muted-foreground">${escapeHtml(hdr.sub)}</span>` : ''}
                                        ${todayTag}
                                        <span class="px-2 py-0.5 rounded-full text-[10px] font-mono bg-card text-foreground border border-border">${escapeHtml(countLabel)}</span>
                                        ${openBadge}
                                        ${critBadge}
                                    </div>
                                    <span class="text-[11px] text-muted-foreground">${grp.expanded ? 'Thu gọn' : 'Mở rộng'}</span>
                                </div>
                            </td>
                        </tr>
                    `;

                    if (!grp.expanded) {
                        return headerRowHtml;
                    }

                    const caseRowsHtml = grp.items.map(c => {
                        const statusBadge = c.status === 'CLOSED'
                            ? '<span class="px-2 py-0.5 rounded-full text-[11px] font-medium bg-muted text-muted-foreground border border-border">Closed</span>'
                            : '<span class="px-2 py-0.5 rounded-full text-[11px] font-medium bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border border-emerald-500/30">Open</span>';
                        const domainChip = c.domain === 'NETWORK'
                            ? '<span class="px-1.5 py-0.5 rounded text-[10px] font-mono bg-cyan-500/10 text-cyan-700 dark:text-cyan-300 border border-cyan-500/25">NET</span>'
                            : '<span class="px-1.5 py-0.5 rounded text-[10px] font-mono bg-purple-500/10 text-purple-700 dark:text-purple-300 border border-purple-500/25">EP</span>';
                        const targetText = c.domain === 'NETWORK'
                            ? `${escapeHtml(c.src_ip || 'unknown')} -> ${escapeHtml((c.victim_ips || []).slice(0, 2).join(', ') || 'N/A')}`
                            : `Agent ${escapeHtml(c.agent_id || '000')} (${escapeHtml((c.victim_ips || []).slice(0, 2).join(', ') || 'N/A')})`;
                        const alertCountNum = Number(c.alert_count || (c.incident_alerts || []).length || 0);
                        const parentTag = c.parent_incident_id
                            ? `<span class="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-mono bg-rose-500/10 text-rose-700 dark:text-rose-300 border border-rose-500/25">${renderIcon('link-2', 'w-2.5 h-2.5')}${escapeHtml(c.parent_incident_id)}</span>`
                            : '';
                        const noteTag = c.analyst_note
                            ? `<span title="Có ghi chú Analyst" class="inline-flex items-center gap-1 text-[10px] text-amber-600 dark:text-amber-300">${renderIcon('file-text', 'w-3 h-3')}</span>`
                            : '';

                        const actParts = _toVnDateParts(_getCaseActivityTs(c));
                        const createdParts = _toVnDateParts(c.created_at_ts);
                        const updatedDisplay = actParts.key !== 'unknown'
                            ? `${actParts.dm} · ${actParts.hms}`
                            : (c.updated_at || c.created_at || '');
                        const openedDiffHtml = (actParts.key !== 'unknown' && createdParts.key !== 'unknown' && createdParts.key !== actParts.key)
                            ? `<div class="text-[10px] text-muted-foreground/80">Mở: ${escapeHtml(createdParts.dm)}</div>`
                            : '';

                        return `
                            <tr onclick="openCaseDetail('${escapeHtml(c.id)}', 'summary')">
                                <td class="min-w-[260px]">
                                    <div class="flex items-center gap-2">
                                        <span class="font-mono font-semibold text-foreground">${escapeHtml(c.id)}</span>
                                        ${domainChip}
                                        ${parentTag}
                                        ${noteTag}
                                    </div>
                                    <div class="text-xs text-foreground/90 font-medium mt-0.5 line-clamp-1">${escapeHtml(c.title || '')}</div>
                                </td>
                                <td class="whitespace-nowrap">
                                    <span class="px-2 py-0.5 rounded-full text-[11px] font-medium border ${getSeverityChipClass(c.severity)}">${escapeHtml(c.severity || 'LOW')}</span>
                                </td>
                                <td class="whitespace-nowrap">${statusBadge}</td>
                                <td class="whitespace-nowrap">
                                    <span class="px-2 py-0.5 rounded-full text-[10px] font-mono font-semibold border ${getVerdictChipClass(c.verdict)}">${escapeHtml(c.verdict || 'UNKNOWN')}</span>
                                </td>
                                <td class="whitespace-nowrap font-mono text-foreground">
                                    <span class="font-semibold">${alertCountNum}</span>
                                    <span class="text-muted-foreground text-[11px]"> · SLM ${Number(c.slm_calls || 0)}</span>
                                </td>
                                <td class="font-mono text-[11px] text-muted-foreground max-w-[240px] truncate" title="${targetText}">${targetText}</td>
                                <td class="whitespace-nowrap font-mono text-[11px] text-muted-foreground">
                                    <div>${escapeHtml(updatedDisplay)}</div>
                                    ${openedDiffHtml}
                                </td>
                            </tr>
                        `;
                    }).join('');

                    return headerRowHtml + caseRowsHtml;
                }).join('');
            }
        });
    }

    const pagEl = document.getElementById('cases-pagination');
    if (pagEl) {
        const showFrom = totalFiltered === 0 ? 0 : startIdx + 1;
        const showTo = Math.min(totalFiltered, startIdx + paged.length);
        const totalDayCount = Object.keys(dayTotals).length;
        pagEl.innerHTML = `
            <div>Hiển thị <span class="font-mono font-semibold text-foreground">${showFrom}-${showTo}</span> / <span class="font-mono">${totalFiltered}</span> Cases · <span class="font-mono">${totalDayCount}</span> ngày</div>
            <div class="flex items-center gap-1.5">
                <button type="button" onclick="setCasePage(${casePage - 1})" ${casePage <= 1 ? 'disabled' : ''} class="px-2.5 py-1 rounded-md border border-border bg-card hover:bg-muted disabled:opacity-40 disabled:cursor-not-allowed transition">Trước</button>
                <span class="px-2 font-mono">Trang ${casePage}/${totalPages}</span>
                <button type="button" onclick="setCasePage(${casePage + 1})" ${casePage >= totalPages ? 'disabled' : ''} class="px-2.5 py-1 rounded-md border border-border bg-card hover:bg-muted disabled:opacity-40 disabled:cursor-not-allowed transition">Sau</button>
            </div>
        `;
    }
}

function _collectCaseAssets(c) {
    const assets = cachedAssetsData || [];
    const matched = [];
    const matchedIds = new Set();
    const victims = new Set((c.victim_ips || []).map(v => String(v || '').trim()).filter(Boolean));
    const agId = String(c.agent_id || '').trim();

    assets.forEach(a => {
        const ips = new Set([a.ip, ...(a.extra_ips || []), ...(a.all_ips || [])].map(x => String(x || '').trim()).filter(Boolean));
        const sameAgent = agId && agId !== '000' && String(a.agent_id || '').trim() === agId;
        const sameIp = [...victims].some(v => ips.has(v));
        if (sameAgent || sameIp) {
            matched.push(a);
            matchedIds.add(a.id);
        }
    });
    return { matched, extraIps: [...victims] };
}

function _collectCaseIocs(c) {
    const items = [];
    const seen = new Set();
    const pushItem = (kind, mispType, value, context) => {
        const clean = String(value || '').trim();
        if (!clean || ['unknown', 'none', 'n/a'].includes(clean.toLowerCase())) return;
        const key = `${kind}:${clean}`;
        if (seen.has(key)) return;
        seen.add(key);
        items.push({ kind, mispType, value: clean, context: context || '' });
    };

    const hashTiMap = {};
    (c.analysis_history || []).forEach(h => {
        if (h && h.primary_hash && h.ti_summary) {
            hashTiMap[String(h.primary_hash).toLowerCase()] = h.ti_summary;
        }
    });
    (c.incident_alerts || []).forEach(a => {
        if (a && a.primary_hash && a.ai_ti_summary) {
            hashTiMap[String(a.primary_hash).toLowerCase()] = a.ai_ti_summary;
        }
    });

    if (c.src_ip) pushItem('Attacker IP', 'ip-src', c.src_ip, 'Network source');
    (c.victim_ips || []).forEach(v => pushItem('Victim IP', null, v, `Target host (${c.domain || 'CASE'})`));
    (c.seen_hashes || []).forEach(h => {
        const specificTi = hashTiMap[String(h || '').toLowerCase()];
        pushItem('File Hash', h.length === 32 ? 'md5' : 'sha256', h, specificTi || c.ti_summary || 'Observed hash');
    });
    (c.incident_alerts || []).forEach(a => {
        if (a.file_path) pushItem('File Path', null, a.file_path, `FIM ${a.event_type || 'event'} (${a.alert_id || ''})`);
        if (a.process_name) pushItem('Process', null, a.process_name, a.process_id ? `PID ${a.process_id}` : 'Execution');
        if (a.primary_hash) {
            const specificTi = a.ai_ti_summary || hashTiMap[String(a.primary_hash || '').toLowerCase()];
            pushItem('File Hash', a.primary_hash.length === 32 ? 'md5' : 'sha256', a.primary_hash, specificTi || a.title || '');
        }
    });
    (c.mitre_tags || c.seen_mitre_ids || []).forEach(m => pushItem('MITRE ATT&CK', null, m, 'Attack technique'));
    return items;
}

function renderCaseDetail(c, parentIncidents, force = false) {
    const detailEl = document.getElementById('case-detail-view');
    if (!detailEl) return;

    const noteEl = document.getElementById('case-analyst-note-input');
    const isTypingNote = Boolean(noteEl && document.activeElement === noteEl);
    const existingDraft = caseNoteDrafts[c.id];
    if (!force && (isTypingNote || existingDraft?.dirty)) {
        return;
    }

    const alerts = (c.incident_alerts || []).slice();
    const matchingDecisions = (cachedTacticalDecisions || []).filter(d =>
        d.case_id === c.id
        || d.source_case_id === c.id
        || (Array.isArray(d.control_cases) && d.control_cases.includes(c.id))
    );
    const attachedRooms = _getOpenRoomsForCase(c.id);
    const { matched: matchedAssets, extraIps } = _collectCaseAssets(c);
    const iocRows = _collectCaseIocs(c);

    const sig = JSON.stringify({
        id: c.id,
        tab: activeCaseTab,
        status: c.status,
        severity: c.severity,
        verdict: c.verdict,
        isAnalyzing: Boolean(c.is_analyzing),
        updated: c.updated_at,
        slmCalls: Number(c.slm_calls || 0),
        historyLen: (c.analysis_history || []).length,
        summaryLen: (c.summary || '').length,
        tiSummary: c.ti_summary || '',
        note: c.analyst_note || '',
        draftSaved: existingDraft?.savedAt || '',
        draftErr: existingDraft?.error || '',
        alerts: alerts.map(a => `${a.alert_id}:${a.triage_status}:${a.ai_verdict || ''}:${a.note || ''}:${(a.tags || []).join(',')}`),
        graph: c.attack_graph ? `${c.attack_graph.generated_at}:${c.attack_graph.generated_at_alert_count}` : '',
        rel: (c.related_case_ids || []).join(','),
        rooms: attachedRooms.map(r => `${r.id}:${r.name || ''}:${r.status || ''}`).join(','),
        decs: matchingDecisions.map(d => `${d.id}:${d.status}:${d.pending_revert_proposal ? 'P' : ''}`).join(','),
        assetCount: matchedAssets.length
    });
    if (!force && sig === lastCaseDetailRenderSignature) return;
    if (!force && hasActiveTextSelection(detailEl)) return;
    lastCaseDetailRenderSignature = sig;

    const topTitle = document.getElementById('topbar-view-title');
    if (topTitle && activeView === 'cases') topTitle.textContent = `Cases / ${c.id}`;

    const isClosed = c.status === 'CLOSED';
    const isAnalyzing = Boolean(c.is_analyzing);
    const replayBtnHtml = isAnalyzing
        ? `<button type="button" disabled title="AI đang phân tích Case này..." class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-amber-500/35 bg-amber-500/10 text-amber-700 dark:text-amber-300 text-xs font-medium opacity-60 cursor-not-allowed">${renderIcon('refresh-cw', 'w-3.5 h-3.5 animate-spin')}<span>Đang phân tích...</span></button>`
        : `<button type="button" onclick="replayCase('${escapeHtml(c.id)}')" class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-border bg-card hover:bg-muted text-foreground text-xs font-medium transition">${renderIcon('refresh-cw', 'w-3.5 h-3.5')}<span>Replay AI</span></button>`;
    const roomBtnHtml = attachedRooms.length > 0
        ? [
            ...attachedRooms.map(r => `<button type="button" onclick="openRoomForCase('${escapeHtml(r.id)}')" title="${escapeHtml(r.name || r.id)}" class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-amber-500/35 bg-amber-500/10 hover:bg-amber-500/20 text-amber-700 dark:text-amber-300 text-xs font-medium transition">${renderIcon('siren', 'w-3.5 h-3.5')}<span>Mở ${escapeHtml(r.id)}</span></button>`),
            `<button type="button" onclick="openEscalateCaseModal('${escapeHtml(c.id)}')" title="Đưa Case này vào Room khác hoặc tạo Room mới" class="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-border bg-card hover:bg-muted text-foreground text-xs font-medium transition">${renderIcon('plus', 'w-3.5 h-3.5')}<span>Room khác</span></button>`
        ].join('')
        : `<button type="button" onclick="openEscalateCaseModal('${escapeHtml(c.id)}')" class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-border bg-card hover:bg-muted text-foreground text-xs font-medium transition">${renderIcon('siren', 'w-3.5 h-3.5')}<span>Đưa vào Room</span></button>`;

    const statusActionBtn = isClosed
        ? `<button type="button" onclick="changeCaseStatus('${escapeHtml(c.id)}', 'OPEN')" class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold transition">${renderIcon('unlock', 'w-3.5 h-3.5')}<span>Mở lại Case</span></button>`
        : `<button type="button" onclick="changeCaseStatus('${escapeHtml(c.id)}', 'CLOSED')" class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-border bg-card hover:bg-muted text-foreground text-xs font-medium transition">${renderIcon('lock', 'w-3.5 h-3.5')}<span>Đóng Case</span></button>`;

    const targetSummary = c.domain === 'NETWORK'
        ? `Attacker ${escapeHtml(c.src_ip || 'unknown')} -> ${(c.victim_ips || []).map(v => escapeHtml(v)).join(', ') || 'N/A'}`
        : `Agent #${escapeHtml(c.agent_id || '000')} (${(c.victim_ips || []).map(v => escapeHtml(v)).join(', ') || 'N/A'})`;

    const parentInc = parentIncidents.find(p => p.id === c.parent_incident_id);
    const tabItems = [
        { id: 'summary', label: 'Summary', icon: 'file-text', count: null },
        { id: 'alerts', label: 'Alerts', icon: 'layers', count: alerts.length },
        { id: 'assets', label: 'Assets', icon: 'hard-drive', count: matchedAssets.length || extraIps.length },
        { id: 'iocs', label: 'IOCs', icon: 'fingerprint', count: iocRows.length },
        { id: 'correlation', label: 'Correlation', icon: 'waypoints', count: (c.related_case_ids || []).length || null },
        { id: 'timeline', label: 'Timeline', icon: 'history', count: null },
    ];

    const tabsNavHtml = tabItems.map(t => {
        const activeCls = activeCaseTab === t.id ? 'active' : '';
        const countHtml = t.count !== null
            ? `<span class="rounded-full bg-muted px-1.5 py-0.5 text-[10px] font-mono text-muted-foreground">${t.count}</span>`
            : '';
        return `
            <button type="button" onclick="setCaseDetailTab('${t.id}')" class="iris-underline-tab ${activeCls}">
                ${renderIcon(t.icon, 'w-3.5 h-3.5')}
                <span>${t.label}</span>
                ${countHtml}
            </button>
        `;
    }).join('');

    let tabBodyHtml = '';
    if (activeCaseTab === 'summary') {
        tabBodyHtml = _renderCaseSummaryTab(c, existingDraft, matchingDecisions);
    } else if (activeCaseTab === 'alerts') {
        tabBodyHtml = _renderCaseAlertsTab(c, alerts);
    } else if (activeCaseTab === 'assets') {
        tabBodyHtml = _renderCaseAssetsTab(c, matchedAssets, extraIps);
    } else if (activeCaseTab === 'iocs') {
        tabBodyHtml = _renderCaseIocsTab(c, iocRows);
    } else if (activeCaseTab === 'correlation') {
        tabBodyHtml = _renderCaseCorrelationTab(c, parentInc);
    } else if (activeCaseTab === 'timeline') {
        tabBodyHtml = _renderCaseTimelineTab(c, alerts, matchingDecisions);
    }

    const prevSummaryScrollEl = document.getElementById('case-ai-summary-scroll');
    const prevSummaryScrollTop = (prevSummaryScrollEl && prevSummaryScrollEl.dataset.caseId === c.id)
        ? prevSummaryScrollEl.scrollTop
        : 0;

    detailEl.innerHTML = `
        <header class="border-b border-border bg-card px-5 pt-4 pb-5 space-y-4">
            <button type="button" onclick="closeCaseDetail()" class="inline-flex items-center gap-1.5 text-xs text-muted-foreground hover:text-foreground transition">
                ${renderIcon('arrow-left', 'w-3.5 h-3.5')}
                <span>Quay lại Cases</span>
            </button>

            <div class="flex flex-wrap items-start justify-between gap-4">
                <div class="flex items-start gap-3 min-w-0">
                    <div class="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border ${getSeverityChipClass(c.severity)}">
                        ${renderIcon('layers', 'w-5 h-5')}
                    </div>
                    <div class="min-w-0">
                        <div class="flex flex-wrap items-center gap-2">
                            <span class="font-mono text-xs font-bold text-muted-foreground">${escapeHtml(c.id)}</span>
                            <h2 class="text-base font-bold text-foreground break-words">${escapeHtml(c.title || '')}</h2>
                        </div>
                        <div class="mt-1 flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] font-mono text-muted-foreground">
                            <span class="inline-flex items-center gap-1">${renderIcon('clock', 'w-3 h-3')}Mở lúc ${escapeHtml(c.created_at || '')}</span>
                            <span>Cập nhật ${escapeHtml(c.updated_at || '')}</span>
                            <span>Key: ${escapeHtml(c.correlation_key || '')}</span>
                            <span>SLM calls: ${Number(c.slm_calls || 0)}</span>
                        </div>
                    </div>
                </div>

                <div class="flex flex-wrap items-center gap-2">
                    ${roomBtnHtml}
                    ${replayBtnHtml}
                    ${statusActionBtn}
                </div>
            </div>

            <!-- 3-Column Flat Metadata Row (IRIS Case Style) -->
            <div class="grid grid-cols-1 gap-5 pt-1 sm:grid-cols-3">
                <div class="flex flex-col gap-1.5">
                    <span class="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">Status &amp; Verdict</span>
                    <div class="flex flex-wrap items-center gap-2">
                        <span class="px-2.5 py-0.5 rounded-full text-xs font-medium border ${isClosed ? 'bg-muted text-muted-foreground border-border' : 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30'}">${isClosed ? 'Closed' : 'Open'}</span>
                        <span class="px-2.5 py-0.5 rounded-full text-xs font-mono font-semibold border ${getVerdictChipClass(c.verdict)}">${escapeHtml(c.verdict || 'UNKNOWN')}</span>
                        ${isAnalyzing ? `<span class="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-medium border border-amber-500/40 bg-amber-500/15 text-amber-700 dark:text-amber-300">${renderIcon('loader-2', 'w-3 h-3 animate-spin')}<span>AI đang phân tích...</span></span>` : ''}
                    </div>
                </div>

                <div class="flex flex-col gap-1.5">
                    <span class="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">Severity &amp; Domain</span>
                    <div class="flex flex-wrap items-center gap-2">
                        <span class="px-2.5 py-0.5 rounded-full text-xs font-medium border ${getSeverityChipClass(c.severity)}">${escapeHtml(c.severity || 'LOW')}</span>
                        <span class="px-2 py-0.5 rounded text-xs font-mono border border-border bg-muted/40 text-foreground">${escapeHtml(c.domain || 'NETWORK')}</span>
                    </div>
                </div>

                <div class="flex flex-col gap-1.5">
                    <span class="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">Target / Exposure</span>
                    <div class="text-xs font-mono text-foreground break-all">${targetSummary}</div>
                    ${parentInc ? `<button type="button" onclick="setCaseDetailTab('correlation')" class="self-start inline-flex items-center gap-1 text-[11px] font-mono text-rose-600 dark:text-rose-300 hover:underline">${renderIcon('link-2', 'w-3 h-3')}<span>Thuộc ${escapeHtml(parentInc.id)}</span></button>` : ''}
                </div>
            </div>
        </header>

        <!-- Underline Tabs Navigation -->
        <div class="border-b border-border bg-card px-4 flex items-center overflow-x-auto">
            ${tabsNavHtml}
        </div>

        <!-- Tab Content Canvas -->
        <div class="p-5 bg-background/40">
            ${tabBodyHtml}
        </div>
    `;

    if (prevSummaryScrollTop > 0) {
        const nextSummaryScrollEl = document.getElementById('case-ai-summary-scroll');
        if (nextSummaryScrollEl) nextSummaryScrollEl.scrollTop = prevSummaryScrollTop;
    }
}

function _renderSlmAnalysisHistoryCard(history) {
    if (!Array.isArray(history) || history.length <= 1) return '';
    const rowsHtml = history.slice().reverse().map((item, idx) => {
        const seqNum = Number(item.seq || (history.length - idx));
        const targetText = item.file_path || item.process_name || item.title || 'Alert evaluation';
        return `
            <div class="rounded-md border border-border/80 bg-background/50 p-3 space-y-1.5">
                <div class="flex flex-wrap items-center justify-between gap-2">
                    <div class="flex flex-wrap items-center gap-2 min-w-0">
                        <span class="font-mono text-[11px] font-bold text-muted-foreground">#${seqNum}</span>
                        <span class="px-2 py-0.5 rounded-full text-[10px] font-mono font-semibold border ${getVerdictChipClass(item.verdict)}">${escapeHtml(item.verdict || 'UNKNOWN')}</span>
                        ${item.alert_id ? `<span class="font-mono text-[11px] text-cyan-700 dark:text-cyan-300">${escapeHtml(item.alert_id)}</span>` : ''}
                    </div>
                    <span class="font-mono text-[11px] text-muted-foreground">${escapeHtml(item.time || '')}</span>
                </div>
                <div class="text-xs font-mono text-foreground/90 break-all">${escapeHtml(targetText)}</div>
                ${item.ti_summary ? `<div class="text-[11px] font-mono text-muted-foreground break-words">${escapeHtml(item.ti_summary)}</div>` : ''}
                ${item.endpoint_response ? `<div class="text-[11px] text-emerald-700 dark:text-emerald-300">${escapeHtml(item.endpoint_response)}</div>` : ''}
                ${item.summary ? `
                <details class="pt-1">
                    <summary class="cursor-pointer text-[11px] text-cyan-700 dark:text-cyan-300 hover:underline">Xem báo cáo chi tiết lượt #${seqNum}</summary>
                    <div class="mt-2 max-h-60 overflow-y-auto rounded border border-border/60 bg-card p-2.5 text-xs leading-relaxed text-foreground whitespace-pre-wrap break-words">${escapeHtml(item.summary)}</div>
                </details>` : ''}
            </div>
        `;
    }).join('');

    return `
        <div class="rounded-lg border border-border bg-card p-4 space-y-3">
            <div class="flex items-center justify-between border-b border-border/70 pb-2">
                <h3 class="text-xs font-semibold uppercase tracking-wider text-muted-foreground">Lịch sử phân tích theo từng lượt SLM (${history.length} lượt)</h3>
                <span class="text-[11px] text-muted-foreground">Tóm tắt chính ở trên neo theo mức nặng nhất</span>
            </div>
            <div class="space-y-2.5">${rowsHtml}</div>
        </div>
    `;
}

function _renderCaseActiveControlsCard(caseId, matchingDecisions = []) {
    const decs = (matchingDecisions || []).slice();
    const pendCnt = decs.filter(d => d.status === 'ACTIVE' && d.pending_revert_proposal).length;
    const actCnt = decs.filter(d => d.status === 'ACTIVE').length;

    const bodyHtml = decs.length === 0
        ? '<div class="text-xs text-muted-foreground">Chưa có Active Control nào gắn với Case này.</div>'
        : `<div class="space-y-1.5 max-h-56 overflow-y-auto pr-0.5">${decs.map(d => {
            const meta = typeof _getDecisionStatusMeta === 'function'
                ? _getDecisionStatusMeta(d)
                : { badgeHtml: `<span class="font-mono text-[10px]">${escapeHtml(d.status || '')}</span>` };
            const titleTxt = typeof _formatDecisionShortTitle === 'function'
                ? _formatDecisionShortTitle(d)
                : `${d.action_type || ''} · ${d.target || ''}`;
            const isOrigin = d.source_case_id === caseId || d.case_id === caseId;
            return `
                <button type="button" onclick="openControlDecision('${escapeHtml(d.id)}')" class="w-full text-left rounded-md border border-border bg-muted/25 hover:bg-muted/55 hover:border-cyan-500/45 px-2.5 py-2 transition flex items-start justify-between gap-2">
                    <div class="min-w-0 flex-1 space-y-0.5">
                        <div class="flex flex-wrap items-center gap-1.5">
                            <span class="font-mono text-[11px] font-bold text-amber-700 dark:text-amber-300">${escapeHtml(d.id)}</span>
                            <span class="px-1.5 py-0.2 rounded text-[9px] font-mono border ${isOrigin ? 'bg-cyan-500/10 text-cyan-700 dark:text-cyan-300 border-cyan-500/25' : 'bg-muted text-muted-foreground border-border'}">${isOrigin ? 'gốc' : 'tham chiếu'}</span>
                        </div>
                        <div class="text-[11px] font-medium text-foreground truncate">${escapeHtml(titleTxt)}</div>
                    </div>
                    <div class="shrink-0 flex items-center gap-1">
                        ${meta.badgeHtml}
                        ${renderIcon('arrow-up-right', 'w-3 h-3 text-muted-foreground')}
                    </div>
                </button>
            `;
        }).join('')}</div>`;

    const summaryPill = pendCnt > 0
        ? `<span class="px-1.5 py-0.5 rounded-full text-[10px] font-mono font-bold bg-amber-500/20 text-amber-700 dark:text-amber-300 border border-amber-500/40">${pendCnt} chờ duyệt</span>`
        : `<span class="text-[11px] font-mono text-muted-foreground">${actCnt} active / ${decs.length}</span>`;

    const jumpAllBtn = decs.length > 0
        ? `<button type="button" onclick="openControlsForCase('${escapeHtml(caseId)}')" class="inline-flex items-center gap-1 text-[11px] font-medium text-blue-600 dark:text-cyan-300 hover:underline"><span>Xem Controls</span>${renderIcon('external-link', 'w-3 h-3')}</button>`
        : '';

    return `
        <div class="rounded-lg border ${pendCnt > 0 ? 'border-amber-500/45' : 'border-border'} bg-card p-4 space-y-2.5">
            <div class="flex flex-wrap items-center justify-between gap-2 border-b border-border/70 pb-2">
                <h3 class="text-xs font-semibold uppercase tracking-wider text-muted-foreground inline-flex items-center gap-1.5">
                    ${renderIcon('scale', 'w-3.5 h-3.5 text-amber-500')}
                    <span>Active Controls &amp; Approvals</span>
                </h3>
                <div class="flex items-center gap-2">
                    ${summaryPill}
                    ${jumpAllBtn}
                </div>
            </div>
            ${bodyHtml}
        </div>
    `;
}

function _renderCaseSummaryTab(c, existingDraft, matchingDecisions = []) {
    const draftText = existingDraft ? existingDraft.text : (c.analyst_note || '');
    const isDirty = Boolean(existingDraft?.dirty);
    const errText = existingDraft?.error || '';
    const savedAt = existingDraft?.savedAt || '';

    let statusPill = '<span id="case-note-status-badge" class="inline-flex items-center gap-1 rounded-full bg-muted px-2 py-0.5 text-[11px] text-muted-foreground border border-border">Đồng bộ</span>';
    if (errText) {
        statusPill = `<span id="case-note-status-badge" class="inline-flex items-center gap-1 rounded-full bg-rose-500/15 px-2 py-0.5 text-[11px] text-rose-700 dark:text-rose-300 border border-rose-500/30">${escapeHtml(errText)}</span>`;
    } else if (isDirty) {
        statusPill = `<span id="case-note-status-badge" class="inline-flex items-center gap-1 rounded-full bg-amber-500/15 px-2 py-0.5 text-[11px] font-medium text-amber-700 dark:text-amber-300 border border-amber-500/30">${renderIcon('pencil', 'w-3 h-3')}<span>Chưa lưu thay đổi</span></span>`;
    } else if (savedAt) {
        statusPill = `<span id="case-note-status-badge" class="inline-flex items-center gap-1 rounded-full bg-emerald-500/15 px-2 py-0.5 text-[11px] text-emerald-700 dark:text-emerald-300 border border-emerald-500/30">${renderIcon('check', 'w-3 h-3')}<span>Đã lưu lúc ${escapeHtml(savedAt)}</span></span>`;
    }

    const escList = (c.escalation_reasons || []).map(r =>
        `<li class="text-xs text-foreground/85 border-l-2 border-amber-500/60 pl-2.5 py-0.5">${escapeHtml(r)}</li>`
    ).join('');

    const actionsList = (c.actions_taken || []).map(act =>
        `<span class="px-2 py-0.5 rounded-md text-[11px] font-mono bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border border-emerald-500/25">${escapeHtml(act)}</span>`
    ).join(' ');

    const historyCardHtml = _renderSlmAnalysisHistoryCard(c.analysis_history);

    return `
        <div class="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
            <div class="lg:col-span-7 space-y-4">
                <div class="rounded-lg border border-border bg-card p-4 flex flex-col gap-2.5">
                    <div class="flex items-center justify-between border-b border-border/70 pb-2">
                        <h3 class="text-xs font-semibold uppercase tracking-wider text-muted-foreground">AI Investigation Summary</h3>
                        <span class="text-[11px] font-mono text-muted-foreground">SLM calls: ${Number(c.slm_calls || 0)}</span>
                    </div>
                    <div id="case-ai-summary-scroll" data-case-id="${escapeHtml(c.id)}" class="max-h-[460px] lg:max-h-[540px] overflow-y-auto pr-2 text-xs leading-relaxed text-foreground whitespace-pre-wrap break-words">${escapeHtml(c.summary || 'Chưa có tóm tắt phân tích từ Qwen AI.')}</div>
                    ${actionsList ? `<div class="pt-2 border-t border-border/70 flex flex-wrap items-center gap-1.5"><span class="text-[11px] text-muted-foreground mr-1">SOAR Actions:</span>${actionsList}</div>` : ''}
                </div>
                ${historyCardHtml}
            </div>

            <div class="lg:col-span-5 space-y-4">
                ${matchingDecisions.length > 0 ? _renderCaseActiveControlsCard(c.id, matchingDecisions) : ''}

                <div class="rounded-lg border border-border bg-card p-4 space-y-3">
                    <div class="flex flex-wrap items-center justify-between gap-2 border-b border-border/70 pb-2">
                        <h3 class="text-xs font-semibold uppercase tracking-wider text-muted-foreground inline-flex items-center gap-1.5">
                            ${renderIcon('file-text', 'w-3.5 h-3.5')}
                            <span>Analyst Case Note</span>
                        </h3>
                        ${statusPill}
                    </div>
                    <textarea id="case-analyst-note-input" rows="6" oninput="onCaseNoteInput('${escapeHtml(c.id)}', this.value)" placeholder="Ghi chú nhận định điều tra, giả thuyết tấn công, bàn giao ca trực..." class="iris-input w-full px-3 py-2 text-xs leading-relaxed">${escapeHtml(draftText)}</textarea>
                    <div class="flex items-center justify-between gap-2">
                        <span class="text-[11px] text-muted-foreground">Lưu bền vững vào hồ sơ Case</span>
                        <button id="btn-save-case-note" type="button" onclick="saveCaseAnalystNote('${escapeHtml(c.id)}')" class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 dark:bg-cyan-600 dark:hover:bg-cyan-500 text-white text-xs font-semibold transition disabled:opacity-50">
                            ${renderIcon('save', 'w-3.5 h-3.5')}
                            <span>Lưu ghi chú</span>
                        </button>
                    </div>
                </div>

                <div class="rounded-lg border border-border bg-card p-4 space-y-2">
                    <h3 class="text-xs font-semibold uppercase tracking-wider text-muted-foreground border-b border-border/70 pb-2">Threat Intelligence Context</h3>
                    <div class="max-h-48 overflow-y-auto pr-1 text-xs font-mono text-foreground/90 whitespace-pre-wrap break-words">${escapeHtml(c.ti_summary || 'Chưa ghi nhận kết quả Threat Intelligence cho Case này.')}</div>
                </div>

                ${matchingDecisions.length === 0 ? _renderCaseActiveControlsCard(c.id, matchingDecisions) : ''}

                ${escList ? `
                <div class="rounded-lg border border-border bg-card p-4 space-y-2">
                    <h3 class="text-xs font-semibold uppercase tracking-wider text-muted-foreground border-b border-border/70 pb-2">Lifecycle &amp; Escalation Reasons</h3>
                    <ul class="max-h-48 overflow-y-auto pr-1 space-y-1">${escList}</ul>
                </div>` : ''}
            </div>
        </div>
    `;
}

function _renderCaseAlertsTab(c, alerts) {
    if (alerts.length === 0) {
        return '<div class="rounded-lg border border-dashed border-border bg-card p-8 text-center text-xs text-muted-foreground">Case này chưa có Alert gốc nào.</div>';
    }

    const ordered = alerts.slice().reverse();
    const rowsHtml = ordered.map((a, idx) => {
        const fallbackId = a.alert_id || `${c.id}#${alerts.length - idx}`;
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
            <tr onclick="openAlertDetail('${escapeHtml(fallbackId)}', { view: 'cases', caseId: '${escapeHtml(c.id)}', tab: 'alerts' })">
                <td class="min-w-[260px]">
                    <div class="flex flex-wrap items-center gap-1.5">
                        <span class="font-mono font-semibold text-blue-600 dark:text-cyan-300">${escapeHtml(fallbackId)}</span>
                        <span class="px-1.5 py-0.5 rounded bg-muted text-muted-foreground border border-border font-mono text-[10px]">Rule ${escapeHtml(a.rule_id || '?')}</span>
                        ${a.ai_verdict ? `<span class="px-1.5 py-0.5 rounded-full text-[10px] font-mono font-semibold border ${getVerdictChipClass(a.ai_verdict)}">${escapeHtml(a.ai_verdict)}</span>` : ''}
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
                <td class="font-mono text-[11px] text-muted-foreground max-w-[240px] truncate" title="${escapeHtml(targetDisp)}">${escapeHtml(targetDisp)}</td>
                <td class="whitespace-nowrap font-mono text-[11px] text-muted-foreground">${escapeHtml(a.captured_at || '')}</td>
            </tr>
        `;
    }).join('');

    return `
        <div class="space-y-3">
            <div class="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
                <span>Bấm vào bất kỳ dòng Alert nào để mở trang chi tiết (Raw Log, Context) và thêm Ghi chú / Tags / Trạng thái triage.</span>
                <span class="font-mono">${ordered.length} alerts trong Case</span>
            </div>
            <div class="rounded-lg border border-border bg-card overflow-x-auto">
                <table class="iris-table">
                    <thead>
                        <tr>
                            <th>Alert</th>
                            <th>Level</th>
                            <th>Source</th>
                            <th>Triage</th>
                            <th>Target / Artifact</th>
                            <th>Event Time</th>
                        </tr>
                    </thead>
                    <tbody>${rowsHtml}</tbody>
                </table>
            </div>
        </div>
    `;
}

function _renderCaseAssetsTab(c, matchedAssets, extraIps) {
    if (matchedAssets.length === 0 && extraIps.length === 0) {
        return '<div class="rounded-lg border border-dashed border-border bg-card p-8 text-center text-xs text-muted-foreground">Chưa liên kết tài sản thiết bị nào cho Case này.</div>';
    }

    const rowsHtml = matchedAssets.length > 0
        ? matchedAssets.map(a => `
            <tr onclick="switchView('assets')">
                <td class="font-medium text-foreground">
                    <div>${escapeHtml(a.name || a.id)}</div>
                    <div class="text-[10px] font-mono text-muted-foreground">${escapeHtml(a.id)}</div>
                </td>
                <td class="font-mono text-[11px] text-foreground">${escapeHtml((a.all_ips || [a.ip]).filter(Boolean).join(', ') || 'N/A')}</td>
                <td class="font-mono text-[11px] text-purple-700 dark:text-purple-300">${a.agent_id ? `#${escapeHtml(a.agent_id)}` : '—'}</td>
                <td class="text-xs text-muted-foreground">${escapeHtml(a.owner || 'Unassigned')}</td>
                <td>
                    ${a.containment_status
                        ? `<span class="px-2 py-0.5 rounded-full text-[10px] font-mono bg-amber-500/15 text-amber-700 dark:text-amber-300 border border-amber-500/30">${escapeHtml(a.containment_status)}</span>`
                        : '<span class="text-[11px] text-muted-foreground">Normal</span>'}
                </td>
            </tr>
        `).join('')
        : extraIps.map(ip => `
            <tr onclick="switchView('assets')">
                <td class="font-medium text-foreground">Host IP (${escapeHtml(ip)})</td>
                <td class="font-mono text-[11px] text-foreground">${escapeHtml(ip)}</td>
                <td class="font-mono text-[11px] text-muted-foreground">${c.agent_id ? `#${escapeHtml(c.agent_id)}` : '—'}</td>
                <td class="text-xs text-muted-foreground">Unregistered</td>
                <td class="text-[11px] text-muted-foreground">—</td>
            </tr>
        `).join('');

    return `
        <div class="rounded-lg border border-border bg-card overflow-x-auto">
            <table class="iris-table">
                <thead>
                    <tr>
                        <th>Asset</th>
                        <th>IP Addresses</th>
                        <th>Wazuh Agent</th>
                        <th>Owner</th>
                        <th>Containment</th>
                    </tr>
                </thead>
                <tbody>${rowsHtml}</tbody>
            </table>
        </div>
    `;
}

function _renderCaseIocsTab(c, iocRows) {
    if (iocRows.length === 0) {
        return '<div class="rounded-lg border border-dashed border-border bg-card p-8 text-center text-xs text-muted-foreground">Chưa trích xuất được IOC / observable nào cho Case này.</div>';
    }

    const rowsHtml = iocRows.map(item => {
        const valKey = registerCopyValue(item.value);
        const cmtKey = registerCopyValue(`${c.id}: ${item.context || item.kind}`);
        const mispBtn = item.mispType
            ? `<button type="button" onclick="event.stopPropagation(); quickAddIocToMispByKey('${escapeHtml(item.mispType)}', '${valKey}', '${cmtKey}', this)" class="inline-flex items-center gap-1 px-2 py-1 rounded border border-border bg-card hover:bg-muted text-[11px] font-medium text-foreground transition">${renderIcon('database', 'w-3 h-3')}<span>+ MISP</span></button>`
            : '';
        return `
            <tr style="cursor:default">
                <td class="whitespace-nowrap">
                    <span class="px-2 py-0.5 rounded text-[10px] font-mono bg-muted text-foreground border border-border">${escapeHtml(item.kind)}</span>
                </td>
                <td class="font-mono text-xs text-foreground break-all">${escapeHtml(item.value)}</td>
                <td class="text-xs text-muted-foreground max-w-[260px] truncate" title="${escapeHtml(item.context)}">${escapeHtml(item.context)}</td>
                <td class="text-right whitespace-nowrap space-x-1">
                    <button type="button" onclick="event.stopPropagation(); copyRegisteredValue('${valKey}', this)" class="inline-flex items-center gap-1 px-2 py-1 rounded border border-border bg-card hover:bg-muted text-[11px] text-foreground transition" title="Copy">
                        ${renderIcon('copy', 'w-3 h-3')}
                        <span>Copy</span>
                    </button>
                    ${mispBtn}
                </td>
            </tr>
        `;
    }).join('');

    return `
        <div class="rounded-lg border border-border bg-card overflow-x-auto">
            <table class="iris-table">
                <thead>
                    <tr>
                        <th>Loại Observable</th>
                        <th>Giá trị</th>
                        <th>Ngữ cảnh</th>
                        <th class="text-right">Thao tác</th>
                    </tr>
                </thead>
                <tbody>${rowsHtml}</tbody>
            </table>
        </div>
    `;
}

function _renderCaseCorrelationTab(c, parentInc) {
    const hasGraph = Boolean(c.attack_graph);
    const isGraphStale = hasGraph && (Number(c.alert_count || 0) > Number(c.attack_graph.generated_at_alert_count || 0));

    const graphSection = hasGraph
        ? `
            <div class="rounded-lg border border-border bg-card p-4 space-y-3">
                <div class="flex flex-wrap items-center justify-between gap-2">
                    <div class="text-xs font-semibold text-foreground inline-flex items-center gap-1.5">
                        ${renderIcon('waypoints', 'w-4 h-4 text-indigo-500')}
                        <span>Attack Path Graph — Lưu lúc ${escapeHtml(c.attack_graph.generated_at || '')} (${c.attack_graph.generated_at_alert_count || 0} alerts)</span>
                    </div>
                    <button type="button" onclick="generateCaseGraph('${escapeHtml(c.id)}')" class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border border-border bg-card hover:bg-muted text-xs font-medium transition">
                        ${renderIcon('refresh-cw', 'w-3.5 h-3.5')}
                        <span>${isGraphStale ? 'Cập nhật theo alert mới' : 'Vẽ lại sơ đồ'}</span>
                    </button>
                </div>
                ${renderAttackGraphSvg(c.attack_graph)}
                <div class="text-[11px] font-mono text-indigo-700 dark:text-indigo-200 bg-indigo-500/10 border border-indigo-500/25 px-3 py-2 rounded-lg">
                    <b>Attack Path:</b> ${escapeHtml(c.attack_graph.attack_path_summary || '')}
                </div>
            </div>
        `
        : `
            <div class="rounded-lg border border-dashed border-border bg-card p-8 text-center space-y-3">
                <div class="text-xs text-muted-foreground">Case chưa được dựng sơ đồ đường đi tấn công (On-Demand Attack Graph).</div>
                <button type="button" onclick="generateCaseGraph('${escapeHtml(c.id)}')" class="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-semibold transition">
                    ${renderIcon('waypoints', 'w-3.5 h-3.5')}
                    <span>Vẽ Sơ Đồ Tấn Công</span>
                </button>
            </div>
        `;

    const relatedHtml = (c.related_case_ids && c.related_case_ids.length > 0)
        ? c.related_case_ids.map(rid =>
            `<button type="button" onclick="openCaseDetail('${escapeHtml(rid)}', 'summary')" class="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-border bg-card hover:bg-muted font-mono text-xs text-cyan-700 dark:text-cyan-300 transition">${renderIcon('link-2', 'w-3 h-3')}<span>${escapeHtml(rid)}</span></button>`
        ).join(' ')
        : '<span class="text-xs text-muted-foreground">Chưa phát hiện Case liên miền nào liên kết với Case này.</span>';

    const parentTimelineHtml = parentInc
        ? `
            <div class="rounded-lg border border-rose-500/30 bg-card p-4 space-y-2">
                <div class="flex flex-wrap items-center justify-between gap-2">
                    <span class="text-xs font-bold text-rose-700 dark:text-rose-300 inline-flex items-center gap-1.5">${renderIcon('link-2', 'w-3.5 h-3.5')}${escapeHtml(parentInc.id)}: ${escapeHtml(parentInc.title)}</span>
                    <span class="px-2 py-0.5 rounded-full text-[10px] font-mono border ${getSeverityChipClass(parentInc.severity)}">${escapeHtml(parentInc.severity)}</span>
                </div>
                <div class="space-y-1 max-h-56 overflow-y-auto pr-1">
                    ${(parentInc.combined_timeline || []).slice().reverse().map(t => `
                        <div class="text-[11px] font-mono text-foreground/85 border-l-2 border-rose-500/60 pl-2.5 py-0.5">
                            [${escapeHtml(t.time || '')}] <span class="font-semibold text-cyan-600 dark:text-cyan-300">${escapeHtml(t.case_id || '')}</span> (${escapeHtml(t.domain || '')}) — ${escapeHtml(t.title || '')}
                        </div>
                    `).join('')}
                </div>
            </div>
        `
        : '';

    return `
        <div class="space-y-4">
            ${graphSection}
            <div class="rounded-lg border border-border bg-card p-4 space-y-2">
                <h3 class="text-xs font-semibold uppercase tracking-wider text-muted-foreground">Related Cases</h3>
                <div class="flex flex-wrap items-center gap-2">${relatedHtml}</div>
            </div>
            ${parentTimelineHtml}
        </div>
    `;
}

function _renderCaseTimelineTab(c, alerts, matchingDecisions) {
    const events = [];
    alerts.forEach(a => {
        events.push({
            ts: Number(a.captured_at_ts || 0),
            time: a.captured_at || '',
            kind: 'ALERT',
            badgeCls: 'bg-blue-500/15 text-blue-700 dark:text-blue-300 border-blue-500/30',
            title: `${a.alert_id || ''} — ${a.title || ''}`,
            sub: `Rule ${a.rule_id || '?'} (Lv.${a.level || 0}) · Triage: ${getTriageStatusMeta(a.triage_status).label}`,
            alertId: a.alert_id || ''
        });
    });

    (c.actions_taken || []).forEach(act => {
        events.push({
            ts: Number(c.created_at_ts || 0),
            time: c.updated_at || '',
            kind: 'SOAR ACTION',
            badgeCls: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30',
            title: act,
            sub: 'Autonomous / Verified SOAR containment'
        });
    });

    matchingDecisions.forEach(d => {
        events.push({
            ts: Number(d.created_at_ts || c.created_at_ts || 0),
            time: d.created_at || '',
            kind: `DECISION · ${d.status || 'ACTIVE'}`,
            badgeCls: 'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30',
            title: `${d.id}: ${d.action_type} -> ${d.target}`,
            sub: d.reason || '',
            decisionId: d.id,
            roomId: d.room_id || ''
        });
    });

    events.sort((a, b) => b.ts - a.ts);

    if (events.length === 0) {
        return '<div class="rounded-lg border border-dashed border-border bg-card p-8 text-center text-xs text-muted-foreground">Chưa có sự kiện nào trong dòng thời gian.</div>';
    }

    const rowsHtml = events.map(ev => {
        const jumpHtml = ev.alertId
            ? `<button type="button" onclick="openAlertDetail('${escapeHtml(ev.alertId)}', { view: 'cases', caseId: '${escapeHtml(c.id)}', tab: 'timeline' })" class="text-[11px] font-medium text-blue-600 dark:text-cyan-300 hover:underline">Xem Alert</button>`
            : (ev.decisionId
                ? `<button type="button" onclick="openControlDecision('${escapeHtml(ev.decisionId)}')" class="text-[11px] font-medium text-amber-600 dark:text-amber-300 hover:underline">Xem trong Controls</button>`
                : '');
        return `
            <div class="flex items-start justify-between gap-3 rounded-lg border border-border bg-card px-4 py-3 text-xs">
                <div class="min-w-0 space-y-1">
                    <div class="flex flex-wrap items-center gap-2">
                        <span class="font-mono text-[11px] text-muted-foreground">${escapeHtml(ev.time)}</span>
                        <span class="px-2 py-0.5 rounded-full text-[10px] font-mono border ${ev.badgeCls}">${escapeHtml(ev.kind)}</span>
                    </div>
                    <div class="font-medium text-foreground">${escapeHtml(ev.title)}</div>
                    ${ev.sub ? `<div class="text-[11px] font-mono text-muted-foreground">${escapeHtml(ev.sub)}</div>` : ''}
                </div>
                <div class="shrink-0">${jumpHtml}</div>
            </div>
        `;
    }).join('');

    return `<div class="space-y-2.5">${rowsHtml}</div>`;
}
