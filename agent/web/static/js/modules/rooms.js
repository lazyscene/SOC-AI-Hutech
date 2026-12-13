// ================= CONTINGENCY ROOM MODULE (WAR ROOMS + DECISION-CENTRIC STREAM) =================

let highlightedDecisionId = '';
let escalateModalCaseId = '';
let escalateModalMode = 'existing';
let escalateModalSelectedRoomId = '';
let escalateModalSubmitting = false;

// -------------------- NAVIGATION & DIRECTORY --------------------

function openRoomDetail(roomId, initialTab = 'board') {
    if (!roomId) return;
    if (selectedRoomId !== roomId) {
        selectedDecisionId = '';
        highlightedDecisionId = '';
        lastRoomSelectSignature = '';
    }
    selectedRoomId = roomId;
    roomsViewMode = 'detail';
    isEditingRoomName = false;
    streamSelectedDecisionId = '';
    setRoomSubTab(initialTab || 'board');
    if (activeView !== 'rooms') {
        switchView('rooms', { preserveDetail: true });
    } else {
        const topTitle = document.getElementById('topbar-view-title');
        if (topTitle) topTitle.textContent = `Contingency Rooms / ${roomId}`;
        renderContingencyRoomsFromCache(true);
    }
}

function closeRoomDetail() {
    roomsViewMode = 'list';
    isEditingRoomName = false;
    streamSelectedDecisionId = '';
    const topTitle = document.getElementById('topbar-view-title');
    if (topTitle && activeView === 'rooms') topTitle.textContent = VIEW_META.rooms.title;
    renderContingencyRoomsFromCache(false);
}

function openDecisionInRoom(decisionId, roomId = '', caseId = '') {
    if (typeof openControlDecision === 'function') {
        openControlDecision(decisionId);
        return;
    }
    const rooms = cachedRoomsData || [];
    const targetRoom = (roomId && rooms.find(r => r.id === roomId))
        || rooms.find(r => (r.room_decisions || []).some(d => d.id === decisionId))
        || (caseId && rooms.find(r => (r.case_ids || []).includes(caseId)));
    if (targetRoom) selectedRoomId = targetRoom.id;
    roomsViewMode = 'detail';
    isEditingRoomName = false;
    streamSelectedDecisionId = decisionId || '';
    streamDecisionPanelOpen = true;
    setRoomSubTab('stream');
    switchView('rooms', { preserveDetail: true });
    renderContingencyRoomsFromCache(true);
}

function setRoomsListFilterState(st) {
    roomsListFilterState = st || '';
    renderContingencyRoomsFromCache(true);
}

function onRoomsListFilterChange() {
    roomsListSearch = (document.getElementById('rooms-list-search')?.value || '').trim().toLowerCase();
    renderContingencyRoomsFromCache(true);
}

function toggleArchivedRoomsSection() {
    roomsArchivedExpanded = !roomsArchivedExpanded;
    renderContingencyRoomsFromCache(true);
}

function setRoomSubTab(tab) {
    if (tab === 'decisions') {
        tab = 'stream';
        streamDecisionPanelOpen = true;
    }
    if (tab === 'all' || !['board', 'stream', 'cases'].includes(tab)) {
        tab = 'board';
    }
    activeRoomSubTab = tab;
    try { localStorage.setItem('soc_room_subtab', tab); } catch (e) {}

    ['board', 'stream', 'cases'].forEach(t => {
        const btn = document.getElementById(`room-subtab-${t}`);
        if (btn) btn.classList.toggle('active', t === tab);
        const sec = document.getElementById(`room-sec-${t}`);
        if (sec) sec.classList.toggle('hidden', t !== tab);
    });

    if (roomsViewMode === 'detail') {
        renderContingencyRoomsFromCache(true);
    }
}

// -------------------- MODALS: CREATE ROOM & CREATE DECISION --------------------

function openCreateRoomModal() {
    const modal = document.getElementById('modal-create-room');
    if (!modal) return;
    modal.classList.remove('hidden');
    setTimeout(() => document.getElementById('new-room-name')?.focus(), 40);
}

function closeCreateRoomModal() {
    document.getElementById('modal-create-room')?.classList.add('hidden');
}

function _setEscalateRoomError(msg = '') {
    const errEl = document.getElementById('escalate-room-error');
    if (!errEl) return;
    if (msg) {
        errEl.textContent = msg;
        errEl.classList.remove('hidden');
    } else {
        errEl.textContent = '';
        errEl.classList.add('hidden');
    }
}

function _updateEscalateSubmitButton() {
    const btn = document.getElementById('escalate-room-submit-btn');
    if (!btn) return;
    if (escalateModalSubmitting) {
        btn.disabled = true;
        btn.innerHTML = `${renderIcon('loader-2', 'w-3.5 h-3.5 animate-spin')}<span>Đang xử lý...</span>`;
        return;
    }
    if (escalateModalMode === 'new') {
        btn.disabled = false;
        btn.innerHTML = `${renderIcon('plus', 'w-3.5 h-3.5')}<span>Tạo Room mới &amp; đưa Case vào</span>`;
        return;
    }
    const hasRoom = Boolean(escalateModalSelectedRoomId);
    btn.disabled = !hasRoom;
    btn.innerHTML = hasRoom
        ? `${renderIcon('siren', 'w-3.5 h-3.5')}<span>Đưa vào ${escapeHtml(escalateModalSelectedRoomId)}</span>`
        : `${renderIcon('siren', 'w-3.5 h-3.5')}<span>Chọn một Room để tiếp tục</span>`;
}

function setEscalateRoomMode(mode) {
    escalateModalMode = mode === 'new' ? 'new' : 'existing';
    const existingBtn = document.getElementById('escalate-mode-existing-btn');
    const newBtn = document.getElementById('escalate-mode-new-btn');
    const existingPane = document.getElementById('escalate-pane-existing');
    const newPane = document.getElementById('escalate-pane-new');

    const activeCls = 'inline-flex items-center justify-center gap-1.5 rounded-md px-3 py-1.5 text-xs transition bg-card text-foreground shadow-sm font-semibold border border-border/80';
    const inactiveCls = 'inline-flex items-center justify-center gap-1.5 rounded-md px-3 py-1.5 text-xs transition text-muted-foreground hover:text-foreground border border-transparent';

    if (existingBtn) existingBtn.className = escalateModalMode === 'existing' ? activeCls : inactiveCls;
    if (newBtn) newBtn.className = escalateModalMode === 'new' ? activeCls : inactiveCls;
    if (existingPane) existingPane.classList.toggle('hidden', escalateModalMode !== 'existing');
    if (newPane) newPane.classList.toggle('hidden', escalateModalMode !== 'new');

    _setEscalateRoomError('');
    _updateEscalateSubmitButton();
    if (escalateModalMode === 'new') {
        setTimeout(() => {
            const nameEl = document.getElementById('escalate-new-room-name');
            if (nameEl) {
                nameEl.focus();
                nameEl.select();
            }
        }, 30);
    }
}

function selectEscalateTargetRoom(roomId) {
    escalateModalSelectedRoomId = roomId || '';
    _setEscalateRoomError('');
    renderEscalateRoomList();
    _updateEscalateSubmitButton();
}

function renderEscalateRoomList() {
    const listEl = document.getElementById('escalate-room-list');
    const countEl = document.getElementById('escalate-existing-count');
    if (!listEl) return;

    const searchQ = (document.getElementById('escalate-room-search')?.value || '').trim().toLowerCase();
    const openRooms = (cachedRoomsData || []).filter(r => String(r.status || 'OPEN').toUpperCase() !== 'ARCHIVED');
    const allSelectable = openRooms.filter(r => !(Array.isArray(r.case_ids) && r.case_ids.includes(escalateModalCaseId)));
    if (countEl) countEl.textContent = String(allSelectable.length);

    if (escalateModalSelectedRoomId && !allSelectable.some(r => r.id === escalateModalSelectedRoomId)) {
        escalateModalSelectedRoomId = '';
    }

    const matchesSearch = (r) => {
        if (!searchQ) return true;
        const hay = `${r.id || ''} ${r.name || ''} ${r.stage || ''} ${r.priority || ''}`.toLowerCase();
        return hay.includes(searchQ);
    };

    const selectable = allSelectable.filter(matchesSearch);
    const alreadyIn = openRooms.filter(r => Array.isArray(r.case_ids) && r.case_ids.includes(escalateModalCaseId) && matchesSearch(r));

    const parts = [];
    if (selectable.length > 0) {
        parts.push(selectable.map(r => {
            const selected = r.id === escalateModalSelectedRoomId;
            const caseCount = Array.isArray(r.case_ids) ? r.case_ids.length : 0;
            const cardCls = selected
                ? 'border-cyan-500/80 bg-cyan-500/10 ring-1 ring-cyan-500/30'
                : 'border-border/80 bg-card hover:bg-muted/60';
            const radioHtml = selected
                ? '<span class="flex h-4 w-4 shrink-0 items-center justify-center rounded-full border border-cyan-500 bg-cyan-500"><span class="h-1.5 w-1.5 rounded-full bg-white"></span></span>'
                : '<span class="flex h-4 w-4 shrink-0 rounded-full border border-muted-foreground/50 bg-background"></span>';

            return `
                <button type="button" onclick="selectEscalateTargetRoom('${escapeHtml(r.id)}')" class="w-full text-left rounded-lg border px-3 py-2.5 transition flex items-start gap-2.5 ${cardCls}">
                    <span class="mt-0.5">${radioHtml}</span>
                    <div class="min-w-0 flex-1">
                        <div class="flex flex-wrap items-center justify-between gap-1.5">
                            <span class="font-mono text-[11px] font-bold text-foreground">${escapeHtml(r.id)}</span>
                            <div class="flex flex-wrap items-center gap-1">
                                <span class="px-1.5 py-0.5 rounded text-[10px] font-mono font-medium border ${getSeverityChipClass(r.priority || 'HIGH')}">${escapeHtml(r.priority || 'HIGH')}</span>
                                <span class="px-1.5 py-0.5 rounded text-[10px] font-mono bg-muted text-muted-foreground border border-border/70">${escapeHtml(r.stage || 'Containment')}</span>
                            </div>
                        </div>
                        <div class="mt-1 text-xs font-medium text-foreground/95 line-clamp-1">${escapeHtml(r.name || r.id)}</div>
                        <div class="mt-0.5 text-[10px] font-mono text-muted-foreground">${caseCount} Case đang gắn</div>
                    </div>
                </button>
            `;
        }).join(''));
    } else {
        const emptyTitle = allSelectable.length === 0
            ? 'Không có phòng tác chiến nào đang mở khả dụng cho Case này.'
            : 'Không tìm thấy phòng phù hợp với từ khóa lọc.';
        parts.push(`
            <div class="rounded-lg border border-dashed border-border px-3 py-5 text-center space-y-2">
                <p class="text-[11px] text-muted-foreground">${escapeHtml(emptyTitle)}</p>
                <button type="button" onclick="setEscalateRoomMode('new')" class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-[11px] font-semibold transition">
                    ${renderIcon('plus', 'w-3.5 h-3.5')}
                    <span>Tạo Room mới cho Case này</span>
                </button>
            </div>
        `);
    }

    if (alreadyIn.length > 0) {
        parts.push(`
            <div class="pt-2 border-t border-border/70 space-y-1.5">
                <div class="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">Đã gắn vào phòng này</div>
                ${alreadyIn.map(r => `
                    <div class="flex items-center justify-between gap-2 rounded-lg border border-border/60 bg-muted/40 px-3 py-2">
                        <div class="min-w-0">
                            <div class="flex items-center gap-1.5">
                                <span class="font-mono text-[11px] font-semibold text-foreground">${escapeHtml(r.id)}</span>
                                <span class="text-[10px] font-mono text-muted-foreground">${escapeHtml(r.stage || 'Containment')}</span>
                            </div>
                            <div class="text-[11px] text-muted-foreground truncate">${escapeHtml(r.name || '')}</div>
                        </div>
                        <button type="button" onclick="closeEscalateCaseModal(); openRoomForCase('${escapeHtml(r.id)}')" class="shrink-0 inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-amber-500/35 bg-amber-500/10 hover:bg-amber-500/20 text-amber-700 dark:text-amber-300 text-[11px] font-medium transition">
                            ${renderIcon('external-link', 'w-3 h-3')}
                            <span>Mở phòng</span>
                        </button>
                    </div>
                `).join('')}
            </div>
        `);
    }

    listEl.innerHTML = parts.join('');
    _updateEscalateSubmitButton();
}

async function openEscalateCaseModal(caseId) {
    if (!caseId) return;
    const modal = document.getElementById('modal-escalate-case-room');
    if (!modal) return;

    try {
        const res = await fetch('/api/rooms');
        const data = await res.json();
        if (Array.isArray(data?.rooms)) cachedRoomsData = data.rooms;
        if (Array.isArray(data?.decisions)) cachedTacticalDecisions = data.decisions;
    } catch (e) {}

    const caseObj = (cachedCasesData?.cases || []).find(c => c.id === caseId);
    escalateModalCaseId = caseId;
    escalateModalSubmitting = false;

    const hiddenIdEl = document.getElementById('escalate-case-id');
    if (hiddenIdEl) hiddenIdEl.value = caseId;

    const searchEl = document.getElementById('escalate-room-search');
    if (searchEl) searchEl.value = '';
    _setEscalateRoomError('');

    const ctxEl = document.getElementById('escalate-case-context');
    if (ctxEl) {
        const sev = String(caseObj?.severity || 'HIGH').toUpperCase();
        const domain = String(caseObj?.domain || 'CASE').toUpperCase();
        const domainShort = domain === 'NETWORK' ? 'NET' : (domain === 'ENDPOINT' ? 'EP' : domain);
        const title = caseObj?.title || 'Hồ sơ sự cố';
        ctxEl.innerHTML = `
            <div class="flex flex-wrap items-center gap-2">
                <span class="font-mono font-bold text-foreground">${escapeHtml(caseId)}</span>
                <span class="px-1.5 py-0.5 rounded-full text-[10px] font-medium border ${getSeverityChipClass(sev)}">${escapeHtml(sev)}</span>
                <span class="px-1.5 py-0.5 rounded text-[10px] font-mono bg-background/80 text-muted-foreground border border-border/70">${escapeHtml(domainShort)}</span>
            </div>
            <div class="mt-1 text-xs font-medium text-foreground/95 line-clamp-2">${escapeHtml(title)}</div>
        `;
    }

    const sev = String(caseObj?.severity || 'HIGH').toUpperCase();
    const prefillPriority = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(sev) ? sev : 'HIGH';
    const prefillStage = ['CRITICAL', 'HIGH'].includes(prefillPriority) ? 'Containment' : 'Investigation';
    const prefillName = caseObj?.title
        ? `${caseId}: ${caseObj.title}`.slice(0, 96)
        : `Chiến dịch xử lý ${caseId}`;

    const nameInput = document.getElementById('escalate-new-room-name');
    const stageSel = document.getElementById('escalate-new-room-stage');
    const prioSel = document.getElementById('escalate-new-room-priority');
    if (nameInput) nameInput.value = prefillName;
    if (stageSel) stageSel.value = prefillStage;
    if (prioSel) prioSel.value = prefillPriority;

    const openRooms = (cachedRoomsData || []).filter(r => String(r.status || 'OPEN').toUpperCase() !== 'ARCHIVED');
    const selectableRooms = openRooms.filter(r => !(Array.isArray(r.case_ids) && r.case_ids.includes(caseId)));

    if (selectableRooms.length === 0) {
        escalateModalSelectedRoomId = '';
        setEscalateRoomMode('new');
    } else if (selectableRooms.length === 1) {
        escalateModalSelectedRoomId = selectableRooms[0].id;
        setEscalateRoomMode('existing');
    } else {
        escalateModalSelectedRoomId = '';
        setEscalateRoomMode('existing');
    }

    modal.classList.remove('hidden');
    if (typeof initLucideStaticIcons === 'function') initLucideStaticIcons(modal);
    renderEscalateRoomList();
}

function closeEscalateCaseModal() {
    document.getElementById('modal-escalate-case-room')?.classList.add('hidden');
    escalateModalSubmitting = false;
    _setEscalateRoomError('');
}

async function submitEscalateCaseToRoom(e) {
    e.preventDefault();
    if (escalateModalSubmitting || !escalateModalCaseId) return;
    const caseId = escalateModalCaseId;

    if (escalateModalMode === 'existing') {
        if (!escalateModalSelectedRoomId) {
            _setEscalateRoomError('Vui lòng chọn một phòng tác chiến đang mở hoặc chuyển sang tab Tạo Room mới.');
            return;
        }
        const targetRoomId = escalateModalSelectedRoomId;
        escalateModalSubmitting = true;
        _setEscalateRoomError('');
        _updateEscalateSubmitButton();
        try {
            const res = await fetch(`/api/rooms/${encodeURIComponent(targetRoomId)}/cases`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ case_id: caseId })
            });
            const data = await res.json();
            if (data.success) {
                cachedRoomsData = data.rooms || cachedRoomsData;
                cachedTacticalDecisions = data.decisions || cachedTacticalDecisions;
                lastRoomSelectSignature = '';
                if (typeof lastCaseDetailRenderSignature !== 'undefined') lastCaseDetailRenderSignature = '';
                closeEscalateCaseModal();
                openRoomDetail(targetRoomId, 'board');
                await refresh();
                return;
            }
            _setEscalateRoomError(data.message || 'Không thể đưa Case vào Room.');
        } catch (err) {
            _setEscalateRoomError('Lỗi đưa Case vào Room: ' + err);
        } finally {
            escalateModalSubmitting = false;
            _updateEscalateSubmitButton();
        }
        return;
    }

    const name = (document.getElementById('escalate-new-room-name')?.value || '').trim();
    const stage = document.getElementById('escalate-new-room-stage')?.value || 'Containment';
    const priority = document.getElementById('escalate-new-room-priority')?.value || 'HIGH';
    if (!name) {
        _setEscalateRoomError('Vui lòng nhập tên phòng tác chiến mới.');
        document.getElementById('escalate-new-room-name')?.focus();
        return;
    }

    escalateModalSubmitting = true;
    _setEscalateRoomError('');
    _updateEscalateSubmitButton();
    try {
        const res = await fetch('/api/rooms', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name, stage, priority, case_ids: [caseId] })
        });
        const data = await res.json();
        if (data.success && data.room) {
            cachedRoomsData = data.rooms || cachedRoomsData;
            cachedTacticalDecisions = data.decisions || cachedTacticalDecisions;
            if (typeof lastCaseDetailRenderSignature !== 'undefined') lastCaseDetailRenderSignature = '';
            const newRoomId = data.room.id;
            closeEscalateCaseModal();
            openRoomDetail(newRoomId, 'board');
            await refresh();
            return;
        }
        _setEscalateRoomError(data.message || 'Không thể tạo phòng tác chiến mới.');
    } catch (err) {
        _setEscalateRoomError('Lỗi tạo phòng tác chiến: ' + err);
    } finally {
        escalateModalSubmitting = false;
        _updateEscalateSubmitButton();
    }
}

// // Global modal ESC close handler & room state helpers

document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape') {
        closeCreateRoomModal();
        closeEscalateCaseModal();
        closeCreateDecisionModal();
        closeRevertConfirmModal();
    }
});

// -------------------- INLINE ROOM SETTINGS & LIFECYCLE --------------------

function startRoomNameEdit() {
    const activeRoom = (cachedRoomsData || []).find(r => r.id === selectedRoomId);
    if (!activeRoom) return;
    isEditingRoomName = true;
    const h2El = document.getElementById('room-header-name');
    const editBtn = document.getElementById('btn-edit-room-name');
    const formEl = document.getElementById('room-rename-form');
    const inputEl = document.getElementById('room-rename-input');
    if (h2El) h2El.classList.add('hidden');
    if (editBtn) editBtn.classList.add('hidden');
    if (formEl) formEl.classList.remove('hidden');
    if (inputEl) {
        inputEl.value = activeRoom.name || activeRoom.id;
        setTimeout(() => { inputEl.focus(); inputEl.select(); }, 20);
    }
}

function cancelRoomNameEdit() {
    isEditingRoomName = false;
    document.getElementById('room-header-name')?.classList.remove('hidden');
    document.getElementById('btn-edit-room-name')?.classList.remove('hidden');
    document.getElementById('room-rename-form')?.classList.add('hidden');
}

async function submitRoomNameEdit(e) {
    e.preventDefault();
    if (!selectedRoomId) return;
    const nextName = (document.getElementById('room-rename-input')?.value || '').trim();
    if (!nextName) {
        cancelRoomNameEdit();
        return;
    }
    try {
        const res = await fetch(`/api/rooms/${encodeURIComponent(selectedRoomId)}`, {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name: nextName })
        });
        const data = await res.json();
        isEditingRoomName = false;
        if (data.success) {
            cachedRoomsData = data.rooms || cachedRoomsData;
            renderContingencyRoomsFromCache(true);
            await refresh();
        } else {
            alert(data.message || 'Không thể đổi tên Room.');
            cancelRoomNameEdit();
        }
    } catch (err) {
        isEditingRoomName = false;
        cancelRoomNameEdit();
        alert('Lỗi đổi tên Room: ' + err);
    }
}

async function submitCreateRoom(e) {
    e.preventDefault();
    const name = (document.getElementById('new-room-name')?.value || '').trim();
    const stage = document.getElementById('new-room-stage')?.value || 'Containment';
    const priority = document.getElementById('new-room-priority')?.value || 'HIGH';
    if (!name) return;
    try {
        const res = await fetch('/api/rooms', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name, stage, priority })
        });
        const data = await res.json();
        if (data.success && data.room) {
            cachedRoomsData = data.rooms || cachedRoomsData;
            cachedTacticalDecisions = data.decisions || cachedTacticalDecisions;
            document.getElementById('new-room-name').value = '';
            closeCreateRoomModal();
            openRoomDetail(data.room.id, 'board');
            await refresh();
        } else {
            alert(data.message || 'Không thể tạo Room mới.');
        }
    } catch (err) {
        alert('Lỗi tạo Room: ' + err);
    }
}

async function changeCurrentRoomStage(newStage) {
    if (!selectedRoomId || !newStage) return;
    try {
        const res = await fetch(`/api/rooms/${encodeURIComponent(selectedRoomId)}`, {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ stage: newStage })
        });
        const data = await res.json();
        if (data.success) {
            cachedRoomsData = data.rooms || cachedRoomsData;
            renderContingencyRoomsFromCache(true);
        } else {
            alert(data.message || 'Không thể đổi giai đoạn Room.');
        }
    } catch (err) {
        alert('Lỗi cập nhật Room: ' + err);
    }
}

async function changeCurrentRoomPriority(newPriority) {
    if (!selectedRoomId || !newPriority) return;
    try {
        const res = await fetch(`/api/rooms/${encodeURIComponent(selectedRoomId)}`, {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ priority: newPriority })
        });
        const data = await res.json();
        if (data.success) {
            cachedRoomsData = data.rooms || cachedRoomsData;
            renderContingencyRoomsFromCache(true);
        } else {
            alert(data.message || 'Không thể đổi độ ưu tiên Room.');
        }
    } catch (err) {
        alert('Lỗi cập nhật độ ưu tiên Room: ' + err);
    }
}

async function toggleArchiveCurrentRoom(explicitRoomId = '', explicitNextStatus = '') {
    const rid = explicitRoomId || selectedRoomId;
    if (!rid) return;
    const room = (cachedRoomsData || []).find(r => r.id === rid);
    const nextStatus = explicitNextStatus || ((room && room.status === 'ARCHIVED') ? 'OPEN' : 'ARCHIVED');
    try {
        const res = await fetch(`/api/rooms/${encodeURIComponent(rid)}`, {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ status: nextStatus })
        });
        const data = await res.json();
        if (data.success) {
            cachedRoomsData = data.rooms || cachedRoomsData;
            renderContingencyRoomsFromCache(true);
            await refresh();
        } else {
            alert(data.message || 'Không thể cập nhật trạng thái lưu trữ Room.');
        }
    } catch (err) {
        alert('Lỗi cập nhật trạng thái Room: ' + err);
    }
}

async function deleteCurrentRoom(explicitRoomId = '', explicitRoomName = '') {
    const rid = String(explicitRoomId || selectedRoomId || '').trim();
    if (!rid) return;
    const roomObj = (cachedRoomsData || []).find(r => r.id === rid);
    const displayName = String(explicitRoomName || (roomObj && roomObj.name) || '').trim();
    const label = displayName && displayName !== rid ? `${rid} (${displayName})` : rid;
    if (!confirm(`Bạn có chắc muốn xóa phòng tác chiến ${label}?`)) return;
    try {
        const res = await fetch(`/api/rooms/${encodeURIComponent(rid)}`, { method: 'DELETE' });
        const data = await res.json();
        if (data.success) {
            cachedRoomsData = data.rooms || [];
            if (Array.isArray(data.decisions)) {
                cachedTacticalDecisions = data.decisions;
            }
            const wasSelected = selectedRoomId === rid;
            if (wasSelected) {
                selectedRoomId = cachedRoomsData[0]?.id || '';
                roomsViewMode = 'list';
                const topTitle = document.getElementById('topbar-view-title');
                if (topTitle && activeView === 'rooms') topTitle.textContent = VIEW_META.rooms.title;
            }
            renderContingencyRoomsFromCache(true);
            await refresh();
        } else {
            alert(data.message || 'Không thể xóa Room.');
        }
    } catch (err) {
        alert('Lỗi xóa Room: ' + err);
    }
}

// -------------------- STREAM FILTERS & DECISION-CENTRIC CONTROLS --------------------

function toggleRoomStreamLane(lane) {
    roomStreamLanes[lane] = !roomStreamLanes[lane];
    renderContingencyRoomsFromCache(true);
}

function clearRoomStreamFilters() {
    roomStreamSearch = '';
    const srch = document.getElementById('room-stream-search');
    if (srch) srch.value = '';
    ['COMMANDER', 'AI_AGENT', 'SYSTEM'].forEach(lane => {
        roomStreamLanes[lane] = true;
    });
    renderContingencyRoomsFromCache(true);
}

function onRoomStreamSearch() {
    roomStreamSearch = (document.getElementById('room-stream-search')?.value || '').trim().toLowerCase();
    renderContingencyRoomsFromCache(true);
}

function toggleStreamDecisionPanel() {
    streamDecisionPanelOpen = !streamDecisionPanelOpen;
    renderContingencyRoomsFromCache(true);
}

function openDecisionInStreamPane(decisionId) {
    if (!decisionId) return;
    streamSelectedDecisionId = decisionId;
    streamDecisionPanelOpen = true;
    highlightedDecisionId = decisionId;
    if (activeRoomSubTab !== 'stream') {
        setRoomSubTab('stream');
    } else {
        renderContingencyRoomsFromCache(true);
    }
}

function closeStreamDecisionDetail() {
    streamSelectedDecisionId = '';
    highlightedDecisionId = '';
    renderContingencyRoomsFromCache(true);
}

function setDecisionStatusFilter(status) {
    decisionFilterStatus = status || 'ALL';
    renderContingencyRoomsFromCache(true);
}

function onRoomAvailableCasesSearch() {
    roomAvailableCasesSearch = (document.getElementById('room-cases-avail-search')?.value || '').trim().toLowerCase();
    renderContingencyRoomsFromCache(true);
}

// -------------------- CASE ATTACH / DETACH & DRAG-DROP --------------------

function onDragCaseStart(ev, caseId) {
    draggedCaseId = caseId;
    if (ev.dataTransfer) {
        ev.dataTransfer.setData('text/plain', caseId);
        ev.dataTransfer.effectAllowed = 'move';
    }
}

function onRoomDragOver(ev) {
    ev.preventDefault();
    if (ev.dataTransfer) ev.dataTransfer.dropEffect = 'move';
    document.getElementById('room-cases-dropzone')?.classList.add('border-amber-500', 'bg-amber-500/10');
}

function onRoomDragLeave() {
    document.getElementById('room-cases-dropzone')?.classList.remove('border-amber-500', 'bg-amber-500/10');
}

async function onDropCaseToRoom(ev) {
    ev.preventDefault();
    onRoomDragLeave();
    const caseId = (ev.dataTransfer && ev.dataTransfer.getData('text/plain')) || draggedCaseId;
    draggedCaseId = '';
    if (caseId && selectedRoomId) await attachCaseToRoom(selectedRoomId, caseId);
}

async function attachCaseToRoom(roomId, caseId) {
    try {
        const res = await fetch(`/api/rooms/${encodeURIComponent(roomId)}/cases`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ case_id: caseId })
        });
        const data = await res.json();
        if (data.success) {
            cachedRoomsData = data.rooms || cachedRoomsData;
            cachedTacticalDecisions = data.decisions || cachedTacticalDecisions;
            lastRoomSelectSignature = '';
            renderContingencyRoomsFromCache(true);
        } else {
            alert(data.message || 'Không thể kéo Case vào Room.');
        }
    } catch (err) {
        alert('Lỗi kéo Case vào Room: ' + err);
    }
}

async function detachCaseFromRoom(roomId, caseId) {
    try {
        const res = await fetch(`/api/rooms/${encodeURIComponent(roomId)}/cases/${encodeURIComponent(caseId)}`, { method: 'DELETE' });
        const data = await res.json();
        if (data.success) {
            cachedRoomsData = data.rooms || cachedRoomsData;
            cachedTacticalDecisions = data.decisions || cachedTacticalDecisions;
            lastRoomSelectSignature = '';
            renderContingencyRoomsFromCache(true);
        } else {
            alert(data.message || 'Không thể gỡ Case khỏi Room.');
        }
    } catch (err) {
        alert('Lỗi gỡ Case: ' + err);
    }
}

async function sendCaseToCurrentRoom(caseId) {
    return openEscalateCaseModal(caseId);
}

// -------------------- ROOM CHAT & AI ADVISOR --------------------

async function submitRoomMessage(e) {
    e.preventDefault();
    if (!selectedRoomId) return;
    const inputEl = document.getElementById('room-chat-input');
    const caseEl = document.getElementById('room-chat-case');
    const askAiCheckbox = document.getElementById('room-chat-ask-ai');
    const text = (inputEl?.value || '').trim();
    if (!text) return;
    const askAi = askAiCheckbox ? askAiCheckbox.checked : true;

    try {
        const res = await fetch(`/api/rooms/${encodeURIComponent(selectedRoomId)}/messages`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                sender: 'SOC Commander',
                case_id: caseEl?.value || '',
                text,
                ask_ai: askAi,
                async_ai: true
            })
        });
        const data = await res.json();
        if (data.success) {
            inputEl.value = '';
            cachedRoomsData = data.rooms || cachedRoomsData;
            renderContingencyRoomsFromCache(true);
        } else {
            alert(data.message || 'Không gửi được tin nhắn.');
        }
    } catch (err) {
        alert('Lỗi gửi tin nhắn: ' + err);
    }
}

async function askAiInRoom() {
    if (!selectedRoomId) return;
    const caseEl = document.getElementById('room-chat-case');
    try {
        const res = await fetch(`/api/rooms/${encodeURIComponent(selectedRoomId)}/messages`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                sender: 'SOC Commander',
                case_id: caseEl?.value || '',
                text: 'Tóm tắt tình hình tác chiến hiện tại trên Board và đề xuất hành động ưu tiên.',
                ask_ai: true,
                async_ai: true
            })
        });
        const data = await res.json();
        if (data.success) {
            cachedRoomsData = data.rooms || cachedRoomsData;
            renderContingencyRoomsFromCache(true);
        } else {
            alert(data.message || 'Không gọi được Qwen AI.');
        }
    } catch (err) {
        alert('Lỗi gọi AI Advisor: ' + err);
    }
}

// -------------------- ROOM VISUAL HELPERS --------------------

function _getRoomTileSeverityMeta(priority, isArch = false) {
    const p = String(priority || 'HIGH').toUpperCase();
    const archSuffix = isArch ? ' soc-room-tile-archived' : '';
    if (p === 'CRITICAL') {
        return {
            tier: 'CRITICAL',
            tileCls: `soc-room-tile-critical${archSuffix}`,
            idTextCls: isArch ? 'text-muted-foreground' : 'text-rose-800 dark:text-red-200',
            priorityPillCls: 'bg-red-600 text-white border-red-500/80',
        };
    }
    if (p === 'HIGH') {
        return {
            tier: 'HIGH',
            tileCls: `soc-room-tile-high${archSuffix}`,
            idTextCls: isArch ? 'text-muted-foreground' : 'text-amber-900 dark:text-amber-200',
            priorityPillCls: 'bg-amber-600 text-white border-amber-500/80',
        };
    }
    if (p === 'MEDIUM') {
        return {
            tier: 'MEDIUM',
            tileCls: `soc-room-tile-medium${archSuffix}`,
            idTextCls: isArch ? 'text-muted-foreground' : 'text-yellow-900 dark:text-yellow-200',
            priorityPillCls: 'bg-yellow-500 text-slate-950 border-yellow-400/80',
        };
    }
    return {
        tier: 'LOW',
        tileCls: `soc-room-tile-low${archSuffix}`,
        idTextCls: isArch ? 'text-muted-foreground' : 'text-sky-900 dark:text-sky-200',
        priorityPillCls: 'bg-sky-600 text-white border-sky-500/80',
    };
}

function _getStageBadgeClass(stage) {
    const s = String(stage || '').toLowerCase();
    if (s === 'containment') return 'bg-rose-500/15 text-rose-700 border-rose-500/30 dark:bg-red-600/35 dark:text-red-100 dark:border-red-500/70';
    if (s === 'investigation') return 'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30';
    if (s === 'eradication') return 'bg-purple-500/15 text-purple-700 dark:text-purple-300 border-purple-500/30';
    return 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30';
}

function _getRoomAllDecisions(activeRoom) {
    const roomDecs = [...(activeRoom?.room_decisions || [])];
    const extraId = streamSelectedDecisionId || highlightedDecisionId;
    if (extraId && !roomDecs.some(d => d.id === extraId)) {
        const fallbackDec = (cachedTacticalDecisions || []).find(d => d.id === extraId);
        if (fallbackDec) roomDecs.unshift(fallbackDec);
    }
    return roomDecs;
}

// -------------------- MAIN RENDERER --------------------

function renderContingencyRoomsFromCache(force = false) {
    const rooms = cachedRoomsData || [];
    if (rooms.length > 0 && !rooms.some(r => r.id === selectedRoomId)) {
        selectedRoomId = rooms[0].id;
    } else if (rooms.length === 0) {
        selectedRoomId = '';
    }

    const activeRoom = rooms.find(r => r.id === selectedRoomId) || null;
    const allCases = cachedCasesData.cases || [];

    const sig = JSON.stringify({
        viewMode: roomsViewMode,
        rlState: roomsListFilterState,
        rlSearch: roomsListSearch,
        rlArch: roomsArchivedExpanded,
        subTab: activeRoomSubTab,
        sel: selectedRoomId,
        hl: highlightedDecisionId,
        sDecOpen: streamDecisionPanelOpen,
        sDecSel: streamSelectedDecisionId,
        mDecSel: selectedDecisionId,
        dFilterSt: decisionFilterStatus,
        dFilterCid: decisionFilterCaseId,
        dSearch: decisionSearch,
        rcSearch: roomAvailableCasesSearch,
        sq: roomStreamSearch,
        lanes: roomStreamLanes,
        rooms: rooms.map(r => ({
            id: r.id,
            name: r.name,
            stage: r.stage,
            priority: r.priority,
            status: r.status,
            updated_at: r.updated_at,
            ai: Boolean(r.ai_thinking),
            cids: r.case_ids,
            mcnt: (r.messages || []).length,
            board: stripVolatileBoardFields(r.board),
            decs: (r.room_decisions || []).map(d => `${d.id}:${d.status}:${d.reverted_at}:${(d.control_cases || []).join(',')}:${d.expires_at || ''}:${d.pending_revert_proposal ? 'P' : ''}`),
        })),
        cases: allCases.map(c => `${c.id}:${c.status}:${c.verdict}:${c.alert_count}:${c.severity}`)
    });
    if (!force && sig === lastRoomsRenderSignature) return;
    if (!force && hasActiveTextSelection(document.getElementById('contingency-room-panel'))) return;
    lastRoomsRenderSignature = sig;
    if (force) {
        lastRoomChatSignature = '';
        lastStreamDecisionSignature = '';
        lastMasterDecisionsSignature = '';
        lastMasterDetailSignature = '';
    }

    const listWrap = document.getElementById('rooms-list-view');
    const detailWrap = document.getElementById('room-detail-view');
    if (!listWrap || !detailWrap) return;

    if (roomsViewMode === 'list' || !activeRoom) {
        detailWrap.classList.add('hidden');
        listWrap.classList.remove('hidden');
        const topTitle = document.getElementById('topbar-view-title');
        if (topTitle && activeView === 'rooms') topTitle.textContent = VIEW_META.rooms.title;
        _renderRoomsDirectory(rooms);
        return;
    }

    listWrap.classList.add('hidden');
    detailWrap.classList.remove('hidden');

    const topTitle = document.getElementById('topbar-view-title');
    if (topTitle && activeView === 'rooms') topTitle.textContent = `Contingency Rooms / ${activeRoom.id}`;

    _renderRoomWorkspaceHeader(activeRoom);

    if (activeRoomSubTab === 'board') {
        _renderRoomBoardTab(activeRoom);
    } else if (activeRoomSubTab === 'stream') {
        _renderRoomStreamTab(activeRoom, force);
    } else if (activeRoomSubTab === 'cases') {
        _renderRoomCasesTab(activeRoom, allCases);
    }
}

function _renderRoomsDirectory(rooms) {
    const activeCount = rooms.filter(r => String(r.status || 'OPEN').toUpperCase() !== 'ARCHIVED').length;
    const archivedCount = rooms.length - activeCount;

    const sumEl = document.getElementById('rooms-list-summary');
    if (sumEl) sumEl.textContent = `${activeCount} đang mở · ${archivedCount} đã lưu trữ`;

    ['ALL', 'OPEN', 'ARCHIVED'].forEach(key => {
        const btn = document.getElementById(`rooms-filter-${key}`);
        if (!btn) return;
        const val = key === 'ALL' ? '' : key;
        const isAct = roomsListFilterState === val;
        btn.className = isAct
            ? 'px-2.5 py-1 rounded-md text-xs font-semibold bg-slate-900 text-white dark:bg-cyan-600 transition'
            : 'px-2.5 py-1 rounded-md text-xs font-medium text-muted-foreground hover:text-foreground transition';
    });

    const filtered = rooms.filter(r => {
        const st = String(r.status || 'OPEN').toUpperCase();
        if (roomsListFilterState && st !== roomsListFilterState) return false;
        if (roomsListSearch) {
            const hay = [r.id, r.name, r.stage, r.priority, ...(r.case_ids || [])].join(' ').toLowerCase();
            if (!hay.includes(roomsListSearch)) return false;
        }
        return true;
    });

    const activeRows = filtered.filter(r => String(r.status || 'OPEN').toUpperCase() !== 'ARCHIVED');
    const archivedRows = filtered.filter(r => String(r.status || 'OPEN').toUpperCase() === 'ARCHIVED');

    const renderRoomCard = (r) => {
        const b = r.board || {};
        const decs = r.room_decisions || [];
        const actDecs = decs.filter(d => d.status === 'ACTIVE').length;
        const pendDecs = decs.filter(d => d.status === 'ACTIVE' && d.pending_revert_proposal).length;
        const isArch = String(r.status || 'OPEN').toUpperCase() === 'ARCHIVED';
        const sevMeta = _getRoomTileSeverityMeta(r.priority, isArch);
        const caseCount = (r.case_ids || []).length;
        const compCount = Number(b.compromised_assets_count || 0);
        const contCount = Number(b.contained_targets_count || 0);
        const archBtnLabel = isArch ? 'Khôi phục' : 'Archive';
        const archIcon = isArch ? 'archive-restore' : 'archive';

        const impactLabel = compCount > 0 ? 'Compromised' : 'Contained';
        const impactVal = compCount > 0 ? compCount : contCount;
        const impactValCls = compCount > 0
            ? 'text-rose-700 dark:text-[#ff4d57]'
            : (contCount > 0 ? 'text-emerald-700 dark:text-emerald-300' : 'text-foreground');

        const aiActiveBadge = r.ai_thinking
            ? `<span class="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-full text-[10px] font-mono bg-purple-500/15 text-purple-700 dark:text-purple-200 border border-purple-500/35">${renderIcon('sparkles', 'w-2.5 h-2.5')}<span>AI active</span></span>`
            : '';

        return `
            <div role="button" tabindex="0" onclick="openRoomDetail('${escapeHtml(r.id)}', 'board')" onkeydown="if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); openRoomDetail('${escapeHtml(r.id)}', 'board'); }" class="soc-room-tile ${sevMeta.tileCls}">
                <div class="space-y-2.5">
                    <div class="flex flex-wrap items-center justify-between gap-2">
                        <div class="flex flex-wrap items-center gap-1.5 min-w-0">
                            <span class="font-mono text-xs font-bold ${sevMeta.idTextCls}">${escapeHtml(r.id)}</span>
                            ${aiActiveBadge}
                        </div>
                        <div class="flex flex-wrap items-center gap-1">
                            <span class="px-2 py-0.5 rounded-full text-[10px] font-mono font-bold border ${sevMeta.priorityPillCls}">${escapeHtml(r.priority || 'HIGH')}</span>
                            <span class="px-2 py-0.5 rounded-full text-[10px] font-medium border ${_getStageBadgeClass(r.stage)}">${escapeHtml(r.stage || 'Containment')}</span>
                        </div>
                    </div>

                    <h3 class="text-sm font-bold text-foreground leading-snug line-clamp-2 min-h-[2.5rem]" title="${escapeHtml(r.name || r.id)}">${escapeHtml(r.name || r.id)}</h3>

                    <div class="grid grid-cols-3 gap-2 pt-0.5">
                        <div class="soc-room-tile-stat px-2.5 py-2">
                            <div class="flex items-center justify-between text-[10px] text-muted-foreground font-medium">
                                <span>Cases</span>
                                ${renderIcon('layers', 'w-3 h-3')}
                            </div>
                            <div class="mt-1 font-mono text-sm font-bold text-foreground">${caseCount}</div>
                        </div>
                        <div class="soc-room-tile-stat px-2.5 py-2">
                            <div class="flex items-center justify-between text-[10px] text-muted-foreground font-medium">
                                <span>Decisions</span>
                                ${renderIcon('scale', 'w-3 h-3')}
                            </div>
                            <div class="mt-1 font-mono text-sm font-bold text-foreground">
                                ${actDecs}<span class="text-[11px] font-normal text-muted-foreground">/${decs.length}</span>
                            </div>
                            ${pendDecs > 0 ? `<div class="mt-0.5 text-[9px] font-mono text-amber-700 dark:text-amber-300 truncate">${pendDecs} chờ duyệt</div>` : ''}
                        </div>
                        <div class="soc-room-tile-stat px-2.5 py-2">
                            <div class="flex items-center justify-between text-[10px] text-muted-foreground font-medium">
                                <span class="truncate">${impactLabel}</span>
                                ${renderIcon(compCount > 0 ? 'flame' : 'shield-check', 'w-3 h-3')}
                            </div>
                            <div class="mt-1 font-mono text-sm font-bold ${impactValCls}">${impactVal}</div>
                        </div>
                    </div>
                </div>

                <div class="mt-3.5 pt-2.5 border-t border-black/10 dark:border-white/15 flex items-center justify-between gap-2 text-[11px]">
                    <span class="inline-flex items-center gap-1 font-mono text-muted-foreground truncate">
                        ${renderIcon('clock', 'w-3 h-3 shrink-0')}
                        <span class="truncate">${escapeHtml(r.updated_at || b.refreshed_at || '--:--')}</span>
                    </span>
                    <div class="flex items-center gap-1.5 shrink-0">
                        <button type="button" onclick="event.stopPropagation(); toggleArchiveCurrentRoom('${escapeHtml(r.id)}', '${isArch ? 'OPEN' : 'ARCHIVED'}')" class="inline-flex items-center gap-1 px-2 py-1 rounded-md border border-black/15 dark:border-white/20 bg-white/75 dark:bg-black/25 hover:bg-white dark:hover:bg-black/40 text-[11px] font-medium text-foreground transition">
                            ${renderIcon(archIcon, 'w-3 h-3')}
                            <span>${archBtnLabel}</span>
                        </button>
                        <button type="button" onclick="event.stopPropagation(); deleteCurrentRoom('${escapeHtml(r.id)}', '${escapeHtml(r.name || r.id)}')" title="Xóa phòng tác chiến" class="inline-flex items-center gap-1 px-2 py-1 rounded-md border border-rose-500/30 bg-rose-500/10 hover:bg-rose-500/20 text-[11px] font-medium text-rose-700 dark:text-red-200 transition">
                            ${renderIcon('trash-2', 'w-3 h-3')}
                            <span>Xóa</span>
                        </button>
                        <span class="inline-flex items-center gap-0.5 font-semibold ${sevMeta.idTextCls}">
                            <span>Mở</span>
                            ${renderIcon('arrow-up-right', 'w-3.5 h-3.5')}
                        </span>
                    </div>
                </div>
            </div>
        `;
    };

    const activeGrid = document.getElementById('rooms-active-grid');
    if (activeGrid) {
        if (activeRows.length === 0) {
            activeGrid.innerHTML = `
                <div class="col-span-full py-12 text-center space-y-2.5">
                    <p class="text-xs text-muted-foreground">Không có War Room nào khớp bộ lọc.</p>
                    <button type="button" onclick="openCreateRoomModal()" class="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 dark:bg-cyan-600 dark:hover:bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-white transition">
                        ${renderIcon('plus', 'w-3.5 h-3.5')}
                        <span>Tạo Room mới</span>
                    </button>
                </div>
            `;
        } else {
            activeGrid.innerHTML = activeRows.map(renderRoomCard).join('');
        }
    }

    const archSec = document.getElementById('rooms-archived-section');
    const archLbl = document.getElementById('rooms-archived-label');
    const archWrap = document.getElementById('rooms-archived-grid-wrap');
    const archGrid = document.getElementById('rooms-archived-grid');
    if (archSec && archGrid && archWrap) {
        if (archivedRows.length === 0) {
            archSec.classList.add('hidden');
            archGrid.innerHTML = '';
        } else {
            archSec.classList.remove('hidden');
            if (archLbl) {
                archLbl.innerHTML = `${renderIcon('archive', 'w-3.5 h-3.5')}<span>Archived Rooms (${archivedRows.length})</span>`;
            }
            const showArch = roomsArchivedExpanded || roomsListFilterState === 'ARCHIVED';
            archWrap.classList.toggle('hidden', !showArch);
            archGrid.innerHTML = archivedRows.map(renderRoomCard).join('');
        }
    }
}

function _renderRoomWorkspaceHeader(activeRoom) {
    const board = activeRoom.board || {};
    const decs = _getRoomDecisionsWithFallback(activeRoom);
    const actDecs = decs.filter(d => d.status === 'ACTIVE').length;
    const isArch = String(activeRoom.status || 'OPEN').toUpperCase() === 'ARCHIVED';

    const idBadge = document.getElementById('room-id-badge');
    if (idBadge) idBadge.textContent = activeRoom.id;

    if (!isEditingRoomName) {
        const h2El = document.getElementById('room-header-name');
        if (h2El) h2El.textContent = activeRoom.name || activeRoom.id;
    }

    const subEl = document.getElementById('room-board-subtitle');
    if (subEl) {
        subEl.textContent = `${(activeRoom.case_ids || []).length} cases · ${actDecs} active decisions · updated ${activeRoom.updated_at || board.refreshed_at || '--:--:--'}`;
    }

    const stageSel = document.getElementById('room-stage-select');
    if (stageSel) stageSel.value = activeRoom.stage || 'Containment';
    const prioSel = document.getElementById('room-priority-select');
    if (prioSel) prioSel.value = activeRoom.priority || 'HIGH';

    const archBtn = document.getElementById('btn-archive-room');
    if (archBtn) {
        archBtn.innerHTML = isArch
            ? `${renderIcon('archive-restore', 'w-3.5 h-3.5')}<span>Restore</span>`
            : `${renderIcon('archive', 'w-3.5 h-3.5')}<span>Archive</span>`;
    }

    const streamMsgCount = (activeRoom.messages || []).length;
    const sBadge = document.getElementById('room-tab-stream-badge');
    if (sBadge) {
        sBadge.textContent = typeof formatCompactBadgeCount === 'function' ? formatCompactBadgeCount(streamMsgCount, 999) : String(streamMsgCount);
        sBadge.title = `${streamMsgCount} tin nhắn trong Stream`;
    }
    const roomCasesCount = (activeRoom.case_ids || []).length;
    const cBadge = document.getElementById('room-tab-cases-badge');
    if (cBadge) {
        cBadge.textContent = typeof formatCompactBadgeCount === 'function' ? formatCompactBadgeCount(roomCasesCount, 999) : String(roomCasesCount);
        cBadge.title = `${roomCasesCount} case liên kết`;
    }

    // Populate Chat Case select safely without resetting chosen option mid-use
    const roomCases = board.room_cases_enriched || [];
    const selectSig = `${activeRoom.id}|${(activeRoom.case_ids || []).join(',')}`;
    if (selectSig !== lastRoomSelectSignature) {
        lastRoomSelectSignature = selectSig;
        const optsHtml = '<option value="">Chung Room</option>' +
            roomCases.map(rc => `<option value="${escapeHtml(rc.id)}">${escapeHtml(rc.id)} (${escapeHtml(rc.src_ip !== 'unknown' ? rc.src_ip : rc.agent_id)})</option>`).join('');
        const chatCaseEl = document.getElementById('room-chat-case');
        if (chatCaseEl) chatCaseEl.innerHTML = optsHtml;
    }
}

function _getRoomDecisionsWithFallback(activeRoom) {
    return _getRoomAllDecisions(activeRoom);
}

function _renderRoomBoardTab(activeRoom) {
    const board = activeRoom.board || {};
    const decs = _getRoomDecisionsWithFallback(activeRoom);
    const pendDecs = decs.filter(d => d.status === 'ACTIVE' && d.pending_revert_proposal);

    const pendBannerEl = document.getElementById('room-board-pending-banner');
    if (pendBannerEl) {
        if (pendDecs.length > 0) {
            pendBannerEl.className = 'rounded-lg border border-amber-500/45 bg-amber-500/10 px-4 py-2.5 flex flex-wrap items-center justify-between gap-2.5 text-xs';
            pendBannerEl.innerHTML = `
                <div class="flex items-center gap-2 text-amber-800 dark:text-amber-200 font-medium">
                    ${renderIcon('hourglass', 'w-4 h-4 text-amber-600 dark:text-amber-300')}
                    <span>Room đang có <b>${pendDecs.length}</b> đề xuất đảo ngược chờ con người phê duyệt (${pendDecs.map(d => escapeHtml(d.id)).join(', ')}).</span>
                </div>
                <div class="flex flex-wrap items-center gap-2">
                    <button type="button" onclick="streamDecisionPanelOpen = true; setRoomSubTab('stream')" class="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-amber-600 hover:bg-amber-500 text-white text-[11px] font-semibold transition">
                        ${renderIcon('message-square', 'w-3 h-3')}
                        <span>Mở Live Decisions</span>
                    </button>
                    <button type="button" onclick="openControlsForRoom('${escapeHtml(activeRoom.id)}')" class="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-border bg-card hover:bg-muted text-foreground text-[11px] font-medium transition">
                        <span>Mở trong Controls</span>
                        ${renderIcon('external-link', 'w-3 h-3')}
                    </button>
                </div>
            `;
        } else {
            pendBannerEl.className = 'hidden';
            pendBannerEl.innerHTML = '';
        }
    }

    const kpisEl = document.getElementById('room-board-kpis');
    if (kpisEl) {
        const compCnt = Number(board.compromised_assets_count || 0);
        const openDecs = Number(board.open_decisions_count || 0);
        const revDecs = Number(board.exceptions_reverted_count || 0);
        const openTasks = Number(board.open_tasks_count || 0);
        const openAlerts = Number(board.open_vulnerabilities_alerts_count || 0);
        const expOpen = Number(board.exploited_open_count || 0);
        const containedCnt = Number(board.contained_targets_count || 0);
        const mitreCnt = Number(board.mitre_techniques_count || 0);

        const kpiCards = [
            { label: 'Compromised', icon: 'unplug', value: compCnt, valCls: compCnt > 0 ? 'text-rose-600 dark:text-[#ff4d57]' : 'text-foreground', sub: `${board.unflagged_assets_count || 0} assets without a flag` },
            { label: 'Open decisions', icon: 'scale', value: openDecs, valCls: openDecs > 0 ? 'text-amber-600 dark:text-amber-300' : 'text-foreground', sub: `${board.reversible_decisions_count || 0} reversible · Mở Controls ↗`, onClick: `openControlsForRoom('${escapeHtml(activeRoom.id)}')` },
            { label: 'Exceptions (Reverted)', icon: 'undo-2', value: revDecs, valCls: revDecs > 0 ? 'text-cyan-600 dark:text-cyan-300' : 'text-foreground', sub: revDecs === 0 ? 'None' : `${revDecs} controls reverted` },
            { label: 'Open tasks / Actions', icon: 'clipboard-list', value: openTasks, valCls: 'text-foreground', sub: `${board.in_progress_cases_count || 0} cases in progress` },
            { label: 'Open alerts on assets', icon: 'shield-alert', value: openAlerts, valCls: openAlerts > 0 ? 'text-amber-600 dark:text-amber-200' : 'text-foreground', sub: 'Open findings on room case assets' },
            { label: 'Exploited & open', icon: 'flame', value: expOpen, valCls: expOpen > 0 ? 'text-rose-600 dark:text-[#ff4d57]' : 'text-foreground', sub: expOpen > 0 ? `${expOpen} TRUE POSITIVE open` : 'No exploited case open' },
            { label: 'Active Containment', icon: 'ban', value: containedCnt, valCls: containedCnt > 0 ? 'text-emerald-600 dark:text-emerald-400' : 'text-foreground', sub: 'Blocked IPs, Isolated hosts & Files' },
            { label: 'MITRE Techniques', icon: 'crosshair', value: mitreCnt, valCls: mitreCnt > 0 ? 'text-purple-600 dark:text-purple-300' : 'text-foreground', sub: (board.mitre_techniques && board.mitre_techniques.length > 0) ? board.mitre_techniques.slice(0, 3).join(', ') : 'No techniques mapped' },
        ];

        kpisEl.innerHTML = kpiCards.map(k => {
            const clickAttrs = k.onClick
                ? `role="button" tabindex="0" onclick="${k.onClick}" onkeydown="if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); ${k.onClick}; }" class="rounded-lg border border-border bg-card p-3.5 flex flex-col justify-between cursor-pointer hover:border-cyan-500/50 hover:bg-muted/30 transition"`
                : 'class="rounded-lg border border-border bg-card p-3.5 flex flex-col justify-between"';
            return `
                <div ${clickAttrs}>
                    <div class="flex justify-between items-center text-xs text-muted-foreground font-medium">
                        <span>${escapeHtml(k.label)}</span>
                        <span class="text-muted-foreground">${renderIcon(k.icon, 'w-4 h-4')}</span>
                    </div>
                    <div class="text-2xl font-bold font-mono mt-1.5 ${k.valCls}">${k.value}</div>
                    <div class="text-[11px] text-muted-foreground mt-1 truncate" title="${escapeHtml(k.sub)}">${escapeHtml(k.sub)}</div>
                </div>
            `;
        }).join('');
    }

    const flags = board.room_assets_flags || [];
    const scopeCnt = document.getElementById('room-scope-assets-count');
    if (scopeCnt) scopeCnt.textContent = `${flags.length} assets`;
    const scopeBody = document.getElementById('room-scope-assets-body');
    if (scopeBody) {
        scopeBody.innerHTML = flags.length === 0
            ? '<tr><td colspan="3" class="px-4 py-6 text-center text-muted-foreground">Chưa có thiết bị nào trong phạm vi Room.</td></tr>'
            : flags.map(f => {
                const cls = f.flag === 'COMPROMISED'
                    ? 'bg-rose-500/15 text-rose-700 border-rose-500/30 dark:bg-red-600/85 dark:text-white dark:border-red-400/80'
                    : (f.flag === 'CONTAINED' ? 'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30' : 'bg-muted text-muted-foreground border-border');
                return `
                    <tr onclick="switchView('assets')">
                        <td class="font-medium text-foreground">${escapeHtml(f.name || f.id)}</td>
                        <td class="font-mono text-xs text-muted-foreground">${escapeHtml(f.ip || 'N/A')}${f.agent_id ? ` · Agent #${escapeHtml(f.agent_id)}` : ''}</td>
                        <td><span class="px-2 py-0.5 rounded-full text-[10px] font-mono border ${cls}">${escapeHtml(f.flag || 'NORMAL')}</span></td>
                    </tr>
                `;
            }).join('');
    }

    const roomCases = board.room_cases_enriched || [];
    const quickCasesEl = document.getElementById('room-board-quick-cases');
    if (quickCasesEl) {
        quickCasesEl.innerHTML = roomCases.length === 0
            ? '<div class="px-4 py-6 text-center text-xs text-muted-foreground">Chưa có Case nào trong Room này.</div>'
            : roomCases.map(rc => `
                <div onclick="openCaseFromAsset('${escapeHtml(rc.id)}')" class="flex flex-wrap items-center justify-between gap-3 px-4 py-2.5 text-xs hover:bg-muted/40 cursor-pointer transition">
                    <div class="min-w-0 space-y-0.5">
                        <div class="flex items-center gap-2">
                            <span class="font-mono font-semibold text-cyan-700 dark:text-cyan-300">${escapeHtml(rc.id)}</span>
                            <span class="px-2 py-0.5 rounded-full text-[10px] font-mono border ${getSeverityChipClass(rc.severity)}">${escapeHtml(rc.severity)}</span>
                            <span class="px-2 py-0.5 rounded-full text-[10px] font-mono border ${getVerdictChipClass(rc.verdict)}">${escapeHtml(rc.verdict)}</span>
                        </div>
                        <div class="text-xs text-foreground truncate">${escapeHtml(rc.title || '')}</div>
                    </div>
                    <div class="text-[11px] font-mono text-muted-foreground shrink-0">
                        ${rc.alert_count || 0} alerts · <b>${rc.decisions_active || 0}/${rc.decisions_total || 0}</b> decisions
                    </div>
                </div>
            `).join('');
    }
}

function _linkifyChatDecisionMentions(rawText) {
    const escaped = escapeHtml(rawText || '');
    return escaped.replace(
        /\b(DEC-\d{4})\b/g,
        '<button type="button" onclick="openDecisionInStreamPane(\'$1\')" class="inline-flex items-center px-1.5 py-0.2 rounded bg-amber-500/15 hover:bg-amber-500/25 text-amber-700 dark:text-amber-300 border border-amber-500/35 font-mono text-[10px] font-semibold align-baseline transition">$1</button>'
    );
}

function _renderRoomStreamTab(activeRoom, force = false) {
    ['COMMANDER', 'AI_AGENT', 'SYSTEM'].forEach(lane => {
        const btn = document.getElementById(`lane-btn-${lane}`);
        if (btn) btn.classList.toggle('active', Boolean(roomStreamLanes[lane]));
    });

    const askAiBtn = document.getElementById('btn-ask-ai-room');
    const isAiThinking = Boolean(activeRoom.ai_thinking);
    if (askAiBtn) {
        askAiBtn.disabled = isAiThinking;
        askAiBtn.innerHTML = isAiThinking
            ? `${renderIcon('loader-2', 'w-3.5 h-3.5 animate-spin')}<span>GPU đang suy luận...</span>`
            : `${renderIcon('bot', 'w-3.5 h-3.5')}<span>AI Tóm Tắt</span>`;
    }

    const togglePaneBtn = document.getElementById('btn-toggle-stream-dec-panel');
    const decPaneEl = document.getElementById('stream-decision-pane');
    const streamPendCnt = _getRoomAllDecisions(activeRoom).filter(d => d.status === 'ACTIVE' && d.pending_revert_proposal).length;
    if (togglePaneBtn) {
        const icon = streamDecisionPanelOpen ? 'panel-right-close' : 'panel-right-open';
        const pendTag = streamPendCnt > 0
            ? `<span class="px-1.5 py-0.2 rounded-full bg-amber-500/20 text-amber-700 dark:text-amber-300 border border-amber-500/40 font-mono text-[10px] font-bold">${streamPendCnt}</span>`
            : '';
        togglePaneBtn.innerHTML = `${renderIcon(icon, 'w-3.5 h-3.5')}<span>Live Decisions</span>${pendTag}`;
    }
    if (decPaneEl) {
        decPaneEl.classList.toggle('hidden', !streamDecisionPanelOpen);
    }

    const chatEl = document.getElementById('room-chat-messages');
    if (chatEl) {
        const rawMsgs = activeRoom.messages || [];
        const msgs = rawMsgs.filter(m => {
            const r = m.role || 'COMMANDER';
            if (roomStreamLanes[r] === false) return false;
            if (roomStreamSearch) {
                const txt = `${m.sender || ''} ${m.text || ''} ${m.case_id || ''}`.toLowerCase();
                if (!txt.includes(roomStreamSearch)) return false;
            }
            return true;
        });
        const chatSig = JSON.stringify({
            id: activeRoom.id,
            lanes: roomStreamLanes,
            sq: roomStreamSearch,
            ai: isAiThinking,
            msgs: msgs.map(m => [m.time, m.role, m.sender, m.case_id, m.text]),
        });
        const shouldRenderChat = (force || chatSig !== lastRoomChatSignature) && (force || !hasActiveTextSelection(chatEl));
        if (shouldRenderChat) {
            lastRoomChatSignature = chatSig;
            const prevTop = chatEl.scrollTop;
            const wasAtBottom = (chatEl.scrollHeight - chatEl.scrollTop - chatEl.clientHeight) < 40;
            let chatHtml = msgs.length === 0
                ? '<div class="text-muted-foreground text-center py-10">Chưa có tin nhắn nào khớp bộ lọc.</div>'
                : msgs.map(m => {
                    let avatarCls = 'bg-blue-600 text-white';
                    let initials = 'CM';
                    let senderCls = 'text-foreground';
                    if (m.role === 'SYSTEM') {
                        avatarCls = 'bg-amber-500 text-white';
                        initials = 'SY';
                        senderCls = 'text-amber-700 dark:text-amber-300';
                    } else if (m.role === 'AI_AGENT') {
                        avatarCls = 'bg-purple-600 text-white';
                        initials = 'AI';
                        senderCls = 'text-purple-700 dark:text-purple-300';
                    }
                    const cTag = m.case_id
                        ? `<button type="button" onclick="openCaseFromAsset('${escapeHtml(m.case_id)}')" class="px-1.5 py-0.2 rounded-full bg-indigo-500/15 hover:bg-indigo-500/25 text-indigo-700 dark:text-indigo-300 border border-indigo-500/25 font-mono text-[10px] transition">${escapeHtml(m.case_id)}</button>`
                        : '';
                    const isDecisionMention = (m.text || '').includes('DEC-') || (m.text || '').toLowerCase().includes('/decision');
                    const bodyCls = isDecisionMention
                        ? 'mt-1 p-2.5 rounded-lg border border-indigo-500/30 bg-indigo-500/10 text-foreground'
                        : 'mt-0.5 text-foreground/90';

                    return `
                        <div class="flex items-start gap-2.5 p-2 rounded-lg hover:bg-muted/40 transition-colors">
                            <div class="flex h-7 w-7 shrink-0 items-center justify-center rounded-full text-[10px] font-bold ${avatarCls}">
                                ${initials}
                            </div>
                            <div class="flex-1 min-w-0">
                                <div class="flex items-center justify-between gap-2">
                                    <div class="flex items-center gap-1.5 min-w-0">
                                        <span class="font-semibold text-xs ${senderCls} truncate">${escapeHtml(m.sender)}</span>
                                        ${cTag}
                                    </div>
                                    <span class="text-[10px] font-mono text-muted-foreground shrink-0">${escapeHtml(m.time || '')}</span>
                                </div>
                                <div class="whitespace-pre-line break-words leading-relaxed text-xs ${bodyCls}">${_linkifyChatDecisionMentions(m.text || '')}</div>
                            </div>
                        </div>
                    `;
                }).join('');

            if (isAiThinking) {
                chatHtml += `
                    <div class="p-2.5 rounded-lg border border-purple-500/40 bg-purple-500/10 text-purple-700 dark:text-purple-200 animate-pulse flex items-center gap-2 text-xs">
                        ${renderIcon('cpu', 'w-4 h-4')}
                        <span class="font-semibold">Qwen AI Agent (GPU) đang suy luận &amp; tra cứu công cụ...</span>
                    </div>
                `;
            }
            chatEl.innerHTML = chatHtml;
            chatEl.scrollTop = (wasAtBottom || isAiThinking) ? chatEl.scrollHeight : prevTop;
        }
    }

    // Right column: Decision-centric live panel
    if (streamDecisionPanelOpen) {
        _renderStreamDecisionPane(activeRoom, force);
    }
}

function _renderStreamDecisionPane(activeRoom, force = false) {
    const paneBody = document.getElementById('stream-decision-pane-body');
    if (!paneBody) return;

    const allDecs = _getRoomAllDecisions(activeRoom);
    const targetDec = streamSelectedDecisionId ? allDecs.find(d => d.id === streamSelectedDecisionId) : null;
    if (streamSelectedDecisionId && !targetDec) {
        streamSelectedDecisionId = '';
    }

    const prevMode = paneBody.dataset.streamMode || '';
    const prevDecId = paneBody.dataset.streamDecId || '';

    if (targetDec) {
        const auditCount = (cachedControlAuditLogs || []).filter(
            log => log.decision_id === targetDec.id || (targetDec.control_key && log.control_key === targetDec.control_key)
        ).length;
        const detailSig = JSON.stringify({
            mode: 'detail',
            id: activeRoom.id,
            dec: targetDec,
            auditCount,
            roomCases: activeRoom.case_ids || [],
        });
        if (!force && detailSig === lastStreamDecisionSignature) return;
        if (!force && hasActiveTextSelection(paneBody)) return;

        const prevScroller = document.getElementById('stream-decision-detail-scroll');
        const prevTop = (prevMode === 'detail' && prevDecId === targetDec.id && prevScroller) ? prevScroller.scrollTop : 0;
        lastStreamDecisionSignature = detailSig;
        paneBody.innerHTML = _renderDecisionDetailPanel(targetDec, activeRoom, { compact: true });
        paneBody.dataset.streamMode = 'detail';
        paneBody.dataset.streamDecId = targetDec.id;
        const nextScroller = document.getElementById('stream-decision-detail-scroll');
        if (nextScroller) nextScroller.scrollTop = prevTop;
        return;
    }

    const actCnt = allDecs.filter(d => d.status === 'ACTIVE').length;
    const pendCnt = allDecs.filter(d => d.status === 'ACTIVE' && d.pending_revert_proposal).length;
    const revCnt = allDecs.filter(d => d.status === 'REVERTED').length;
    const filtered = _sortDecisionsForQueue(_filterDecisionsList(allDecs, decisionFilterStatus, '', ''));

    const listSig = JSON.stringify({
        mode: 'list',
        id: activeRoom.id,
        filter: decisionFilterStatus,
        actCnt,
        pendCnt,
        revCnt,
        items: filtered.map(d => [
            d.id,
            d.status,
            d.reverted_at || '',
            d.created_at || '',
            d.pending_revert_proposal ? 1 : 0,
            d.source_case_id || d.case_id || '',
            _formatDecisionShortTitle(d),
        ]),
    });
    if (!force && listSig === lastStreamDecisionSignature) return;
    if (!force && hasActiveTextSelection(paneBody)) return;

    const prevScroller = document.getElementById('stream-decision-list-scroll');
    const prevTop = (prevMode === 'list' && prevScroller) ? prevScroller.scrollTop : 0;
    lastStreamDecisionSignature = listSig;

    const chips = [
        { id: 'ALL', label: `All (${allDecs.length})` },
        { id: 'ACTIVE', label: `Active (${actCnt})` },
        { id: 'PENDING', label: `Chờ duyệt (${pendCnt})` },
        { id: 'REVERTED', label: `Reverted (${revCnt})` },
    ].map(ch => `
        <button type="button" onclick="setDecisionStatusFilter('${ch.id}')" class="iris-lane-chip ${decisionFilterStatus === ch.id ? 'active' : ''}">
            ${escapeHtml(ch.label)}
        </button>
    `).join('');

    const renderStreamRow = (d) => {
        const meta = _getDecisionStatusMeta(d);
        const hasProp = Boolean(!meta.isReverted && d.pending_revert_proposal);
        const extraCases = Math.max(0, ((d.control_cases || []).length - 1));
        return `
            <div onclick="openDecisionInStreamPane('${escapeHtml(d.id)}')" class="iris-list-item ${hasProp ? 'border-l-amber-500' : ''} px-3.5 py-2.5 space-y-1">
                <div class="flex items-center justify-between gap-2">
                    <div class="flex items-center gap-1.5 min-w-0">
                        <span class="font-mono font-bold text-xs text-amber-700 dark:text-amber-300">${escapeHtml(d.id)}</span>
                        ${extraCases > 0 ? `<span class="px-1 py-0.2 rounded bg-blue-500/10 text-blue-700 dark:text-blue-300 border border-blue-500/25 font-mono text-[9px]">+${extraCases}</span>` : ''}
                    </div>
                    ${meta.badgeHtml}
                </div>
                <div class="text-xs font-medium text-foreground truncate" title="${escapeHtml(_formatDecisionShortTitle(d))}">
                    ${escapeHtml(_formatDecisionShortTitle(d))}
                </div>
                <div class="flex items-center justify-between gap-2 text-[10px] font-mono text-muted-foreground">
                    <span>${escapeHtml(d.source_case_id || d.case_id || 'Chung Room')} · ${escapeHtml(d.source || 'COMMANDER')}</span>
                    ${hasProp ? '<span class="text-amber-600 dark:text-amber-300 font-semibold">AI đề xuất gỡ</span>' : `<span>${escapeHtml(d.created_at || '')}</span>`}
                </div>
            </div>
        `;
    };

    let listHtml = '';
    if (filtered.length === 0) {
        listHtml = `<div class="p-8 text-center text-xs text-muted-foreground space-y-2">
            <div>Chưa có Decision nào trong bộ lọc này.</div>
            <button type="button" onclick="openCreateDecisionModal({ roomId: '${escapeHtml(activeRoom.id)}' })" class="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-900 dark:bg-cyan-600 text-white text-[11px] font-semibold">
                ${renderIcon('plus', 'w-3 h-3')}<span>Tạo Decision</span>
            </button>
           </div>`;
    } else {
        // Lightweight 1-line Case dividers when Room spans >= 2 Cases
        const caseGroupKeys = [];
        const caseGroupItems = new Map();
        filtered.forEach(d => {
            const gKey = (d.source_case_id || d.case_id || '').trim() || '__ROOM__';
            if (!caseGroupItems.has(gKey)) {
                caseGroupKeys.push(gKey);
                caseGroupItems.set(gKey, []);
            }
            caseGroupItems.get(gKey).push(d);
        });
        if (caseGroupKeys.length >= 2) {
            listHtml = caseGroupKeys.map(gKey => {
                const items = caseGroupItems.get(gKey) || [];
                const grpActive = items.filter(d => d.status === 'ACTIVE').length;
                const grpPending = items.filter(d => d.status === 'ACTIVE' && d.pending_revert_proposal).length;
                const gLabel = gKey === '__ROOM__' ? 'Chung Room' : gKey;
                return `
                    <div class="px-3.5 py-1.5 bg-muted/45 border-y border-border/70 flex items-center justify-between gap-2 text-[10px] font-mono">
                        <span class="font-bold text-cyan-700 dark:text-cyan-300">${escapeHtml(gLabel)}</span>
                        <span class="text-muted-foreground">
                            ${grpPending > 0 ? `<b class="text-amber-600 dark:text-amber-300">${grpPending} chờ!</b> · ` : ''}${grpActive} active
                        </span>
                    </div>
                    ${items.map(renderStreamRow).join('')}
                `;
            }).join('');
        } else {
            listHtml = filtered.map(renderStreamRow).join('');
        }
    }

    paneBody.innerHTML = `
        <div class="p-3.5 border-b border-border space-y-2.5">
            <div class="flex items-center justify-between gap-2">
                <div>
                    <div class="text-xs font-semibold text-foreground inline-flex items-center gap-1.5">
                        ${renderIcon('scale', 'w-3.5 h-3.5 text-amber-500')}
                        <span>Live Decisions</span>
                    </div>
                    <div class="text-[11px] font-mono text-muted-foreground">${actCnt} active · ${pendCnt} chờ duyệt</div>
                </div>
                <div class="flex items-center gap-1.5">
                    <button type="button" onclick="openControlsForRoom('${escapeHtml(activeRoom.id)}')" class="inline-flex items-center gap-1 px-2 py-1 rounded-lg border border-border bg-card hover:bg-muted text-[11px] font-medium text-blue-600 dark:text-cyan-300 transition" title="Mở trong Controls & Approvals">
                        <span>Toàn bộ</span>
                        ${renderIcon('external-link', 'w-3 h-3')}
                    </button>
                    <button type="button" onclick="openCreateDecisionModal({ roomId: '${escapeHtml(activeRoom.id)}' })" class="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 dark:bg-cyan-600 dark:hover:bg-cyan-500 text-white text-[11px] font-semibold transition">
                        ${renderIcon('plus', 'w-3 h-3')}
                        <span>Tạo</span>
                    </button>
                </div>
            </div>
            <div class="flex flex-wrap items-center gap-1">${chips}</div>
        </div>
        <div id="stream-decision-list-scroll" class="flex-1 min-h-0 overflow-y-auto max-h-[460px] xl:max-h-none divide-y divide-border/70">${listHtml}</div>
    `;
    paneBody.dataset.streamMode = 'list';
    paneBody.dataset.streamDecId = '';
    const nextScroller = document.getElementById('stream-decision-list-scroll');
    if (nextScroller) nextScroller.scrollTop = prevTop;
}

function _renderRoomCasesTab(activeRoom, allCases) {
    const board = activeRoom.board || {};
    const inRoomIds = new Set(activeRoom.case_ids || []);
    const availableCases = allCases.filter(c => {
        if (inRoomIds.has(c.id)) return false;
        if (roomAvailableCasesSearch) {
            const hay = [c.id, c.title, c.src_ip, c.agent_id, c.verdict].join(' ').toLowerCase();
            if (!hay.includes(roomAvailableCasesSearch)) return false;
        }
        return true;
    });

    const availCntEl = document.getElementById('room-available-count');
    if (availCntEl) availCntEl.textContent = `${availableCases.length} khả dụng`;
    const availEl = document.getElementById('room-available-cases');
    if (availEl) {
        preserveScrollTop(availEl, () => {
            availEl.innerHTML = availableCases.length === 0
                ? '<div class="text-muted-foreground text-center py-6">Không còn Case khả dụng khớp bộ lọc.</div>'
                : availableCases.map(c => `
                    <div draggable="true" ondragstart="onDragCaseStart(event, '${escapeHtml(c.id)}')" class="p-2.5 rounded-lg border border-border bg-muted/20 hover:border-cyan-500/50 cursor-grab active:cursor-grabbing flex justify-between items-center gap-2 transition">
                        <div class="min-w-0">
                            <div class="font-mono font-bold text-cyan-700 dark:text-cyan-300">${escapeHtml(c.id)} <span class="text-[10px] text-amber-600 dark:text-amber-300">[${escapeHtml(c.verdict || 'UNKNOWN')}]</span></div>
                            <div class="text-[11px] text-foreground truncate">${escapeHtml(c.title || '')}</div>
                            <div class="text-[10px] font-mono text-muted-foreground">${escapeHtml(c.src_ip !== 'unknown' ? c.src_ip : (c.agent_id || ''))} · ${c.alert_count || 0} alerts</div>
                        </div>
                        <button type="button" onclick="attachCaseToRoom('${escapeHtml(activeRoom.id)}', '${escapeHtml(c.id)}')" class="shrink-0 px-2.5 py-1 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-700 dark:text-cyan-200 border border-cyan-500/30 text-[10px] font-semibold transition">+ Kéo vào</button>
                    </div>
                `).join('');
        });
    }

    const roomCases = board.room_cases_enriched || [];
    const boardCasesCntEl = document.getElementById('room-cases-count');
    if (boardCasesCntEl) boardCasesCntEl.textContent = `${roomCases.length} Cases`;
    const boardCasesEl = document.getElementById('room-board-cases-list');
    if (boardCasesEl) {
        preserveScrollTop(boardCasesEl, () => {
            boardCasesEl.innerHTML = roomCases.length === 0
                ? '<div class="col-span-2 text-center py-10 text-muted-foreground text-xs">Kéo một Case từ cột bên trái thả vào đây (hoặc bấm + Kéo vào) để đưa Case vào tác chiến.</div>'
                : roomCases.map(rc => {
                    const stageBadgeCls = rc.status === 'CLOSED'
                        ? 'bg-muted text-muted-foreground border-border'
                        : 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30';
                    const assetsTxt = (rc.matched_assets && rc.matched_assets.length > 0) ? rc.matched_assets.join(', ') : (rc.src_ip || 'N/A');
                    return `
                        <div class="p-3.5 rounded-lg border border-border bg-muted/15 space-y-2.5">
                            <div class="flex justify-between items-start gap-2">
                                <div class="min-w-0">
                                    <button type="button" onclick="openCaseFromAsset('${escapeHtml(rc.id)}')" class="font-bold text-foreground hover:text-cyan-600 dark:hover:text-cyan-300 text-xs text-left truncate block max-w-full transition">
                                        <span class="text-muted-foreground font-mono">${escapeHtml(rc.id)}</span> · ${escapeHtml(rc.title || '')}
                                    </button>
                                    <div class="text-[11px] text-muted-foreground mt-0.5 truncate flex items-center gap-1.5">${renderIcon('building-2', 'w-3 h-3')}<span class="truncate">${escapeHtml(assetsTxt)}</span><span>·</span>${renderIcon('user', 'w-3 h-3')}<span>${escapeHtml(rc.commander || 'SOC Commander')}</span></div>
                                </div>
                                <div class="flex items-center gap-1 shrink-0">
                                    <span class="px-2 py-0.5 rounded-full text-[10px] border ${stageBadgeCls}">${escapeHtml(rc.stage_label || activeRoom.stage)}</span>
                                    <span class="px-1.5 py-0.5 rounded-full text-[10px] font-mono border ${getSeverityChipClass(rc.severity)}">${escapeHtml(rc.severity)}</span>
                                </div>
                            </div>
                            <div class="w-full h-1.5 bg-muted rounded-full overflow-hidden">
                                <div class="h-full bg-blue-500 transition-all" style="width: ${rc.progress_pct}%"></div>
                            </div>
                            <div class="flex justify-between items-center text-[11px] font-mono text-foreground/85">
                                <span><b>${rc.decisions_active}/${rc.decisions_total}</b> active decisions</span>
                                <span class="${rc.compromised_count > 0 ? 'text-rose-600 dark:text-[#ff525c] font-bold' : 'text-muted-foreground'}">${rc.compromised_count} compromised</span>
                            </div>
                            <div class="flex justify-between items-center pt-2 border-t border-border text-[10px] font-mono text-muted-foreground">
                                <span class="inline-flex items-center gap-1">${renderIcon('file-text', 'w-3 h-3')}<span>${rc.alert_count} alerts</span><span>·</span>${renderIcon('scale', 'w-3 h-3')}<span>${rc.decisions_reverted} reverted · ${escapeHtml(rc.verdict)}</span></span>
                                <button type="button" onclick="detachCaseFromRoom('${escapeHtml(activeRoom.id)}', '${escapeHtml(rc.id)}')" class="inline-flex items-center gap-1 text-rose-600 hover:bg-rose-500/20 px-2 py-0.5 rounded bg-rose-500/10 border border-rose-500/25 dark:bg-red-600/35 dark:hover:bg-red-600/50 dark:text-red-100 dark:border-red-500/70 transition">${renderIcon('x', 'w-3 h-3')}<span>Gỡ</span></button>
                            </div>
                        </div>
                    `;
                }).join('');
        });
    }
}
