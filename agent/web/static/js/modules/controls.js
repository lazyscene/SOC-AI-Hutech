// ================= GLOBAL CONTROLS & APPROVALS MODULE (SINGLE SOURCE OF TRUTH) =================

let pendingRevertDecisionId = '';
const _controlGroupKeyRegistry = Object.create(null);
let _controlGroupKeySeq = 0;

function _registerControlGroupKey(key) {
    const token = `cg_${++_controlGroupKeySeq}`;
    _controlGroupKeyRegistry[token] = String(key ?? '');
    if (_controlGroupKeySeq > 2000) {
        const keys = Object.keys(_controlGroupKeyRegistry);
        for (let i = 0; i < keys.length - 500; i++) {
            delete _controlGroupKeyRegistry[keys[i]];
        }
    }
    return token;
}

function toggleControlGroupByToken(token) {
    const key = _controlGroupKeyRegistry[token];
    if (key === undefined) return;
    toggleControlGroup(key);
}

// -------------------- SHARED DECISION FORMATTING & STATUS HELPERS --------------------

function parseQuarantineTarget(target) {
    const raw = String(target || '').trim();
    const sep = raw.indexOf('|');
    if (sep === -1) return { agentId: '', filePath: raw };
    return {
        agentId: raw.slice(0, sep).replace(/^agent:/i, '').trim(),
        filePath: raw.slice(sep + 1).trim(),
    };
}

function _getDecisionStatusMeta(d) {
    const isReverted = d.status === 'REVERTED';
    if (isReverted) {
        return {
            isReverted: true,
            label: d.expired ? 'Expired' : 'Reverted',
            badgeHtml: d.expired
                ? `<span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-mono bg-amber-500/15 text-amber-700 dark:text-amber-300 border border-amber-500/30">${renderIcon('clock', 'w-3 h-3')}<span>EXPIRED -&gt; REVERTED</span></span>`
                : '<span class="px-2 py-0.5 rounded-full text-[10px] font-mono bg-muted text-muted-foreground border border-border">REVERTED</span>',
        };
    }
    if (d.pending_revert_proposal) {
        return {
            isReverted: false,
            label: 'Chờ duyệt',
            badgeHtml: `<span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-mono font-semibold bg-amber-500/15 text-amber-700 dark:text-amber-300 border border-amber-500/40">${renderIcon('hourglass', 'w-3 h-3')}<span>CHỜ DUYỆT AI</span></span>`,
        };
    }
    return {
        isReverted: false,
        label: 'Active',
        badgeHtml: '<span class="px-2 py-0.5 rounded-full text-[10px] font-mono bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border border-emerald-500/30">ACTIVE</span>',
    };
}

function _getDecisionSourceBadgeHtml(d) {
    if (d.source === 'AI_SOAR') {
        return `<span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-mono bg-cyan-500/15 text-cyan-700 dark:text-cyan-300 border border-cyan-500/30">${renderIcon('bot', 'w-3 h-3')}<span>AI SOAR</span></span>`;
    }
    if (d.source === 'RECONCILER') {
        return `<span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-mono bg-amber-500/15 text-amber-700 dark:text-amber-300 border border-amber-500/30">${renderIcon('refresh-cw', 'w-3 h-3')}<span>Reconciler</span></span>`;
    }
    return `<span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-mono bg-blue-500/15 text-blue-700 dark:text-blue-300 border border-blue-500/30">${renderIcon('shield', 'w-3 h-3')}<span>Commander</span></span>`;
}

function _formatDecisionShortTitle(d) {
    const isQuarantine = String(d.action_type || '').toUpperCase() === 'QUARANTINE_FILE';
    if (isQuarantine) {
        const qp = parseQuarantineTarget(d.target);
        const fname = (qp.filePath || '').replace(/\\/g, '/').split('/').pop() || qp.filePath;
        return `Cách ly ${fname} (Agent #${qp.agentId || '?'})`;
    }
    return `${d.action_type || 'ACTION'} · ${d.target || ''}`;
}

function _findDecisionInCache(decisionId) {
    const globalMatch = (cachedTacticalDecisions || []).find(d => d.id === decisionId);
    if (globalMatch) return globalMatch;
    if (typeof selectedRoomId !== 'undefined' && selectedRoomId) {
        const activeRoom = (cachedRoomsData || []).find(r => r.id === selectedRoomId);
        const inRoom = (activeRoom?.room_decisions || []).find(d => d.id === decisionId);
        if (inRoom) return inRoom;
    }
    return null;
}

function _getRoomScopedDecisionIdSet(roomId) {
    if (!roomId) return null;
    const roomObj = (cachedRoomsData || []).find(r => r.id === roomId);
    if (!roomObj) return new Set();
    return new Set((roomObj.room_decisions || []).map(d => d.id));
}

function _filterDecisionsList(
    decs,
    statusFilter = 'ALL',
    caseFilter = '',
    searchStr = '',
    actionFilter = '',
    roomScopeFilter = ''
) {
    const roomDecIds = (roomScopeFilter && roomScopeFilter !== '__UNATTACHED__' && roomScopeFilter !== '__ORPHAN__')
        ? _getRoomScopedDecisionIdSet(roomScopeFilter)
        : null;

    return (decs || []).filter(d => {
        if (statusFilter === 'ACTIVE' && d.status !== 'ACTIVE') return false;
        if (statusFilter === 'PENDING' && !(d.status === 'ACTIVE' && d.pending_revert_proposal)) return false;
        if (statusFilter === 'REVERTED' && d.status !== 'REVERTED') return false;
        if (actionFilter && String(d.action_type || '').toUpperCase() !== actionFilter.toUpperCase()) return false;
        if (roomScopeFilter === '__UNATTACHED__') {
            if (d.room_id && !d.is_orphan) return false;
        } else if (roomScopeFilter === '__ORPHAN__') {
            if (!d.is_orphan) return false;
        } else if (roomScopeFilter) {
            const inExplicitRoom = d.room_id === roomScopeFilter;
            const inRoomScope = roomDecIds ? roomDecIds.has(d.id) : false;
            if (!inExplicitRoom && !inRoomScope) return false;
        }
        if (caseFilter) {
            const cids = new Set([d.case_id, d.source_case_id, ...(d.control_cases || [])].filter(Boolean));
            if (!cids.has(caseFilter)) return false;
        }
        if (searchStr) {
            const hay = [
                d.id, d.action_type, d.target, d.title, d.reason, d.control_key,
                d.room_id, d.source_case_id, d.case_id, d.source_label, ...(d.control_cases || [])
            ].join(' ').toLowerCase();
            if (!hay.includes(searchStr)) return false;
        }
        return true;
    });
}

function _decisionPriorityRank(d) {
    if (d.status === 'ACTIVE' && d.pending_revert_proposal) return 0;
    if (d.status === 'ACTIVE') return 1;
    return 2;
}

function _sortDecisionsForQueue(list) {
    return (list || []).slice().sort((a, b) => {
        const rankDiff = _decisionPriorityRank(a) - _decisionPriorityRank(b);
        if (rankDiff !== 0) return rankDiff;
        const tsDiff = Number(b.created_at_ts || 0) - Number(a.created_at_ts || 0);
        if (tsDiff !== 0) return tsDiff;
        return String(b.id || '').localeCompare(String(a.id || ''));
    });
}

// -------------------- SHARED DECISION DETAIL PANEL (FULL & COMPACT) --------------------

function _renderDecisionDetailPanel(d, activeRoom = null, opts = {}) {
    const compact = Boolean(opts.compact);
    if (!d) {
        const modalArg = activeRoom?.id ? `{ roomId: '${escapeHtml(activeRoom.id)}' }` : "{ mode: 'global' }";
        return `
            <div class="h-full flex flex-col items-center justify-center text-center py-12 px-4 space-y-3">
                <div class="flex h-11 w-11 items-center justify-center rounded-xl border border-border bg-card text-muted-foreground">
                    ${renderIcon('scale', 'w-5 h-5')}
                </div>
                <div class="space-y-1">
                    <div class="text-sm font-semibold text-foreground">Chưa chọn Control / Decision nào</div>
                    <div class="text-xs text-muted-foreground max-w-sm">Chọn một mục từ danh sách bên trái để kiểm tra phạm vi tác động, Audit Trail &amp; phê duyệt đảo ngược an toàn.</div>
                </div>
                <button type="button" onclick="openCreateDecisionModal(${modalArg})" class="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 dark:bg-cyan-600 dark:hover:bg-cyan-500 text-white text-xs font-semibold transition">
                    ${renderIcon('plus', 'w-3.5 h-3.5')}
                    <span>Tạo Control mới</span>
                </button>
            </div>
        `;
    }

    const meta = _getDecisionStatusMeta(d);
    const isReverted = meta.isReverted;
    const isQuarantineFile = String(d.action_type || '').toUpperCase() === 'QUARANTINE_FILE';
    const qParts = isQuarantineFile ? parseQuarantineTarget(d.target) : null;
    const activeRoomCaseIds = new Set(activeRoom?.case_ids || []);

    const actionTypeBadge = isQuarantineFile
        ? `<span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-mono bg-amber-500/10 text-amber-700 dark:text-amber-300 border border-amber-500/30">${renderIcon(isReverted ? 'file-check-2' : 'file-lock-2', 'w-3 h-3')}<span>${isReverted ? 'FILE RESTORED' : 'FILE QUARANTINE'}</span></span>`
        : `<span class="px-2 py-0.5 rounded text-[10px] font-mono bg-muted text-foreground border border-border">${escapeHtml(d.action_type || '')}</span>`;

    const orphanBadge = d.is_orphan
        ? `<span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-mono bg-rose-500/15 text-rose-700 border border-rose-500/30 dark:bg-red-600/35 dark:text-red-100 dark:border-red-500/70">${renderIcon('triangle-alert', 'w-3 h-3')}<span>Orphan Control</span></span>`
        : '';

    const isAutoRevertTtl = String(d.action_type || '').toUpperCase() === 'BLOCK_IP';
    const ttlBadge = (!isReverted && d.expires_at)
        ? `<span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-mono bg-sky-500/10 text-sky-700 dark:text-sky-300 border border-sky-500/25">${renderIcon('clock', 'w-3 h-3')}<span>${isAutoRevertTtl ? 'TTL tự gỡ lúc' : 'Rà soát tới'} ${escapeHtml(d.expires_at)}</span></span>`
        : '';

    const activeRevertLabel = isQuarantineFile ? 'Khôi phục file' : 'Đảo ngược';
    const reapplyLabel = isQuarantineFile ? 'Cách ly lại' : 'Thực thi lại';
    const primaryActionBtn = isReverted
        ? `<button type="button" onclick="reapplyDecisionItem('${escapeHtml(d.id)}')" class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold transition">${renderIcon('rotate-ccw', 'w-3.5 h-3.5')}<span>${reapplyLabel}</span></button>`
        : `<button type="button" onclick="revertDecisionItem('${escapeHtml(d.id)}')" class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-red-600 hover:bg-red-500 text-white text-xs font-semibold transition">${renderIcon(isQuarantineFile ? 'file-check-2' : 'undo-2', 'w-3.5 h-3.5')}<span>${activeRevertLabel}</span></button>`;

    const prop = (!isReverted && d.pending_revert_proposal) ? d.pending_revert_proposal : null;
    const approveBtnLabel = isQuarantineFile ? 'Xác nhận Khôi phục' : 'Xác nhận Đảo ngược';
    const proposalBannerHtml = prop
        ? `<div class="p-3.5 rounded-lg border border-amber-500/50 bg-amber-500/10 space-y-2">
            <div class="flex items-center gap-1.5 text-xs font-bold text-amber-700 dark:text-amber-300">
                ${renderIcon('hourglass', 'w-3.5 h-3.5')}
                <span>Đề xuất đảo ngược từ ${escapeHtml(prop.proposed_by || 'AI_SOAR')} (${escapeHtml(prop.proposed_at || '')})</span>
            </div>
            <div class="text-xs text-foreground/90">${escapeHtml(prop.reason || '')}</div>
            <div class="flex flex-wrap gap-2 pt-1">
                <button type="button" onclick="revertDecisionItem('${escapeHtml(d.id)}')" class="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-red-600 hover:bg-red-500 text-white text-xs font-semibold transition">${renderIcon('check', 'w-3.5 h-3.5')}<span>${approveBtnLabel}</span></button>
                <button type="button" onclick="rejectRevertProposal('${escapeHtml(d.id)}')" class="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-card hover:bg-muted text-foreground border border-border text-xs font-medium transition">${renderIcon('x', 'w-3.5 h-3.5')}<span>Từ chối đề xuất</span></button>
            </div>
           </div>`
        : '';

    const targetCopyKey = registerCopyValue(isQuarantineFile ? qParts.filePath : (d.target || ''));
    const targetValueHtml = isQuarantineFile
        ? `<div class="space-y-1">
            <div class="font-mono text-xs text-foreground">Agent #${escapeHtml(qParts.agentId)}</div>
            <div class="flex items-start justify-between gap-2">
                <span class="font-mono text-xs text-amber-700 dark:text-amber-300 break-all">${escapeHtml(qParts.filePath)}</span>
                <button type="button" onclick="copyRegisteredValue('${targetCopyKey}', this)" class="shrink-0 p-1 rounded hover:bg-muted text-muted-foreground hover:text-foreground transition" title="Copy path">${renderIcon('copy', 'w-3 h-3')}</button>
            </div>
           </div>`
        : `<div class="flex items-start justify-between gap-2">
            <span class="font-mono text-xs font-semibold text-cyan-700 dark:text-cyan-300 break-all">${escapeHtml(d.target || 'N/A')}</span>
            <button type="button" onclick="copyRegisteredValue('${targetCopyKey}', this)" class="shrink-0 p-1 rounded hover:bg-muted text-muted-foreground hover:text-foreground transition" title="Copy target">${renderIcon('copy', 'w-3 h-3')}</button>
           </div>`;

    const details = d.control_cases_detail || [];
    const refCases = details.length > 0
        ? details
        : (d.control_cases || (d.case_id ? [d.case_id] : [])).map(cid => ({ case_id: cid, role: cid === d.source_case_id ? 'SOURCE' : 'REFERENCING' }));
    const srcCidForAttach = (d.source_case_id && !activeRoomCaseIds.has(d.source_case_id) && activeRoom) ? d.source_case_id : '';
    const attachChipHtml = srcCidForAttach
        ? `<button type="button" onclick="attachCaseToRoom('${escapeHtml(activeRoom.id)}', '${escapeHtml(srcCidForAttach)}')" class="inline-flex items-center gap-1 px-2 py-1 rounded-md text-[11px] font-mono bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-700 dark:text-emerald-300 border border-emerald-500/35 transition">${renderIcon('plus', 'w-3 h-3')}<span>Kéo ${escapeHtml(srcCidForAttach)} vào Room</span></button>`
        : '';

    const caseChipsHtml = (refCases.length > 0 || attachChipHtml)
        ? `<div class="flex flex-wrap items-center gap-1.5">
            ${refCases.map(c => {
                const roleCls = c.role === 'SOURCE'
                    ? 'bg-cyan-500/15 text-cyan-700 dark:text-cyan-300 border-cyan-500/30'
                    : 'bg-blue-500/10 text-blue-700 dark:text-blue-300 border-blue-500/25';
                const roleTag = c.role === 'SOURCE' ? 'gốc' : 'tham chiếu';
                return `<button type="button" onclick="openCaseFromAsset('${escapeHtml(c.case_id)}')" class="inline-flex items-center gap-1 px-2 py-1 rounded-md text-[11px] font-mono border ${roleCls} hover:opacity-80 transition">${escapeHtml(c.case_id)} (${roleTag})</button>`;
            }).join('')}
            ${attachChipHtml}
           </div>`
        : '<span class="text-xs text-muted-foreground">Không gắn Case cụ thể (Global / Standalone)</span>';

    const roomObj = d.room_id ? (cachedRoomsData || []).find(r => r.id === d.room_id) : null;
    const escalateCid = d.source_case_id || d.case_id || '';
    const roomContextHtml = roomObj
        ? `<div class="flex flex-wrap items-center gap-2">
                <button type="button" onclick="openRoomDetail('${escapeHtml(roomObj.id)}', 'stream')" class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-mono bg-amber-500/10 hover:bg-amber-500/20 text-amber-700 dark:text-amber-300 border border-amber-500/35 transition">
                    ${renderIcon('shield-alert', 'w-3.5 h-3.5')}
                    <span>${escapeHtml(roomObj.id)} · ${escapeHtml(roomObj.name || roomObj.id)}</span>
                    ${renderIcon('arrow-up-right', 'w-3 h-3')}
                </button>
           </div>`
        : `<div class="flex flex-wrap items-center gap-2">
                <span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-mono bg-muted text-muted-foreground border border-border">
                    Chưa gắn War Room (Global Control)
                </span>
                ${escalateCid ? `<button type="button" onclick="openEscalateCaseModal('${escapeHtml(escalateCid)}')" class="inline-flex items-center gap-1 px-2 py-1 rounded-md text-[11px] font-medium bg-card hover:bg-muted text-foreground border border-border transition">${renderIcon('siren', 'w-3 h-3')}<span>Đưa ${escapeHtml(escalateCid)} vào Room</span></button>` : ''}
           </div>`;

    let auditEntries = Array.isArray(d.audit_trail) ? d.audit_trail.slice().reverse() : [];
    if (auditEntries.length === 0 && Array.isArray(cachedControlAuditLogs)) {
        auditEntries = cachedControlAuditLogs.filter(log => log.decision_id === d.id || (d.control_key && log.control_key === d.control_key));
    }

    const auditHtml = auditEntries.length > 0
        ? auditEntries.slice(0, compact ? 4 : 15).map(a => `
            <div class="border-l-2 border-border pl-2.5 py-0.5 text-[11px] space-y-0.5">
                <div class="flex flex-wrap items-center gap-1.5 font-mono">
                    <span class="text-muted-foreground">${escapeHtml(a.time || '')}</span>
                    <span class="font-semibold text-foreground">${escapeHtml(a.action || '')}</span>
                    <span class="text-muted-foreground">· ${escapeHtml(a.actor || 'system')}</span>
                </div>
                ${a.reason ? `<div class="text-foreground/85">${escapeHtml(a.reason)}</div>` : ''}
            </div>
        `).join('')
        : '<div class="text-xs text-muted-foreground">Chưa ghi nhận nhật ký chuyển trạng thái.</div>';

    if (compact) {
        return `
            <div class="flex flex-col h-full min-h-0">
                <div class="iris-filter-strip flex items-center justify-between gap-2 px-3.5 py-2.5">
                    <button type="button" onclick="closeStreamDecisionDetail()" class="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground hover:text-foreground transition">
                        ${renderIcon('arrow-left', 'w-3.5 h-3.5')}
                        <span>Danh sách</span>
                    </button>
                    <button type="button" onclick="openControlDecision('${escapeHtml(d.id)}')" class="inline-flex items-center gap-1 text-[11px] font-medium text-blue-600 dark:text-cyan-300 hover:underline">
                        <span>Mở full</span>
                        ${renderIcon('external-link', 'w-3 h-3')}
                    </button>
                </div>

                <div id="stream-decision-detail-scroll" class="flex-1 min-h-0 max-h-[500px] xl:max-h-none overflow-y-auto p-3.5 space-y-3 text-xs">
                    <div class="space-y-2 border-b border-border pb-3">
                        <div class="flex flex-wrap items-center justify-between gap-2">
                            <span class="font-mono font-bold text-sm text-amber-700 dark:text-amber-300">${escapeHtml(d.id)}</span>
                            ${primaryActionBtn}
                        </div>
                        <div class="flex flex-wrap items-center gap-1.5">
                            ${meta.badgeHtml}
                            ${actionTypeBadge}
                            ${_getDecisionSourceBadgeHtml(d)}
                            ${orphanBadge}
                            ${ttlBadge}
                        </div>
                    </div>

                    ${proposalBannerHtml}

                    <div class="rounded-lg border border-border bg-muted/20 p-3 space-y-2">
                        <div class="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">Mục tiêu &amp; Lý do</div>
                        ${targetValueHtml}
                        <div class="text-xs text-foreground/90 pt-1 border-t border-border/60">${escapeHtml(d.reason || 'Không có mô tả lý do.')}</div>
                        ${d.control_key ? `<div class="text-[10px] font-mono text-muted-foreground">Key: ${escapeHtml(d.control_key)}</div>` : ''}
                    </div>

                    <div class="rounded-lg border border-border bg-muted/20 p-3 space-y-2">
                        <div class="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">Cases liên quan</div>
                        ${caseChipsHtml}
                    </div>

                    ${isReverted && d.reverted_at ? `
                        <div class="rounded-lg border border-border bg-muted/30 p-2.5 text-[11px] font-mono text-muted-foreground">
                            Đã hoàn tác lúc ${escapeHtml(d.reverted_at)}: ${escapeHtml(d.revert_reason || '')}
                        </div>` : ''}

                    <div class="rounded-lg border border-border bg-muted/20 p-3 space-y-2">
                        <div class="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">Audit Trail</div>
                        <div class="space-y-1.5">${auditHtml}</div>
                    </div>
                </div>
            </div>
        `;
    }

    // Full Global Decision Detail Canvas
    return `
        <div class="space-y-4">
            <div class="rounded-lg border border-border bg-card p-4 space-y-3">
                <div class="flex flex-wrap items-start justify-between gap-3">
                    <div class="space-y-1.5 min-w-0">
                        <div class="flex flex-wrap items-center gap-2">
                            <span class="font-mono text-base font-bold text-amber-700 dark:text-amber-300">${escapeHtml(d.id)}</span>
                            ${meta.badgeHtml}
                            ${actionTypeBadge}
                            ${_getDecisionSourceBadgeHtml(d)}
                            ${orphanBadge}
                            ${ttlBadge}
                        </div>
                        <div class="text-sm font-semibold text-foreground">${escapeHtml(_formatDecisionShortTitle(d))}</div>
                        <div class="text-[11px] font-mono text-muted-foreground">
                            Tạo lúc ${escapeHtml(d.created_at || 'N/A')} · Actor: ${escapeHtml(d.actor || d.source || 'system')}
                        </div>
                    </div>
                    <div class="flex items-center gap-2">
                        ${primaryActionBtn}
                    </div>
                </div>
            </div>

            ${proposalBannerHtml}

            <div class="grid grid-cols-1 xl:grid-cols-2 gap-4">
                <div class="rounded-lg border border-border bg-card p-4 space-y-3">
                    <h4 class="text-xs font-semibold uppercase tracking-wider text-muted-foreground">Control Specification</h4>
                    <div class="iris-kv-grid">
                        <div class="text-muted-foreground whitespace-nowrap">Mục tiêu</div>
                        <div>${targetValueHtml}</div>
                        <div class="text-muted-foreground whitespace-nowrap">Control Key</div>
                        <div class="font-mono text-xs text-foreground break-all">${escapeHtml(d.control_key || '—')}</div>
                        <div class="text-muted-foreground whitespace-nowrap">Nguồn gốc</div>
                        <div class="text-xs text-foreground">${escapeHtml(d.source_label || d.source || '—')}</div>
                        <div class="text-muted-foreground whitespace-nowrap">Lý do</div>
                        <div class="text-xs text-foreground break-words">${escapeHtml(d.reason || '—')}</div>
                        ${d.execution_result ? `
                            <div class="text-muted-foreground whitespace-nowrap">Kết quả thực thi</div>
                            <div class="text-xs font-mono text-foreground/90 break-words">${escapeHtml(d.execution_result)}</div>
                        ` : ''}
                        ${isReverted && d.reverted_at ? `
                            <div class="text-muted-foreground whitespace-nowrap">Hoàn tác lúc</div>
                            <div class="text-xs font-mono text-foreground break-words">${escapeHtml(d.reverted_at)} (${escapeHtml(d.revert_reason || '')})</div>
                        ` : ''}
                    </div>
                </div>

                <div class="rounded-lg border border-border bg-card p-4 space-y-3">
                    <h4 class="text-xs font-semibold uppercase tracking-wider text-muted-foreground">Impacted Cases &amp; War Room</h4>
                    <div class="space-y-3">
                        <div>
                            <div class="text-[11px] font-medium text-muted-foreground mb-1.5">Hồ sơ liên kết (${refCases.length})</div>
                            ${caseChipsHtml}
                        </div>
                        <div class="pt-2.5 border-t border-border/70">
                            <div class="text-[11px] font-medium text-muted-foreground mb-1.5">Contingency Room</div>
                            ${roomContextHtml}
                        </div>
                    </div>
                </div>
            </div>

            <div class="rounded-lg border border-border bg-card p-4 space-y-3">
                <h4 class="text-xs font-semibold uppercase tracking-wider text-muted-foreground inline-flex items-center gap-1.5">
                    ${renderIcon('history', 'w-3.5 h-3.5')}
                    <span>Audit Trail</span>
                </h4>
                <div class="space-y-2">${auditHtml}</div>
            </div>
        </div>
    `;
}

// -------------------- CREATE DECISION MODAL & HUMAN SAFETY GATE --------------------

function _populateDecisionCaseOptions(roomId = '', preferCaseId = '') {
    const decCaseEl = document.getElementById('dec-case-id');
    if (!decCaseEl) return;

    const allCases = cachedCasesData?.cases || [];
    const roomObj = roomId ? (cachedRoomsData || []).find(r => r.id === roomId) : null;
    const roomCaseSet = new Set(roomObj?.case_ids || []);
    const options = [];

    if (roomObj) {
        options.push('<option value="">Chung Room</option>');
        (roomObj.board?.room_cases_enriched || []).forEach(rc => {
            const labelHost = rc.src_ip && rc.src_ip !== 'unknown' ? rc.src_ip : (rc.agent_id || '');
            options.push(`<option value="${escapeHtml(rc.id)}">${escapeHtml(rc.id)} (${escapeHtml(labelHost)})</option>`);
        });
        const remainingCases = allCases.filter(c => !roomCaseSet.has(c.id));
        if (remainingCases.length > 0) {
            options.push('<option value="" disabled>── Cases khác chưa vào Room ──</option>');
            remainingCases.slice(0, 30).forEach(c => {
                const labelHost = c.src_ip && c.src_ip !== 'unknown' ? c.src_ip : (c.agent_id || '');
                options.push(`<option value="${escapeHtml(c.id)}">${escapeHtml(c.id)} · ${escapeHtml(labelHost)} [${escapeHtml(c.status || 'OPEN')}]</option>`);
            });
        }
    } else {
        options.push('<option value="">Độc lập (Không gắn Case)</option>');
        const openCases = allCases.filter(c => c.status !== 'CLOSED');
        const closedCases = allCases.filter(c => c.status === 'CLOSED').slice(0, 20);
        openCases.forEach(c => {
            const labelHost = c.src_ip && c.src_ip !== 'unknown' ? c.src_ip : (c.agent_id || '');
            options.push(`<option value="${escapeHtml(c.id)}">${escapeHtml(c.id)} · ${escapeHtml(labelHost)} (OPEN)</option>`);
        });
        closedCases.forEach(c => {
            const labelHost = c.src_ip && c.src_ip !== 'unknown' ? c.src_ip : (c.agent_id || '');
            options.push(`<option value="${escapeHtml(c.id)}">${escapeHtml(c.id)} · ${escapeHtml(labelHost)} (CLOSED)</option>`);
        });
    }

    decCaseEl.innerHTML = options.join('');
    if (preferCaseId && allCases.some(c => c.id === preferCaseId)) {
        decCaseEl.value = preferCaseId;
    } else if (roomObj && (roomObj.case_ids || []).length > 0) {
        decCaseEl.value = roomObj.case_ids[0];
    } else {
        decCaseEl.value = '';
    }
}

function _updateCreateDecisionRoomHint() {
    const hintEl = document.getElementById('dec-room-hint');
    if (!hintEl) return;
    const roomId = document.getElementById('dec-room-id')?.value || '';
    const actionType = document.getElementById('dec-action-type')?.value || 'BLOCK_IP';
    if (actionType === 'FLAG_ASSET' && !roomId) {
        hintEl.textContent = 'Lưu ý: FLAG_ASSET yêu cầu chọn một Phòng tác chiến cụ thể.';
        hintEl.className = 'text-[11px] text-amber-700 dark:text-amber-300 mt-1 font-medium';
    } else if (!roomId) {
        hintEl.textContent = 'Không chọn Room -> Control thực thi độc lập và xuất hiện ngay tại Controls & Approvals.';
        hintEl.className = 'text-[11px] text-muted-foreground mt-1';
    } else {
        hintEl.textContent = `Control sẽ ghi nhật ký vào ${roomId} đồng thời hiển thị tại Controls & Approvals.`;
        hintEl.className = 'text-[11px] text-muted-foreground mt-1';
    }
}

function onCreateDecisionRoomChange() {
    const roomId = document.getElementById('dec-room-id')?.value || '';
    const curCase = document.getElementById('dec-case-id')?.value || '';
    _populateDecisionCaseOptions(roomId, curCase);
    _updateCreateDecisionRoomHint();
    prefillDecisionTarget();
}

function openCreateDecisionModal(arg = '') {
    const modal = document.getElementById('modal-create-decision');
    if (!modal) return;

    const opts = (arg && typeof arg === 'object') ? arg : { caseId: String(arg || '') };
    const prefillCaseId = String(opts.caseId || '').trim();
    const isGlobalDefault = opts.mode === 'global';

    let defaultRoomId = '';
    if (opts.roomId !== undefined) {
        defaultRoomId = String(opts.roomId || '').trim();
    } else if (isGlobalDefault) {
        if (controlsFilterRoom && !controlsFilterRoom.startsWith('__')) {
            defaultRoomId = controlsFilterRoom;
        }
    } else if (typeof activeView !== 'undefined' && activeView === 'rooms' && typeof selectedRoomId !== 'undefined' && selectedRoomId) {
        defaultRoomId = selectedRoomId;
    }

    const roomSel = document.getElementById('dec-room-id');
    if (roomSel) {
        const openRooms = (cachedRoomsData || []).filter(r => String(r.status || 'OPEN').toUpperCase() !== 'ARCHIVED');
        roomSel.innerHTML = '<option value="">Độc lập (Không gắn Room)</option>'
            + openRooms.map(r => `<option value="${escapeHtml(r.id)}">${escapeHtml(r.id)} · ${escapeHtml(r.name || r.id)}</option>`).join('');
        roomSel.value = openRooms.some(r => r.id === defaultRoomId) ? defaultRoomId : '';
    }

    if (opts.actionType) {
        const actEl = document.getElementById('dec-action-type');
        if (actEl) actEl.value = opts.actionType;
    }

    const effectiveCaseId = prefillCaseId || (!isGlobalDefault ? '' : controlsFilterCase);
    _populateDecisionCaseOptions(roomSel ? roomSel.value : defaultRoomId, effectiveCaseId);
    _updateCreateDecisionRoomHint();
    prefillDecisionTarget();
    modal.classList.remove('hidden');
    if (typeof initLucideStaticIcons === 'function') initLucideStaticIcons(modal);
    setTimeout(() => document.getElementById('dec-target')?.focus(), 40);
}

function openCreateDecisionModalForCase(caseId) {
    const cleanCid = String(caseId || '').trim();
    const activeRoom = (cachedRoomsData || []).find(r => r.id === selectedRoomId);
    const roomCases = activeRoom?.board?.room_cases_enriched || [];
    const cObj = (cachedCasesData?.cases || []).find(c => c.id === cleanCid)
        || roomCases.find(rc => rc.id === cleanCid);
    const domain = String(cObj?.domain || 'NETWORK').toUpperCase();
    openCreateDecisionModal({
        caseId: cleanCid,
        actionType: domain === 'ENDPOINT' ? 'ISOLATE_ENDPOINT' : 'BLOCK_IP',
        roomId: activeRoom ? activeRoom.id : '',
    });
}

function closeCreateDecisionModal() {
    document.getElementById('modal-create-decision')?.classList.add('hidden');
}

function prefillDecisionTarget() {
    const caseId = document.getElementById('dec-case-id')?.value || '';
    const roomId = document.getElementById('dec-room-id')?.value || '';
    const actionType = document.getElementById('dec-action-type')?.value || 'BLOCK_IP';
    const targetEl = document.getElementById('dec-target');
    const ttlEl = document.getElementById('dec-ttl-seconds');
    const ttlHintEl = document.getElementById('dec-ttl-hint');
    _updateCreateDecisionRoomHint();
    if (!targetEl) return;

    const isAutoBlockTtl = actionType === 'BLOCK_IP';
    const isWazuhArAction = actionType === 'ISOLATE_ENDPOINT' || actionType === 'RELEASE_ENDPOINT' || actionType === 'QUARANTINE_FILE';
    if (ttlEl) {
        if (isAutoBlockTtl) {
            if (ttlEl.value === '0') ttlEl.value = '3600';
        } else {
            ttlEl.value = '0';
        }
    }
    if (ttlHintEl) {
        if (isAutoBlockTtl) {
            ttlHintEl.textContent = 'pfSense Block IP: Hết TTL sẽ tự động gỡ chặn IP.';
        } else if (isWazuhArAction) {
            ttlHintEl.textContent = 'Wazuh AR: Mặc định không tự đảo ngược. Nếu đặt TTL, hết hạn chỉ tạo đề xuất chờ người xác nhận.';
        } else {
            ttlHintEl.textContent = 'Mặc định không có TTL tự động.';
        }
    }

    const cObj = (cachedCasesData.cases || []).find(c => c.id === caseId);
    if (actionType === 'QUARANTINE_FILE') {
        const aid = (cObj && cObj.agent_id && cObj.agent_id !== '000') ? cObj.agent_id : '';
        const alerts = cObj?.incident_alerts || [];
        let fpath = cObj?.file_path || '';
        for (let i = alerts.length - 1; i >= 0; i--) {
            if (alerts[i]?.file_path) {
                fpath = alerts[i].file_path;
                break;
            }
        }
        targetEl.value = aid ? (fpath ? `${aid}|${fpath}` : `${aid}|`) : fpath;
        return;
    }
    if (actionType === 'CLOSE_CASE') {
        targetEl.value = caseId || '';
        return;
    }
    if (actionType === 'BLOCK_IP') {
        targetEl.value = (cObj && cObj.src_ip && cObj.src_ip !== 'unknown') ? cObj.src_ip : '';
        return;
    }
    if (actionType === 'ISOLATE_ENDPOINT' || actionType === 'RELEASE_ENDPOINT') {
        targetEl.value = (cObj && cObj.agent_id && cObj.agent_id !== '000') ? cObj.agent_id : '';
        return;
    }
    if (actionType === 'FLAG_ASSET') {
        const activeRoom = (cachedRoomsData || []).find(r => r.id === (roomId || selectedRoomId));
        const firstAsset = (cachedAssetsData || []).find(a =>
            !cObj || (a.case_ids || []).includes(cObj.id) || (cObj.victim_ips || []).includes(a.ip)
        ) || (cachedAssetsData || [])[0];
        targetEl.value = (firstAsset && firstAsset.id) || (activeRoom?.board?.room_assets_flags?.[0]?.id) || 'ASSET-0003';
    }
}

async function submitNewDecision(e) {
    e.preventDefault();
    const room_id = (document.getElementById('dec-room-id')?.value || '').trim();
    const case_id = document.getElementById('dec-case-id')?.value || '';
    const action_type = document.getElementById('dec-action-type')?.value || 'BLOCK_IP';
    const target = (document.getElementById('dec-target')?.value || '').trim();
    const reason = (document.getElementById('dec-reason')?.value || '').trim();
    const ttlEl = document.getElementById('dec-ttl-seconds');
    const ttl_seconds = ttlEl ? Number(ttlEl.value) : 3600;
    if (!target) {
        alert('Vui lòng nhập mục tiêu thực thi.');
        return;
    }
    if (action_type === 'FLAG_ASSET' && !room_id) {
        alert('Hành động FLAG_ASSET yêu cầu chọn một Phòng tác chiến.');
        return;
    }
    try {
        const endpoint = room_id ? `/api/rooms/${encodeURIComponent(room_id)}/decisions` : '/api/decisions';
        const res = await fetch(endpoint, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ room_id, case_id, action_type, target, reason, ttl_seconds })
        });
        const data = await res.json();
        if (data.success) {
            cachedRoomsData = data.rooms || cachedRoomsData;
            cachedTacticalDecisions = data.decisions || cachedTacticalDecisions;
            const reasonEl = document.getElementById('dec-reason');
            if (reasonEl) reasonEl.value = '';
            closeCreateDecisionModal();
            if (data.decision?.id) {
                controlsSelectedDecisionId = data.decision.id;
                if (typeof highlightedDecisionId !== 'undefined') highlightedDecisionId = data.decision.id;
                if (typeof activeRoomSubTab !== 'undefined' && activeRoomSubTab === 'stream') {
                    streamDecisionPanelOpen = true;
                    streamSelectedDecisionId = data.decision.id;
                }
            }
            if (typeof renderControlsFromCache === 'function') renderControlsFromCache(true);
            if (typeof renderContingencyRoomsFromCache === 'function') renderContingencyRoomsFromCache(true);
            await refresh({ force: true });
        } else {
            alert(data.message || 'Không thể thực thi quyết định.');
        }
    } catch (err) {
        alert('Lỗi thực thi Decision: ' + err);
    }
}

function revertDecisionItem(decisionId, prefillReason = '') {
    const dec = _findDecisionInCache(decisionId);
    const modal = document.getElementById('modal-confirm-revert');
    if (!modal || !dec) {
        alert('Không tìm thấy thông tin Decision để xác nhận.');
        return;
    }
    pendingRevertDecisionId = decisionId;
    document.getElementById('revert-modal-decision-id').value = decisionId;

    const isQuarantineFile = String(dec.action_type || '').toUpperCase() === 'QUARANTINE_FILE';
    const qParts = isQuarantineFile ? parseQuarantineTarget(dec.target) : null;

    const titleEl = document.getElementById('revert-modal-title');
    if (titleEl) {
        titleEl.innerHTML = isQuarantineFile
            ? `${renderIcon('file-check-2', 'h-4 w-4 shrink-0 mt-0.5')}<span>Xác nhận Khôi phục File (Đảo ngược Cách ly)</span>`
            : `${renderIcon('triangle-alert', 'h-4 w-4 shrink-0 mt-0.5')}<span>Xác nhận Đảo ngược Kiểm soát (Human Safety Gate)</span>`;
    }

    const submitBtn = document.getElementById('btn-confirm-revert-submit');
    if (submitBtn) {
        submitBtn.innerHTML = isQuarantineFile
            ? `${renderIcon('file-check-2', 'h-3.5 w-3.5 shrink-0')}<span>Xác nhận &amp; Khôi phục File</span>`
            : `${renderIcon('undo-2', 'h-3.5 w-3.5 shrink-0')}<span>Xác nhận &amp; Thực thi Đảo ngược</span>`;
    }

    const metaEl = document.getElementById('revert-modal-header-meta');
    if (metaEl) {
        metaEl.textContent = isQuarantineFile
            ? `${dec.id} · ${dec.control_key || dec.action_type} · Agent #${qParts.agentId} · File: ${qParts.filePath}`
            : `${dec.id} · ${dec.control_key || dec.action_type} · Mục tiêu: ${dec.target}`;
    }

    const originEl = document.getElementById('revert-modal-origin');
    if (originEl) {
        const srcText = dec.source_label || (dec.source_case_id ? `Khởi phát từ ${dec.source_case_id}` : 'Không xác định');
        originEl.innerHTML = `<div class="font-semibold text-foreground mb-0.5">Nguồn gốc Control:</div>`
            + `<div class="font-mono text-[11px] break-all ${dec.is_orphan ? 'text-rose-600 dark:text-[#ff525c] font-semibold' : 'text-cyan-700 dark:text-cyan-300'}">${escapeHtml(srcText)}</div>`;
    }

    const impactEl = document.getElementById('revert-modal-impact-banner');
    if (impactEl) {
        const details = dec.control_cases_detail || [];
        const rawIds = dec.control_cases || (dec.case_id ? [dec.case_id] : []);
        const count = details.length || rawIds.length;
        let warnIcon = isQuarantineFile ? 'file-check-2' : 'triangle-alert';
        let warnTitle = isQuarantineFile
            ? `Khôi phục tệp '${qParts.filePath}' trên Agent #${qParts.agentId} về vị trí và quyền ban đầu qua Wazuh AR (!restore-file):`
            : 'Kiểm tra tác động trước khi mở khóa / gỡ chặn:';
        if (count > 1) {
            warnIcon = 'siren';
            warnTitle = `CẢNH BÁO ĐA CASE (${count} CASES): Gỡ bỏ control này sẽ ảnh hưởng đồng thời tới nhiều hồ sơ đang liên kết!`;
        } else if (dec.is_orphan) {
            warnTitle = 'CẢNH BÁO ORPHAN CONTROL: Control này có nguồn khởi phát không xác định. Hãy chắc chắn bạn hiểu tác động thực tế trước khi gỡ.';
        }
        const chipsHtml = details.length > 0
            ? `<div class="space-y-1.5 max-h-40 overflow-y-auto pr-1">${details.map(c => `<div class="flex items-start justify-between gap-2 min-w-0 px-2 py-1 rounded bg-card/80 border border-border text-[11px] font-mono">
                <span class="min-w-0 break-words"><b class="text-cyan-700 dark:text-cyan-300">${escapeHtml(c.case_id)}</b> <span class="text-[10px] px-1 rounded ${c.role === 'SOURCE' ? 'bg-amber-500/20 text-amber-700 dark:text-amber-300' : 'bg-blue-500/15 text-blue-700 dark:text-blue-300'}">${escapeHtml(c.role)}</span> · ${escapeHtml(c.title || '')}</span>
                <span class="shrink-0 text-[10px] text-muted-foreground whitespace-nowrap">${escapeHtml(c.status)} / ${escapeHtml(c.verdict)}</span>
            </div>`).join('')}</div>`
            : (rawIds.length > 0
                ? `<div class="font-mono text-[11px] break-all max-h-28 overflow-y-auto">${rawIds.map(escapeHtml).join(', ')}</div>`
                : '<div class="text-[11px] text-muted-foreground">Không có Case nào được liên kết trực tiếp.</div>');
        impactEl.innerHTML = `<div class="font-bold text-amber-700 dark:text-amber-300 flex items-start gap-1.5 min-w-0">${renderIcon(warnIcon, 'w-3.5 h-3.5 shrink-0 mt-0.5')}<span class="min-w-0 break-all">${escapeHtml(warnTitle)}</span></div>${chipsHtml}`;
    }

    const reasonInput = document.getElementById('revert-confirm-reason');
    const errEl = document.getElementById('revert-confirm-error');
    if (errEl) {
        errEl.classList.add('hidden');
        errEl.textContent = '';
    }
    if (reasonInput) {
        reasonInput.value = prefillReason || (dec.pending_revert_proposal?.reason || '');
    }
    const bodyEl = document.getElementById('revert-modal-body');
    if (bodyEl) bodyEl.scrollTop = 0;
    modal.classList.remove('hidden');
    setTimeout(() => reasonInput?.focus(), 40);
}

function closeRevertConfirmModal() {
    const modal = document.getElementById('modal-confirm-revert');
    if (modal) modal.classList.add('hidden');
    pendingRevertDecisionId = '';
}

async function confirmRevertModalSubmit(e) {
    e.preventDefault();
    const decisionId = document.getElementById('revert-modal-decision-id')?.value || pendingRevertDecisionId;
    const reason = (document.getElementById('revert-confirm-reason')?.value || '').trim();
    const errEl = document.getElementById('revert-confirm-error');
    if (!reason) {
        if (errEl) {
            errEl.textContent = 'Vui lòng nhập lý do đảo ngược (bắt buộc để ghi Audit Log).';
            errEl.classList.remove('hidden');
        }
        return;
    }
    const submitBtn = document.getElementById('btn-confirm-revert-submit');
    if (submitBtn) submitBtn.disabled = true;
    try {
        const res = await fetch(`/api/decisions/${encodeURIComponent(decisionId)}/revert`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ reason, actor: 'SOC Commander' })
        });
        const data = await res.json();
        if (data.success) {
            closeRevertConfirmModal();
            cachedRoomsData = data.rooms || cachedRoomsData;
            cachedTacticalDecisions = data.decisions || cachedTacticalDecisions;
            if (typeof renderControlsFromCache === 'function') renderControlsFromCache(true);
            if (typeof renderContingencyRoomsFromCache === 'function') renderContingencyRoomsFromCache(true);
            await refresh({ force: true });
        } else {
            if (errEl) {
                errEl.innerHTML = `<span class="flex items-start gap-1 min-w-0">${renderIcon('triangle-alert', 'w-3.5 h-3.5 shrink-0 mt-0.5')}<span class="min-w-0 break-words">${escapeHtml(data.message || 'Không thể đảo ngược quyết định.')}</span></span>`;
                errEl.classList.remove('hidden');
            } else {
                alert(data.message || 'Không thể đảo ngược quyết định.');
            }
        }
    } catch (err) {
        if (errEl) {
            errEl.innerHTML = `<span class="flex items-start gap-1 min-w-0">${renderIcon('triangle-alert', 'w-3.5 h-3.5 shrink-0 mt-0.5')}<span class="min-w-0 break-words">${escapeHtml('Lỗi đảo ngược Decision: ' + err)}</span></span>`;
            errEl.classList.remove('hidden');
        } else {
            alert('Lỗi đảo ngược Decision: ' + err);
        }
    } finally {
        if (submitBtn) submitBtn.disabled = false;
    }
}

async function rejectRevertProposal(decisionId) {
    try {
        const res = await fetch(`/api/decisions/${encodeURIComponent(decisionId)}/reject-proposal`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ reason: 'Người vận hành giữ nguyên Active Control', actor: 'SOC Commander' })
        });
        const data = await res.json();
        if (data.success) {
            cachedRoomsData = data.rooms || cachedRoomsData;
            cachedTacticalDecisions = data.decisions || cachedTacticalDecisions;
            if (typeof renderControlsFromCache === 'function') renderControlsFromCache(true);
            if (typeof renderContingencyRoomsFromCache === 'function') renderContingencyRoomsFromCache(true);
            await refresh({ force: true });
        } else {
            alert(data.message || 'Không thể từ chối đề xuất.');
        }
    } catch (err) {
        alert('Lỗi từ chối đề xuất: ' + err);
    }
}

async function reapplyDecisionItem(decisionId) {
    try {
        const res = await fetch(`/api/decisions/${encodeURIComponent(decisionId)}/reapply`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({})
        });
        const data = await res.json();
        if (data.success) {
            cachedRoomsData = data.rooms || cachedRoomsData;
            cachedTacticalDecisions = data.decisions || cachedTacticalDecisions;
            if (typeof renderControlsFromCache === 'function') renderControlsFromCache(true);
            if (typeof renderContingencyRoomsFromCache === 'function') renderContingencyRoomsFromCache(true);
            await refresh({ force: true });
        } else {
            alert(data.message || 'Không thể thực thi lại quyết định.');
        }
    } catch (err) {
        alert('Lỗi thực thi lại Decision: ' + err);
    }
}

// -------------------- SMART GROUPING ENGINE (CASE / TARGET / FLAT) --------------------

function _resolveControlTargetGroupMeta(d) {
    const act = String(d.action_type || '').toUpperCase();
    const rawTarget = String(d.target || '').trim();
    const assets = cachedAssetsData || [];

    if (act === 'QUARANTINE_FILE') {
        const qp = parseQuarantineTarget(rawTarget);
        if (qp.agentId) {
            const asset = assets.find(a => String(a.agent_id || '') === qp.agentId);
            return {
                key: `AGENT:${qp.agentId}`,
                badge: `Agent #${qp.agentId}`,
                title: asset ? (asset.name || `Agent #${qp.agentId}`) : `Endpoint Agent #${qp.agentId}`,
                sub: asset?.ip || 'Endpoint containment',
                icon: 'monitor',
                kind: 'target',
            };
        }
        return {
            key: `TARGET:${rawTarget}`,
            badge: 'FILE',
            title: rawTarget || 'Quarantined File',
            sub: 'File containment',
            icon: 'file-lock-2',
            kind: 'target',
        };
    }
    if (act === 'ISOLATE_ENDPOINT' || act === 'RELEASE_ENDPOINT') {
        const asset = assets.find(a => String(a.agent_id || '') === rawTarget);
        return {
            key: `AGENT:${rawTarget}`,
            badge: `Agent #${rawTarget || '?'}`,
            title: asset ? (asset.name || `Agent #${rawTarget}`) : `Endpoint Agent #${rawTarget || '?'}`,
            sub: asset?.ip || 'Endpoint containment',
            icon: 'monitor',
            kind: 'target',
        };
    }
    if (act === 'BLOCK_IP') {
        return {
            key: `IP:${rawTarget}`,
            badge: 'WAN IP',
            title: rawTarget || 'Unknown IP',
            sub: 'pfSense SOC_BLOCKLIST',
            icon: 'globe',
            kind: 'target',
        };
    }
    if (act === 'FLAG_ASSET') {
        const asset = assets.find(a => a.id === rawTarget);
        return {
            key: `ASSET:${rawTarget}`,
            badge: rawTarget || 'ASSET',
            title: asset ? (asset.name || rawTarget) : `Asset ${rawTarget}`,
            sub: asset?.ip || 'Asset Flag',
            icon: 'hard-drive',
            kind: 'target',
        };
    }
    if (act === 'CLOSE_CASE') {
        const cObj = (cachedCasesData?.cases || []).find(c => c.id === rawTarget);
        return {
            key: `CASE:${rawTarget}`,
            badge: rawTarget || 'CASE',
            title: cObj ? (cObj.title || rawTarget) : `Case ${rawTarget}`,
            sub: 'Case Closure',
            icon: 'layers',
            kind: 'target',
        };
    }
    return {
        key: `TARGET:${rawTarget}`,
        badge: act || 'CONTROL',
        title: rawTarget || 'Control Target',
        sub: '',
        icon: 'scale',
        kind: 'target',
    };
}

function _getDecisionGroupKey(d, mode) {
    if (mode === 'target') {
        return _resolveControlTargetGroupMeta(d).key;
    }
    if (mode === 'case') {
        const cid = String(d.source_case_id || d.case_id || '').trim();
        return cid || '__STANDALONE__';
    }
    return '__FLAT__';
}

function _buildControlGroups(filteredDecs, mode = 'case') {
    const sortedAll = _sortDecisionsForQueue(filteredDecs);
    if (mode === 'flat') {
        return {
            mode: 'flat',
            groups: [],
            flatItems: sortedAll,
            visibleOrderIds: sortedAll.map(d => d.id),
        };
    }

    const casesById = new Map((cachedCasesData?.cases || []).map(c => [c.id, c]));
    const rooms = cachedRoomsData || [];
    const groupMap = new Map();

    sortedAll.forEach(d => {
        const key = _getDecisionGroupKey(d, mode);
        if (!groupMap.has(key)) {
            if (mode === 'case') {
                const isStandalone = key === '__STANDALONE__';
                const cObj = isStandalone ? null : casesById.get(key);
                const matchingRoom = !isStandalone
                    ? (rooms.find(r => Array.isArray(r.case_ids) && r.case_ids.includes(key)) || (d.room_id ? rooms.find(r => r.id === d.room_id) : null))
                    : (d.room_id ? rooms.find(r => r.id === d.room_id) : null);
                groupMap.set(key, {
                    key,
                    mode: 'case',
                    isStandalone,
                    caseId: isStandalone ? '' : key,
                    verdict: cObj?.verdict || '',
                    badge: isStandalone ? 'Độc lập / Orphan' : key,
                    title: isStandalone
                        ? 'Không gắn Case gốc'
                        : (cObj?.title || (d.source_label || 'Hồ sơ sự cố')),
                    roomId: matchingRoom?.id || d.room_id || '',
                    items: [],
                    pendingCount: 0,
                    activeCount: 0,
                    revertedCount: 0,
                    latestTs: 0,
                });
            } else {
                const tMeta = _resolveControlTargetGroupMeta(d);
                groupMap.set(key, {
                    key,
                    mode: 'target',
                    isStandalone: false,
                    caseId: '',
                    verdict: '',
                    badge: tMeta.badge,
                    title: tMeta.title,
                    sub: tMeta.sub,
                    icon: tMeta.icon,
                    roomId: '',
                    items: [],
                    pendingCount: 0,
                    activeCount: 0,
                    revertedCount: 0,
                    latestTs: 0,
                });
            }
        }
        const g = groupMap.get(key);
        g.items.push(d);
        if (d.status === 'ACTIVE') {
            g.activeCount++;
            if (d.pending_revert_proposal) g.pendingCount++;
        } else if (d.status === 'REVERTED') {
            g.revertedCount++;
        }
        g.latestTs = Math.max(g.latestTs, Number(d.created_at_ts || 0));
    });

    const groups = Array.from(groupMap.values()).map(g => {
        g.items = _sortDecisionsForQueue(g.items);
        const containsSelected = Boolean(controlsSelectedDecisionId && g.items.some(d => d.id === controlsSelectedDecisionId));
        const hasToggle = Object.prototype.hasOwnProperty.call(controlsGroupToggles, g.key);
        const hasSearchOrCase = Boolean(controlsSearch || controlsFilterCase || controlsFilterStatus === 'REVERTED');
        const defaultOpen = g.pendingCount > 0 || g.activeCount > 0 || containsSelected || hasSearchOrCase;
        g.isExpanded = hasToggle ? Boolean(controlsGroupToggles[g.key]) : defaultOpen;
        g.isRevertedOnly = g.activeCount === 0 && g.revertedCount > 0;
        return g;
    });

    groups.sort((a, b) => {
        const aPend = a.pendingCount > 0 ? 1 : 0;
        const bPend = b.pendingCount > 0 ? 1 : 0;
        if (aPend !== bPend) return bPend - aPend;
        if (aPend && a.pendingCount !== b.pendingCount) return b.pendingCount - a.pendingCount;
        const aAct = a.activeCount > 0 ? 1 : 0;
        const bAct = b.activeCount > 0 ? 1 : 0;
        if (aAct !== bAct) return bAct - aAct;
        const tsDiff = b.latestTs - a.latestTs;
        if (tsDiff !== 0) return tsDiff;
        return String(a.key).localeCompare(String(b.key));
    });

    const visibleOrderIds = [];
    groups.forEach(g => {
        g.items.forEach(d => visibleOrderIds.push(d.id));
    });

    return {
        mode,
        groups,
        flatItems: sortedAll,
        visibleOrderIds,
    };
}

// -------------------- GLOBAL CONTROLS NAVIGATION & FILTERS --------------------

function openControlDecision(decisionId, opts = {}) {
    if (!decisionId) {
        switchView('controls');
        return;
    }
    const dec = (cachedTacticalDecisions || []).find(d => d.id === decisionId) || _findDecisionInCache(decisionId);
    controlsSelectedDecisionId = decisionId;

    if (opts.resetFilters) {
        controlsFilterStatus = 'ALL';
        controlsFilterAction = '';
        controlsFilterRoom = '';
        controlsFilterCase = '';
        controlsSearch = '';
    } else if (dec) {
        // Auto-relax any filter that would hide the requested decision
        const match = _filterDecisionsList(
            [dec],
            controlsFilterStatus,
            controlsFilterCase,
            controlsSearch,
            controlsFilterAction,
            controlsFilterRoom
        );
        if (match.length === 0) {
            controlsFilterStatus = 'ALL';
            controlsFilterAction = '';
            controlsFilterRoom = '';
            controlsFilterCase = '';
            controlsSearch = '';
        }
    }

    const searchEl = document.getElementById('controls-search');
    if (searchEl && searchEl.value !== controlsSearch) searchEl.value = controlsSearch;
    const actEl = document.getElementById('controls-filter-action');
    if (actEl) actEl.value = controlsFilterAction;
    const roomEl = document.getElementById('controls-filter-room');
    if (roomEl) roomEl.value = controlsFilterRoom;
    const caseEl = document.getElementById('controls-filter-case');
    if (caseEl) caseEl.value = controlsFilterCase;

    if (dec) {
        controlsGroupToggles[_getDecisionGroupKey(dec, controlsGroupMode)] = true;
    }

    lastControlsRenderSignature = '';
    lastControlsDetailSignature = '';
    switchView('controls', { preserveDetail: true });
    renderControlsFromCache(true);

    setTimeout(() => {
        const el = document.getElementById(`control-queue-item-${decisionId}`);
        if (el && typeof el.scrollIntoView === 'function') {
            el.scrollIntoView({ block: 'nearest' });
        }
    }, 0);
}

function openControlsForRoom(roomId) {
    controlsFilterRoom = roomId || '';
    controlsFilterStatus = 'ALL';
    controlsFilterCase = '';
    controlsFilterAction = '';
    controlsSearch = '';
    controlsSelectedDecisionId = '';
    const searchEl = document.getElementById('controls-search');
    if (searchEl) searchEl.value = '';
    const actEl = document.getElementById('controls-filter-action');
    if (actEl) actEl.value = '';
    const roomEl = document.getElementById('controls-filter-room');
    if (roomEl) roomEl.value = controlsFilterRoom;
    const caseEl = document.getElementById('controls-filter-case');
    if (caseEl) caseEl.value = '';

    lastControlsRenderSignature = '';
    lastControlsDetailSignature = '';
    lastControlsFilterOptionsSignature = '';
    switchView('controls', { preserveDetail: true });
    renderControlsFromCache(true);
}

function openControlsForCase(caseId) {
    controlsFilterCase = caseId || '';
    controlsFilterStatus = 'ALL';
    controlsFilterRoom = '';
    controlsFilterAction = '';
    controlsSearch = '';
    controlsSelectedDecisionId = '';
    const searchEl = document.getElementById('controls-search');
    if (searchEl) searchEl.value = '';
    const actEl = document.getElementById('controls-filter-action');
    if (actEl) actEl.value = '';
    const roomEl = document.getElementById('controls-filter-room');
    if (roomEl) roomEl.value = '';
    const caseEl = document.getElementById('controls-filter-case');
    if (caseEl) caseEl.value = controlsFilterCase;

    if (caseId) {
        controlsGroupToggles[caseId] = true;
    }

    lastControlsRenderSignature = '';
    lastControlsDetailSignature = '';
    lastControlsFilterOptionsSignature = '';
    switchView('controls', { preserveDetail: true });
    renderControlsFromCache(true);
}

function setControlsGroupMode(mode) {
    controlsGroupMode = ['case', 'target', 'flat'].includes(mode) ? mode : 'case';
    try { localStorage.setItem('soc_controls_group_mode', controlsGroupMode); } catch (e) {}
    lastControlsRenderSignature = '';
    renderControlsFromCache(true);
}

function toggleControlGroup(groupKey) {
    if (!groupKey) return;
    const allDecs = cachedTacticalDecisions || [];
    const filtered = _filterDecisionsList(
        allDecs,
        controlsFilterStatus,
        controlsFilterCase,
        controlsSearch,
        controlsFilterAction,
        controlsFilterRoom
    );
    const built = _buildControlGroups(filtered, controlsGroupMode);
    const targetGrp = built.groups.find(g => g.key === groupKey);
    const currentlyExpanded = targetGrp ? targetGrp.isExpanded : Boolean(controlsGroupToggles[groupKey]);
    controlsGroupToggles[groupKey] = !currentlyExpanded;
    lastControlsRenderSignature = '';
    renderControlsFromCache(true);
}

function toggleAllControlGroups() {
    if (controlsGroupMode === 'flat') return;
    const allDecs = cachedTacticalDecisions || [];
    const filtered = _filterDecisionsList(
        allDecs,
        controlsFilterStatus,
        controlsFilterCase,
        controlsSearch,
        controlsFilterAction,
        controlsFilterRoom
    );
    const built = _buildControlGroups(filtered, controlsGroupMode);
    const anyCollapsed = built.groups.some(g => !g.isExpanded);
    const nextState = anyCollapsed;
    built.groups.forEach(g => {
        controlsGroupToggles[g.key] = nextState;
    });
    lastControlsRenderSignature = '';
    renderControlsFromCache(true);
}

function setControlsStatusFilter(st) {
    const nextStatus = st || 'ALL';
    if (nextStatus === 'ALL' && controlsFilterStatus === 'ALL' && (controlsFilterRoom || controlsFilterCase || controlsFilterAction || controlsSearch)) {
        resetControlsFilters();
        return;
    }
    controlsFilterStatus = nextStatus;
    lastControlsRenderSignature = '';
    renderControlsFromCache(true);
}

function onControlsKpiClick(kind) {
    if (kind === 'PENDING') {
        controlsFilterStatus = controlsFilterStatus === 'PENDING' ? 'ALL' : 'PENDING';
    } else if (kind === 'ACTIVE') {
        controlsFilterStatus = controlsFilterStatus === 'ACTIVE' ? 'ALL' : 'ACTIVE';
    } else if (kind === 'UNATTACHED') {
        controlsFilterRoom = controlsFilterRoom === '__UNATTACHED__' ? '' : '__UNATTACHED__';
        const roomEl = document.getElementById('controls-filter-room');
        if (roomEl) roomEl.value = controlsFilterRoom;
    } else if (kind === 'REVERTED') {
        controlsFilterStatus = controlsFilterStatus === 'REVERTED' ? 'ALL' : 'REVERTED';
    }
    lastControlsRenderSignature = '';
    renderControlsFromCache(true);
}

function onControlsFilterChange() {
    controlsSearch = (document.getElementById('controls-search')?.value || '').trim().toLowerCase();
    controlsFilterAction = (document.getElementById('controls-filter-action')?.value || '').trim();
    controlsFilterRoom = (document.getElementById('controls-filter-room')?.value || '').trim();
    controlsFilterCase = (document.getElementById('controls-filter-case')?.value || '').trim();
    lastControlsRenderSignature = '';
    renderControlsFromCache(true);
}

function clearControlsSearch() {
    const searchEl = document.getElementById('controls-search');
    if (searchEl) {
        searchEl.value = '';
        searchEl.focus();
    }
    controlsSearch = '';
    lastControlsRenderSignature = '';
    renderControlsFromCache(true);
}

function resetControlsFilters(opts = {}) {
    controlsFilterStatus = 'ALL';
    controlsFilterAction = '';
    controlsFilterRoom = '';
    controlsFilterCase = '';
    controlsSearch = '';
    const searchEl = document.getElementById('controls-search');
    if (searchEl) searchEl.value = '';
    const actEl = document.getElementById('controls-filter-action');
    if (actEl) actEl.value = '';
    const roomEl = document.getElementById('controls-filter-room');
    if (roomEl) roomEl.value = '';
    const caseEl = document.getElementById('controls-filter-case');
    if (caseEl) caseEl.value = '';
    lastControlsRenderSignature = '';
    lastControlsDetailSignature = '';
    if (!opts.skipRender) {
        renderControlsFromCache(true);
    }
}

function selectControlDecision(decisionId) {
    if (!decisionId) return;
    controlsSelectedDecisionId = decisionId;
    lastControlsRenderSignature = '';
    lastControlsDetailSignature = '';
    const topTitle = document.getElementById('topbar-view-title');
    if (topTitle && typeof activeView !== 'undefined' && activeView === 'controls') {
        topTitle.textContent = `Controls & Approvals / ${decisionId}`;
    }
    renderControlsFromCache(true);
}

function stepAdjacentControlDecision(delta) {
    const allDecs = cachedTacticalDecisions || [];
    const filtered = _filterDecisionsList(
        allDecs,
        controlsFilterStatus,
        controlsFilterCase,
        controlsSearch,
        controlsFilterAction,
        controlsFilterRoom
    );
    const built = _buildControlGroups(filtered, controlsGroupMode);
    const orderedIds = built.visibleOrderIds;
    if (orderedIds.length === 0) return;

    const curIdx = controlsSelectedDecisionId ? orderedIds.indexOf(controlsSelectedDecisionId) : -1;
    let nextIdx = curIdx === -1 ? 0 : curIdx + delta;
    if (nextIdx < 0) nextIdx = 0;
    if (nextIdx >= orderedIds.length) nextIdx = orderedIds.length - 1;
    const nextId = orderedIds[nextIdx];
    if (!nextId) return;

    const targetDec = filtered.find(d => d.id === nextId);
    if (targetDec && controlsGroupMode !== 'flat') {
        controlsGroupToggles[_getDecisionGroupKey(targetDec, controlsGroupMode)] = true;
    }
    selectControlDecision(nextId);

    setTimeout(() => {
        const el = document.getElementById(`control-queue-item-${nextId}`);
        if (el && typeof el.scrollIntoView === 'function') {
            el.scrollIntoView({ block: 'nearest' });
        }
    }, 0);
}

async function refreshControlsNow() {
    const btn = document.getElementById('btn-controls-refresh');
    if (btn) btn.disabled = true;
    try {
        if (typeof refresh === 'function') await refresh({ force: true });
        renderControlsFromCache(true);
    } finally {
        if (btn) btn.disabled = false;
    }
}

async function syncPfsenseFromControls() {
    const btn = document.getElementById('btn-controls-sync-pfsense');
    const orig = btn ? btn.innerHTML : '';
    if (btn) {
        btn.disabled = true;
        btn.innerHTML = `${renderIcon('loader-2', 'w-3.5 h-3.5 animate-spin')}<span>Đang sync...</span>`;
    }
    try {
        const res = await fetch('/api/pfsense/sync', { method: 'POST' });
        const data = await res.json();
        if (!data.success && data.message) {
            alert(data.message);
        }
        if (typeof refresh === 'function') await refresh({ force: true });
        renderControlsFromCache(true);
    } catch (err) {
        alert('Lỗi đồng bộ pfSense: ' + err);
    } finally {
        if (btn) {
            btn.disabled = false;
            btn.innerHTML = orig || `${renderIcon('globe', 'w-3.5 h-3.5 text-cyan-600 dark:text-cyan-400')}<span>Sync pfSense</span>`;
        }
    }
}

// -------------------- GLOBAL CONTROLS WORKSPACE RENDERER --------------------

function _syncControlsFilterDropdowns(allDecs) {
    const rooms = cachedRoomsData || [];
    const cases = cachedCasesData?.cases || [];
    const decCaseIds = new Set();
    allDecs.forEach(d => {
        if (d.source_case_id) decCaseIds.add(d.source_case_id);
        if (d.case_id) decCaseIds.add(d.case_id);
        (d.control_cases || []).forEach(cid => { if (cid) decCaseIds.add(cid); });
    });

    const optSig = JSON.stringify({
        rooms: rooms.map(r => `${r.id}:${r.name || ''}:${r.status || ''}`),
        cases: Array.from(decCaseIds).sort(),
        allCasesLen: cases.length,
    });
    const roomSel = document.getElementById('controls-filter-room');
    const caseSel = document.getElementById('controls-filter-case');
    if (optSig !== lastControlsFilterOptionsSignature) {
        lastControlsFilterOptionsSignature = optSig;
        if (roomSel) {
            roomSel.innerHTML = [
                '<option value="">Tất cả phạm vi</option>',
                '<option value="__UNATTACHED__">Chưa gắn Room / Global</option>',
                '<option value="__ORPHAN__">Chỉ Orphan Control</option>',
                ...rooms.map(r => `<option value="${escapeHtml(r.id)}">${escapeHtml(r.id)} · ${escapeHtml(r.name || r.id)}</option>`),
            ].join('');
        }
        if (caseSel) {
            const sortedCaseIds = Array.from(decCaseIds).sort().reverse();
            caseSel.innerHTML = '<option value="">Tất cả Case</option>'
                + sortedCaseIds.map(cid => `<option value="${escapeHtml(cid)}">${escapeHtml(cid)}</option>`).join('');
            if (controlsFilterCase && !sortedCaseIds.includes(controlsFilterCase)) {
                const optExtra = `<option value="${escapeHtml(controlsFilterCase)}">${escapeHtml(controlsFilterCase)}</option>`;
                caseSel.innerHTML += optExtra;
            }
        }
    }
    if (roomSel && roomSel.value !== controlsFilterRoom) roomSel.value = controlsFilterRoom;
    if (caseSel && caseSel.value !== controlsFilterCase) caseSel.value = controlsFilterCase;
    const actSel = document.getElementById('controls-filter-action');
    if (actSel && actSel.value !== controlsFilterAction) actSel.value = controlsFilterAction;
}

function _renderControlQueueItemHtml(d, opts = {}) {
    const isSel = d.id === controlsSelectedDecisionId;
    const meta = _getDecisionStatusMeta(d);
    const hasProp = Boolean(!meta.isReverted && d.pending_revert_proposal);
    const extraCases = Math.max(0, ((d.control_cases || []).length - 1));
    const roomTag = d.room_id
        ? `<span class="px-1.5 py-0.2 rounded bg-muted text-muted-foreground border border-border font-mono text-[10px]">${escapeHtml(d.room_id)}</span>`
        : `<span class="px-1.5 py-0.2 rounded bg-muted/60 text-muted-foreground border border-border/70 font-mono text-[10px]">Global</span>`;
    const blastBadge = extraCases > 0
        ? `<span class="px-1.5 py-0.2 rounded bg-blue-500/10 text-blue-700 dark:text-blue-300 border border-blue-500/25 font-mono text-[10px]" title="Ảnh hưởng tổng cộng ${extraCases + 1} Cases">+${extraCases} cases</span>`
        : '';

    return `
        <div id="control-queue-item-${escapeHtml(d.id)}" onclick="selectControlDecision('${escapeHtml(d.id)}')" class="control-queue-item ${hasProp ? 'is-pending' : ''} ${isSel ? 'selected' : ''} px-3.5 py-2.5 space-y-1">
            <div class="flex items-center justify-between gap-2">
                <div class="flex items-center gap-1.5 min-w-0">
                    <span class="font-mono font-bold text-xs text-amber-700 dark:text-amber-300">${escapeHtml(d.id)}</span>
                    ${opts.showRoomTag ? roomTag : ''}
                    ${blastBadge}
                </div>
                ${meta.badgeHtml}
            </div>
            <div class="text-xs font-medium text-foreground truncate" title="${escapeHtml(_formatDecisionShortTitle(d))}">
                ${escapeHtml(_formatDecisionShortTitle(d))}
            </div>
            <div class="flex items-center justify-between gap-2 text-[10px] font-mono text-muted-foreground">
                <span class="truncate">${opts.showCaseLabel ? `${escapeHtml(d.source_case_id || d.case_id || (d.is_orphan ? 'Orphan' : 'Global'))} · ` : ''}${escapeHtml(d.source || 'COMMANDER')}</span>
                <span class="shrink-0">${escapeHtml(d.created_at || '')}</span>
            </div>
        </div>
    `;
}

function renderControlsFromCache(force = false) {
    const queueEl = document.getElementById('controls-queue-list');
    const detailEl = document.getElementById('controls-detail-canvas');
    if (!queueEl || !detailEl) return;

    const allDecs = cachedTacticalDecisions || [];
    _syncControlsFilterDropdowns(allDecs);

    const activeCount = allDecs.filter(d => d.status === 'ACTIVE').length;
    const pendingCount = allDecs.filter(d => d.status === 'ACTIVE' && d.pending_revert_proposal).length;
    const revertedCount = allDecs.filter(d => d.status === 'REVERTED').length;
    const unattachedAllCount = allDecs.filter(d => !d.room_id || d.is_orphan).length;
    const unattachedActiveCount = allDecs.filter(d => d.status === 'ACTIVE' && (!d.room_id || d.is_orphan)).length;

    const filtered = _filterDecisionsList(
        allDecs,
        controlsFilterStatus,
        controlsFilterCase,
        controlsSearch,
        controlsFilterAction,
        controlsFilterRoom
    );
    const built = _buildControlGroups(filtered, controlsGroupMode);

    if (built.visibleOrderIds.length > 0 && (!controlsSelectedDecisionId || !built.visibleOrderIds.includes(controlsSelectedDecisionId))) {
        controlsSelectedDecisionId = built.visibleOrderIds[0];
    } else if (built.visibleOrderIds.length === 0) {
        controlsSelectedDecisionId = '';
    }

    const sig = JSON.stringify({
        mode: controlsGroupMode,
        st: controlsFilterStatus,
        act: controlsFilterAction,
        rm: controlsFilterRoom,
        cid: controlsFilterCase,
        q: controlsSearch,
        sel: controlsSelectedDecisionId,
        toggles: controlsGroupToggles,
        roomsLen: (cachedRoomsData || []).length,
        casesLen: (cachedCasesData?.cases || []).length,
        assetsLen: (cachedAssetsData || []).length,
        decs: allDecs.map(d => `${d.id}:${d.status}:${d.room_id || ''}:${d.source_case_id || ''}:${(d.control_cases || []).length}:${d.pending_revert_proposal ? 'P' : ''}:${d.reverted_at || ''}`),
    });

    if (!force && sig === lastControlsRenderSignature) return;
    if (!force && hasActiveTextSelection(document.getElementById('controls-panel'))) return;
    lastControlsRenderSignature = sig;

    const topTitle = document.getElementById('topbar-view-title');
    if (topTitle && typeof activeView !== 'undefined' && activeView === 'controls') {
        topTitle.textContent = controlsSelectedDecisionId
            ? `Controls & Approvals / ${controlsSelectedDecisionId}`
            : VIEW_META.controls.title;
    }

    const summaryMetaEl = document.getElementById('controls-summary-meta');
    if (summaryMetaEl) {
        summaryMetaEl.textContent = `${activeCount} active · ${pendingCount} chờ duyệt · ${revertedCount} reverted`;
    }

    // Search clear, reset & active scope bar
    document.getElementById('btn-controls-search-clear')?.classList.toggle('hidden', !controlsSearch);
    const hasAnyFilter = Boolean(
        controlsSearch || controlsFilterAction || controlsFilterRoom || controlsFilterCase || controlsFilterStatus !== 'ALL'
    );
    document.getElementById('btn-controls-reset-filters')?.classList.toggle('hidden', !hasAnyFilter);

    const scopeBarEl = document.getElementById('controls-active-scope-bar');
    if (scopeBarEl) {
        const scopeLabels = [];
        if (controlsFilterRoom) {
            const roomLbl = controlsFilterRoom === '__UNATTACHED__'
                ? 'Chưa gắn Room'
                : (controlsFilterRoom === '__ORPHAN__' ? 'Orphan Control' : controlsFilterRoom);
            scopeLabels.push(`Phạm vi: ${roomLbl}`);
        }
        if (controlsFilterCase) scopeLabels.push(`Case: ${controlsFilterCase}`);
        if (controlsFilterAction) scopeLabels.push(`Loại: ${controlsFilterAction}`);

        if (scopeLabels.length > 0) {
            scopeBarEl.classList.remove('hidden');
            scopeBarEl.innerHTML = `
                <span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-mono font-medium bg-cyan-500/15 text-cyan-800 dark:text-cyan-200 border border-cyan-500/35">
                    ${renderIcon('sliders-horizontal', 'w-3 h-3')}
                    <span>${escapeHtml(scopeLabels.join(' · '))}</span>
                </span>
                <button type="button" onclick="resetControlsFilters()" class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-semibold bg-amber-500/15 hover:bg-amber-500/25 text-amber-800 dark:text-amber-200 border border-amber-500/40 transition">
                    ${renderIcon('x', 'w-3 h-3')}
                    <span>Xem tất cả (${allDecs.length})</span>
                </button>
            `;
        } else {
            scopeBarEl.classList.add('hidden');
            scopeBarEl.innerHTML = '';
        }
    }

    // 4-Tile Interactive KPI Strip
    const kpiStripEl = document.getElementById('controls-kpi-strip');
    if (kpiStripEl) {
        const kpis = [
            {
                id: 'PENDING',
                label: 'Chờ phê duyệt',
                val: pendingCount,
                sub: pendingCount > 0 ? 'Human Safety Gate đang chờ' : 'Không có đề xuất tồn đọng',
                icon: 'hourglass',
                iconCls: pendingCount > 0 ? 'text-amber-600 dark:text-amber-300' : 'text-muted-foreground',
                valCls: pendingCount > 0 ? 'text-amber-600 dark:text-amber-300' : 'text-foreground',
                activeCls: controlsFilterStatus === 'PENDING' ? 'active-pending' : '',
            },
            {
                id: 'ACTIVE',
                label: 'Đang hiệu lực',
                val: activeCount,
                sub: `${allDecs.filter(d => d.status === 'ACTIVE' && d.action_type === 'BLOCK_IP').length} IP · ${allDecs.filter(d => d.status === 'ACTIVE' && d.action_type === 'ISOLATE_ENDPOINT').length} Host · ${allDecs.filter(d => d.status === 'ACTIVE' && d.action_type === 'QUARANTINE_FILE').length} File`,
                icon: 'shield-check',
                iconCls: activeCount > 0 ? 'text-emerald-600 dark:text-emerald-400' : 'text-muted-foreground',
                valCls: activeCount > 0 ? 'text-emerald-600 dark:text-emerald-400' : 'text-foreground',
                activeCls: controlsFilterStatus === 'ACTIVE' ? 'active' : '',
            },
            {
                id: 'UNATTACHED',
                label: 'Chưa gắn Room / Orphan',
                val: unattachedAllCount,
                sub: `${unattachedActiveCount} control đang hiệu lực ngoài Room`,
                icon: 'unlink',
                iconCls: unattachedActiveCount > 0 ? 'text-rose-600 dark:text-[#ff4d57]' : 'text-muted-foreground',
                valCls: unattachedActiveCount > 0 ? 'text-rose-600 dark:text-[#ff4d57]' : 'text-foreground',
                activeCls: controlsFilterRoom === '__UNATTACHED__' ? 'active-danger' : '',
            },
            {
                id: 'REVERTED',
                label: 'Đã hoàn tác',
                val: revertedCount,
                sub: 'Có thể thực thi lại an toàn',
                icon: 'undo-2',
                iconCls: 'text-muted-foreground',
                valCls: 'text-foreground',
                activeCls: controlsFilterStatus === 'REVERTED' ? 'active' : '',
            },
        ];

        kpiStripEl.innerHTML = kpis.map(k => `
            <button type="button" onclick="onControlsKpiClick('${k.id}')" class="controls-kpi-tile ${k.activeCls} px-3 py-2 flex items-center justify-between gap-2">
                <div class="min-w-0">
                    <div class="text-[11px] font-medium text-muted-foreground truncate">${escapeHtml(k.label)}</div>
                    <div class="text-lg font-bold font-mono leading-tight mt-0.5 ${k.valCls}">${k.val}</div>
                    <div class="text-[10px] font-mono text-muted-foreground truncate mt-0.5">${escapeHtml(k.sub)}</div>
                </div>
                <span class="shrink-0 ${k.iconCls}">${renderIcon(k.icon, 'w-4 h-4')}</span>
            </button>
        `).join('');
    }

    // Status Filter Chips (reflect active Room/Case/Action/Search scope when filtered)
    const scopedDecs = _filterDecisionsList(
        allDecs,
        'ALL',
        controlsFilterCase,
        controlsSearch,
        controlsFilterAction,
        controlsFilterRoom
    );
    const scopedActive = scopedDecs.filter(d => d.status === 'ACTIVE').length;
    const scopedPending = scopedDecs.filter(d => d.status === 'ACTIVE' && d.pending_revert_proposal).length;
    const scopedReverted = scopedDecs.filter(d => d.status === 'REVERTED').length;

    const statusChipsEl = document.getElementById('controls-status-chips');
    if (statusChipsEl) {
        statusChipsEl.innerHTML = [
            { id: 'ALL', label: `Tất cả (${scopedDecs.length})` },
            { id: 'PENDING', label: `Chờ duyệt (${scopedPending})` },
            { id: 'ACTIVE', label: `Active (${scopedActive})` },
            { id: 'REVERTED', label: `Reverted (${scopedReverted})` },
        ].map(ch => `
            <button type="button" onclick="setControlsStatusFilter('${ch.id}')" class="iris-lane-chip ${controlsFilterStatus === ch.id ? 'active' : ''}">
                ${escapeHtml(ch.label)}
            </button>
        `).join('');
    }

    // Grouping Mode Segmented Buttons
    ['case', 'target', 'flat'].forEach(m => {
        const btn = document.getElementById(`btn-controls-group-${m}`);
        if (!btn) return;
        const isAct = controlsGroupMode === m;
        btn.className = isAct
            ? 'px-2.5 py-1 rounded-md text-[11px] font-semibold bg-card text-foreground shadow-sm border border-border/80 transition'
            : 'px-2.5 py-1 rounded-md text-[11px] font-medium text-muted-foreground hover:text-foreground border border-transparent transition';
    });
    const toggleAllBtn = document.getElementById('btn-controls-toggle-groups');
    if (toggleAllBtn) {
        toggleAllBtn.classList.toggle('hidden', controlsGroupMode === 'flat');
    }

    // Queue Column Header & Footer Labels
    const qHeaderEl = document.getElementById('controls-queue-header-label');
    if (qHeaderEl) {
        qHeaderEl.textContent = controlsGroupMode === 'case'
            ? 'NHÓM THEO CASE'
            : (controlsGroupMode === 'target' ? 'NHÓM THEO HOST / MỤC TIÊU' : 'DANH SÁCH PHẲNG');
    }
    const qCountEl = document.getElementById('controls-queue-count-label');
    if (qCountEl) qCountEl.textContent = `${filtered.length} controls`;
    const qFooterEl = document.getElementById('controls-queue-footer-meta');
    if (qFooterEl) {
        qFooterEl.textContent = controlsGroupMode === 'flat'
            ? `${filtered.length} controls`
            : `${built.groups.length} nhóm · ${filtered.length} controls`;
    }

    // Render Queue List
    preserveScrollTop(queueEl, () => {
        if (filtered.length === 0) {
            queueEl.innerHTML = `
                <div class="p-10 text-center space-y-2.5">
                    <div class="flex h-10 w-10 mx-auto items-center justify-center rounded-xl border border-border bg-muted/40 text-muted-foreground">
                        ${renderIcon('scale', 'w-5 h-5')}
                    </div>
                    <div class="text-xs font-semibold text-foreground">Không có Control nào khớp bộ lọc</div>
                    <div class="text-[11px] text-muted-foreground">Thử đặt lại bộ lọc hoặc ban hành một Control mới.</div>
                    ${hasAnyFilter ? `<button type="button" onclick="resetControlsFilters()" class="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-border bg-card hover:bg-muted text-xs font-medium text-foreground transition">Đặt lại bộ lọc</button>` : ''}
                </div>
            `;
            return;
        }

        if (controlsGroupMode === 'flat') {
            queueEl.innerHTML = built.flatItems.map(d => _renderControlQueueItemHtml(d, {
                showRoomTag: true,
                showCaseLabel: true,
            })).join('');
            return;
        }

        queueEl.innerHTML = built.groups.map(g => {
            const hasPend = g.pendingCount > 0;
            const chevIcon = g.isExpanded ? 'chevron-down' : 'chevron-right';
            const grpToken = _registerControlGroupKey(g.key);
            const roomPill = g.roomId
                ? `<span class="px-1.5 py-0.2 rounded bg-card text-muted-foreground border border-border font-mono text-[10px]">${escapeHtml(g.roomId)}</span>`
                : (g.mode === 'case' && !g.isStandalone
                    ? '<span class="px-1.5 py-0.2 rounded bg-muted text-muted-foreground border border-border/70 font-mono text-[10px]">Global</span>'
                    : '');
            const verdictPill = g.verdict
                ? `<span class="px-1.5 py-0.2 rounded-full text-[9px] font-mono font-semibold border ${getVerdictChipClass(g.verdict)}">${escapeHtml(g.verdict)}</span>`
                : '';
            const countSummary = [
                g.pendingCount > 0 ? `<span class="px-1.5 py-0.2 rounded-full bg-amber-500/20 text-amber-800 dark:text-amber-200 border border-amber-500/40 font-mono text-[10px] font-bold">${g.pendingCount} chờ!</span>` : '',
                g.activeCount > 0 ? `<span class="px-1.5 py-0.2 rounded bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border border-emerald-500/30 font-mono text-[10px]">${g.activeCount} active</span>` : '',
                g.activeCount === 0 && g.revertedCount > 0 ? `<span class="px-1.5 py-0.2 rounded bg-muted text-muted-foreground border border-border font-mono text-[10px]">${g.revertedCount} reverted</span>` : '',
            ].filter(Boolean).join('');
            const jumpCaseBtn = g.caseId
                ? `<button type="button" onclick="event.stopPropagation(); openCaseFromAsset('${escapeHtml(g.caseId)}')" title="Mở hồ sơ ${escapeHtml(g.caseId)}" class="shrink-0 p-1 rounded hover:bg-card text-muted-foreground hover:text-cyan-600 dark:hover:text-cyan-300 transition">${renderIcon('arrow-up-right', 'w-3.5 h-3.5')}</button>`
                : '';

            const itemsHtml = g.isExpanded
                ? `<div class="divide-y divide-border/70">${g.items.map(d => _renderControlQueueItemHtml(d, {
                    showRoomTag: g.mode === 'target',
                    showCaseLabel: g.mode === 'target',
                })).join('')}</div>`
                : '';

            return `
                <div>
                    <div onclick="toggleControlGroupByToken('${grpToken}')" class="control-group-header ${hasPend ? 'has-pending' : ''} ${g.isRevertedOnly ? 'is-reverted-only' : ''} px-3 py-2 flex items-start justify-between gap-2">
                        <div class="flex items-start gap-2 min-w-0 flex-1">
                            <span class="mt-0.5 text-muted-foreground">${renderIcon(chevIcon, 'w-3.5 h-3.5')}</span>
                            <div class="min-w-0 flex-1">
                                <div class="flex flex-wrap items-center gap-1.5">
                                    <span class="font-mono text-[11px] font-bold ${g.isStandalone ? 'text-rose-600 dark:text-rose-300' : 'text-cyan-700 dark:text-cyan-300'}">${escapeHtml(g.badge)}</span>
                                    ${verdictPill}
                                    ${roomPill}
                                </div>
                                <div class="text-[11px] text-foreground/90 truncate mt-0.5" title="${escapeHtml(g.title)}">${escapeHtml(g.title)}</div>
                                ${g.sub ? `<div class="text-[10px] font-mono text-muted-foreground truncate">${escapeHtml(g.sub)}</div>` : ''}
                            </div>
                        </div>
                        <div class="flex items-center gap-1 shrink-0 mt-0.5">
                            ${countSummary}
                            ${jumpCaseBtn}
                        </div>
                    </div>
                    ${itemsHtml}
                </div>
            `;
        }).join('');
    });

    // Render Right Detail Inspector
    const selectedDec = filtered.find(d => d.id === controlsSelectedDecisionId) || null;
    const detailSig = selectedDec
        ? JSON.stringify({
            dec: selectedDec,
            auditCount: (cachedControlAuditLogs || []).filter(
                log => log.decision_id === selectedDec.id || (selectedDec.control_key && log.control_key === selectedDec.control_key)
            ).length,
            roomsCount: (cachedRoomsData || []).length,
        })
        : `EMPTY:${filtered.length}`;
    if (force || (detailSig !== lastControlsDetailSignature && !hasActiveTextSelection(detailEl))) {
        const prevId = detailEl.dataset.decId || '';
        const nextId = selectedDec ? selectedDec.id : '';
        const prevScroll = prevId === nextId ? detailEl.scrollTop : 0;
        lastControlsDetailSignature = detailSig;
        detailEl.innerHTML = _renderDecisionDetailPanel(selectedDec, null, { compact: false });
        detailEl.dataset.decId = nextId;
        detailEl.scrollTop = prevScroll;
    }
}

// -------------------- KEYBOARD SHORTCUTS (J/K STEPPING & / SEARCH) --------------------

if (typeof document !== 'undefined' && document.addEventListener) {
    document.addEventListener('keydown', function (e) {
        if (typeof activeView === 'undefined' || activeView !== 'controls') return;
        if (e.ctrlKey || e.metaKey || e.altKey) return;
        const t = e.target;
        const tag = t && t.tagName ? t.tagName.toUpperCase() : '';
        if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || (t && t.isContentEditable)) {
            return;
        }
        if (e.key === 'j' || e.key === 'J') {
            e.preventDefault();
            stepAdjacentControlDecision(1);
        } else if (e.key === 'k' || e.key === 'K') {
            e.preventDefault();
            stepAdjacentControlDecision(-1);
        } else if (e.key === '/') {
            e.preventDefault();
            document.getElementById('controls-search')?.focus();
        }
    });
}
