// ================= MAIN ENTRY POINT & LIVE POLLING =================

function loadAlertsSeenState() {
    try {
        const rawTs = localStorage.getItem(ALERTS_LAST_SEEN_TS_KEY);
        const parsedTs = rawTs ? parseFloat(rawTs) : 0;
        const maxFutureSec = (Date.now() / 1000) + 300;
        alertsLastSeenTs = (Number.isFinite(parsedTs) && parsedTs > 0 && parsedTs <= maxFutureSec)
            ? parsedTs
            : 0;

        const rawIds = localStorage.getItem(ALERTS_LAST_SEEN_IDS_KEY);
        const parsedIds = rawIds ? JSON.parse(rawIds) : [];
        alertsSeenAtCutoffIds = Array.isArray(parsedIds)
            ? new Set(parsedIds.map(x => String(x || '').trim()).filter(Boolean).slice(0, 100))
            : new Set();
    } catch (e) {
        alertsLastSeenTs = 0;
        alertsSeenAtCutoffIds = new Set();
    }
}

function _persistAlertsSeenState() {
    try {
        localStorage.setItem(ALERTS_LAST_SEEN_TS_KEY, String(alertsLastSeenTs || 0));
        localStorage.setItem(
            ALERTS_LAST_SEEN_IDS_KEY,
            JSON.stringify(Array.from(alertsSeenAtCutoffIds || []).slice(0, 100))
        );
    } catch (e) {}
}

function computeAlertBadgeStats(casesList = cachedCasesData.cases || [], nowMs = Date.now()) {
    const todayStartSec = getVnStartOfTodayTsSec(nowMs);
    let unreadTodayCount = 0;
    let todayCount = 0;
    let totalCount = 0;

    (casesList || []).forEach(c => {
        if (!c || typeof c !== 'object') return;
        const isCaseClosed = String(c.status || '').toUpperCase() === 'CLOSED';
        const inc = c.incident_alerts || [];
        inc.forEach((a, idx) => {
            if (!a || typeof a !== 'object') return;
            totalCount++;

            const ts = getAlertTimestampSec(a, c);
            const aid = a.alert_id || `${c.id}#${idx + 1}`;
            const triage = String(a.triage_status || 'NEW').toUpperCase();

            if (ts >= todayStartSec || (ts <= 0 && !isCaseClosed)) {
                todayCount++;
            }

            if (triage === 'CLOSED' || triage === 'FALSE_POSITIVE') {
                return;
            }

            // Daily reset: previous days' alerts do not count toward today's unread bubble
            if (ts > 0 && ts < todayStartSec) {
                return;
            }
            if (ts <= 0 && (isCaseClosed || alertsSeenAtCutoffIds.has(aid))) {
                return;
            }

            // Seen reset: alerts at or before the seen watermark are already viewed
            if (ts > 0) {
                if (ts < alertsLastSeenTs) return;
                if (ts === alertsLastSeenTs && alertsSeenAtCutoffIds.has(aid)) return;
            }

            unreadTodayCount++;
        });
    });

    return { unreadTodayCount, todayCount, totalCount };
}

function markAlertsAsSeen(casesList = cachedCasesData.cases || [], nowMs = Date.now()) {
    const todayStartSec = getVnStartOfTodayTsSec(nowMs);
    const list = Array.isArray(casesList) ? casesList : [];
    let maxTs = 0;
    const alertEntries = [];

    list.forEach(c => {
        if (!c || typeof c !== 'object') return;
        const isCaseClosed = String(c.status || '').toUpperCase() === 'CLOSED';
        (c.incident_alerts || []).forEach((a, idx) => {
            if (!a || typeof a !== 'object') return;
            const ts = getAlertTimestampSec(a, c);
            const aid = a.alert_id || `${c.id}#${idx + 1}`;
            if (ts > maxTs) maxTs = ts;
            alertEntries.push({ ts, aid, isCaseClosed });
        });
    });

    const prevTs = Number(alertsLastSeenTs || 0);
    const nextTs = Math.max(prevTs, todayStartSec, maxTs);
    const nextCutoffIds = alertEntries
        .filter(item => (item.ts > 0 && item.ts === nextTs) || (item.ts <= 0 && !item.isCaseClosed))
        .map(item => item.aid);

    if (nextTs > prevTs) {
        if (list.length > 0) {
            alertsSeenAtCutoffIds = new Set(nextCutoffIds.slice(0, 100));
        }
    } else if (nextCutoffIds.length > 0) {
        const merged = new Set(alertsSeenAtCutoffIds || []);
        nextCutoffIds.forEach(id => merged.add(id));
        alertsSeenAtCutoffIds = new Set(Array.from(merged).slice(-100));
    }

    alertsLastSeenTs = nextTs;
    _persistAlertsSeenState();
    updateSidebarBadges(nowMs);
}

function updateSidebarBadges(nowMs = Date.now()) {
    const cases = cachedCasesData.cases || [];
    const openCaseCount = cases.filter(c => String(c.status || '').toUpperCase() !== 'CLOSED').length;
    const caseCountBadge = document.getElementById('btn-case-count');
    if (caseCountBadge) {
        const nextCaseTxt = formatCompactBadgeCount(openCaseCount, 99);
        const nextCaseTitle = `${openCaseCount} case đang mở (Tổng: ${cases.length})`;
        if (caseCountBadge.textContent !== nextCaseTxt) caseCountBadge.textContent = nextCaseTxt;
        if (caseCountBadge.title !== nextCaseTitle) caseCountBadge.title = nextCaseTitle;
    }

    const { unreadTodayCount, todayCount, totalCount } = computeAlertBadgeStats(cases, nowMs);
    const alertCountBadge = document.getElementById('btn-alert-count');
    if (alertCountBadge) {
        const nextAlertTxt = formatCompactBadgeCount(unreadTodayCount, 99);
        const nextAlertCls = unreadTodayCount > 0
            ? 'sidebar-badge shrink-0 whitespace-nowrap px-1.5 py-0.5 rounded-full font-mono text-[10px] font-semibold bg-blue-500/15 text-blue-600 dark:text-blue-300 border border-blue-500/25'
            : 'sidebar-badge shrink-0 whitespace-nowrap px-1.5 py-0.5 rounded-full font-mono text-[10px] font-medium bg-muted/70 text-muted-foreground border border-border';
        const nextAlertTitle = unreadTodayCount > 0
            ? `${unreadTodayCount} cảnh báo chưa xem hôm nay (${todayCount} hôm nay · ${totalCount} tổng)`
            : `Đã xem hết cảnh báo hôm nay (${todayCount} hôm nay · ${totalCount} tổng)`;
        if (alertCountBadge.textContent !== nextAlertTxt) alertCountBadge.textContent = nextAlertTxt;
        if (alertCountBadge.className !== nextAlertCls) alertCountBadge.className = nextAlertCls;
        if (alertCountBadge.title !== nextAlertTitle) alertCountBadge.title = nextAlertTitle;
    }

    const assetsList = cachedAssetsData || [];
    const assetCountBadge = document.getElementById('btn-asset-count');
    if (assetCountBadge) {
        const nextAssetTxt = formatCompactBadgeCount(assetsList.length, 99);
        const nextAssetTitle = `${assetsList.length} tài sản đã giám sát`;
        if (assetCountBadge.textContent !== nextAssetTxt) assetCountBadge.textContent = nextAssetTxt;
        if (assetCountBadge.title !== nextAssetTitle) assetCountBadge.title = nextAssetTitle;
    }

    const roomsList = cachedRoomsData || [];
    const openRoomCount = roomsList.filter(r => String(r.status || 'OPEN').toUpperCase() !== 'ARCHIVED').length;
    const roomCountBadge = document.getElementById('btn-room-count');
    if (roomCountBadge) {
        const nextRoomTxt = formatCompactBadgeCount(openRoomCount, 99);
        const nextRoomTitle = `${openRoomCount} phòng đang mở (Tổng: ${roomsList.length})`;
        if (roomCountBadge.textContent !== nextRoomTxt) roomCountBadge.textContent = nextRoomTxt;
        if (roomCountBadge.title !== nextRoomTitle) roomCountBadge.title = nextRoomTitle;
    }

    const activeControlsCnt = (cachedTacticalDecisions || []).filter(d => d.status === 'ACTIVE').length;
    const pendingControlsCnt = (cachedTacticalDecisions || []).filter(d => d.status === 'ACTIVE' && d.pending_revert_proposal).length;
    const controlsCountBadge = document.getElementById('btn-controls-count');
    if (controlsCountBadge) {
        const nextTxt = pendingControlsCnt > 0
            ? `${formatCompactBadgeCount(pendingControlsCnt, 99)} chờ`
            : formatCompactBadgeCount(activeControlsCnt, 99);
        const nextCls = pendingControlsCnt > 0
            ? 'sidebar-badge shrink-0 whitespace-nowrap px-1.5 py-0.5 rounded-full font-mono text-[10px] font-bold bg-amber-500/20 text-amber-700 dark:text-amber-300 border border-amber-500/45'
            : 'sidebar-badge shrink-0 whitespace-nowrap px-1.5 py-0.5 rounded-full font-mono text-[10px] font-semibold bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border border-emerald-500/25';
        const nextControlsTitle = `${pendingControlsCnt} chờ duyệt · ${activeControlsCnt} đang hiệu lực`;
        if (controlsCountBadge.textContent !== nextTxt) controlsCountBadge.textContent = nextTxt;
        if (controlsCountBadge.className !== nextCls) controlsCountBadge.className = nextCls;
        if (controlsCountBadge.title !== nextControlsTitle) controlsCountBadge.title = nextControlsTitle;
    }
    const dashPendingPill = document.getElementById('dash-controls-pending-pill');
    if (dashPendingPill) {
        dashPendingPill.classList.toggle('hidden', pendingControlsCnt === 0);
        if (pendingControlsCnt > 0) {
            dashPendingPill.textContent = `${formatCompactBadgeCount(pendingControlsCnt, 99)} chờ duyệt`;
        }
    }
}

async function refresh(opts = {}) {
    if (!opts.force && typeof document !== 'undefined' && document.hidden) return;
    if (isStateRefreshing) return;
    isStateRefreshing = true;
    try {
        const res = await fetch('/api/state', { cache: 'no-store' });
        if (!res.ok) throw new Error('HTTP ' + res.status);
        const data = await res.json();

        cachedCasesData = {
            cases: data.cases || [],
            parent_incidents: data.parent_incidents || []
        };
        cachedAssetsData = data.assets || [];
        cachedRoomsData = data.contingency_rooms || [];
        cachedTacticalDecisions = data.tactical_decisions || [];
        cachedControlAuditLogs = data.control_audit_logs || [];
        lastDashboardState = data;

        if (
            activeView === 'alerts'
            && !(typeof document !== 'undefined' && document.hidden)
            && (cachedCasesData.cases || []).length > 0
        ) {
            markAlertsAsSeen(cachedCasesData.cases);
        } else {
            updateSidebarBadges();
        }

        try {
            if (activeView === 'dashboard') {
                renderDashboardWave(data);
                renderDashboardStreamAndVerdicts(data);
            } else if (activeView === 'cases') {
                renderCasesFromCache();
            } else if (activeView === 'alerts' && typeof renderAlertsFromCache === 'function') {
                renderAlertsFromCache();
            } else if (activeView === 'controls' && typeof renderControlsFromCache === 'function') {
                renderControlsFromCache();
            } else if (activeView === 'assets') {
                renderAssetsFromCache();
            } else if (activeView === 'rooms') {
                renderContingencyRoomsFromCache();
            }
        } catch (renderErr) {
            console.error('Lỗi render view ' + activeView + ':', renderErr);
        }
    } catch (err) {
        console.error("Lỗi cập nhật trạng thái:", err);
    } finally {
        isStateRefreshing = false;
    }
}

(function initAppShell() {
    initLucideStaticIcons();
    updateThemeButton();
    updateSidebarClock();
    setInterval(updateSidebarClock, 1000);

    try {
        if (localStorage.getItem('soc_sidebar_collapsed') === '1') {
            sidebarCollapsed = true;
            document.getElementById('app-sidebar')?.classList.add('sidebar-collapsed');
        }
        const savedSubTab = localStorage.getItem('soc_room_subtab');
        if (savedSubTab === 'decisions') {
            activeRoomSubTab = 'stream';
            streamDecisionPanelOpen = true;
        } else if (savedSubTab) {
            activeRoomSubTab = (savedSubTab === 'all') ? 'board' : savedSubTab;
        }
        const savedControlsGroup = localStorage.getItem('soc_controls_group_mode');
        if (savedControlsGroup && ['case', 'target', 'flat'].includes(savedControlsGroup)) {
            controlsGroupMode = savedControlsGroup;
        }
        const savedView = localStorage.getItem('soc_active_view');
        if (savedView && VIEW_META[savedView]) activeView = savedView;
    } catch (e) {}

    document.addEventListener('visibilitychange', () => {
        if (!document.hidden) refresh({ force: true });
    });

    loadAlertsSeenState();
    setRoomSubTab(activeRoomSubTab);
    switchView(activeView);
    refresh({ force: true });
    setInterval(refresh, 2000);
})();
