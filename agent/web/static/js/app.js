// ================= MAIN ENTRY POINT & LIVE POLLING =================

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

        const openCaseCount = cachedCasesData.cases.filter(c => c.status !== 'CLOSED').length;
        const caseCountBadge = document.getElementById('btn-case-count');
        if (caseCountBadge && caseCountBadge.innerText !== String(openCaseCount)) caseCountBadge.innerText = openCaseCount;
        const totalAlertCount = cachedCasesData.cases.reduce((acc, c) => acc + ((c.incident_alerts || []).length), 0);
        const alertCountBadge = document.getElementById('btn-alert-count');
        if (alertCountBadge && alertCountBadge.innerText !== String(totalAlertCount)) alertCountBadge.innerText = totalAlertCount;
        const assetCountBadge = document.getElementById('btn-asset-count');
        if (assetCountBadge && assetCountBadge.innerText !== String(cachedAssetsData.length)) assetCountBadge.innerText = cachedAssetsData.length;
        const roomCountBadge = document.getElementById('btn-room-count');
        if (roomCountBadge && roomCountBadge.innerText !== String(cachedRoomsData.length)) roomCountBadge.innerText = cachedRoomsData.length;

        const activeControlsCnt = (cachedTacticalDecisions || []).filter(d => d.status === 'ACTIVE').length;
        const pendingControlsCnt = (cachedTacticalDecisions || []).filter(d => d.status === 'ACTIVE' && d.pending_revert_proposal).length;
        const controlsCountBadge = document.getElementById('btn-controls-count');
        if (controlsCountBadge) {
            const nextTxt = pendingControlsCnt > 0 ? `${pendingControlsCnt} chờ` : String(activeControlsCnt);
            const nextCls = pendingControlsCnt > 0
                ? 'sidebar-badge px-1.5 py-0.5 rounded-full font-mono text-[10px] font-bold bg-amber-500/20 text-amber-700 dark:text-amber-300 border border-amber-500/45'
                : 'sidebar-badge px-1.5 py-0.5 rounded-full font-mono text-[10px] font-semibold bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border border-emerald-500/25';
            if (controlsCountBadge.innerText !== nextTxt) controlsCountBadge.innerText = nextTxt;
            if (controlsCountBadge.className !== nextCls) controlsCountBadge.className = nextCls;
        }
        const dashPendingPill = document.getElementById('dash-controls-pending-pill');
        if (dashPendingPill) {
            dashPendingPill.classList.toggle('hidden', pendingControlsCnt === 0);
            if (pendingControlsCnt > 0) {
                dashPendingPill.textContent = `${pendingControlsCnt} chờ duyệt`;
            }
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

    setRoomSubTab(activeRoomSubTab);
    switchView(activeView);
    refresh({ force: true });
    setInterval(refresh, 2000);
})();
