// ================= APP SHELL: THEME, SIDEBAR & NAVIGATION =================

function updateThemeButton() {
    const isDark = document.documentElement.classList.contains('dark');
    const iconEl = document.getElementById('theme-toggle-icon');
    const lblEl = document.getElementById('theme-toggle-label');
    if (iconEl) iconEl.innerHTML = renderIcon(isDark ? 'moon' : 'sun', 'w-3.5 h-3.5');
    if (lblEl) lblEl.textContent = isDark ? 'Dark' : 'Light';
}

function toggleTheme() {
    const root = document.documentElement;
    const willDark = !root.classList.contains('dark');
    root.classList.toggle('dark', willDark);
    try {
        localStorage.setItem('soc_theme', willDark ? 'dark' : 'light');
    } catch (e) {}
    updateThemeButton();
}

function toggleSidebarCollapse() {
    sidebarCollapsed = !sidebarCollapsed;
    const sb = document.getElementById('app-sidebar');
    if (sb) {
        sb.classList.toggle('sidebar-collapsed', sidebarCollapsed);
    }
    try {
        localStorage.setItem('soc_sidebar_collapsed', sidebarCollapsed ? '1' : '0');
    } catch (e) {}
}

function toggleMobileSidebar(forceOpen) {
    const sb = document.getElementById('app-sidebar');
    const bd = document.getElementById('mobile-sidebar-backdrop');
    if (!sb || !bd) return;
    const open = (typeof forceOpen === 'boolean') ? forceOpen : sb.classList.contains('-translate-x-full');
    sb.classList.toggle('-translate-x-full', !open);
    bd.classList.toggle('hidden', !open);
}

function switchView(viewName, opts = {}) {
    if (!VIEW_META[viewName]) viewName = 'dashboard';
    activeView = viewName;
    try {
        localStorage.setItem('soc_active_view', viewName);
    } catch (e) {}

    if (viewName === 'cases' && !opts.preserveDetail) {
        selectedCaseId = '';
    }
    if (viewName === 'alerts' && !opts.preserveDetail) {
        selectedAlertId = '';
        alertBackContext = null;
    }
    if (viewName === 'alerts' && typeof markAlertsAsSeen === 'function') {
        markAlertsAsSeen();
    }
    if (viewName === 'rooms' && !opts.preserveDetail) {
        roomsViewMode = 'list';
        isEditingRoomName = false;
    }
    if (viewName === 'controls' && !opts.preserveDetail) {
        if (typeof resetControlsFilters === 'function') {
            resetControlsFilters({ skipRender: true });
        }
        controlsSelectedDecisionId = '';
    }

    const mainEl = document.getElementById('app-main');
    const isFullBleed = Boolean(VIEW_META[viewName]?.fullBleed);
    if (mainEl) {
        if (isFullBleed) {
            mainEl.classList.remove('p-4', 'sm:p-5', 'space-y-5');
            mainEl.classList.add('p-0', 'flex', 'flex-col', 'lg:overflow-hidden');
        } else {
            mainEl.classList.remove('p-0', 'flex', 'flex-col', 'lg:overflow-hidden');
            mainEl.classList.add('p-4', 'sm:p-5', 'space-y-5', 'overflow-y-auto');
        }
    }

    Object.keys(VIEW_META).forEach(k => {
        const sec = document.getElementById(VIEW_META[k].sectionId);
        if (sec) sec.classList.toggle('hidden', k !== viewName);
    });

    document.querySelectorAll('.sidebar-nav-btn').forEach(btn => {
        const isAct = btn.getAttribute('data-view') === viewName;
        btn.classList.toggle('bg-slate-900', isAct);
        btn.classList.toggle('text-white', isAct);
        btn.classList.toggle('dark:bg-amber-500/15', isAct);
        btn.classList.toggle('dark:text-amber-400', isAct);
        btn.classList.toggle('shadow-sm', isAct);
        btn.classList.toggle('text-sidebar-foreground', !isAct);
        btn.classList.toggle('hover:bg-sidebar-hover', !isAct);
        btn.classList.toggle('hover:text-foreground', !isAct);
    });

    const topTitle = document.getElementById('topbar-view-title');
    if (topTitle) {
        if (viewName === 'cases' && selectedCaseId) {
            topTitle.textContent = `Cases / ${selectedCaseId}`;
        } else if (viewName === 'alerts' && selectedAlertId) {
            topTitle.textContent = `Alerts / ${selectedAlertId}`;
        } else if (viewName === 'controls' && controlsSelectedDecisionId) {
            topTitle.textContent = `Controls & Approvals / ${controlsSelectedDecisionId}`;
        } else if (viewName === 'rooms' && roomsViewMode === 'detail' && selectedRoomId) {
            topTitle.textContent = `Contingency Rooms / ${selectedRoomId}`;
        } else {
            topTitle.textContent = VIEW_META[viewName].title;
        }
    }

    try {
        if (viewName === 'dashboard' && lastDashboardState) {
            renderDashboardWave(lastDashboardState);
            renderDashboardStreamAndVerdicts(lastDashboardState);
        } else if (viewName === 'cases') renderCasesFromCache(false);
        else if (viewName === 'alerts' && typeof renderAlertsFromCache === 'function') renderAlertsFromCache(false);
        else if (viewName === 'controls' && typeof renderControlsFromCache === 'function') renderControlsFromCache(false);
        else if (viewName === 'assets') renderAssetsFromCache(false);
        else if (viewName === 'rooms') renderContingencyRoomsFromCache(false);
        else if (viewName === 'misp') loadMispIocs();
    } catch (err) {
        console.error('Lỗi chuyển tab ' + viewName + ':', err);
    }

    toggleMobileSidebar(false);
}

function toggleMispPanel() { switchView('misp'); }
function toggleCasePanel() { switchView('cases'); }
function toggleAlertPanel() { switchView('alerts'); }
function toggleControlsPanel() { switchView('controls'); }
function toggleAssetPanel() { switchView('assets'); }
function toggleRoomPanel(forceOpen = null) {
    if (forceOpen === false) switchView('dashboard');
    else switchView('rooms');
}

function updateSidebarClock() {
    const el = document.getElementById('sidebar-clock');
    if (!el) return;
    const now = new Date();
    el.textContent = now.toLocaleDateString('vi-VN') + ' · ' + now.toLocaleTimeString('vi-VN', { hour12: false });
}

function onGlobalSearchInput() {
    const val = (document.getElementById('global-search-input')?.value || '').trim();
    if (activeView === 'cases') {
        const cSearch = document.getElementById('case-search');
        if (cSearch) cSearch.value = val;
        casePage = 1;
        renderCasesFromCache(true);
    } else if (activeView === 'alerts') {
        const aSearch = document.getElementById('alert-search');
        if (aSearch) aSearch.value = val;
        alertPage = 1;
        if (typeof renderAlertsFromCache === 'function') renderAlertsFromCache(true);
    } else if (activeView === 'controls') {
        const ctlSearch = document.getElementById('controls-search');
        if (ctlSearch) ctlSearch.value = val;
        if (typeof onControlsFilterChange === 'function') onControlsFilterChange();
    } else if (activeView === 'assets') {
        const aSearch = document.getElementById('asset-search');
        if (aSearch) aSearch.value = val;
        renderAssetsFromCache(true);
    } else if (activeView === 'misp') {
        const mSearch = document.getElementById('misp-search');
        if (mSearch) mSearch.value = val;
        onMispSearchInput();
    } else if (activeView === 'rooms') {
        if (roomsViewMode === 'list') {
            const rlSearch = document.getElementById('rooms-list-search');
            if (rlSearch) rlSearch.value = val;
            if (typeof onRoomsListFilterChange === 'function') onRoomsListFilterChange();
        } else if (activeRoomSubTab === 'cases') {
            const rcSearch = document.getElementById('room-cases-avail-search');
            if (rcSearch) rcSearch.value = val;
            if (typeof onRoomAvailableCasesSearch === 'function') onRoomAvailableCasesSearch();
        } else {
            const rSearch = document.getElementById('room-stream-search');
            if (rSearch) rSearch.value = val;
            if (typeof onRoomStreamSearch === 'function') onRoomStreamSearch();
        }
    }
}

function onGlobalSearchKeydown(e) {
    if (e.key === 'Enter' && activeView === 'dashboard') {
        const val = (document.getElementById('global-search-input')?.value || '').trim();
        const cSearch = document.getElementById('case-search');
        if (cSearch) cSearch.value = val;
        switchView('cases');
    }
}

document.addEventListener('keydown', function (e) {
    if ((e.ctrlKey || e.metaKey) && e.key === '/') {
        e.preventDefault();
        document.getElementById('global-search-input')?.focus();
    }
});
