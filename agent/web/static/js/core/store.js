// ================= CENTRAL FRONTEND STORE & CACHES =================

let activeView = 'dashboard';
let sidebarCollapsed = false;

const VIEW_META = {
    dashboard: { title: 'Dashboard', sectionId: 'view-dashboard', fullBleed: false },
    cases: { title: 'Cases', sectionId: 'view-cases', fullBleed: false },
    alerts: { title: 'Alerts', sectionId: 'view-alerts', fullBleed: true },
    controls: { title: 'Controls & Approvals', sectionId: 'view-controls', fullBleed: true },
    rooms: { title: 'Contingency Rooms', sectionId: 'view-rooms', fullBleed: false },
    assets: { title: 'Asset Manager', sectionId: 'view-assets', fullBleed: false },
    misp: { title: 'MISP Threat Vault', sectionId: 'view-misp', fullBleed: false },
};

// Cases cache & drill-down state
let cachedCasesData = { cases: [], parent_incidents: [] };
const expandedCaseIds = new Set();
const openGraphCaseIds = new Set();
let lastCasesRenderSignature = '';
let lastCaseDetailRenderSignature = '';
let selectedCaseId = '';
let activeCaseTab = 'summary';
let casePage = 1;
let casePageSize = 25;
let showParentIncidentsBar = false;
const caseNoteDrafts = {};
const caseDateGroupToggles = {};

// Alerts cache & drill-down state
const ALERTS_LAST_SEEN_TS_KEY = 'soc_alerts_last_seen_ts';
const ALERTS_LAST_SEEN_IDS_KEY = 'soc_alerts_last_seen_ids';
let alertsLastSeenTs = 0;
let alertsSeenAtCutoffIds = new Set();
let selectedAlertId = '';
let alertBackContext = null;
let alertPage = 1;
let alertPageSize = 25;
let alertViewMode = 'split';
let alertQuickQueue = 'OPEN';
let alertSortBy = 'time_desc';
let alertFilterPanelOpen = false;
let activeAlertDetailTab = 'overview';
let alertRawMode = 'raw';
const alertRawExpanded = {};
const alertDrafts = {};
let lastAlertsRenderSignature = '';
let lastAlertsQueueSignature = '';
let lastAlertDetailRenderSignature = '';

// MISP state
let mispSearchTimeout = null;

// Assets cache
let cachedAssetsData = [];
let lastAssetsRenderSignature = '';

// Contingency Rooms cache & Master-Detail state
let cachedRoomsData = [];
let cachedTacticalDecisions = [];
let cachedControlAuditLogs = [];
let selectedRoomId = '';
let draggedCaseId = '';
let lastRoomsRenderSignature = '';
let lastRoomSelectSignature = '';
let lastRoomChatSignature = '';
let lastStreamDecisionSignature = '';
let lastMasterDecisionsSignature = '';
let lastMasterDetailSignature = '';
let roomsViewMode = 'list';
let roomsListFilterState = '';
let roomsListSearch = '';
let roomsArchivedExpanded = false;
let isEditingRoomName = false;
let activeRoomSubTab = 'board';
let streamDecisionPanelOpen = true;
let streamSelectedDecisionId = '';
let selectedDecisionId = '';
let decisionFilterStatus = 'ALL';
let decisionFilterCaseId = '';
let decisionSearch = '';
let roomAvailableCasesSearch = '';
let roomStreamSearch = '';
const roomStreamLanes = { COMMANDER: true, AI_AGENT: true, SYSTEM: true };

// Controls & Approvals global workspace state
let controlsGroupMode = 'case'; // 'case' | 'target' | 'flat'
const controlsGroupToggles = {};
let controlsFilterStatus = 'ALL';
let controlsFilterAction = '';
let controlsFilterRoom = '';
let controlsFilterCase = '';
let controlsSearch = '';
let controlsSelectedDecisionId = '';
let lastControlsRenderSignature = '';
let lastControlsDetailSignature = '';
let lastControlsFilterOptionsSignature = '';

// Dashboard live-render signatures & polling mutex
let lastDashboardWaveSignature = '';
let lastDashboardStatsSignature = '';
let lastDashboardStreamSignature = '';
let lastDashboardDecisionsSignature = '';
let isStateRefreshing = false;
let lastDashboardState = null;
