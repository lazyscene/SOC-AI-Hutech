// ================= CENTRAL FRONTEND STORE & CACHES =================

let activeView = 'dashboard';
let sidebarCollapsed = false;

const VIEW_META = {
    dashboard: { title: 'Dashboard', sectionId: 'view-dashboard' },
    cases: { title: 'Cases', sectionId: 'view-cases' },
    alerts: { title: 'Alerts', sectionId: 'view-alerts' },
    rooms: { title: 'Contingency Rooms', sectionId: 'view-rooms' },
    assets: { title: 'Asset Manager', sectionId: 'view-assets' },
    misp: { title: 'MISP Threat Vault', sectionId: 'view-misp' },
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

// Alerts cache & drill-down state
let selectedAlertId = '';
let alertBackContext = null;
let alertPage = 1;
let alertPageSize = 25;
const alertRawExpanded = {};
const alertDrafts = {};
let lastAlertsRenderSignature = '';
let lastAlertDetailRenderSignature = '';

// MISP state
let mispSearchTimeout = null;

// Assets cache
let cachedAssetsData = [];
let lastAssetsRenderSignature = '';

// Contingency Rooms cache
let cachedRoomsData = [];
let cachedTacticalDecisions = [];
let selectedRoomId = '';
let draggedCaseId = '';
let lastRoomsRenderSignature = '';
let lastRoomSelectSignature = '';
let activeRoomSubTab = 'all';
let roomStreamSearch = '';
const roomStreamLanes = { COMMANDER: true, AI_AGENT: true, SYSTEM: true };
