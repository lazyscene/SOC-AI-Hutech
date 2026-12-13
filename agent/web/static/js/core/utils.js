// ================= SHARED UTILITIES =================

function escapeHtml(text) {
    if (text === null || text === undefined) return '';
    const map = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;' };
    return text.toString().replace(/[&<>"']/g, m => map[m]);
}

function _toLucidePascalName(name) {
    if (!name) return '';
    return String(name).replace(/(^|[-_])([a-z0-9])/gi, (_, __, ch) => ch.toUpperCase());
}

/**
 * Render a Lucide icon synchronously as an inline SVG string using the bundled
 * `window.lucide.icons` registry, avoiding repeated full-DOM scans on polling ticks.
 */
function renderIcon(name, cls = 'w-3.5 h-3.5', extraAttrs = '') {
    const icons = typeof window !== 'undefined' && window.lucide && window.lucide.icons;
    const key = _toLucidePascalName(name);
    const nodes = icons && icons[key];
    if (!Array.isArray(nodes)) {
        return `<span class="inline-block ${escapeHtml(cls)}" aria-hidden="true"></span>`;
    }
    const inner = nodes.map(([tag, attrs]) => {
        const attrStr = Object.entries(attrs || {})
            .map(([k, v]) => `${escapeHtml(k)}="${escapeHtml(v)}"`)
            .join(' ');
        return `<${escapeHtml(tag)} ${attrStr}></${escapeHtml(tag)}>`;
    }).join('');
    const classAttr = escapeHtml(`lucide lucide-${name} shrink-0 ${cls}`.trim());
    const extra = extraAttrs ? ` ${extraAttrs}` : '';
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" class="${classAttr}"${extra}>${inner}</svg>`;
}

function initLucideStaticIcons(root) {
    if (typeof window !== 'undefined' && window.lucide && typeof window.lucide.createIcons === 'function') {
        window.lucide.createIcons(root ? { root } : undefined);
    }
}

const _copyValueRegistry = Object.create(null);
let _copyRegistrySeq = 0;

function registerCopyValue(text) {
    const key = `cp_${++_copyRegistrySeq}`;
    _copyValueRegistry[key] = (text === null || text === undefined) ? '' : String(text);
    if (_copyRegistrySeq > 2000) {
        const keys = Object.keys(_copyValueRegistry);
        for (let i = 0; i < keys.length - 500; i++) {
            delete _copyValueRegistry[keys[i]];
        }
    }
    return key;
}

function copyRegisteredValue(key, btnEl) {
    const val = _copyValueRegistry[key];
    if (val === undefined) return;
    copyTextWithFeedback(val, btnEl);
}

function copyTextWithFeedback(text, btnEl) {
    const str = (text === null || text === undefined) ? '' : String(text);
    const showDone = () => {
        if (!btnEl) return;
        const origHtml = btnEl.dataset.origHtml || btnEl.innerHTML;
        btnEl.dataset.origHtml = origHtml;
        btnEl.innerHTML = renderIcon('check', 'w-3 h-3 text-emerald-500');
        setTimeout(() => {
            if (btnEl && btnEl.dataset.origHtml) {
                btnEl.innerHTML = btnEl.dataset.origHtml;
            }
        }, 1200);
    };

    if (typeof navigator !== 'undefined' && navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(str).then(showDone).catch(() => {
            _fallbackCopyText(str);
            showDone();
        });
    } else {
        _fallbackCopyText(str);
        showDone();
    }
}

function _fallbackCopyText(str) {
    try {
        const ta = document.createElement('textarea');
        ta.value = str;
        ta.setAttribute('readonly', '');
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        document.body.removeChild(ta);
    } catch (e) {}
}

function getSeverityChipClass(sev) {
    const s = String(sev || 'LOW').toUpperCase();
    if (s === 'CRITICAL') return 'bg-rose-500/15 text-rose-700 border-rose-500/30 dark:bg-red-600/85 dark:text-white dark:border-red-400/80';
    if (s === 'HIGH') return 'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30';
    if (s === 'MEDIUM') return 'bg-yellow-500/15 text-yellow-700 dark:text-yellow-300 border-yellow-500/30';
    return 'bg-blue-500/10 text-blue-700 dark:text-blue-300 border-blue-500/25';
}

function getLevelMeta(level) {
    const lvl = Number(level || 0);
    if (lvl >= 12) {
        return {
            label: `Critical · Lv.${lvl}`,
            shortLabel: `Lv.${lvl}`,
            tier: 'CRITICAL',
            chipClass: 'bg-rose-500/15 text-rose-700 border-rose-500/30 dark:bg-red-600/85 dark:text-white dark:border-red-400/80',
            tileClass: 'bg-rose-500/15 text-rose-600 border-rose-500/30 dark:bg-red-600/30 dark:text-[#ff4d57] dark:border-red-500/60',
        };
    }
    if (lvl >= 10) {
        return {
            label: `High · Lv.${lvl}`,
            shortLabel: `Lv.${lvl}`,
            tier: 'HIGH',
            chipClass: 'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30',
            tileClass: 'bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30',
        };
    }
    if (lvl >= 7) {
        return {
            label: `Medium · Lv.${lvl}`,
            shortLabel: `Lv.${lvl}`,
            tier: 'MEDIUM',
            chipClass: 'bg-yellow-500/15 text-yellow-700 dark:text-yellow-300 border-yellow-500/30',
            tileClass: 'bg-yellow-500/15 text-yellow-600 dark:text-yellow-400 border-yellow-500/30',
        };
    }
    return {
        label: `Low · Lv.${lvl}`,
        shortLabel: `Lv.${lvl}`,
        tier: 'LOW',
        chipClass: 'bg-blue-500/10 text-blue-700 dark:text-blue-300 border-blue-500/25',
        tileClass: 'bg-blue-500/15 text-blue-600 dark:text-blue-400 border-blue-500/30',
    };
}

function getVerdictChipClass(verdict) {
    const v = String(verdict || 'UNKNOWN').toUpperCase();
    if (v === 'TRUE POSITIVE') return 'bg-rose-600/15 text-rose-700 border-rose-500/30 dark:bg-red-600/85 dark:text-white dark:border-red-400/80';
    if (v === 'SUSPICIOUS') return 'bg-amber-500/15 text-amber-700 dark:text-amber-200 border-amber-500/30';
    if (v === 'FALSE POSITIVE') return 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-200 border-emerald-500/30';
    return 'bg-muted text-muted-foreground border-border';
}

function getTriageStatusMeta(status) {
    const st = String(status || 'NEW').toUpperCase();
    if (st === 'INVESTIGATING') {
        return {
            value: 'INVESTIGATING',
            label: 'Investigating',
            chipClass: 'bg-blue-500/15 text-blue-700 dark:text-blue-300 border-blue-500/30',
        };
    }
    if (st === 'CONFIRMED_TP') {
        return {
            value: 'CONFIRMED_TP',
            label: 'Confirmed TP',
            chipClass: 'bg-rose-500/15 text-rose-700 border-rose-500/30 dark:bg-red-600/85 dark:text-white dark:border-red-400/80',
        };
    }
    if (st === 'FALSE_POSITIVE') {
        return {
            value: 'FALSE_POSITIVE',
            label: 'False Positive',
            chipClass: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30',
        };
    }
    if (st === 'CLOSED') {
        return {
            value: 'CLOSED',
            label: 'Closed',
            chipClass: 'bg-muted text-muted-foreground border-border',
        };
    }
    return {
        value: 'NEW',
        label: 'New',
        chipClass: 'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30',
    };
}

function hasActiveTextSelection(containerEl = null) {
    if (typeof window === 'undefined' || !window || !window.getSelection) return false;
    const sel = window.getSelection();
    if (!sel || sel.isCollapsed || !sel.toString().trim()) return false;
    if (!containerEl) return true;
    try {
        const anchor = sel.anchorNode;
        const focus = sel.focusNode;
        return Boolean((anchor && containerEl.contains(anchor)) || (focus && containerEl.contains(focus)));
    } catch (_) {
        return false;
    }
}

function preserveScrollTop(el, renderFn) {
    if (!el) {
        renderFn();
        return;
    }
    const prevTop = el.scrollTop;
    const prevLeft = el.scrollLeft;
    renderFn();
    el.scrollTop = prevTop;
    el.scrollLeft = prevLeft;
}

function stripVolatileBoardFields(board) {
    if (!board || typeof board !== 'object') return board;
    const { refreshed_at, ...rest } = board;
    return rest;
}

const SOC_VN_TZ_OFFSET_MS = 7 * 60 * 60 * 1000;

function formatCompactBadgeCount(count, max = 99) {
    const num = Math.max(0, Math.floor(Number(count) || 0));
    const cap = Math.max(1, Math.floor(Number(max) || 99));
    return num > cap ? `${cap}+` : String(num);
}

function getVnStartOfTodayTsSec(nowMs = Date.now()) {
    const baseMs = Number.isFinite(Number(nowMs)) ? Number(nowMs) : Date.now();
    const vnDate = new Date(baseMs + SOC_VN_TZ_OFFSET_MS);
    const startVnMs = Date.UTC(vnDate.getUTCFullYear(), vnDate.getUTCMonth(), vnDate.getUTCDate()) - SOC_VN_TZ_OFFSET_MS;
    return startVnMs / 1000;
}

function getAlertTimestampSec(alertObj, parentCase = null) {
    const raw = (alertObj && alertObj.captured_at_ts)
        || (parentCase && (parentCase.last_alert_ts || parentCase.created_at_ts))
        || 0;
    const num = Number(raw);
    return (Number.isFinite(num) && num > 0) ? num : 0;
}
