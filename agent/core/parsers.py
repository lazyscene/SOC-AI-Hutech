import os
import re
import json

MITRE_KB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "mitre_attack_kb.json")

_VERDICT_TOKEN_PATTERN = (
    r"TRUE[\s\-]*POSITIVE|FALSE[\s\-]*POSITIVE|CẢNH\s*BÁO\s*GIẢ|CANH\s*BAO\s*GIA|"
    r"SUSPICIOUS|NGHI\s*VẤN|NGHI\s*VAN|ĐÁNG\s*NGỜ|DANG\s*NGO|"
    r"UNKNOWN|CHƯA\s*XÁC\s*ĐỊNH|CHUA\s*XAC\s*DINH|UNDETERMINED"
)

_VERDICT_KEY_PATTERN = (
    r"(?:ph[aáàảãạâấầẩẫậ]n\s*quy[eêếềểễệ]t|quy[eêếềểễệ]t\s*[đd][iị]nh|"
    r"ph[aáàảãạâấầẩẫậ]n\s*lo[aạ]i|k[eêếềểễệ]t\s*lu[aậ]n|"
    r"final\s*verdict|overall\s*verdict|case\s*verdict|verdict)"
)

_EXPLICIT_KV_RE = re.compile(
    rf"^[\s\-\*\+•│\|#>0-9\._`]*{_VERDICT_KEY_PATTERN}[\s\*\_`]*(?:[:：]|\s+[-–—]\s+)\s*"
    rf"(?:[\*\_`\[\(\s\"']*(?:(?:đây|day)\s+l[aà]\s+|l[aà]\s+|x[aá]c\s*nh[aậ]n\s+(?:l[aà]\s+)?)?)?"
    rf"[\*\_`\[\(\s\"']*({_VERDICT_TOKEN_PATTERN})\b",
    re.IGNORECASE,
)
_KEY_CELL_RE = re.compile(rf"^{_VERDICT_KEY_PATTERN}\s*[:：]?$", re.IGNORECASE)
_HISTORY_TABLE_RE = re.compile(r"(?:l[iị]ch\s*s[uử]|history|previous|timeline|th[oờ]i\s*gian|\btime\b)", re.IGNORECASE)
_CELL_VERDICT_RE = re.compile(rf"^[\[\(\s\*\_`\"']*({_VERDICT_TOKEN_PATTERN})\b", re.IGNORECASE)
_CONCL_HEADING_RE = re.compile(
    r"^[\s#\*\_`0-9\.\-│]*(?:k[eêếềểễệ]t\s*lu[aậ]n(?:\s*cu[oố]i\s*c[uù]ng|\s*ch[ií]nh\s*th[uứ]c)?|"
    r"ph[aáàảãạâấầẩẫậ]n\s*quy[eêếềểễệ]t|final\s*verdict|verdict)\s*[:：]?[\s\*\_`]*$",
    re.IGNORECASE,
)
_RUBRIC_OR_HISTORY_LINE_RE = re.compile(
    r"(?:ti[eê]u\s*ch[ií]|rubric|constraint\s*\d|previous\s*(?:history|incident|alert|case|event|true|false)|"
    r"history\s*memory|incident\s*history|case\s*memory|l[iị]ch\s*s[uử]\s*(?:incident|c[aả]nh\s*b[aá]o|s[uự]\s*c[oố])|"
    r"(?:true|false)\s*positive\s*criteria|n[eế]u\s+.*(?:true|false)\s*positive|"
    r"^\s*[\*\-•]\s*(?:true\s*positive|false\s*positive|suspicious|unknown)\s*:\s*(?:ch[iỉ]|threat\s*intel|fim|c[aả]nh\s*b[aá]o|khi|suspicious|requires))",
    re.IGNORECASE,
)


def _normalize_verdict_label(raw: str) -> str:
    """Chuẩn hóa token phán quyết về một trong 4 nhãn chuẩn SOC."""
    upper = re.sub(r"\s+", " ", (raw or "").upper().replace("-", " ").replace("_", " ")).strip()
    if not upper:
        return ""
    matched = []
    if "TRUE POSITIVE" in upper:
        matched.append("TRUE POSITIVE")
    if "FALSE POSITIVE" in upper or "CẢNH BÁO GIẢ" in upper or "CANH BAO GIA" in upper:
        matched.append("FALSE POSITIVE")
    if "SUSPICIOUS" in upper or "NGHI VẤN" in upper or "NGHI VAN" in upper or "ĐÁNG NGỜ" in upper or "DANG NGO" in upper:
        matched.append("SUSPICIOUS")
    if "UNKNOWN" in upper or "CHƯA XÁC ĐỊNH" in upper or "CHUA XAC DINH" in upper or "UNDETERMINED" in upper:
        matched.append("UNKNOWN")
    if len(matched) == 1:
        return matched[0]
    if len(matched) > 1:
        # Tránh nhầm chuỗi mẫu chứa nhiều nhãn cách nhau bởi '|' hoặc '/'
        if "|" in upper or "/" in upper:
            return ""
        return matched[0]
    return ""


def _strip_md_inline(text: str) -> str:
    """Loại bỏ ký tự nhấn mạnh Markdown (*, _, `, ~) ở biên chuỗi."""
    return re.sub(r"[*_`~]+", "", text or "").strip()


def _split_md_table_row(line: str):
    """Tách 1 dòng bảng Markdown phân cách bằng `|` thành danh sách ô đã làm sạch."""
    s = (line or "").strip()
    if "|" not in s:
        return None
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|"):
        s = s[:-1]
    cells = [_strip_md_inline(c) for c in s.split("|")]
    return cells if len(cells) >= 2 else None


def _is_md_separator_row(line: str) -> bool:
    """Kiểm tra dòng phân cách header/data dạng `|---|---|` trong bảng Markdown."""
    cells = _split_md_table_row(line)
    if not cells:
        return False
    non_empty = [c.strip() for c in cells if c.strip()]
    return bool(non_empty) and all(bool(re.fullmatch(r":?-{2,}:?", c)) for c in non_empty) and any("-" in c for c in non_empty)


def _collect_structured_verdict_candidates(lines: list) -> list:
    """Thu thập ứng viên phán quyết từ dòng Key: Value, bảng Markdown, và mục sau tiêu đề Kết luận."""
    candidates = []

    # 3A. Dòng khai báo tường minh ở đầu dòng (Key: Verdict)
    for idx, raw_line in enumerate(lines):
        m = _EXPLICIT_KV_RE.match(raw_line.strip())
        if m:
            lbl = _normalize_verdict_label(m.group(1))
            if lbl:
                candidates.append((idx, 2, lbl))

    # 3B. Bảng Markdown (ngang header+separator+data và dọc 2 cột Key|Value), bỏ qua bảng lịch sử
    i = 0
    while i < len(lines):
        row = _split_md_table_row(lines[i])
        if row:
            prev_ctx = " ".join(lines[max(0, i - 3):i])
            is_hist_table = bool(_HISTORY_TABLE_RE.search(prev_ctx)) or any(
                _HISTORY_TABLE_RE.search(cell) for cell in row
            )
            if i + 2 < len(lines) and _is_md_separator_row(lines[i + 1]):
                v_cols = [c_idx for c_idx, cell in enumerate(row) if _KEY_CELL_RE.match(cell)]
                j = i + 2
                while j < len(lines):
                    drow = _split_md_table_row(lines[j])
                    if not drow:
                        break
                    if not is_hist_table:
                        for c_idx in v_cols:
                            if c_idx < len(drow):
                                cm = _CELL_VERDICT_RE.match(drow[c_idx])
                                if cm:
                                    lbl = _normalize_verdict_label(cm.group(1))
                                    if lbl:
                                        candidates.append((j, 2, lbl))
                    j += 1
                i = j
                continue
            if not is_hist_table and _KEY_CELL_RE.match(row[0]) and not _is_md_separator_row(lines[i]):
                cm = _CELL_VERDICT_RE.match(row[1])
                if cm:
                    lbl = _normalize_verdict_label(cm.group(1))
                    if lbl:
                        candidates.append((i, 2, lbl))
        i += 1

    # 3C. Nhãn đứng độc lập 1-2 dòng ngay sau tiêu đề Kết luận / Phán quyết
    for idx, raw_line in enumerate(lines):
        if _CONCL_HEADING_RE.match(raw_line.strip()):
            checked = 0
            for j in range(idx + 1, min(len(lines), idx + 5)):
                nxt = _strip_md_inline(lines[j]).strip(" -*•│")
                if not nxt:
                    continue
                checked += 1
                cm = _CELL_VERDICT_RE.match(nxt)
                if cm:
                    lbl = _normalize_verdict_label(cm.group(1))
                    if lbl:
                        candidates.append((j, 1, lbl))
                    break
                if checked >= 2:
                    break

    return candidates


def _extract_prose_verdict(work_text: str, lines: list) -> str:
    """Fallback khi văn bản không có dòng/bảng kết luận có cấu trúc, loại bỏ Rubric/History/phủ định."""
    kept_lines = [ln for ln in lines if not _RUBRIC_OR_HISTORY_LINE_RE.search(ln)]
    clean_text = "\n".join(kept_lines)

    negation_patterns = [
        r"kh[oô]ng\s*[đd][uủ]\s*(?:b[aằ]ng\s*ch[uứ]ng|c[aă]n\s*c[uứ]|d[uữ]\s*li[eệ]u|[đd]i[eề]u\s*ki[eệ]n)[^.\n]{0,50}(?:true\s*positive|false\s*positive|suspicious)",
        r"ch[uư]a\s*[đd][uủ]\s*(?:b[aằ]ng\s*ch[uứ]ng|c[aă]n\s*c[uứ]|d[uữ]\s*li[eệ]u|[đd]i[eề]u\s*ki[eệ]n)[^.\n]{0,50}(?:true\s*positive|false\s*positive|suspicious)",
        r"(?:tuy[eệ]t\s*[đd][oố]i\s*)?kh[oô]ng\s*(?:[đd][uư][oợ]c\s*)?(?:suy\s*di[eễ]n|k[eêế]t\s*lu[aậ]n|x[aá]c\s*nh[aậ]n|ph[aáâầ]n\s*lo[aạ]i|g[aá]n|coi)[^.\n]{0,35}(?:true\s*positive|false\s*positive|suspicious)",
        r"kh[oô]ng\s*ph[aả]i\s*(?:l[aà]\s*)?(?:true|false)\s*positive",
        r"not\s*(?:a\s*)?(?:true|false)\s*positive",
        r"kh[oô]ng\s*ph[aả]i\s*c[aả]nh\s*b[aá]o\s*gi[aả]",
        r"upgrade\s*(?:t[uừ]|from)\s*unknown\s*(?:→|->|to)\s*true\s*positive",
        r"(?:cannot|unable\s+to)\s+confirm[^.\n]{0,35}true\s*positive",
        r"(?:true\s*positive|false\s*positive|suspicious|unknown)\s*[:\-]?\s*[❌✗]",
    ]
    for pattern in negation_patterns:
        clean_text = re.sub(pattern, "", clean_text, flags=re.IGNORECASE)

    prose_clean = re.sub(
        r"(?:hash|ti\b|threat\s*intel(?:ligence)?|virustotal|vt\b|misp|ip\s*(?:ngu[oồ]n|[đd][ií]ch)?)[^.\n,:;]{0,30}\b(?:unknown|suspicious)\b",
        "",
        clean_text,
        flags=re.IGNORECASE,
    )

    assert_matches = list(
        re.finditer(
            rf"(?:(?:đây|day)\s+l[aà]|[đd][aá]nh\s*gi[aá]|classify\s+as|classified\s+as|"
            rf"x[aá]c\s*[đd][iị]nh\s*(?:l[aà])?|tr[aạ]ng\s*th[aá]i[^.\n]{{0,20}})\s*[\*\_`]*({_VERDICT_TOKEN_PATTERN})\b",
            prose_clean,
            re.IGNORECASE,
        )
    )
    if assert_matches:
        lbl = _normalize_verdict_label(assert_matches[-1].group(1))
        if lbl:
            return lbl

    # Thinking Process bị cắt cụt chưa tới phần Kết luận -> an toàn trả về UNKNOWN
    if work_text.lstrip().startswith("Thinking Process:"):
        return "UNKNOWN"

    prose_matches = list(re.finditer(rf"\b({_VERDICT_TOKEN_PATTERN})\b", prose_clean, re.IGNORECASE))
    if prose_matches:
        lbl = _normalize_verdict_label(prose_matches[-1].group(1))
        if lbl:
            return lbl

    return ""


_STRUCTURED_KEYS = ("verdict", "mitre", "reasoning")

_MITRE_ID_RE = re.compile(r"\b(T1\d{3}(?:\.\d{3})?)\b", re.IGNORECASE)

_MITRE_NEGATION_CUE_RE = (
    r"(?:"
    r"kh[oô]ng\s+ph[aả]i(?:\s+l[aà])?(?!\s+(?:ch[iỉ]|m[oộ]i)\b)"
    r"|(?:kh[oô]ng|ch[uư]a)\s+(?:c[oó]|đ[uủ]|du)\s+(?:b[aằ]ng\s*ch[uứ]ng|c[aă]n\s*c[uứ]|d[uữ]\s*li[eệ]u|d[aấ]u\s*hi[eệ]u)"
    r"(?:\s+(?:cho|v[eề]|x[aá]c\s*nh[aậ]n|k[eêế]t\s*lu[aậ]n))?"
    r"|(?:kh[oô]ng|ch[uư]a)\s+(?:x[aá]c\s*nh[aậ]n|ghi\s*nh[aậ]n|li[eê]n\s*quan(?:\s+(?:[đd][eêế]n|t[oớ]i))?|thu[oộ]c(?:\s+k[yỹ]\s*thu[aậ]t)?|ph[uù]\s*h[oợ]p(?:\s+v[oớ]i)?)"
    r"|(?:lo[aạ]i\s*tr[uừ]|b[aá]c\s*b[oỏ]|tr[aá]nh\s+g[aá]n|kh[oô]ng\s+g[aá]n|kh[oô]ng\s+suy\s+di[eễ]n)"
    r"|\bnot\b(?!\s+(?:only|just|found)\b)(?:\s+(?:a|an|the|confirmed(?:\s+as)?))?"
    r"|\bno\s+(?:evidence|sign|indication|proof)s?(?:\s+(?:of|for))?\b"
    r"|\b(?:insufficient|lack\s+of)\s+evidence(?:\s+(?:of|for))?\b"
    r"|\bneither\b"
    r"|\b(?:cannot|can't|couldn't|could\s+not|unable\s+to)\s+(?:confirm|verify|attribute)\b"
    r"|\b(?:ruled?\s+out|exclud(?:e|ed|ing)|unconfirmed|instead\s+of|rather\s+than)\b"
    r")(?:\s*[:\-–—])?"
)

_MITRE_CLAUSE_STOP_RE = (
    r"(?=(?:\.(?=\s|$)|[;!?\n\r\|\(\)\[\]]"
    r"|,\s*(?:[đd][aâ]y\s+l[aà]|day\s+la|this\s+is|it\s+is|th[uự]c\s*ch[aấ]t|ch[iỉ]\s*l[aà]|ph[aá]t\s*hi[eệ]n|x[aá]c\s*nh[aậ]n|ghi\s*nh[aậ]n|detected|confirmed|observed)\b"
    r"|\b(?:nh[uư]ng|nhung|m[aà]\s+l[aà]|ma\s+la|thay\s+v[aà]o\s+[đd][oó]|thay\s+vao\s+do|"
    r"tuy\s+nhi[eê]n|tuy\s+nhien|th[uự]c\s+ch[aấ]t\s+l[aà]|thuc\s+chat\s+la|"
    r"instead(?!\s+of)|but|however|conversely)\b"
    r"|$))"
)

_MITRE_NEGATION_SPAN_RE = re.compile(
    rf"{_MITRE_NEGATION_CUE_RE}.*?{_MITRE_CLAUSE_STOP_RE}",
    re.IGNORECASE,
)

_MITRE_PAREN_NEGATION_RE = re.compile(
    r"\bT1\d{3}(?:\.\d{3})?\s*\(\s*(?:kh[oô]ng\s*(?:x[aá]c\s*nh[aậ]n|ph[aả]i)|ch[uư]a\s*x[aá]c\s*nh[aậ]n|"
    r"unconfirmed|not\s*confirmed|rejected|excluded)[^)\n]*\)",
    re.IGNORECASE,
)


def _load_mitre_kb() -> dict:
    """Đọc MITRE ATT&CK KB cục bộ để chuẩn hóa tên kỹ thuật."""
    if os.path.exists(MITRE_KB_PATH):
        try:
            with open(MITRE_KB_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, dict):
                    return data
        except Exception:
            pass
    return {}


def _normalize_structured_payload(obj: dict):
    """Chuẩn hóa dict JSON từ AI, yêu cầu có ít nhất 1 trường verdict/mitre/reasoning."""
    if not isinstance(obj, dict):
        return None
    lower_map = {str(k).strip().lower(): v for k, v in obj.items()}
    if not any(k in lower_map for k in _STRUCTURED_KEYS):
        return None

    out = dict(obj)
    if "verdict" in lower_map:
        raw_v = str(lower_map["verdict"] or "").strip()
        norm_v = _normalize_verdict_label(raw_v)
        out["verdict"] = norm_v if norm_v else raw_v

    if "mitre" in lower_map:
        raw_m = lower_map["mitre"]
        items = []
        if isinstance(raw_m, list):
            for entry in raw_m:
                if isinstance(entry, dict):
                    tid = entry.get("id") or entry.get("technique_id") or ""
                    tname = entry.get("name") or entry.get("technique") or ""
                    label = f"{tid} - {tname}".strip(" -") if (tid or tname) else json.dumps(entry, ensure_ascii=False)
                    if label:
                        items.append(label)
                elif entry is not None:
                    s = str(entry).strip()
                    if s:
                        items.append(s)
        elif isinstance(raw_m, str):
            for part in re.split(r"[,;\n]+", raw_m):
                p = part.strip()
                if p:
                    items.append(p)
        elif raw_m is not None:
            s = str(raw_m).strip()
            if s:
                items.append(s)
        out["mitre"] = items

    if "threat_intelligence" in lower_map:
        ti_val = lower_map["threat_intelligence"]
        out["threat_intelligence"] = str(ti_val).strip() if ti_val is not None else ""

    if "reasoning" in lower_map:
        r_val = lower_map["reasoning"]
        if isinstance(r_val, list):
            out["reasoning"] = "\n".join(str(x).strip() for x in r_val if x is not None and str(x).strip())
        else:
            out["reasoning"] = str(r_val).strip() if r_val is not None else ""

    return out


def parse_structured_ai_output(text: str):
    """
    Phân tích đầu ra JSON có cấu trúc từ LLM:
    - Chấp nhận JSON thuần, khối fenced ```json ... ``` / ``` ... ```, hoặc đối tượng JSON ngoài cùng.
    - Yêu cầu chứa ít nhất một trường `verdict`, `mitre`, hoặc `reasoning`.
    """
    if not text or not isinstance(text, str):
        return None
    raw = text.strip()
    if not raw:
        return None

    # 1. Thử parse toàn bộ chuỗi như JSON thuần
    if raw.startswith("{") and raw.endswith("}"):
        try:
            obj = json.loads(raw)
            norm = _normalize_structured_payload(obj)
            if norm is not None:
                return norm
        except Exception:
            pass

    # 2. Thử các khối code fenced ```json ... ``` hoặc ``` ... ``` (ưu tiên khối cuối)
    fenced_blocks = re.findall(r"```(?:json)?\s*(\{.*?\})\s*```", raw, flags=re.IGNORECASE | re.DOTALL)
    for block in reversed(fenced_blocks):
        try:
            obj = json.loads(block)
            norm = _normalize_structured_payload(obj)
            if norm is not None:
                return norm
        except Exception:
            continue

    # 3. Thử lát cắt từ '{' đầu tiên đến '}' cuối cùng
    first_brace = raw.find("{")
    last_brace = raw.rfind("}")
    if first_brace != -1 and last_brace > first_brace:
        candidate = raw[first_brace:last_brace + 1]
        try:
            obj = json.loads(candidate)
            norm = _normalize_structured_payload(obj)
            if norm is not None:
                return norm
        except Exception:
            pass

    # 4. Quét các vị trí '{' bằng JSONDecoder.raw_decode khi văn bản có lẫn JSON phụ (ưu tiên khối hợp lệ cuối)
    decoder = json.JSONDecoder()
    last_valid = None
    idx = 0
    while idx < len(raw):
        pos = raw.find("{", idx)
        if pos == -1:
            break
        try:
            obj, end_pos = decoder.raw_decode(raw, pos)
            norm = _normalize_structured_payload(obj)
            if norm is not None:
                last_valid = norm
            idx = max(pos + 1, end_pos)
        except Exception:
            idx = pos + 1
    return last_valid


def format_structured_summary(parsed, fallback_text: str = "") -> str:
    """Định dạng kết quả JSON có cấu trúc từ AI thành văn bản dễ đọc cho Web GUI c.summary."""
    if not isinstance(parsed, dict) or not parsed:
        return str(fallback_text or "").strip()

    kb = _load_mitre_kb()
    lines = []

    verdict = str(parsed.get("verdict") or "").strip()
    if verdict:
        lines.append(f"- Phán quyết: {verdict}")

    if "mitre" in parsed:
        raw_mitre = parsed.get("mitre") or []
        if isinstance(raw_mitre, str):
            raw_mitre = [raw_mitre]
        formatted_mitre = []
        seen_m = set()
        for item in raw_mitre:
            item_s = str(item or "").strip()
            if not item_s:
                continue
            mids = _MITRE_ID_RE.findall(item_s)
            if mids and " - " not in item_s:
                for mid in mids:
                    mid_u = mid.upper()
                    label = f"{mid_u} - {kb[mid_u].get('name')}" if mid_u in kb and kb[mid_u].get("name") else mid_u
                    if label not in seen_m:
                        seen_m.add(label)
                        formatted_mitre.append(label)
            elif item_s not in seen_m:
                seen_m.add(item_s)
                formatted_mitre.append(item_s)
        mitre_disp = ", ".join(formatted_mitre) if formatted_mitre else "Không xác nhận"
        lines.append(f"- MITRE ATT&CK: {mitre_disp}")

    ti = str(parsed.get("threat_intelligence") or "").strip()
    if ti:
        lines.append(f"- Threat Intelligence: {ti}")

    reasoning = str(parsed.get("reasoning") or "").strip()
    if reasoning:
        lines.append(f"- Nguyên nhân & Biện pháp: {reasoning}")

    if not lines:
        return str(fallback_text or "").strip()
    return "\n".join(lines)


def _strip_negated_mitre_clauses(text: str) -> str:
    """Loại bỏ các mệnh đề phủ định tiếng Việt/Anh trước mã MITRE, dừng ở dấu câu hoặc từ đối lập."""
    if not text:
        return ""
    cleaned = _MITRE_PAREN_NEGATION_RE.sub(" ", text)
    cleaned = _MITRE_NEGATION_SPAN_RE.sub(" ", cleaned)
    return cleaned


def parse_verdict(text: str, has_blocked_ip: bool = False, is_fim: bool = False, ti_summary: str = "", primary_hash: str = "") -> str:
    """
    Bóc tách phán quyết chuẩn xác 100% hỗ trợ 4 trạng thái:
    - TRUE POSITIVE: Xác nhận hành vi tấn công hoặc tệp tin độc hại (MISP/VT khẳng định Malicious, hoặc đã chặn IP).
    - FALSE POSITIVE: Hoạt động hợp lệ, kiểm thử an toàn, không có mối đe dọa.
    - SUSPICIOUS: Có dấu hiệu đáng ngờ nhưng chưa đủ bằng chứng kết luận.
    - UNKNOWN: Thiếu dữ liệu (hash chưa từng xuất hiện 404, lỗi API, hoặc chưa xác định).
    """
    # 0. Nếu Agent đã thực thi chặn IP thành công trên Firewall -> Chắc chắn 100% là TRUE POSITIVE
    if has_blocked_ip:
        return "TRUE POSITIVE"

    ti_combined = (ti_summary or "")
    full_corpus = (text or "") + " " + ti_combined

    # 1. Riêng với mẫu thử EICAR hoặc TI khẳng định MALICIOUS (Attacker): Gắn nhãn chuẩn TRUE POSITIVE
    if "EICAR" in full_corpus.upper():
        if any(k in full_corpus.upper() for k in ["MALICIOUS", "THREAT", "HIGH", "CRITICAL", "VIRUS"]):
            return "TRUE POSITIVE"

    ti_upper = ti_combined.upper()
    if "MALICIOUS (ATTACKER)" in ti_upper or "VERDICT: MALICIOUS" in ti_upper:
        return "TRUE POSITIVE"

    # 2. Ưu tiên kiểm tra JSON có cấu trúc từ LLM trước khi fallback sang Markdown/văn xuôi
    if text:
        structured = parse_structured_ai_output(text)
        if isinstance(structured, dict) and structured.get("verdict"):
            lbl = _normalize_verdict_label(str(structured["verdict"]))
            if lbl:
                return lbl

        work_text = re.sub(r"\[true\s*positive\s*\|\s*false\s*positive[^\]]*\]", "", text, flags=re.IGNORECASE)
        lines = work_text.split("\n")

        candidates = _collect_structured_verdict_candidates(lines)
        if candidates:
            best = max(candidates, key=lambda c: (c[1], c[0]))
            return best[2]

        prose_verdict = _extract_prose_verdict(work_text, lines)
        if prose_verdict:
            return prose_verdict

    # 6. Đối chiếu kết quả Threat Intelligence thực tế
    if "VERDICT: SUSPICIOUS" in ti_upper or "SUSPICIOUS / ATTACKER" in ti_upper:
        return "SUSPICIOUS"
    if "404 NOT FOUND" in ti_upper or "VERDICT: UNKNOWN" in ti_upper or "TI_ERROR" in ti_upper:
        return "UNKNOWN"
    if "VERDICT: CLEAN" in ti_upper:
        return "FALSE POSITIVE"

    # 7. Fallback an toàn
    if is_fim:
        return "UNKNOWN"

    return "FALSE POSITIVE"

def extract_mitre_tags(text: str, alert_mitre: list = None, tool_history: list = None) -> list:
    """Trích xuất và chuẩn hóa danh sách tag MITRE ATT&CK kèm tên kỹ thuật."""
    kb = _load_mitre_kb()
    found_ids = set()

    # 1. Luôn giữ MITRE gốc từ rule Wazuh/Suricata (alert_mitre)
    if alert_mitre:
        alert_items = alert_mitre if isinstance(alert_mitre, list) else [alert_mitre]
        for m in alert_items:
            for mid in _MITRE_ID_RE.findall(str(m)):
                found_ids.add(mid.upper())

    parsed = parse_structured_ai_output(text) if text else None
    if isinstance(parsed, dict) and "mitre" in parsed:
        # Khi JSON có trường "mitre" tường minh, chỉ đọc alert_mitre + JSON "mitre" (bỏ qua tool_lookup_mitre_attack thăm dò)
        for item in (parsed.get("mitre") or []):
            clean_item = _strip_negated_mitre_clauses(str(item))
            for mid in _MITRE_ID_RE.findall(clean_item):
                found_ids.add(mid.upper())
    else:
        # 2. Fallback khi JSON vắng/lỗi: bổ sung từ tool_lookup_mitre_attack
        for item in (tool_history or []):
            if item.get("name") == "tool_lookup_mitre_attack":
                content = str(item.get("content", ""))
                for mid in _MITRE_ID_RE.findall(content):
                    found_ids.add(mid.upper())

        # 3. Trích từ văn bản đã lọc mệnh đề phủ định nếu mã có trong KB
        if text:
            clean_text = _strip_negated_mitre_clauses(text)
            for mid in _MITRE_ID_RE.findall(clean_text):
                if mid.upper() in kb:
                    found_ids.add(mid.upper())

    result = []
    for mid in sorted(list(found_ids)):
        if mid in kb:
            result.append(f"{mid} - {kb[mid].get('name')}")
        else:
            result.append(mid)

    return result

def extract_ti_summary(tool_history: list, preferred_ip: str = None) -> str:
    """
    Trích xuất tóm tắt kết quả Threat Intelligence từ các tool đã chạy:
    Bắt chuẩn 100% cả [TI Public IP], [TI Private IP], [TI Hash], [MISP IOC].
    Nếu có preferred_ip (ví dụ src_ip của kẻ tấn công), ưu tiên kết quả TI của IP đó.
    """
    ti_findings = []
    preferred_findings = []
    valid_markers = ["[TI Public IP]", "[TI Private IP]", "[TI Hash]", "[MISP IOC]"]
    for item in (tool_history or []):
        content = str(item.get("content", ""))
        if any(marker in content for marker in valid_markers):
            if preferred_ip and preferred_ip != "unknown":
                if preferred_ip in content or "[TI Hash]" in content:
                    preferred_findings.append(content)
                else:
                    ti_findings.append(content)
            else:
                ti_findings.append(content)
    chosen = preferred_findings if preferred_findings else ti_findings
    deduped = []
    seen = set()
    for entry in chosen:
        clean_entry = entry.strip()
        if clean_entry and clean_entry not in seen:
            seen.add(clean_entry)
            deduped.append(clean_entry)
    if deduped:
        return " | ".join(deduped[:3])
    return ""
