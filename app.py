
import base64
import json
import os
import re
import shutil
import subprocess
import tempfile
import uuid
from pathlib import Path
from datetime import datetime
from collections import Counter

import pandas as pd
import streamlit as st

from scanner_engine import (
    RULES,
    scan_code,
    calculate_score,
    severity_counts,
    source_sha256,
    MAX_SOURCE_BYTES,
)

# =========================================================
# BUGZERO AI — CONFIGURATION
# =========================================================

st.set_page_config(
    page_title="BugZero AI | Code Intelligence",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
DATA.mkdir(exist_ok=True)

HF = DATA / "scan_history.json"
PF = DATA / "projects.json"
SF = DATA / "issue_statuses.json"

PAGES = [
    "Dashboard",
    "Code Scanner",
    "Issues",
    "Projects",
    "Scan History",
    "Reports",
    "Validation Lab",
    "Rules & Security",
    "Settings",
]

ICONS = {
    "Dashboard": "◫",
    "Code Scanner": "⌘",
    "Issues": "⚠",
    "Projects": "▣",
    "Scan History": "◷",
    "Reports": "▤",
    "Validation Lab": "✓",
    "Rules & Security": "⬡",
    "Settings": "⚙",
}

SAMPLE = '''import subprocess
import os
import hashlib

API_KEY = "example-secret-value"

def load_items(items=[]):
    try:
        result = eval("1 + 2")
        subprocess.run("echo hello", shell=True)
    except:
        pass

    # TODO: improve validation
    if result is 3:
        print("Done")

def divide(a, b):
    return a / b

def insecure_hash(data):
    return hashlib.md5(data.encode()).hexdigest()
'''


# =========================================================
# DATA STORAGE
# =========================================================

def load(path, default):
    try:
        if path.exists():
            value = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(value, type(default)):
                return value
    except (OSError, json.JSONDecodeError, ValueError):
        pass
    return default


def save(path, data):
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(
            "w",
            encoding="utf-8",
            dir=path.parent,
            suffix=".tmp",
            delete=False,
        ) as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
            tmp = f.name

        os.replace(tmp, path)
        return True

    except (OSError, TypeError, ValueError):
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass
        return False


def history():
    return [x for x in load(HF, []) if isinstance(x, dict)]


def projects():
    return [x for x in load(PF, []) if isinstance(x, dict)]


def statuses():
    result = load(SF, {})
    return result if isinstance(result, dict) else {}


def get_status(issue):
    iid = issue.get("id") or (
        f'{issue.get("rule_id", "rule")}-{issue.get("line", 0)}'
    )
    return statuses().get(iid, "Open")


def project_name(pid):
    return next(
        (
            p.get("name", "Project")
            for p in projects()
            if p.get("id") == pid
        ),
        "Unassigned" if pid == "unassigned" else "Deleted project",
    )


def history_frame(rows):
    return pd.DataFrame([
        {
            "Scan ID": r.get("scan_id"),
            "Date": r.get("timestamp"),
            "File": r.get("filename"),
            "Project": r.get(
                "project_name",
                r.get("project_id", "Unassigned"),
            ),
            "Lines": r.get("lines", 0),
            "Issues": r.get("issue_count", 0),
            "Critical": r.get("critical", 0),
            "High": r.get("high", 0),
            "Score": r.get("score", 0),
        }
        for r in rows
    ])


def record_scan(src, issues, filename, pid):
    rows = history()

    rec = {
        "scan_id": str(uuid.uuid4())[:12],
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "filename": re.sub(
            r"[^A-Za-z0-9_.-]+", "_", filename
        )[:100],
        "project_id": pid,
        "project_name": project_name(pid),
        "lines": len(src.splitlines()),
        "issue_count": len(issues),
        **severity_counts(issues),
        "score": calculate_score(issues),
        "issues": issues,
        "source_preview": src[:5000],
        "source_hash": source_sha256(src),
    }

    rows.insert(0, rec)

    if not save(HF, rows[:200]):
        st.error("Could not save history. Check data folder permissions.")

    st.session_state.latest = rec
    return rec


# =========================================================
# SESSION STATE
# =========================================================

DEFAULT_STATE = {
    "navigation": "Dashboard",
    "latest": None,
    "editor": "",
    "upload_name": None,
    "filename": "pasted_code.py",
    "confirm_clear": False,
    "confirm_reset": False,
    "run_scan": False,
    "test_rows": None,
    "test_time": None,
    "rr": None,
    "br": None,
    "upload_error": "",
}

for key, value in DEFAULT_STATE.items():
    if key not in st.session_state:
        st.session_state[key] = value


def navigate(target):
    st.session_state.navigation = target


# =========================================================
# EDITOR CALLBACKS — FIXED
# =========================================================

def load_sample():
    # Streamlit executes callbacks before rendering the next run.
    st.session_state.editor = SAMPLE
    st.session_state.filename = "sample_buggy.py"
    st.session_state.upload_name = None
    st.session_state.upload_error = ""
    st.session_state.run_scan = False
    st.session_state.latest = None


def clear_editor():
    st.session_state.editor = ""
    st.session_state.latest = None
    st.session_state.filename = "pasted_code.py"
    st.session_state.upload_name = None
    st.session_state.upload_error = ""
    st.session_state.run_scan = False


def load_uploaded_source():
    up = st.session_state.get("source_upload")

    if up is None:
        return

    if up.size > MAX_SOURCE_BYTES:
        st.session_state.upload_error = "File exceeds the 1 MB limit."
        return

    try:
        source = up.getvalue().decode("utf-8")
    except UnicodeDecodeError:
        st.session_state.upload_error = "File must use UTF-8 encoding."
        return

    st.session_state.editor = source
    st.session_state.filename = up.name
    st.session_state.upload_name = up.name
    st.session_state.upload_error = ""
    st.session_state.run_scan = False


# =========================================================
# ISSUE DISPLAY
# =========================================================

def pill(severity):
    css = {
        "Critical": "pill-red",
        "High": "pill-red",
        "Medium": "pill-orange",
        "Low": "pill-purple",
        "Info": "pill-green",
    }.get(severity, "pill-purple")

    return (
        f'<span class="status-pill {css}">'
        f'{severity.upper()}</span>'
    )


def render_issue(issue):
    iid = issue.get("id") or (
        f'{issue.get("rule_id", "rule")}-{issue.get("line", 0)}'
    )

    with st.expander(
        f'{issue.get("severity", "Info")} · '
        f'{issue.get("rule", "Finding")} · '
        f'Line {issue.get("line", "?")}'
    ):
        st.markdown(
            f'{pill(issue.get("severity", "Info"))} '
            f'<span class="status-pill pill-purple">'
            f'{issue.get("category", "")}</span> '
            f'<span class="status-pill pill-green">'
            f'CONFIDENCE: '
            f'{str(issue.get("confidence", "Medium")).upper()}</span>',
            unsafe_allow_html=True,
        )

        st.write("**Detection**", issue.get("description", ""))
        st.write("**Evidence**")
        st.code(issue.get("evidence", ""), language="python")
        st.write(
            "**Recommendation**",
            issue.get("recommendation", "Review manually."),
        )
        st.caption(
            f'{issue.get("rule_id", "")} · '
            "Static analysis; verify manually."
        )

        opts = ["Open", "In Progress", "Resolved", "Ignored"]
        current = get_status(issue)

        selected = st.selectbox(
            "Issue status",
            opts,
            index=opts.index(current) if current in opts else 0,
            key=f"status_{iid}",
        )

        if st.button("Save issue status", key=f"save_status_{iid}"):
            d = statuses()
            d[iid] = selected

            if save(SF, d):
                st.success("Status saved.")
                st.rerun()
            else:
                st.error("Could not save status.")


# =========================================================
# OPTIONAL RUFF / BANDIT COMPARISON
# =========================================================

def toolrun(tool, src):
    exe = shutil.which(tool)

    if not exe:
        return {
            "available": False,
            "text": f"{tool} is not installed.",
        }

    path = None

    try:
        with tempfile.NamedTemporaryFile(
            "w",
            encoding="utf-8",
            suffix=".py",
            delete=False,
        ) as f:
            f.write(src)
            path = f.name

        if tool == "ruff":
            cmd = [exe, "check", path, "--output-format", "concise"]
        else:
            cmd = [exe, "-q", "-f", "screen", path]

        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=20,
            shell=False,
        )

        output = (
            result.stdout + "\n" + result.stderr
        ).strip() or "No findings reported."

        return {"available": True, "text": output}

    except (OSError, subprocess.TimeoutExpired) as e:
        return {"available": True, "text": str(e)}

    finally:
        if path:
            try:
                os.unlink(path)
            except OSError:
                pass


# =========================================================
# LOGO
# =========================================================

logo_svg = """
<svg xmlns="http://www.w3.org/2000/svg"
     width="48" height="48" viewBox="0 0 48 48">
  <path d="M24 3 L40 9 L40 22 C40 32 32 40 24 45
           C16 40 8 32 8 22 V9 Z"
        fill="#10231D" stroke="#79E9BD" stroke-width="2"/>
  <ellipse cx="24" cy="25" rx="6.5" ry="9"
           fill="#79E9BD" fill-opacity=".25"
           stroke="#79E9BD" stroke-width="1.8"/>
  <circle cx="24" cy="14.5" r="4" fill="#79E9BD"/>
  <path d="M24 19 V34 M18 21 L13 18 M17 26 L11 26
           M30 21 L35 18 M31 26 L37 26"
        stroke="#79E9BD" stroke-width="1.8"/>
  <circle cx="35" cy="35" r="7"
          fill="#11141C" stroke="#79E9BD" stroke-width="1.8"/>
  <path d="M31.8 35 L34.2 37.3 L38.4 32.8"
        stroke="#79E9BD" stroke-width="2" fill="none"/>
</svg>
"""

logo = base64.b64encode(logo_svg.encode()).decode()


# =========================================================
# CUSTOM UI — BUGZERO AI THEME
# =========================================================

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700&family=Space+Grotesk:wght@400;500;600;700&display=swap');

:root {
    --bg:#0D1015;
    --sidebar:#11141C;
    --panel:#171B24;
    --border:#303743;
    --text:#F2F4F8;
    --muted:#9AA4B3;
    --green:#79E9BD;
    --purple:#8974ED;
    --red:#F06D78;
    --orange:#F0B66D;
}

html,body,[class*="css"] {
    font-family:'DM Sans',sans-serif;
}
.stApp {
    background:var(--bg);
    color:var(--text);
}
[data-testid="stHeader"] {
    background:rgba(13,16,21,.96);
}
[data-testid="stSidebar"] {
    background:var(--sidebar);
    border-right:1px solid #272D37;
}
[data-testid="stSidebar"] > div:first-child {
    padding-top:.7rem;
}
h1,h2,h3,h4 {
    font-family:'Space Grotesk',sans-serif !important;
    color:var(--text) !important;
}
p,label,li {
    color:var(--text);
}
.brand {
    display:flex;
    align-items:center;
    gap:12px;
    padding:10px 0 22px;
    margin-bottom:18px;
    border-bottom:1px solid #272D37;
}
.brand-logo {
    width:54px;
    height:54px;
    flex-shrink:0;
}
.brand-name {
    font-family:'Space Grotesk',sans-serif;
    font-size:27px;
    line-height:1.1;
    font-weight:700;
    color:#F4F6FA;
    white-space:nowrap;
}
.brand-name span {
    color:#79E9BD;
}
.brand-sub {
    font-size:10px;
    letter-spacing:1.65px;
    color:#A0AAB8;
    margin-top:7px;
    font-weight:700;
    white-space:nowrap;
}
.section-label {
    color:#778394;
    font-size:10px;
    font-weight:700;
    letter-spacing:1.5px;
    text-transform:uppercase;
    margin:17px 0 8px;
}
.hero {
    background:
        radial-gradient(circle at 85% 15%,rgba(121,233,189,.12),transparent 28%),
        linear-gradient(120deg,#172A28,#172129 52%,#202038);
    border:1px solid #344A49;
    border-radius:18px;
    padding:27px 30px;
    margin-bottom:22px;
}
.hero-eyebrow {
    color:var(--green);
    font-size:11px;
    font-weight:700;
    letter-spacing:1.7px;
    margin-bottom:10px;
}
.hero-title {
    font-family:'Space Grotesk',sans-serif;
    font-size:30px;
    font-weight:700;
    color:#F5F7FA;
    margin-bottom:10px;
}
.hero-copy {
    color:#B9C5CF;
    font-size:14px;
    line-height:1.7;
}
.hero-tag {
    display:inline-block;
    margin:16px 7px 0 0;
    padding:6px 10px;
    border:1px solid #42655B;
    border-radius:7px;
    color:#B8F3D9;
    background:rgba(121,233,189,.06);
    font-size:11px;
}
.panel {
    background:var(--panel);
    border:1px solid var(--border);
    border-radius:14px;
    padding:19px;
    margin-bottom:15px;
}
.panel-title {
    font-size:16px;
    font-weight:700;
    margin-bottom:5px;
}
.panel-subtitle,.muted-text {
    color:var(--muted);
    font-size:12px;
}
.status-pill {
    display:inline-block;
    padding:5px 9px;
    border-radius:6px;
    font-size:10px;
    font-weight:700;
}
.pill-green {
    color:#7CEABB;
    background:rgba(89,224,170,.12);
    border:1px solid rgba(89,224,170,.25);
}
.pill-purple {
    color:#B7A9FF;
    background:rgba(137,116,237,.13);
    border:1px solid rgba(137,116,237,.25);
}
.pill-red {
    color:#FF9AA3;
    background:rgba(240,109,120,.12);
    border:1px solid rgba(240,109,120,.25);
}
.pill-orange {
    color:#F8CB8C;
    background:rgba(240,182,109,.12);
    border:1px solid rgba(240,182,109,.25);
}
.small-card {
    background:#151922;
    border:1px solid var(--border);
    border-radius:12px;
    padding:16px;
    min-height:112px;
}
.small-card-title {
    color:#9AA4B3;
    font-size:12px;
    margin-bottom:9px;
}
.small-card-value {
    font-family:'Space Grotesk',sans-serif;
    font-size:27px;
    font-weight:700;
}
.small-card-copy {
    color:#778394;
    font-size:11px;
    margin-top:5px;
    line-height:1.5;
}
div[data-testid="stMetric"] {
    background:var(--panel);
    border:1px solid var(--border);
    padding:15px 17px;
    border-radius:12px;
}
div[data-testid="stMetricValue"] {
    color:var(--text);
    font-family:'Space Grotesk',sans-serif;
}
.stTextInput input,.stTextArea textarea,
.stSelectbox div[data-baseweb="select"] > div {
    background:#11151D !important;
    color:#F2F4F8 !important;
    border-color:#343C49 !important;
    border-radius:8px !important;
}
.stButton > button,.stDownloadButton > button {
    border-radius:8px;
    min-height:40px;
    font-weight:600;
    border:1px solid #3A4350;
    background:#202631;
    color:#F2F4F8;
    transition:all .15s ease;
}
.stButton > button:hover,.stDownloadButton > button:hover {
    border-color:var(--green);
    color:var(--green);
    background:#202B2A;
}
div.stButton > button[kind="primary"] {
    background:#36B889;
    border-color:#36B889;
    color:#07140F;
    font-weight:700;
}
div[data-testid="stDataFrame"] {
    border:1px solid var(--border);
    border-radius:10px;
    overflow:hidden;
}
hr {
    border-color:var(--border);
}
code {
    color:#A9EACF;
}
.footer {
    border-top:1px solid var(--border);
    margin-top:30px;
    padding-top:15px;
    color:#697585;
    font-size:10px;
    letter-spacing:1px;
    text-align:center;
}
</style>
""", unsafe_allow_html=True)


# =========================================================
# SIDEBAR
# =========================================================

with st.sidebar:
    st.markdown(
        f"""
        <div class="brand">
            <img class="brand-logo"
                 src="data:image/svg+xml;base64,{logo}"/>
            <div>
                <div class="brand-name">BugZero <span>AI</span></div>
                <div class="brand-sub">CODE QUALITY WORKSPACE</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown(
        '<div class="section-label">WORKSPACE</div>',
        unsafe_allow_html=True,
    )

    st.radio(
        "Navigation",
        PAGES,
        format_func=lambda p: f"{ICONS[p]}   {p}",
        label_visibility="collapsed",
        key="navigation",
    )

    st.markdown("---")

    st.markdown(
        f"""
        <div class="section-label">LOCAL WORKSPACE</div>
        <div class="panel" style="padding:14px">
            <span class="status-pill pill-green">ACTIVE</span>
            <div class="muted-text" style="margin-top:10px">
                Saved scans: <b>{len(history())}</b><br>
                Projects: <b>{len(projects())}</b>
            </div>
        </div>
        <div class="muted-text">
            Local prototype · submitted source is not executed.
        </div>
        """,
        unsafe_allow_html=True,
    )

page = st.session_state.navigation


# =========================================================
# DASHBOARD
# =========================================================

if page == "Dashboard":
    st.markdown("""
    <div class="hero">
        <div class="hero-eyebrow">CODE QUALITY WORKSPACE</div>
        <div class="hero-title">Find bugs before they find you.</div>
        <div class="hero-copy">
            Review Python code, identify common security and reliability
            patterns, and track findings across saved scans.
        </div>
        <span class="hero-tag">Static analysis</span>
        <span class="hero-tag">Local history</span>
        <span class="hero-tag">Validation evidence</span>
    </div>
    """, unsafe_allow_html=True)

    hs = history()
    total = sum(r.get("issue_count", 0) for r in hs)
    latest_score = hs[0].get("score", "—") if hs else "—"
    high = sum(
        r.get("critical", 0) + r.get("high", 0) for r in hs
    )

    cards = [
        ("TOTAL SCANS", len(hs), "Open scan history", "#79E9BD", "Scan History"),
        ("FINDINGS", total, "Review detected issues", "#F0B66D", "Issues"),
        ("LATEST SCORE", latest_score, "Open scan history", "#8974ED", "Scan History"),
        ("CRITICAL + HIGH", high, "Review priority issues", "#F06D78", "Issues"),
    ]

    cols = st.columns(4)
    for col, (title, value, caption, color, target) in zip(cols, cards):
        with col:
            st.markdown(
                f"""
                <div class="small-card">
                    <div class="small-card-title">{title}</div>
                    <div class="small-card-value" style="color:{color}">{value}</div>
                    <div class="small-card-copy">{caption}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )
            st.button(
                f"Open {title.title()} →",
                key=f"card_{title}",
                use_container_width=True,
                on_click=navigate,
                args=(target,),
            )

    a, b = st.columns([1.45, 1], gap="large")

    with a:
        st.markdown("### Recent scan activity")
        st.caption("Latest saved code reviews")

        if hs:
            st.dataframe(
                history_frame(hs[:6]),
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.info("No scans yet. Start a scan to populate the dashboard.")

        st.button(
            "View full scan history →",
            key="dash_history",
            on_click=navigate,
            args=("Scan History",),
        )

    with b:
        st.markdown("### Quick actions")
        st.button(
            "⌘ Start a code scan",
            key="dash_scan",
            type="primary",
            use_container_width=True,
            on_click=navigate,
            args=("Code Scanner",),
        )
        st.button(
            "⚠ Review all issues",
            key="dash_issues",
            use_container_width=True,
            on_click=navigate,
            args=("Issues",),
        )
        st.button(
            "✓ Run validation suite",
            key="dash_validation",
            use_container_width=True,
            on_click=navigate,
            args=("Validation Lab",),
        )
        st.caption("The score is a weighted indicator, not a security certification.")

    st.markdown("### What this prototype checks")
    cols = st.columns(3)

    descriptions = [
        ("Security patterns", "Dynamic execution, shell=True, secret-like assignments, pickle and weak hashes.", "#F06D78"),
        ("Code reliability", "Syntax errors, bare except, mutable defaults and identity comparisons.", "#F0B66D"),
        ("Maintainability", "Unused-import heuristics, branch count, long functions, TODOs and whitespace.", "#8974ED"),
    ]

    for col, (title, desc, color) in zip(cols, descriptions):
        with col:
            st.markdown(
                f"""
                <div class="small-card">
                    <div class="small-card-title">{title}</div>
                    <div class="small-card-value" style="color:{color}">●</div>
                    <div class="small-card-copy">{desc}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )


# =========================================================
# CODE SCANNER
# =========================================================

elif page == "Code Scanner":
    st.title("Code Scanner")
    st.caption(
        "Paste code or upload a .py file. Submitted source is parsed, never executed."
    )

    st.file_uploader(
        "Upload Python file",
        type=["py"],
        key="source_upload",
        on_change=load_uploaded_source,
    )

    if st.session_state.upload_error:
        st.error(st.session_state.upload_error)

    a, b = st.columns([1.7, 1], gap="large")

    with a:
        st.markdown("### Source editor")

        st.text_area(
            "Python source",
            height=390,
            placeholder="Paste Python code here...",
            label_visibility="collapsed",
            key="editor",
        )

        x, y, z = st.columns(3)

        x.button(
            "▶ Run scan",
            type="primary",
            use_container_width=True,
            key="run_scan_button",
            on_click=lambda: setattr(st.session_state, "run_scan", True),
        )

        y.button(
            "Load sample",
            use_container_width=True,
            key="load_sample_button",
            on_click=load_sample,
        )

        z.button(
            "Clear editor",
            use_container_width=True,
            key="clear_editor_button",
            on_click=clear_editor,
        )

    with b:
        st.markdown("### Scan configuration")
        st.markdown("""
        <div class="panel">
            <div class="panel-title">Enabled checks</div>
            <span class="status-pill pill-red">SECURITY</span>
            <span class="status-pill pill-orange">RELIABILITY</span>
            <span class="status-pill pill-purple">MAINTAINABILITY</span>
            <div class="muted-text" style="line-height:2;margin-top:12px">
                • Syntax validation<br>
                • Risky execution patterns<br>
                • Secret-like assignments<br>
                • Import-use heuristic<br>
                • Branch and function-size indicators
            </div>
        </div>
        """, unsafe_allow_html=True)

        st.warning("Findings can be false positives; clean results can miss issues.")

        choices = {"Unassigned": "unassigned"}
        for p in projects():
            choices[f'{p.get("name", "Project")} · {p.get("id", "")}'] = p.get("id")

        chosen = st.selectbox(
            "Associate scan with project",
            list(choices),
            key="scan_project",
        )

    if st.session_state.run_scan:
        st.session_state.run_scan = False
        src = st.session_state.editor

        if not src.strip():
            st.warning("Paste code or click Load sample first.")
        elif len(src.encode("utf-8", errors="replace")) > MAX_SOURCE_BYTES:
            st.error("Source exceeds 1 MB.")
        else:
            try:
                rec = record_scan(
                    src,
                    scan_code(src),
                    st.session_state.filename,
                    choices[chosen],
                )
                st.success(
                    f"Scan complete: {rec['issue_count']} findings · ID {rec['scan_id']}"
                )
            except Exception as e:
                st.error(f"Scan failed: {e}")

    rec = st.session_state.latest

    if rec:
        st.divider()
        st.markdown("### Latest scan results")
        c = st.columns(4)

        c[0].metric("Quality score", f"{rec['score']}/100")
        c[1].metric("Findings", rec["issue_count"])
        c[2].metric(
            "Critical / High",
            rec.get("critical", 0) + rec.get("high", 0),
        )
        c[3].metric("Lines", rec["lines"])

        st.caption(
            f'{rec["filename"]} · {rec["project_name"]} · {rec["scan_id"]}'
        )

        if rec["issues"]:
            for issue in rec["issues"]:
                render_issue(issue)
        else:
            st.success(
                "No enabled rules triggered; this is not proof of defect-free code."
            )

        st.download_button(
            "Download scan JSON",
            json.dumps(rec, indent=2, ensure_ascii=False),
            file_name=f'bugzero_scan_{rec["scan_id"]}.json',
            mime="application/json",
        )


# =========================================================
# ISSUES
# =========================================================

elif page == "Issues":
    st.title("Issue tracker")
    items = []

    for rec in history():
        for issue in rec.get("issues", []):
            items.append({
                **issue,
                "filename": rec.get("filename", ""),
                "project_name": rec.get("project_name", "Unassigned"),
            })

    if not items:
        st.info("No saved findings yet. Run a scan first.")
    else:
        a, b, c = st.columns([1, 1.5, 1.5])

        sev = a.selectbox(
            "Severity",
            ["All", "Critical", "High", "Medium", "Low", "Info"],
        )
        query = b.text_input("Search findings")
        sf = c.selectbox(
            "Status",
            ["All", "Open", "In Progress", "Resolved", "Ignored"],
        )

        matched = []
        for issue in items:
            issue["status"] = get_status(issue)
            hay = " ".join(
                str(issue.get(k, ""))
                for k in ["rule", "filename", "evidence", "category", "project_name"]
            ).lower()

            if (
                (sev == "All" or issue.get("severity") == sev)
                and (sf == "All" or issue["status"] == sf)
                and query.lower() in hay
            ):
                matched.append(issue)

        c = st.columns(3)
        c[0].metric("Matching", len(matched))
        c[1].metric("Open", sum(i["status"] == "Open" for i in matched))
        c[2].metric(
            "Critical / High",
            sum(i.get("severity") in {"Critical", "High"} for i in matched),
        )

        if matched:
            st.dataframe(
                pd.DataFrame([
                    {
                        "Severity": i.get("severity"),
                        "Rule": f'{i.get("rule_id", "")} {i.get("rule", "")}',
                        "Line": i.get("line"),
                        "File": i.get("filename"),
                        "Project": i.get("project_name"),
                        "Status": i.get("status"),
                    }
                    for i in matched
                ]),
                use_container_width=True,
                hide_index=True,
            )
            for issue in matched:
                render_issue(issue)
        else:
            st.info("No findings match the filters.")


# =========================================================
# PROJECTS
# =========================================================

elif page == "Projects":
    st.title("Projects")

    with st.form("project_form", clear_on_submit=True):
        name = st.text_input("Project name")
        desc = st.text_area("Description")
        submit = st.form_submit_button("＋ Add project", type="primary")

    if submit:
        ps = projects()

        if not name.strip():
            st.error("Enter a project name.")
        elif any(
            p.get("name", "").casefold() == name.strip().casefold()
            for p in ps
        ):
            st.error("Project already exists.")
        else:
            ps.append({
                "id": str(uuid.uuid4())[:12],
                "name": name.strip(),
                "description": desc.strip(),
                "created_at": datetime.now().isoformat(timespec="seconds"),
            })

            if save(PF, ps):
                st.success("Project created.")
                st.rerun()
            else:
                st.error("Could not save project.")

    ps = projects()
    hs = history()

    if not ps:
        st.info("Create a project to group related scans.")

    for p in ps:
        with st.container(border=True):
            a, b = st.columns([4, 1])
            sc = [r for r in hs if r.get("project_id") == p.get("id")]

            a.markdown(f'### {p.get("name", "Project")}')
            a.caption(p.get("description") or "No description")
            a.caption(f"Scans: {len(sc)}")

            if sc:
                a.caption(
                    f'Average score: {sum(r.get("score", 0) for r in sc) / len(sc):.1f}/100'
                )

            if b.button("Delete", key=f'delete_{p["id"]}'):
                if save(PF, [x for x in ps if x.get("id") != p.get("id")]):
                    st.rerun()
                else:
                    st.error("Could not delete project.")


# =========================================================
# SCAN HISTORY
# =========================================================

elif page == "Scan History":
    st.title("Scan history")
    hs = history()

    if not hs:
        st.info("History is empty. Run a scan to create a record.")
    else:
        st.dataframe(
            history_frame(hs),
            use_container_width=True,
            hide_index=True,
        )

        opts = {
            f'{r.get("timestamp")} · {r.get("filename")} · {r.get("scan_id")}': r
            for r in hs
        }
        labels = list(opts)
        rec = opts[st.selectbox("Select scan", labels)]

        c = st.columns(4)
        c[0].metric("Score", f'{rec.get("score", 0)}/100')
        c[1].metric("Findings", rec.get("issue_count", 0))
        c[2].metric("Critical", rec.get("critical", 0))
        c[3].metric("High", rec.get("high", 0))

        with st.expander("Saved source preview"):
            st.code(rec.get("source_preview", ""), language="python")

        for issue in rec.get("issues", []):
            render_issue(issue)

        st.download_button(
            "Download selected scan",
            json.dumps(rec, indent=2, ensure_ascii=False),
            file_name=f'scan_{rec.get("scan_id", "record")}.json',
            mime="application/json",
        )

        st.markdown("### Compare two scans")

        if len(hs) > 1:
            a, b = st.columns(2)
            old = opts[a.selectbox("Baseline", labels, index=1, key="baseline")]
            new = opts[b.selectbox("Comparison", labels, index=0, key="comparison")]

            if old.get("scan_id") == new.get("scan_id"):
                st.warning("Choose two different scans.")
            else:
                def fingerprint(issue):
                    return (
                        issue.get("rule_id"),
                        issue.get("line"),
                        " ".join(issue.get("evidence", "").split()),
                    )

                before = {fingerprint(i) for i in old.get("issues", [])}
                after = {fingerprint(i) for i in new.get("issues", [])}

                c = st.columns(3)
                c[0].metric("New findings", len(after - before))
                c[1].metric("No longer detected", len(before - after))
                c[2].metric(
                    "Score change",
                    f'{new.get("score", 0) - old.get("score", 0):+d}',
                )

        if st.button("Clear all scan history", key="clear_history"):
            st.session_state.confirm_clear = True

        if st.session_state.confirm_clear:
            st.warning("This permanently removes scan history.")
            a, b = st.columns(2)

            if a.button("Confirm clear", type="primary", key="confirm_clear_history"):
                if save(HF, []):
                    st.session_state.latest = None
                    st.session_state.confirm_clear = False
                    st.rerun()
                else:
                    st.error("Could not clear history.")

            if b.button("Cancel", key="cancel_clear_history"):
                st.session_state.confirm_clear = False
                st.rerun()


# =========================================================
# REPORTS & ANALYTICS
# =========================================================

elif page == "Reports":
    st.title("Reports & analytics")
    hs = history()

    if not hs:
        st.info("Run a scan first.")
    else:
        counts = Counter()

        for rec in hs:
            for severity, key in [
                ("Critical", "critical"),
                ("High", "high"),
                ("Medium", "medium"),
                ("Low", "low"),
                ("Info", "info"),
            ]:
                counts[severity] += rec.get(key, 0)

        total = sum(r.get("issue_count", 0) for r in hs)
        avg = sum(r.get("score", 0) for r in hs) / len(hs)

        c = st.columns(4)
        c[0].metric("Scans", len(hs))
        c[1].metric("Findings", total)
        c[2].metric("Average score", f"{avg:.1f}/100")
        c[3].metric("Critical + High", counts["Critical"] + counts["High"])

        d = pd.DataFrame({
            "Severity": ["Critical", "High", "Medium", "Low", "Info"],
            "Findings": [counts[x] for x in ["Critical", "High", "Medium", "Low", "Info"]],
        })

        a, b = st.columns([1.2, 1])
        a.markdown("### Finding distribution")
        a.bar_chart(d.set_index("Severity"), y="Findings")
        b.dataframe(d, use_container_width=True, hide_index=True)

        trend = pd.DataFrame([
            {"Scan": r.get("timestamp", "")[:16], "Score": r.get("score", 0)}
            for r in reversed(hs)
        ])

        st.markdown("### Score trend")
        st.line_chart(trend.set_index("Scan"), y="Score")

        table = history_frame(hs)
        st.dataframe(table, use_container_width=True, hide_index=True)

        report = {
            "generated_at": datetime.now().isoformat(timespec="seconds"),
            "method": "Rule-based Python AST and regex",
            "summary": {
                "scans": len(hs),
                "findings": total,
                "average_score": round(avg, 1),
                "severity_totals": dict(counts),
            },
            "scans": hs,
        }

        a, b = st.columns(2)
        a.download_button(
            "Download JSON report",
            json.dumps(report, indent=2),
            file_name="bugzero_report.json",
            mime="application/json",
        )
        b.download_button(
            "Download CSV",
            table.to_csv(index=False).encode(),
            file_name="bugzero_history.csv",
            mime="text/csv",
        )


# =========================================================
# VALIDATION LAB
# =========================================================

elif page == "Validation Lab":
    st.title("Validation Lab")
    st.caption(
        "Curated cases are evidence for these examples only, "
        "not a broad accuracy benchmark."
    )

    cases = [
        ("Clean code", "def add(a,b):\n return a+b\n", set()),
        ("eval", "x=eval(user_input)\n", {"PY002"}),
        ("shell=True", "import subprocess\nsubprocess.run(cmd,shell=True)\n", {"PY003"}),
        ("mutable default", "def f(items=[]):\n return items\n", {"PY005"}),
        ("bare except", "try:\n work()\nexcept:\n pass\n", {"PY004"}),
        ("None identity", "if x is None:\n pass\n", set()),
        ("syntax error", "def broken(:\n pass\n", {"PY001"}),
        ("placeholder secret", 'API_KEY="example-secret-value"\n', set()),
        ("secret redaction", 'API_KEY="real-looking-secret-123"\n', {"PY007"}),
        ("weak hash", "import hashlib\nhashlib.md5(data)\n", {"PY014"}),
        ("pickle", "import pickle\npickle.loads(data)\n", {"PY013"}),
        ("trailing whitespace", "x=1  \n", {"PY009"}),
    ]

    if st.button("Run regression suite", type="primary", key="run_tests"):
        result_rows = []

        for name, src, expected in cases:
            found = {i.get("rule_id") for i in scan_code(src)}
            passed = expected.issubset(found)

            if name == "Clean code":
                passed = not found

            if name == "None identity":
                passed = passed and "PY006" not in found

            if name == "placeholder secret":
                passed = passed and "PY007" not in found

            if name == "secret redaction":
                finding = next(
                    (i for i in scan_code(src) if i.get("rule_id") == "PY007"),
                    {},
                )
                passed = (
                    passed
                    and "[REDACTED]" in finding.get("evidence", "")
                    and "real-looking-secret-123" not in finding.get("evidence", "")
                )

            result_rows.append({
                "Case": name,
                "Expected": ", ".join(sorted(expected)) or "No findings",
                "Actual": ", ".join(sorted(x for x in found if x)) or "No findings",
                "Result": "PASS" if passed else "FAIL",
            })

        st.session_state.test_rows = result_rows
        st.session_state.test_time = datetime.now().isoformat(timespec="seconds")

    rows = st.session_state.test_rows

    if rows:
        passed = sum(r["Result"] == "PASS" for r in rows)
        c = st.columns(3)
        c[0].metric("Passed", passed)
        c[1].metric("Failed", len(rows) - passed)
        c[2].metric("Pass rate", f"{passed / len(rows) * 100:.1f}%")

        d = pd.DataFrame(rows)
        st.dataframe(d, use_container_width=True, hide_index=True)

        report = {
            "generated_at": st.session_state.test_time,
            "passed": passed,
            "failed": len(rows) - passed,
            "total": len(rows),
            "pass_rate_percent": round(passed / len(rows) * 100, 2),
            "cases": rows,
            "limitations": [
                "Curated cases only; not a broad real-world accuracy benchmark."
            ],
        }

        a, b = st.columns(2)
        a.download_button(
            "Download test report JSON",
            json.dumps(report, indent=2),
            file_name="bugzero_validation_report.json",
        )
        b.download_button(
            "Download results CSV",
            d.to_csv(index=False).encode(),
            file_name="bugzero_validation.csv",
        )

    st.markdown("### Optional Ruff / Bandit comparison")
    st.caption("Install tools in this Python environment. Submitted source is not executed.")

    st.text_area(
        "Source to compare",
        height=150,
        key="compare_source",
        value=st.session_state.editor or SAMPLE,
    )

    a, b = st.columns(2)

    if a.button("Run Ruff if installed", key="run_ruff"):
        st.session_state.rr = toolrun("ruff", st.session_state.compare_source)

    if b.button("Run Bandit if installed", key="run_bandit"):
        st.session_state.br = toolrun("bandit", st.session_state.compare_source)

    for key, label in [("rr", "Ruff"), ("br", "Bandit")]:
        result = st.session_state.get(key)
        if result:
            st.markdown(
                f'**{label}:** {"Available" if result["available"] else "Not installed"}'
            )
            st.code(result["text"][:10000])


# =========================================================
# RULES & SECURITY
# =========================================================

elif page == "Rules & Security":
    st.title("Rules & security")

    st.markdown("""
    <div class="panel">
        <div class="panel-title">Analysis approach</div>
        <div class="panel-subtitle">
            Python AST + regex. Submitted source is not executed.
        </div>
        <span class="status-pill pill-green">LOCAL</span>
        <span class="status-pill pill-purple">RULE-BASED</span>
        <span class="status-pill pill-orange">PROTOTYPE</span>
    </div>
    """, unsafe_allow_html=True)

    for rid, rule in RULES.items():
        with st.expander(f"{rid} · {rule[0]} · {rule[1]}"):
            st.write(f"**Category:** {rule[2]} · **Confidence:** {rule[3]}")
            st.write(rule[4])
            st.write(f"**Recommendation:** {rule[5]}")

    st.markdown("### Known limitations")

    for note in [
        "A detected pattern is not proof of a vulnerability.",
        "Heuristics can produce false positives and miss issues.",
        "A clean scan does not guarantee bug-free or secure code.",
        "This does not include full data-flow analysis, dependency scanning, type checking or test execution.",
        "Ruff, Bandit and project tests should complement this prototype.",
    ]:
        st.markdown("- " + note)


# =========================================================
# SETTINGS
# =========================================================

elif page == "Settings":
    st.title("Settings")
    a, b = st.columns(2)

    a.markdown("""
    <div class="panel">
        <div class="panel-title">Application</div>
        <div class="muted-text">
            Streamlit · Python AST + regex<br>
            Source code is not executed
        </div>
    </div>
    """, unsafe_allow_html=True)

    b.markdown(
        f"""
        <div class="panel">
            <div class="panel-title">Local data</div>
            <div class="muted-text">
                History: {HF.exists()}<br>
                Projects: {PF.exists()}<br>
                Statuses: {SF.exists()}
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if st.button("Reset all local data", key="reset_data"):
        st.session_state.confirm_reset = True

    if st.session_state.confirm_reset:
        st.warning("This deletes history, projects and statuses.")
        a, b = st.columns(2)

        if a.button("Confirm reset", type="primary", key="confirm_reset"):
            success = all([
                save(HF, []),
                save(PF, []),
                save(SF, {}),
            ])

            if success:
                st.session_state.latest = None
                st.session_state.confirm_reset = False
                st.session_state.test_rows = None
                st.rerun()
            else:
                st.error("One or more files could not be reset.")

        if b.button("Cancel", key="cancel_reset"):
            st.session_state.confirm_reset = False
            st.rerun()


# =========================================================
# FOOTER
# =========================================================

st.markdown("""
<div class="footer">
    BUGZERO AI · LOCAL CODE QUALITY PROTOTYPE ·
    REVIEW FINDINGS BEFORE APPLYING FIXES
</div>
""", unsafe_allow_html=True)
