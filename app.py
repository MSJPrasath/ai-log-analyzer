import re
import io
from datetime import datetime
from collections import Counter

import pandas as pd
import streamlit as st

st.set_page_config(page_title="AI Log Analyzer", page_icon="🔎", layout="wide")

SEVERITY_PATTERNS = {
    "ERROR": re.compile(r"\b(error|err|fatal|critical|exception|failed|failure)\b", re.I),
    "WARNING": re.compile(r"\b(warn|warning|deprecated|retrying|slow)\b", re.I),
    "DEBUG": re.compile(r"\b(debug|trace|verbose)\b", re.I),
    "INFO": re.compile(r"\b(info|information|started|stopped|connected|success)\b", re.I),
}

ISSUE_PATTERNS = {
    "Network / connectivity": re.compile(r"connection refused|connection reset|host unreachable|network is unreachable|no route to host|socket|dns|name resolution", re.I),
    "Timeout": re.compile(r"timed?\s*out|timeout|deadline exceeded", re.I),
    "Authentication / permission": re.compile(r"unauthori[sz]ed|forbidden|access denied|permission denied|authentication failed|invalid credentials|login failed", re.I),
    "Disk / storage": re.compile(r"no space left|disk full|read-only file system|i/o error|storage", re.I),
    "Service / process": re.compile(r"service unavailable|service stopped|process exited|crash(ed)?|segmentation fault|not running", re.I),
    "Database": re.compile(r"database|sql|deadlock|too many connections|connection pool", re.I),
    "Memory": re.compile(r"out of memory|memory allocation|oom|heap space", re.I),
}

TIMESTAMP_PATTERNS = [
    re.compile(r"\b\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"),
    re.compile(r"\b\d{2}/\d{2}/\d{4}[ T]\d{2}:\d{2}:\d{2}\b"),
]

def classify_severity(line):
    for severity in ("ERROR", "WARNING", "INFO", "DEBUG"):
        if SEVERITY_PATTERNS[severity].search(line):
            return severity
    return "UNKNOWN"

def find_timestamp(line):
    for pattern in TIMESTAMP_PATTERNS:
        match = pattern.search(line)
        if match:
            value = match.group(0)
            for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S",
                        "%d/%m/%Y %H:%M:%S"):
                try:
                    return datetime.strptime(value[:19], fmt)
                except ValueError:
                    continue
    return None

def classify_issue(line):
    for issue, pattern in ISSUE_PATTERNS.items():
        if pattern.search(line):
            return issue
    return "Other / unclassified"

def parse_logs(text, filename):
    records = []
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        severity = classify_severity(line)
        records.append({
            "Line": number,
            "Timestamp": find_timestamp(line),
            "Severity": severity,
            "Issue category": classify_issue(line),
            "Source file": filename,
            "Log entry": line.strip()
        })
    return pd.DataFrame(records)

st.title("🔎 AI Log Analyzer")
st.caption("A lightweight log investigation tool for Windows, Linux and application logs.")
st.info("Analysis is performed locally using transparent pattern matching. No log data is uploaded to an external AI service.")

with st.sidebar:
    st.header("About")
    st.write("Upload one or more text-based log files to identify severity levels and common failure patterns.")
    st.markdown("**Supported files:** `.log`, `.txt`, `.out`, `.err`")
    st.markdown("---")
    st.write("**Privacy:** Files are processed in this Streamlit session and are not sent to a third-party API.")

uploaded_files = st.file_uploader(
    "Upload log files",
    type=["log", "txt", "out", "err"],
    accept_multiple_files=True
)

sample_path = "samples/sample_application.log"
use_sample = st.checkbox("Load included sample log if no file is uploaded", value=not bool(uploaded_files))

frames = []
if uploaded_files:
    for uploaded in uploaded_files:
        raw = uploaded.getvalue()
        try:
            content = raw.decode("utf-8")
        except UnicodeDecodeError:
            content = raw.decode("utf-8", errors="replace")
        frames.append(parse_logs(content, uploaded.name))
elif use_sample and os.path.exists(sample_path):
    with open(sample_path, "r", encoding="utf-8") as handle:
        frames.append(parse_logs(handle.read(), "sample_application.log"))

if frames:
    df = pd.concat(frames, ignore_index=True)
    if df.empty:
        st.warning("No non-empty log lines were found.")
        st.stop()

    st.subheader("Overview")
    counts = df["Severity"].value_counts()
    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Total entries", f"{len(df):,}")
    c2.metric("Errors", f"{int(counts.get('ERROR', 0)):,}")
    c3.metric("Warnings", f"{int(counts.get('WARNING', 0)):,}")
    c4.metric("Info", f"{int(counts.get('INFO', 0)):,}")
    c5.metric("Unknown", f"{int(counts.get('UNKNOWN', 0)):,}")

    left, right = st.columns(2)
    with left:
        st.markdown("#### Entries by severity")
        st.bar_chart(counts)
    with right:
        st.markdown("#### Common issue categories")
        issue_counts = df["Issue category"].value_counts().head(10)
        st.bar_chart(issue_counts)

    st.markdown("---")
    st.subheader("Investigate entries")
    f1, f2, f3 = st.columns(3)
    severity_options = sorted(df["Severity"].unique().tolist())
    issue_options = sorted(df["Issue category"].unique().tolist())
    with f1:
        selected_severity = st.multiselect("Severity", severity_options, default=severity_options)
    with f2:
        selected_issues = st.multiselect("Issue category", issue_options, default=issue_options)
    with f3:
        search_text = st.text_input("Search log text", placeholder="e.g. connection refused")

    filtered = df[
        df["Severity"].isin(selected_severity) &
        df["Issue category"].isin(selected_issues)
    ]
    if search_text.strip():
        filtered = filtered[filtered["Log entry"].str.contains(re.escape(search_text), case=False, na=False)]

    st.caption(f"Showing {len(filtered):,} of {len(df):,} entries")
    st.dataframe(filtered, use_container_width=True, hide_index=True)

    csv_data = filtered.to_csv(index=False).encode("utf-8")
    st.download_button(
        "Download filtered results (CSV)",
        data=csv_data,
        file_name="log-analysis-results.csv",
        mime="text/csv"
    )

    st.markdown("---")
    st.subheader("Investigation hints")
    hints = df[df["Severity"].isin(["ERROR", "WARNING"])]
    if hints.empty:
        st.success("No entries classified as ERROR or WARNING by the built-in rules.")
    else:
        top_issues = hints["Issue category"].value_counts().head(5)
        for issue, count in top_issues.items():
            st.write(f"- **{issue}:** {count} matching entry/entries. Review the corresponding log lines and surrounding events.")
    st.caption("Classification is heuristic. Always verify findings against the original logs and application context.")
else:
    st.markdown("### Get started")
    st.write("Upload a log file above, or enable the sample log option to explore the dashboard.")
    st.code("2026-12-05 10:15:20 ERROR Connection refused to server 10.0.0.5:443", language="text")
