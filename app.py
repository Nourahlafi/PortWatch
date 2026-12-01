"""PortWatch - Streamlit interface. Run with: streamlit run app.py"""
import json
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

import pandas as pd
import streamlit as st

import scanner

st.set_page_config(page_title="PortWatch", page_icon="🛡️", layout="wide")

RISK_ICON = {"high": "🔴 HIGH", "medium": "🟠 MEDIUM", "low": "🟢 LOW", "unknown": "⚪ UNKNOWN"}

st.title("🛡️ PortWatch")
st.caption("A simple port scanner that shows which doors are open on your device "
           "and what they mean. Educational use on systems you own only.")

# ---------- Sidebar ----------
with st.sidebar:
    st.header("Scan settings")
    target = st.text_input("Target", value="127.0.0.1",
                           help="127.0.0.1, a private IP like 192.168.x.x, or scanme.nmap.org")
    port_spec = st.text_input("Ports", value="1-1024", help="Example: 1-1024 or 22,80,443")
    timeout = st.slider("Timeout (seconds)", 0.2, 3.0, 0.5, 0.1)
    workers = st.slider("Threads", 10, 200, 100, 10)
    st.warning("Only scan devices you own or have permission to scan. "
               "Public targets are blocked.")
    agreed = st.checkbox("I own this device/network or have permission to scan it")
    start = st.button("Start scan", type="primary", disabled=not agreed, use_container_width=True)


def run_scan(target: str, port_spec: str, timeout: float, workers: int):
    """Run the scan with a progress bar. Returns (scan_data, error)."""
    try:
        ip = scanner.resolve_target(target.strip())
        ports = scanner.parse_ports(port_spec.replace(" ", ""))
    except SystemExit as e:  # scanner.py reports errors with sys.exit(message)
        return None, str(e)

    bar = st.progress(0.0, text="Scanning...")
    open_ports, done = [], 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(scanner.scan_port, ip, p, timeout) for p in ports]
        for f in as_completed(futures):
            done += 1
            if (r := f.result()):
                open_ports.append(r)
            if done % 20 == 0 or done == len(ports):
                bar.progress(done / len(ports), text=f"Scanned {done}/{len(ports)} ports")
    bar.empty()

    db = scanner.load_ports_db()
    report = scanner.build_report(sorted(open_ports), db, timeout) if open_ports else []
    return {
        "target": target.strip(), "ip": ip,
        "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "ports_scanned": len(ports), "results": report,
    }, None


if start:
    data, error = run_scan(target, port_spec, timeout, workers)
    if error:
        st.session_state.pop("scan", None)
        st.error(error)
    else:
        previous = scanner.load_last_scan(data["target"])
        st.session_state["scan"] = data
        st.session_state["previous"] = previous
        st.session_state["diff"] = scanner.compare_scans(previous, data) if previous else None
        scanner.save_scan(data)

# ---------- Results ----------
data = st.session_state.get("scan")
if not data:
    st.info("Set your target in the sidebar, confirm permission, then press **Start scan**.")
    st.stop()

results = data["results"]
st.subheader(f"Results for {data['target']} ({data['ip']})")
st.caption(f"Scanned {data['ports_scanned']} ports at {data['time']}")

counts = {k: sum(1 for r in results if r["risk"] == k) for k in RISK_ICON}
c1, c2, c3, c4 = st.columns(4)
c1.metric("Open ports", len(results))
c2.metric("🔴 High", counts["high"])
c3.metric("🟠 Medium", counts["medium"])
c4.metric("🟢 Low", counts["low"])

# Comparison with the previous scan
diff, previous = st.session_state.get("diff"), st.session_state.get("previous")
if previous is None:
    st.info("First scan of this target. Scan again later to see what changed.")
else:
    opened, closed = diff
    if not opened and not closed:
        st.success(f"No changes since the previous scan ({previous['time']}).")
    for p in opened:
        st.error(f"🆕 Port {p} is now OPEN (was closed in the previous scan). Check if you opened it.")
    for p in closed:
        st.success(f"Port {p} is now closed.")

if not results:
    st.success("No open ports found in this range.")
    st.stop()

# Table + chart
df = pd.DataFrame([{"Port": r["port"], "Service": r["service"],
                    "Risk": RISK_ICON[r["risk"]], "Banner": r["banner"]} for r in results])
left, right = st.columns([2, 1])
left.dataframe(df, hide_index=True, use_container_width=True)
right.bar_chart(pd.Series({k.upper(): v for k, v in counts.items() if v}), horizontal=True)

# Details
st.subheader("What each open port means")
for r in results:
    with st.expander(f"{RISK_ICON[r['risk']]}  |  Port {r['port']} - {r['service']}"):
        st.markdown(f"**Why it matters:** {r['why']}")
        st.markdown(f"**What to do:** {r['fix']}")
        if r["banner"]:
            st.code(r["banner"])

# Downloads
st.subheader("Download report")
d1, d2 = st.columns(2)
d1.download_button("⬇️ HTML report", scanner.build_html(data), "portwatch_report.html",
                   "text/html", use_container_width=True)
d2.download_button("⬇️ JSON report", json.dumps(data, indent=2), "portwatch_report.json",
                   "application/json", use_container_width=True)
