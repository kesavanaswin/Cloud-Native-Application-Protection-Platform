"""Streamlit dashboard for local Docker container risk monitoring."""

import logging
from pathlib import Path

import docker
import streamlit as st

import database
from engines.attack_graph import build_attack_graph, to_graphviz
from engines.risk_correlator import RiskCorrelator
from engines.runtime_monitor import RuntimeMonitor


ROOT = Path(__file__).resolve().parent
logging.basicConfig(level=logging.INFO)

st.set_page_config(page_title="CNAPP | Container Security", layout="wide")
st.title("Cloud-Native Application Protection Platform")
st.caption("Live Docker configuration checks and runtime exec-event monitoring")

database.initialize_database()

if "monitor" not in st.session_state:
    monitor = RuntimeMonitor()
    monitor.start()
    st.session_state.monitor = monitor
monitor = st.session_state.monitor


def _docker_status() -> tuple[bool, str]:
    try:
        client = docker.from_env()
        version = client.version().get("Version", "connected")
        client.close()
        return True, f"Docker Engine {version}"
    except docker.errors.DockerException as error:
        return False, f"Docker is unavailable: {error}"


connected, docker_message = _docker_status()
if connected:
    st.success(docker_message)
else:
    st.error(docker_message)
if monitor.error:
    st.warning(monitor.error)


def _manual_scan() -> None:
    client = None
    try:
        client = docker.from_env()
        correlator = RiskCorrelator(client)
        for container in client.containers.list():
            correlator.assess(container.id)
        st.session_state.scan_message = "Running containers scanned."
    except (docker.errors.DockerException, FileNotFoundError, RuntimeError, OSError) as error:
        st.session_state.scan_message = f"Scan failed: {error}"
    finally:
        if client is not None:
            client.close()


if st.button("Scan running containers", disabled=not connected):
    _manual_scan()
if st.session_state.get("scan_message"):
    st.info(st.session_state.scan_message)


@st.fragment(run_every="5s")
def live_dashboard() -> None:
    assessments = database.get_assessments()
    events = database.get_recent_events(25)
    critical_count = sum(item["score"] >= 75 for item in assessments)
    c1, c2, c3 = st.columns(3)
    c1.metric("Running container assessments", len(assessments))
    c2.metric("Critical risk", critical_count)
    c3.metric("Exec events (recent)", sum(
        event["action"] in {"exec_create", "exec_start"} for event in events
    ))

    st.subheader("Container risk")
    if assessments:
        for assessment in assessments:
            label = f"{assessment['level']} · {assessment['score']}/100 · {assessment['name']}"
            with st.expander(label, expanded=assessment["score"] >= 75):
                st.write(f"**Image:** `{assessment['image']}`")
                st.write(f"**Last assessed:** {assessment['updated_at']}")
                findings = assessment["findings"]
                if findings:
                    st.dataframe(
                        [
                            {
                                "ID": item["id"],
                                "Finding": item["title"],
                                "Severity": item["severity"].upper(),
                                "Recommended fix": item["message"],
                            }
                            for item in findings
                        ],
                        use_container_width=True,
                        hide_index=True,
                    )
                else:
                    st.success("No policy findings.")
                if assessment["ports"]:
                    st.write("**Published ports:**", assessment["ports"])
                st.caption(
                    "Fixes to container security settings usually require recreating "
                    "the container with corrected options."
                )
                st.code(
                    f'docker inspect "{assessment["name"]}"\n'
                    f'docker stop --time 10 "{assessment["name"]}"',
                    language="powershell",
                )
                st.graphviz_chart(to_graphviz(build_attack_graph(assessment)))
    else:
        st.info("No containers have been assessed yet. Start one or run a scan.")

    st.subheader("Runtime events")
    if events:
        st.dataframe(
            [
                {
                    "Time (UTC)": event["created_at"],
                    "Container": event["container_name"],
                    "Event": event["action"],
                    "Evidence": (
                        "Docker exec activity (command text is not provided by the event)"
                        if event["action"] in {"exec_create", "exec_start"}
                        else "Container started"
                    ),
                }
                for event in events
            ],
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("No runtime events recorded.")


live_dashboard()
st.caption(
    "Exec activity is an alert signal, not proof of malicious activity. "
    "This dashboard does not execute remediation commands."
)
