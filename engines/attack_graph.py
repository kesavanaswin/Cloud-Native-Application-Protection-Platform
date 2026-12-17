"""Build a factual, configuration-based container exposure graph."""

import json
from typing import Any

import networkx as nx


def build_attack_graph(assessment: dict[str, Any]) -> nx.DiGraph:
    graph = nx.DiGraph()
    name = str(assessment.get("name") or assessment.get("container_id") or "container")
    container_node = f"Container: {name}"
    graph.add_node("Internet", kind="source")
    graph.add_node(container_node, kind="container")
    graph.add_node("Windows Host", kind="host")

    ports = assessment.get("ports") or []
    if ports:
        for port in ports:
            host_ip = port.get("host_ip") or "0.0.0.0"
            host_port = port.get("host_port") or "?"
            exposed_node = f"Published port {host_ip}:{host_port}"
            graph.add_node(exposed_node, kind="exposed_port")
            graph.add_edge("Internet", exposed_node)
            graph.add_edge(exposed_node, container_node)
    else:
        graph.add_node("No published port", kind="not_exposed")
        graph.add_edge("Internet", "No published port")

    finding_ids = {item.get("id") for item in assessment.get("findings", [])}
    host_access_findings = {"CNAPP-01", "CNAPP-05", "CNAPP-06", "CNAPP-07"}
    if finding_ids.intersection(host_access_findings):
        graph.add_edge(container_node, "Windows Host")
    return graph


def to_graphviz(graph: nx.DiGraph) -> str:
    lines = ["digraph CNAPP {", "  rankdir=LR;", '  node [shape="box"];']
    styles = {
        "source": ' [style="filled", fillcolor="#dbeafe"]',
        "exposed_port": ' [style="filled", fillcolor="#fee2e2"]',
        "container": ' [style="filled", fillcolor="#fef3c7"]',
        "host": ' [style="filled", fillcolor="#fecaca"]',
        "not_exposed": ' [style="filled", fillcolor="#dcfce7"]',
    }
    for node, attributes in graph.nodes(data=True):
        lines.append(
            f"  {json.dumps(node)}{styles.get(attributes.get('kind'), '')};"
        )
    for source, target in graph.edges:
        lines.append(f"  {json.dumps(source)} -> {json.dumps(target)};")
    lines.append("}")
    return "\n".join(lines)
