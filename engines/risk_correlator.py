"""Inspect running containers with OPA and correlate runtime activity."""

import json
import os
import subprocess
from pathlib import Path
from typing import Any

import database


ROOT = Path(__file__).resolve().parents[1]
POLICY_FILE = ROOT / "policies" / "cis_rules.rego"
OPA_BINARY = Path(os.environ.get("OPA_BINARY", ROOT / "opa.exe"))
SEVERITY_POINTS = {"high": 15, "medium": 10, "low": 5}
QUIET_SCORE_CAP = 45
EXEC_ACTIVITY_POINTS = 55


def _get(container: Any, *path: str, default: Any = None) -> Any:
    value = container
    for key in path:
        if not isinstance(value, dict):
            return default
        value = value.get(key)
    return default if value is None else value


def container_policy_input(attrs: dict[str, Any]) -> dict[str, Any]:
    """Return only the container configuration fields evaluated by the policy."""
    host = attrs.get("HostConfig") or {}
    config = attrs.get("Config") or {}
    mounts = attrs.get("Mounts") or []
    security_options = host.get("SecurityOpt") or []
    return {
        "config": {"user": str(config.get("User") or "").strip()},
        "host_config": {
            "privileged": bool(host.get("Privileged")),
            "readonly_rootfs": bool(host.get("ReadonlyRootfs")),
            "cap_add": host.get("CapAdd") or [],
            "network_mode": str(host.get("NetworkMode") or ""),
            "pid_mode": str(host.get("PidMode") or ""),
            "no_new_privileges": any(
                str(option).lower() in {"no-new-privileges", "no-new-privileges:true"}
                for option in security_options
            ),
        },
        "mounts": [
            {"source": str(mount.get("Source") or "")}
            for mount in mounts
            if isinstance(mount, dict)
        ],
    }


def _run_opa(policy_input: dict[str, Any]) -> list[dict[str, Any]]:
    if not OPA_BINARY.is_file():
        raise FileNotFoundError(
            f"OPA executable not found at {OPA_BINARY}. Set OPA_BINARY or place opa.exe "
            "in the project root."
        )
    if not POLICY_FILE.is_file():
        raise FileNotFoundError(f"OPA policy file not found: {POLICY_FILE}")

    command = [
        str(OPA_BINARY),
        "eval",
        "--format=json",
        "--data",
        str(POLICY_FILE),
        "--stdin-input",
        "data.cnapp.cis.findings",
    ]
    result = subprocess.run(
        command,
        input=json.dumps(policy_input),
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
        cwd=ROOT,
    )
    if result.returncode:
        detail = result.stderr.strip() or result.stdout.strip()
        raise RuntimeError(f"OPA evaluation failed: {detail}")
    try:
        response = json.loads(result.stdout)
        findings = response["result"][0]["expressions"][0]["value"]
    except (KeyError, IndexError, TypeError, json.JSONDecodeError) as error:
        raise RuntimeError(f"OPA returned an unexpected result: {result.stdout}") from error
    if not isinstance(findings, list):
        raise RuntimeError("OPA policy result must be a list of findings.")
    return findings


def _published_ports(attrs: dict[str, Any]) -> list[dict[str, Any]]:
    bindings = _get(attrs, "NetworkSettings", "Ports", default={}) or {}
    ports: list[dict[str, Any]] = []
    for container_port, host_bindings in bindings.items():
        for binding in host_bindings or []:
            ports.append(
                {
                    "container_port": container_port,
                    "host_ip": binding.get("HostIp", ""),
                    "host_port": binding.get("HostPort", ""),
                }
            )
    return ports


def calculate_risk_score(
    findings: list[dict[str, Any]], has_recent_exec: bool
) -> int:
    configuration_score = min(
        sum(SEVERITY_POINTS.get(item.get("severity"), 0) for item in findings),
        QUIET_SCORE_CAP,
    )
    score = configuration_score
    if has_recent_exec:
        score = max(configuration_score + EXEC_ACTIVITY_POINTS, 75)
    return min(score, 100)


def risk_level(score: int) -> str:
    if score >= 75:
        return "CRITICAL"
    if score >= 45:
        return "MEDIUM"
    if score >= 25:
        return "LOW"
    return "INFO"


class RiskCorrelator:
    def __init__(self, client: Any = None) -> None:
        if client is None:
            import docker

            client = docker.from_env()
        self.client = client

    def assess(self, container_id: str) -> dict[str, Any]:
        container = self.client.containers.get(container_id)
        container.reload()
        attrs = container.attrs
        findings = _run_opa(container_policy_input(attrs))
        score = calculate_risk_score(
            findings, database.has_recent_exec(container.id)
        )
        assessment = {
            "container_id": container.id,
            "name": container.name,
            "image": _get(attrs, "Config", "Image", default="unknown"),
            "score": score,
            "level": risk_level(score),
            "findings": findings,
            "ports": _published_ports(attrs),
        }
        database.save_assessment(assessment)
        return assessment
