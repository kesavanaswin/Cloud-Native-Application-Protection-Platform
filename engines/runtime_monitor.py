"""Background Docker event monitor for starts and exec activity."""

import logging
import threading
from typing import Any

import docker
from docker.errors import DockerException, NotFound

import database
from engines.risk_correlator import RiskCorrelator


LOGGER = logging.getLogger(__name__)
WATCHED_ACTIONS = {"start", "exec_create", "exec_start", "stop", "die", "destroy"}


class RuntimeMonitor:
    def __init__(self) -> None:
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._client: docker.DockerClient | None = None
        self._correlator: RiskCorrelator | None = None
        self.error: str | None = None

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        if self.running:
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._watch, name="cnapp-docker-events", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._client is not None:
            try:
                self._client.close()
            except DockerException:
                LOGGER.debug("Docker client already closed", exc_info=True)
        if self._thread is not None:
            self._thread.join(timeout=3)

    def _watch(self) -> None:
        try:
            self._client = docker.from_env()
            self._client.ping()
            self._correlator = RiskCorrelator(self._client)
            database.initialize_database()
            self.error = None
        except (DockerException, OSError) as error:
            self.error = f"Cannot connect to Docker: {error}"
            LOGGER.error(self.error)
            return

        while not self._stop.is_set():
            try:
                events = self._client.events(
                    decode=True,
                    filters={"type": "container", "event": list(WATCHED_ACTIONS)},
                )
                for event in events:
                    if self._stop.is_set():
                        break
                    self._handle_event(event)
            except DockerException as error:
                if not self._stop.is_set():
                    self.error = f"Docker event stream disconnected: {error}"
                    LOGGER.exception(self.error)
                    self._stop.wait(2)
            except Exception:
                self.error = "Unexpected error while processing Docker events."
                LOGGER.exception(self.error)
                self._stop.wait(2)

    def _handle_event(self, event: dict[str, Any]) -> None:
        actor = event.get("Actor") or {}
        attributes = actor.get("Attributes") or {}
        action = event.get("Action") or event.get("status") or ""
        if action not in WATCHED_ACTIONS:
            return
        container_id = actor.get("ID") or event.get("id")
        if not container_id:
            return
        name = attributes.get("name") or container_id[:12]

        if action in {"exec_create", "exec_start"}:
            database.record_runtime_event(
                container_id, name, action, {"exec_id": attributes.get("execID")}
            )
        else:
            database.record_runtime_event(container_id, name, action, attributes)

        if action in {"stop", "die", "destroy"}:
            database.delete_assessment(container_id)
            return

        if self._correlator is not None:
            try:
                self._correlator.assess(container_id)
            except NotFound:
                LOGGER.info("Container %s was removed before it could be assessed", name)
            except (DockerException, FileNotFoundError, RuntimeError, OSError) as error:
                self.error = f"Assessment failed for {name}: {error}"
                LOGGER.error(self.error)
