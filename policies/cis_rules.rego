package cnapp.cis

import rego.v1

findings contains {
	"id": "CNAPP-01",
	"title": "Privileged container",
	"severity": "high",
	"message": "The container runs with host-level privileges.",
} if {
	input.host_config.privileged
}

findings contains {
	"id": "CNAPP-02",
	"title": "Container runs as root",
	"severity": "medium",
	"message": "Set a non-root user in the image or container configuration.",
} if {
	input.config.user == "" or input.config.user == "0" or input.config.user == "root"
}

findings contains {
	"id": "CNAPP-03",
	"title": "Writable root filesystem",
	"severity": "medium",
	"message": "Make the container root filesystem read-only where the workload allows it.",
} if {
	not input.host_config.readonly_rootfs
}

findings contains {
	"id": "CNAPP-04",
	"title": "Additional Linux capabilities",
	"severity": "medium",
	"message": "Drop unneeded capabilities; avoid adding capabilities such as SYS_ADMIN.",
} if {
	count(input.host_config.cap_add) > 0
}

findings contains {
	"id": "CNAPP-05",
	"title": "Host network namespace",
	"severity": "high",
	"message": "The container shares the host network namespace.",
} if {
	input.host_config.network_mode == "host"
}

findings contains {
	"id": "CNAPP-06",
	"title": "Host PID namespace",
	"severity": "high",
	"message": "The container shares the host process namespace.",
} if {
	input.host_config.pid_mode == "host"
}

findings contains {
	"id": "CNAPP-07",
	"title": "Docker socket mounted",
	"severity": "high",
	"message": "The Docker engine socket is mounted into the container.",
} if {
	some mount in input.mounts
	contains(lower(mount.source), "docker.sock")
}

findings contains {
	"id": "CNAPP-08",
	"title": "No-new-privileges is not enabled",
	"severity": "low",
	"message": "Enable no-new-privileges in the container security options.",
} if {
	not input.host_config.no_new_privileges
}
