#!/bin/sh
# Only on full removal (deb: "remove"; rpm: no package left), not upgrades.
case "$1" in
remove | 0)
	systemctl --global disable secretive-agent.service >/dev/null 2>&1 || true
	if command -v loginctl >/dev/null; then
		for uid in $(loginctl list-users --no-legend 2>/dev/null | awk '{print $1}'); do
			[ "$uid" -ge 1000 ] 2>/dev/null || continue
			user=$(id -nu "$uid") || continue
			systemctl --user -M "$user@" stop secretive-agent.service >/dev/null 2>&1 || true
		done
	fi
	;;
esac
