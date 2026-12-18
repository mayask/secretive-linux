#!/bin/sh
# Only on full removal (deb: "remove"; rpm: no package left), not upgrades.
case "$1" in
remove | 0) systemctl --global disable secretive-agent.service >/dev/null 2>&1 || true ;;
esac
