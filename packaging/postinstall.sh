#!/bin/sh
# Make the package work without manual steps, like installing an app:
# TPM access for the user at the machine, and the agent running for every
# user now and at each login.

# Apply 70-secretive-tpm.rules to existing devices.
if command -v udevadm >/dev/null; then
	udevadm control --reload-rules || true
	udevadm trigger --subsystem-match=tpmrm --action=change || true
	udevadm settle --timeout=10 || true
fi

systemctl --global enable secretive-agent.service >/dev/null 2>&1 || true
if command -v loginctl >/dev/null; then
	for uid in $(loginctl list-users --no-legend 2>/dev/null | awk '{print $1}'); do
		[ "$uid" -ge 1000 ] 2>/dev/null || continue
		user=$(id -nu "$uid") || continue
		systemctl --user -M "$user@" daemon-reload >/dev/null 2>&1 || true
		systemctl --user -M "$user@" restart secretive-agent.service >/dev/null 2>&1 || true
	done
fi

echo 'secretive installed. Open "Secretive" from the applications menu, or run: secretive setup'
