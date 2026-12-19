#!/bin/sh
# Per-user install from the release tarball, no root needed:
#   tar xzf secretive-*.tar.gz && cd secretive-* && ./install.sh
# Installs to ~/.local, enables the agent as a systemd user service, and adds
# the "Secretive" app to the menu. ./install.sh --uninstall reverses it (keys
# in ~/.local/share/secretive are kept).
set -eu
cd "$(dirname "$0")"
BIN=$HOME/.local/bin
UNIT=${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/secretive-agent.service
APP=${XDG_DATA_HOME:-$HOME/.local/share}/applications/io.github.mayask.Secretive.desktop

if [ "${1:-}" = --uninstall ]; then
	systemctl --user disable --now secretive-agent.service 2>/dev/null || true
	rm -f "$BIN/secretive" "$BIN/secretive-gtk" "$UNIT" "$APP"
	systemctl --user daemon-reload 2>/dev/null || true
	echo "secretive removed; keys remain in ${XDG_DATA_HOME:-$HOME/.local/share}/secretive/keys"
	exit 0
fi

install -Dm755 secretive "$BIN/secretive"
install -Dm755 secretive-gtk "$BIN/secretive-gtk"
mkdir -p "$(dirname "$UNIT")" "$(dirname "$APP")"
sed "s|^ExecStart=/usr/bin/secretive|ExecStart=$BIN/secretive|" secretive-agent.service > "$UNIT"
sed "s|^Exec=secretive-gtk|Exec=$BIN/secretive-gtk|" io.github.mayask.Secretive.desktop > "$APP"
systemctl --user daemon-reload
systemctl --user enable --now secretive-agent.service

echo "Installed $("$BIN/secretive" version) to $BIN; the agent is running."
if [ ! -r /dev/tpmrm0 ] || [ ! -w /dev/tpmrm0 ]; then
	echo "! No access to /dev/tpmrm0. Grant it to the user at the machine (needs root once):"
	echo "    sudo install -m644 70-secretive-tpm.rules /usr/lib/udev/rules.d/ && sudo udevadm trigger -s tpmrm -c change"
fi
echo "For -auth user keys: sudo install -m644 io.github.mayask.secretive.policy /usr/share/polkit-1/actions/"
echo "Next: open \"Secretive\" from the applications menu, or run: secretive setup"
