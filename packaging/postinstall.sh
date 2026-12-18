#!/bin/sh
# Start the agent for every user at login; current sessions start it with
# `systemctl --user start secretive-agent`.
systemctl --global enable secretive-agent.service >/dev/null 2>&1 || true
cat <<'EOF'
secretive installed. To use it:
  1. TPM access: sudo usermod -aG tss "$USER"   (then log out and in)
  2. systemctl --user start secretive-agent
  3. In ~/.ssh/config:  Host *
                          IdentityAgent ${XDG_RUNTIME_DIR}/secretive/agent.sock
  4. secretive create mykey   (or open "Secretive" from the applications menu)
EOF
