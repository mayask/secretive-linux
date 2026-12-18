# secretive (Linux)

An SSH agent whose keys are generated inside the TPM 2.0 chip and can never
be exported, like [Secretive](https://github.com/maxgoedjen/secretive) for
macOS uses the Secure Enclave.

- ECDSA P-256 keys, non-duplicable (`fixedTPM`, `fixedParent`), TPM-generated.
- Per-key policy: none, **confirm** (dialog before each use), or **PIN**
  (TPM-enforced authValue with dictionary-attack lockout; sent over a
  salted HMAC session, never in the clear).
- Desktop notification on every signature, naming the requesting process.
- One static binary, about 1,000 lines of Go. Dependencies:
  `github.com/google/go-tpm` and `golang.org/x/crypto` (SSH agent protocol).
  Dialogs use the standard `ssh-askpass` protocol; notifications use
  `notify-send`. No GUI toolkit is linked.

## Build and install

```sh
CGO_ENABLED=0 go build -trimpath -ldflags=-s -o ~/.local/bin/secretive .
install -Dm644 contrib/secretive-agent.service ~/.config/systemd/user/secretive-agent.service
systemctl --user enable --now secretive-agent
```

Your user needs access to `/dev/tpmrm0` (on most distributions: join the
`tss` group). Install an askpass program (`openssh-askpass` on Fedora,
`ssh-askpass-gnome` on Debian) or point `SSH_ASKPASS` at one.

In `~/.ssh/config`:

```
Host *
    IdentityAgent ${XDG_RUNTIME_DIR}/secretive/agent.sock
```

## Usage

```sh
secretive create github           # no prompt
secretive create -confirm work    # Yes/No dialog on every use
secretive create -pin prod        # PIN dialog on every use
secretive list
secretive pubkey github           # authorized_keys line
secretive delete github           # irreversible
```

Keys live in `~/.local/share/secretive/keys/NAME.json` (TPM-wrapped blob,
useless on any other machine) with `NAME.pub` alongside.

## Key manager window (optional)

`gui/secretive-gtk` is a small GTK 4 window to list, create (none / confirm /
PIN), copy the public key of, and delete keys. It is a Python script on top of
the distribution's PyGObject (`python3-gobject gtk4` on Fedora,
`python3-gi gir1.2-gtk-4.0` on Debian), holds no key material, and only runs
the `secretive` CLI.

```sh
install -m755 gui/secretive-gtk ~/.local/bin/
install -Dm644 gui/io.github.mayask.Secretive.desktop ~/.local/share/applications/io.github.mayask.Secretive.desktop
```

## Security model

- The private key never leaves the TPM. Stealing the key files gives
  nothing; deleting them, clearing the TPM, or replacing the machine
  destroys the key. Register a second key per service as a backup.
- The agent socket is created mode 0600 in a 0700 directory, and every
  connection's peer UID is checked with `SO_PEERCRED`.
- The agent refuses to import, remove, or lock keys over the protocol.
- **PIN** is enforced by the TPM. **Confirm** is enforced by the agent: it
  protects against misuse through the socket (for example, a forwarded
  agent on a compromised server), but malware running as your user could
  edit the key file to turn it off. Use `-pin` where that matters.
- The requesting process shown in prompts comes from `/proc` and is
  information, not proof of identity.
- Assumes the TPM owner hierarchy has an empty authorization (the default).
