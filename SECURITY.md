# Security

## Reporting

Report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/mayask/secretive-linux/security/advisories/new),
not in public issues.

## What secretive protects

| Threat | Protection |
|---|---|
| Theft of key files, backups, disk images | Private keys are generated inside the TPM (`sensitiveDataOrigin`) and marked non-duplicable (`fixedTPM`, `fixedParent`). The files hold blobs wrapped by the TPM's storage root key; they load on no other TPM, and a modified blob fails the TPM's integrity check. |
| Malware copying keys out of memory | The agent never holds private key material; the TPM signs. |
| Misuse of the agent over a forwarded connection or by an unexpected process | Per-key authentication (`confirm`, `user`, `pin`), a desktop notification for every signature naming the process chain and what is being signed (host and user, or `ssh-keygen -Y` namespace), and refusal while the desktop session is locked unless the key allows it. |
| PIN guessing | `pin` keys carry the PIN as the TPM authValue; the TPM's dictionary-attack lockout rate-limits guesses. The PIN reaches the TPM only through an HMAC session salted with the storage root key (and encrypted at key creation). |
| Other local users | The socket is created mode 0600 in a 0700 directory; each connection's peer UID is checked with `SO_PEERCRED`. |
| Key replacement or removal through the agent protocol | The agent refuses add, remove, lock and unlock requests. |
| SHA-1 signatures | RSA keys sign only `rsa-sha2-256` and `rsa-sha2-512`. |

## Limits

- **Same-user malware.** A process running as you can use the agent like
  `ssh` does. `pin` keys are the only mode the TPM itself enforces. `confirm`
  and `user` are enforced by the agent, and their setting lives in your
  user-writable key file, so same-user malware could turn them off for the
  next agent start. It could not extract the key.
- **Prompt content** (process names, host names) comes from `/proc` and
  `known_hosts`; it is information, not proof. Control and bidirectional
  formatting characters are stripped.
- **Reuse grace periods** (`-reuse`) keep a PIN in agent memory until the
  period ends.
- **Lock detection** relies on logind's `LockedHint`, which the screen locker
  must set. Where it doesn't, keys behave as if the session were unlocked.
- **TPM owner hierarchy** is assumed to have an empty authorization (the
  default). Anyone who can clear the TPM can destroy, but not read, the keys.
- **TPM device access.** The packages grant `/dev/tpmrm0` to the user at the
  machine (udev `uaccess`) instead of requiring the `tss` group. Like `tss`
  membership, this lets that user issue TPM commands, including ones that
  could clear the TPM on systems where the lockout authorization is empty.
  It does not let them use another user's keys: those need the key files,
  which are mode 0600.
- **Bus attacks.** An attacker with physical access to the TPM bus (discrete
  TPMs) can observe signatures and digests, not keys or PINs.

## Auditing

- About 1,700 lines of Go; two dependencies (`github.com/google/go-tpm`,
  `golang.org/x/crypto`); no cgo. The GTK window is a separate Python script
  that only runs the CLI.
- Every push runs `go vet`, the test suite against a real software TPM
  (swtpm/libtpms) with the race detector, a fuzzer for the signing-request
  parser, and `govulncheck`.
- Releases are built by GitHub Actions from the tag with `-trimpath` and
  carry a GitHub artifact attestation:
  `gh attestation verify secretive-linux-amd64 -R mayask/secretive-linux`.
