package main

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

var errReadOnly = errors.New("secretive: keys are managed with `secretive create` and `secretive delete`")

// sshAgent serves one client connection. Keys are re-read from disk on every
// request so created and deleted keys take effect without a restart.
type sshAgent struct {
	tpm    *TPM
	dir    string
	client string // human-readable description of the connecting process
}

func (a *sshAgent) List() ([]*agent.Key, error) {
	keys, err := LoadKeys(a.dir)
	if err != nil {
		log.Print(err)
		return nil, err
	}
	out := make([]*agent.Key, len(keys))
	for i, k := range keys {
		out[i] = &agent.Key{Format: k.sshPub.Type(), Blob: k.sshPub.Marshal(), Comment: k.Name}
	}
	return out, nil
}

func (a *sshAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return a.SignWithFlags(key, data, 0)
}

// SignWithFlags ignores flags: they only select RSA hash variants.
func (a *sshAgent) SignWithFlags(key ssh.PublicKey, data []byte, _ agent.SignatureFlags) (*ssh.Signature, error) {
	keys, err := LoadKeys(a.dir)
	if err != nil {
		return nil, err
	}
	want := key.Marshal()
	var k *Key
	for _, c := range keys {
		if bytes.Equal(c.sshPub.Marshal(), want) {
			k = c
			break
		}
	}
	if k == nil {
		return nil, errors.New("secretive: unknown key")
	}

	var pin []byte
	switch {
	case k.PIN:
		// The PIN entry doubles as the confirmation.
		pin, err = askPIN(fmt.Sprintf("Enter PIN for SSH key \"%s\"\nRequested by: %s", k.Name, a.client))
		if err != nil {
			log.Printf("sign %s for %s: no PIN: %v", k.Name, a.client, err)
			return nil, errors.New("secretive: PIN entry cancelled")
		}
		defer clear(pin)
	case k.Confirm:
		if !confirm(fmt.Sprintf("Allow use of SSH key \"%s\"?\nRequested by: %s", k.Name, a.client)) {
			log.Printf("sign %s for %s: denied", k.Name, a.client)
			return nil, errors.New("secretive: denied by user")
		}
	}

	signer, err := ssh.NewSignerFromSigner(&tpmSigner{tpm: a.tpm, key: k, pin: pin})
	if err != nil {
		return nil, err
	}
	sig, err := signer.Sign(rand.Reader, data)
	if err != nil {
		log.Printf("sign %s for %s: %v", k.Name, a.client, err)
		return nil, err
	}
	log.Printf("sign %s for %s: ok", k.Name, a.client)
	notify("SSH key \""+k.Name+"\" used", a.client)
	return sig, nil
}

func (a *sshAgent) Add(agent.AddedKey) error       { return errReadOnly }
func (a *sshAgent) Remove(ssh.PublicKey) error     { return errReadOnly }
func (a *sshAgent) RemoveAll() error               { return errReadOnly }
func (a *sshAgent) Lock([]byte) error              { return errReadOnly }
func (a *sshAgent) Unlock([]byte) error            { return errReadOnly }
func (a *sshAgent) Signers() ([]ssh.Signer, error) { return nil, errReadOnly }
func (a *sshAgent) Extension(string, []byte) ([]byte, error) {
	return nil, agent.ErrExtensionUnsupported
}

// tpmSigner is a crypto.Signer whose private key lives in the TPM.
type tpmSigner struct {
	tpm *TPM
	key *Key
	pin []byte
}

func (s *tpmSigner) Public() crypto.PublicKey { return s.key.pub }

func (s *tpmSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts.HashFunc() != crypto.SHA256 {
		return nil, fmt.Errorf("unsupported hash %v", opts.HashFunc())
	}
	return s.tpm.Sign(s.key.Public, s.key.Private, s.pin, digest)
}

func defaultSocket() string {
	dir := os.Getenv("XDG_RUNTIME_DIR")
	if dir == "" {
		dir = filepath.Join(os.TempDir(), "secretive-"+strconv.Itoa(os.Getuid()))
	}
	return filepath.Join(dir, "secretive", "agent.sock")
}

func runAgent(socket string) error {
	dir, err := storeDir()
	if err != nil {
		return err
	}
	t, err := OpenTPM(tpmPath())
	if err != nil {
		return err
	}
	defer t.Close()

	if err := os.MkdirAll(filepath.Dir(socket), 0o700); err != nil {
		return err
	}
	if fi, err := os.Lstat(socket); err == nil {
		if fi.Mode().Type() != os.ModeSocket {
			return fmt.Errorf("%s exists and is not a socket", socket)
		}
		os.Remove(socket)
	}
	// Create the socket owner-only from the start; no chmod window.
	old := syscall.Umask(0o177)
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	syscall.Umask(old)
	if err != nil {
		return err
	}
	l.SetUnlinkOnClose(true)

	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	go func() { <-sigs; l.Close() }()

	log.Printf("listening on %s (keys in %s)", socket, dir)
	fmt.Printf("SSH_AUTH_SOCK=%s; export SSH_AUTH_SOCK;\n", socket)
	uid := uint32(os.Getuid())
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go func() {
			defer c.Close()
			cred, err := peerCred(c)
			if err != nil || cred.Uid != uid {
				log.Printf("rejected connection from %+v: %v", cred, err)
				return
			}
			a := &sshAgent{tpm: t, dir: dir, client: describeProcess(cred.Pid)}
			if err := agent.ServeAgent(a, c); err != nil && !errors.Is(err, io.EOF) {
				log.Printf("client %s: %v", a.client, err)
			}
		}()
	}
}

func peerCred(c *net.UnixConn) (*syscall.Ucred, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return nil, err
	}
	var cred *syscall.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return nil, err
	}
	return cred, credErr
}

// describeProcess names the client and its parent, e.g. `ssh -T git@github.com
// (from git)`. Informational only: the text comes from the client itself.
func describeProcess(pid int32) string {
	cmd := procCmdline(int(pid))
	if ppid := procPPID(int(pid)); ppid > 1 {
		if comm, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", ppid)); err == nil {
			cmd += " (from " + sanitize(strings.TrimSpace(string(comm)), 32) + ")"
		}
	}
	return cmd
}

func procCmdline(pid int) string {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil || len(b) == 0 {
		return fmt.Sprintf("pid %d", pid)
	}
	return sanitize(strings.ReplaceAll(strings.TrimRight(string(b), "\x00"), "\x00", " "), 160)
}

func procPPID(pid int) int {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0
	}
	// Fields after the last ')' (comm may contain spaces and parens): state ppid ...
	f := strings.Fields(string(b[bytes.LastIndexByte(b, ')')+1:]))
	if len(f) < 2 {
		return 0
	}
	ppid, _ := strconv.Atoi(f[1])
	return ppid
}

// sanitize drops control characters and truncates to max runes.
func sanitize(s string, max int) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			continue
		}
		if n == max {
			b.WriteRune('…')
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}
