package main

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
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
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

var errReadOnly = errors.New("secretive: keys are managed with the secretive command")

// Agent is the shared state behind every client connection.
type Agent struct {
	TPM        *TPM
	Dir        string
	Prompt     Prompter
	KnownHosts []string

	mu     sync.Mutex
	grants map[string]grant // key fingerprint -> cached authentication
}

// grant records a successful authentication that covers further signatures
// until it expires. For PIN keys it holds the PIN, as ssh-agent holds keys.
type grant struct {
	until time.Time
	pin   []byte
}

// session serves one client connection. Keys are re-read from disk on every
// request so created, renamed and deleted keys take effect immediately.
type session struct {
	*Agent
	pid    int32
	client string // human-readable description of the connecting process
}

func (s *session) List() ([]*agent.Key, error) {
	keys, err := LoadKeys(s.Dir)
	if err != nil {
		log.Print(err)
		return nil, err
	}
	out := make([]*agent.Key, 0, len(keys))
	for _, k := range keys {
		out = append(out, &agent.Key{Format: k.sshPub.Type(), Blob: k.sshPub.Marshal(), Comment: k.Name})
		if k.cert != nil {
			out = append(out, &agent.Key{Format: k.cert.Type(), Blob: k.cert.Marshal(), Comment: k.Name})
		}
	}
	return out, nil
}

func (s *session) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return s.SignWithFlags(key, data, 0)
}

func (s *session) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	// ServeAgent hands over the raw blob; a certificate signs with its key.
	if pk, err := ssh.ParsePublicKey(key.Marshal()); err == nil {
		if cert, ok := pk.(*ssh.Certificate); ok {
			key = cert.Key
		}
	}
	keys, err := LoadKeys(s.Dir)
	if err != nil {
		return nil, err
	}
	var k *Key
	for _, c := range keys {
		if keysEqual(c.sshPub, key) {
			k = c
			break
		}
	}
	if k == nil {
		return nil, errors.New("secretive: unknown key")
	}

	algo := k.sshPub.Type()
	if algo == ssh.KeyAlgoRSA {
		switch {
		case flags&agent.SignatureFlagRsaSha512 != 0:
			algo = ssh.KeyAlgoRSASHA512
		case flags&agent.SignatureFlagRsaSha256 != 0:
			algo = ssh.KeyAlgoRSASHA256
		default:
			return nil, errors.New("secretive: refusing SHA-1 RSA signature (ssh-rsa)")
		}
	}

	request := parseTarget(data).Describe(s.KnownHosts)
	logf := func(format string, args ...any) {
		log.Printf("%s: %s for %s: "+format, append([]any{k.Name, request, s.client}, args...)...)
	}

	if !k.AllowLocked && s.Prompt.SessionLocked() {
		logf("refused, session locked")
		s.Prompt.Notify("Blocked use of SSH key \""+k.Name+"\" while locked", request+"\n"+s.client)
		return nil, errors.New("secretive: session is locked")
	}
	pin, err := s.authorize(k, request)
	if err != nil {
		logf("%v", err)
		return nil, err
	}
	defer clear(pin)

	signer, err := ssh.NewSignerFromSigner(&tpmSigner{tpm: s.TPM, key: k, pin: pin})
	if err != nil {
		return nil, err
	}
	sig, err := signer.(ssh.AlgorithmSigner).SignWithAlgorithm(rand.Reader, data, algo)
	if err != nil {
		logf("%v", err)
		if k.Auth == AuthPIN {
			s.revoke(k) // a cached PIN that stopped working must not be retried
		}
		return nil, err
	}
	logf("signed")
	s.Prompt.Notify("SSH key \""+k.Name+"\" used", request+"\n"+s.client)
	return sig, nil
}

// authorize performs the key's authentication, honouring a still-valid
// grant. It returns a copy of the PIN for PIN keys.
func (s *session) authorize(k *Key, request string) ([]byte, error) {
	fp := ssh.FingerprintSHA256(k.sshPub)
	s.mu.Lock()
	g, ok := s.grants[fp]
	if ok && time.Now().Before(g.until) {
		pin := bytes.Clone(g.pin)
		s.mu.Unlock()
		return pin, nil
	}
	if ok {
		clear(g.pin)
		delete(s.grants, fp)
	}
	s.mu.Unlock()

	prompt := fmt.Sprintf("%s with SSH key \"%s\"?\nRequested by: %s", request, k.Name, s.client)
	var pin []byte
	switch k.Auth {
	case AuthNone:
		return nil, nil
	case AuthConfirm:
		if !s.Prompt.Confirm("Allow: " + prompt) {
			return nil, errors.New("secretive: denied by user")
		}
	case AuthUser:
		if err := s.Prompt.Authenticate(s.pid, k.Name, request); err != nil {
			return nil, fmt.Errorf("secretive: authentication failed: %w", err)
		}
	case AuthPIN:
		var err error
		if pin, err = s.Prompt.PIN("Enter PIN to allow: " + prompt); err != nil {
			return nil, errors.New("secretive: PIN entry cancelled")
		}
	default:
		return nil, fmt.Errorf("secretive: unknown authentication %q", k.Auth)
	}
	if k.Reuse > 0 {
		s.mu.Lock()
		if s.grants == nil {
			s.grants = make(map[string]grant)
		}
		s.grants[fp] = grant{until: time.Now().Add(time.Duration(k.Reuse) * time.Second), pin: bytes.Clone(pin)}
		s.mu.Unlock()
	}
	return pin, nil
}

func (s *session) revoke(k *Key) {
	fp := ssh.FingerprintSHA256(k.sshPub)
	s.mu.Lock()
	if g, ok := s.grants[fp]; ok {
		clear(g.pin)
		delete(s.grants, fp)
	}
	s.mu.Unlock()
}

func (s *session) Add(agent.AddedKey) error       { return errReadOnly }
func (s *session) Remove(ssh.PublicKey) error     { return errReadOnly }
func (s *session) RemoveAll() error               { return errReadOnly }
func (s *session) Lock([]byte) error              { return errReadOnly }
func (s *session) Unlock([]byte) error            { return errReadOnly }
func (s *session) Signers() ([]ssh.Signer, error) { return nil, errReadOnly }
func (s *session) Extension(string, []byte) ([]byte, error) {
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
	if _, pss := opts.(*rsa.PSSOptions); pss {
		return nil, errors.New("RSA-PSS unsupported")
	}
	return s.tpm.Sign(s.key.Public, s.key.Private, s.pin, digest, opts.HashFunc())
}

// Serve accepts connections from processes of the same user.
func (a *Agent) Serve(l *net.UnixListener) error {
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
			s := &session{Agent: a, pid: cred.Pid, client: describeProcess(cred.Pid)}
			if err := agent.ServeAgent(s, c); err != nil && !errors.Is(err, io.EOF) {
				log.Printf("client %s: %v", s.client, err)
			}
		}()
	}
}

func defaultSocket() string {
	dir := os.Getenv("XDG_RUNTIME_DIR")
	if dir == "" {
		dir = filepath.Join(os.TempDir(), "secretive-"+strconv.Itoa(os.Getuid()))
	}
	return filepath.Join(dir, "secretive", "agent.sock")
}

// Listen creates the agent socket, owner-only from the start.
func Listen(socket string) (*net.UnixListener, error) {
	if err := os.MkdirAll(filepath.Dir(socket), 0o700); err != nil {
		return nil, err
	}
	if fi, err := os.Lstat(socket); err == nil {
		if fi.Mode().Type() != os.ModeSocket {
			return nil, fmt.Errorf("%s exists and is not a socket", socket)
		}
		os.Remove(socket)
	}
	old := syscall.Umask(0o177)
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	syscall.Umask(old)
	if err != nil {
		return nil, err
	}
	l.SetUnlinkOnClose(true)
	return l, nil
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
	l, err := Listen(socket)
	if err != nil {
		return err
	}
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	go func() { <-sigs; l.Close() }()

	log.Printf("listening on %s (keys in %s)", socket, dir)
	fmt.Printf("SSH_AUTH_SOCK=%s; export SSH_AUTH_SOCK;\n", socket)
	a := &Agent{TPM: t, Dir: dir, Prompt: &desktop{}, KnownHosts: defaultKnownHosts()}
	return a.Serve(l)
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

// describeProcess names the client and its ancestry, e.g.
// `ssh -T git@github.com (git ← zsh ← kitty)`. Informational only: the text
// comes from the client and its parents.
func describeProcess(pid int32) string {
	desc := procCmdline(int(pid))
	var chain []string
	for p, i := procPPID(int(pid)), 0; p > 1 && i < 4; p, i = procPPID(p), i+1 {
		comm, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", p))
		if err != nil {
			break
		}
		chain = append(chain, sanitize(strings.TrimSpace(string(comm)), 32))
	}
	if len(chain) > 0 {
		desc += " (" + strings.Join(chain, " ← ") + ")"
	}
	return desc
}

func procCmdline(pid int) string {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil || len(b) == 0 {
		return fmt.Sprintf("pid %d", pid)
	}
	return sanitize(strings.ReplaceAll(strings.TrimRight(string(b), "\x00"), "\x00", " "), 160)
}

// procStatFields returns the fields of /proc/PID/stat after the command
// name, which may itself contain spaces and parentheses.
func procStatFields(pid int) ([]string, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return nil, err
	}
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return nil, errors.New("malformed /proc stat")
	}
	return strings.Fields(string(b[i+1:])), nil
}

func procPPID(pid int) int {
	f, err := procStatFields(pid)
	if err != nil || len(f) < 2 {
		return 0
	}
	ppid, _ := strconv.Atoi(f[1])
	return ppid
}

// sanitize drops control and format characters (including bidirectional
// overrides that could make a prompt display misleading text) and truncates
// to max runes.
func sanitize(s string, max int) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == utf8.RuneError {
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
