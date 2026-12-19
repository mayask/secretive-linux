package main

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2/transport/linuxudstpm"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// newTestTPM starts a private software TPM (swtpm, backed by libtpms) and
// connects to it. Tests needing a TPM skip when swtpm is not installed.
func newTestTPM(t testing.TB) *TPM {
	t.Helper()
	bin, err := exec.LookPath("swtpm")
	if err != nil {
		t.Skip("swtpm not installed")
	}
	dir := t.TempDir()
	sock := filepath.Join(dir, "tpm.sock")
	cmd := exec.Command(bin, "socket", "--tpm2", "--tpmstate", "dir="+dir,
		"--server", "type=unixio,path="+sock, "--ctrl", "type=unixio,path="+filepath.Join(dir, "ctrl.sock"),
		"--flags", "not-need-init,startup-clear")
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	for i := 0; ; i++ {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		if i == 100 {
			t.Fatal("swtpm did not start")
		}
		time.Sleep(20 * time.Millisecond)
	}
	dev, err := linuxudstpm.Open(sock)
	if err != nil {
		t.Fatal(err)
	}
	tpm, err := NewTPM(dev)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tpm.Close() })
	return tpm
}

// fakePrompt records prompts and answers them as configured.
type fakePrompt struct {
	mu                    sync.Mutex
	allow                 bool
	pin                   string
	authErr               error
	locked                bool
	confirms, pins, auths int
	notes                 []string
	lastPrompt            string
}

func (f *fakePrompt) Confirm(p string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.confirms++
	f.lastPrompt = p
	return f.allow
}

func (f *fakePrompt) PIN(p string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pins++
	f.lastPrompt = p
	if f.pin == "" {
		return nil, errors.New("cancelled")
	}
	return []byte(f.pin), nil
}

func (f *fakePrompt) Authenticate(_ int32, key, request string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.auths++
	f.lastPrompt = key + ": " + request
	return f.authErr
}

func (f *fakePrompt) Notify(summary, body string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.notes = append(f.notes, summary)
}

func (f *fakePrompt) SessionLocked() bool { return f.locked }

type fixture struct {
	tpm    *TPM
	dir    string
	prompt *fakePrompt
	client agent.ExtendedAgent
}

// newFixture runs an agent over an in-memory connection.
func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{tpm: newTestTPM(t), dir: t.TempDir(), prompt: &fakePrompt{allow: true}}
	a := &Agent{TPM: f.tpm, Dir: f.dir, Prompt: f.prompt}
	srv, cli := net.Pipe()
	t.Cleanup(func() { cli.Close(); srv.Close() })
	go agent.ServeAgent(&session{Agent: a, pid: int32(os.Getpid()), client: "test"}, srv)
	f.client = agent.NewClient(cli)
	return f
}

func (f *fixture) create(t *testing.T, name string, alg Algorithm, auth Auth, pin string, mod func(*Key)) *Key {
	t.Helper()
	pub, priv, err := f.tpm.CreateKey(alg, []byte(pin))
	if err != nil {
		t.Fatal(err)
	}
	k := &Key{Name: name, Algorithm: alg, Auth: auth, Created: time.Now(), Public: pub, Private: priv}
	if mod != nil {
		mod(k)
	}
	if err := k.decode(); err != nil {
		t.Fatal(err)
	}
	if err := k.Save(f.dir); err != nil {
		t.Fatal(err)
	}
	return k
}

func (f *fixture) sign(k *Key, flags agent.SignatureFlags) error {
	data := make([]byte, 64)
	rand.Read(data)
	sig, err := f.client.SignWithFlags(k.sshPub, data, flags)
	if err != nil {
		return err
	}
	return k.sshPub.Verify(data, sig)
}

func TestAlgorithms(t *testing.T) {
	f := newFixture(t)
	cases := []struct {
		alg     Algorithm
		flags   agent.SignatureFlags
		sigType string
	}{
		{ECDSAP256, 0, ssh.KeyAlgoECDSA256},
		{ECDSAP384, 0, ssh.KeyAlgoECDSA384},
		{ECDSAP521, 0, ssh.KeyAlgoECDSA521},
		{RSA2048, agent.SignatureFlagRsaSha256, ssh.KeyAlgoRSASHA256},
		{RSA2048, agent.SignatureFlagRsaSha512, ssh.KeyAlgoRSASHA512},
		{RSA3072, agent.SignatureFlagRsaSha256, ssh.KeyAlgoRSASHA256},
		{RSA3072, agent.SignatureFlagRsaSha512, ssh.KeyAlgoRSASHA512},
	}
	keys := map[Algorithm]*Key{}
	for _, c := range cases {
		if !f.tpm.Supported(c.alg) {
			t.Fatalf("swtpm should support %s", c.alg)
		}
		k := keys[c.alg]
		if k == nil {
			k = f.create(t, strings.ReplaceAll(string(c.alg), "-", ""), c.alg, AuthNone, "", nil)
			keys[c.alg] = k
			// decode derives the stored type from the key itself.
			if k.Algorithm != c.alg {
				t.Errorf("created %s, key reports %s", c.alg, k.Algorithm)
			}
		}
		data := []byte("payload for " + c.sigType)
		sig, err := f.client.SignWithFlags(k.sshPub, data, c.flags)
		if err != nil {
			t.Fatalf("%s: %v", c.sigType, err)
		}
		if sig.Format != c.sigType {
			t.Errorf("%s: signature format %q", c.alg, sig.Format)
		}
		if err := k.sshPub.Verify(data, sig); err != nil {
			t.Errorf("%s: %v", c.sigType, err)
		}
	}
	// SHA-1 RSA (plain ssh-rsa) is refused.
	if err := f.sign(keys[RSA2048], 0); err == nil {
		t.Error("ssh-rsa (SHA-1) signature was produced")
	}

	listed, err := f.client.List()
	if err != nil || len(listed) != len(keys) {
		t.Fatalf("List = %v, %v", listed, err)
	}
	if got := f.tpm.Preferred(); got != ECDSAP384 {
		t.Errorf("Preferred = %s, want ecdsa-p384", got)
	}
}

func TestPostQuantumKex(t *testing.T) {
	cases := []struct {
		cfg, first string
		pq         bool
	}{
		{"user maxim\nkexalgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256\n", "mlkem768x25519-sha256", true},
		{"kexalgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256\n", "sntrup761x25519-sha512@openssh.com", true},
		// PQ offered but not first: a server supporting both picks classical.
		{"kexalgorithms curve25519-sha256,mlkem768x25519-sha256\n", "curve25519-sha256", false},
		{"hostkeyalgorithms ssh-ed25519\n", "", false},
	}
	for _, c := range cases {
		first := firstKex([]byte(c.cfg))
		if first != c.first || postQuantumKex(first) != c.pq {
			t.Errorf("%q: first %q pq %v", c.cfg, first, postQuantumKex(first))
		}
	}
}

func TestAuthentication(t *testing.T) {
	f := newFixture(t)
	none := f.create(t, "none", ECDSAP256, AuthNone, "", nil)
	confirm := f.create(t, "confirm", ECDSAP256, AuthConfirm, "", nil)
	user := f.create(t, "user", ECDSAP256, AuthUser, "", nil)
	pin := f.create(t, "pin", ECDSAP256, AuthPIN, "4821", nil)
	p := f.prompt

	if err := f.sign(none, 0); err != nil || p.confirms+p.pins+p.auths != 0 {
		t.Fatalf("none: err=%v prompts=%d/%d/%d", err, p.confirms, p.pins, p.auths)
	}

	if err := f.sign(confirm, 0); err != nil || p.confirms != 1 {
		t.Fatalf("confirm allowed: %v (%d prompts)", err, p.confirms)
	}
	p.allow = false
	if err := f.sign(confirm, 0); err == nil {
		t.Fatal("confirm denied: signed anyway")
	}

	if err := f.sign(user, 0); err != nil || p.auths != 1 {
		t.Fatalf("user ok: %v", err)
	}
	p.authErr = errors.New("not authorized")
	if err := f.sign(user, 0); err == nil {
		t.Fatal("user failed: signed anyway")
	}

	// The PIN is checked by the TPM, not by the agent.
	p.pin = "0000"
	if err := f.sign(pin, 0); err == nil {
		t.Fatal("wrong PIN: signed anyway")
	}
	p.pin = "4821"
	if err := f.sign(pin, 0); err != nil {
		t.Fatalf("right PIN: %v", err)
	}
	p.pin = ""
	if err := f.sign(pin, 0); err == nil {
		t.Fatal("cancelled PIN: signed anyway")
	}
}

func TestWrongPINRejectedByTPM(t *testing.T) {
	tpm := newTestTPM(t)
	pub, priv, err := tpm.CreateKey(ECDSAP256, []byte("4821"))
	if err != nil {
		t.Fatal(err)
	}
	digest := make([]byte, 32)
	if _, err := tpm.Sign(pub, priv, []byte("4822"), digest, crypto.SHA256); err == nil ||
		!strings.Contains(err.Error(), "TPM_RC_AUTH_FAIL") {
		t.Fatalf("wrong PIN: %v", err)
	}
	if _, err := tpm.Sign(pub, priv, nil, digest, crypto.SHA256); err == nil {
		t.Fatal("no PIN: signed anyway")
	}
	if _, err := tpm.Sign(pub, priv, []byte("4821"), digest, crypto.SHA256); err != nil {
		t.Fatal(err)
	}
}

func TestReuse(t *testing.T) {
	f := newFixture(t)
	once := f.create(t, "once", ECDSAP256, AuthConfirm, "", nil)
	cached := f.create(t, "cached", ECDSAP256, AuthConfirm, "", func(k *Key) { k.Reuse = 60 })
	pin := f.create(t, "pin", ECDSAP256, AuthPIN, "4821", func(k *Key) { k.Reuse = 60 })
	p := f.prompt
	p.pin = "4821"

	for range 2 {
		for _, k := range []*Key{once, cached, pin} {
			if err := f.sign(k, 0); err != nil {
				t.Fatal(err)
			}
		}
	}
	if p.confirms != 3 { // once ×2, cached ×1
		t.Errorf("confirm prompts = %d, want 3", p.confirms)
	}
	if p.pins != 1 {
		t.Errorf("PIN prompts = %d, want 1", p.pins)
	}
}

func TestLockedSession(t *testing.T) {
	f := newFixture(t)
	normal := f.create(t, "normal", ECDSAP256, AuthNone, "", nil)
	unattended := f.create(t, "cron", ECDSAP256, AuthNone, "", func(k *Key) { k.AllowLocked = true })
	f.prompt.locked = true
	if err := f.sign(normal, 0); err == nil {
		t.Error("signed while locked")
	}
	if err := f.sign(unattended, 0); err != nil {
		t.Errorf("allow-locked key: %v", err)
	}
}

func TestReadOnlyProtocol(t *testing.T) {
	f := newFixture(t)
	k := f.create(t, "k", ECDSAP256, AuthNone, "", nil)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	if err := f.client.Add(agent.AddedKey{PrivateKey: priv}); err == nil {
		t.Error("Add succeeded")
	}
	if err := f.client.Remove(k.sshPub); err == nil {
		t.Error("Remove succeeded")
	}
	if err := f.client.RemoveAll(); err == nil {
		t.Error("RemoveAll succeeded")
	}
	if err := f.client.Lock([]byte("x")); err == nil {
		t.Error("Lock succeeded")
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	otherPub, _ := ssh.NewPublicKey(other)
	if _, err := f.client.Sign(otherPub, []byte("x")); err == nil {
		t.Error("signed with an unknown key")
	}
	if keys, _ := f.client.List(); len(keys) != 1 {
		t.Errorf("keys after refused ops: %d", len(keys))
	}
}

func TestCertificate(t *testing.T) {
	f := newFixture(t)
	k := f.create(t, "k", ECDSAP256, AuthNone, "", nil)
	other := f.create(t, "other", ECDSAP256, AuthNone, "", nil)
	_, caPriv, _ := ed25519.GenerateKey(rand.Reader)
	ca, _ := ssh.NewSignerFromKey(caPriv)
	certFor := func(pub ssh.PublicKey) []byte {
		cert := &ssh.Certificate{Key: pub, KeyId: "laptop", CertType: ssh.UserCert,
			ValidPrincipals: []string{"git"}, ValidBefore: ssh.CertTimeInfinity}
		if err := cert.SignCert(rand.Reader, ca); err != nil {
			t.Fatal(err)
		}
		return ssh.MarshalAuthorizedKey(cert)
	}

	if err := SetCertificate(f.dir, "k", certFor(other.sshPub)); err == nil {
		t.Fatal("accepted a certificate for another key")
	}
	if err := SetCertificate(f.dir, "k", certFor(k.sshPub)); err != nil {
		t.Fatal(err)
	}
	listed, err := f.client.List()
	if err != nil || len(listed) != 3 {
		t.Fatalf("List = %d, %v", len(listed), err)
	}
	var cert *ssh.Certificate
	for _, l := range listed {
		if pk, err := ssh.ParsePublicKey(l.Blob); err == nil {
			if c, ok := pk.(*ssh.Certificate); ok {
				cert = c
			}
		}
	}
	if cert == nil || cert.KeyId != "laptop" {
		t.Fatal("certificate not offered")
	}
	data := []byte("cert auth")
	sig, err := f.client.Sign(cert, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := cert.Verify(data, sig); err != nil {
		t.Fatal(err)
	}

	if err := Rename(f.dir, "k", "renamed"); err != nil {
		t.Fatal(err)
	}
	if r, err := LoadKey(f.dir, "renamed"); err != nil || r.cert == nil {
		t.Fatalf("certificate lost in rename: %v", err)
	}
	if err := SetCertificate(f.dir, "renamed", nil); err != nil {
		t.Fatal(err)
	}
	if listed, _ := f.client.List(); len(listed) != 2 {
		t.Errorf("after detaching: %d identities", len(listed))
	}
}

func TestStore(t *testing.T) {
	tpm := newTestTPM(t)
	dir := t.TempDir()
	for _, bad := range []string{"", "../x", ".hidden", "a/b", "x-cert", "sp ace", strings.Repeat("a", 65)} {
		if checkName(bad) == nil {
			t.Errorf("name %q accepted", bad)
		}
	}
	pub, priv, err := tpm.CreateKey(ECDSAP256, nil)
	if err != nil {
		t.Fatal(err)
	}
	k := &Key{Name: "a", Auth: AuthNone, Public: pub, Private: priv}
	if err := k.decode(); err != nil {
		t.Fatal(err)
	}
	if err := k.Save(dir); err != nil {
		t.Fatal(err)
	}
	if err := k.Save(dir); err == nil {
		t.Fatal("Save overwrote an existing key")
	}
	if fi, _ := os.Stat(filepath.Join(dir, "a.json")); fi.Mode().Perm() != 0o600 {
		t.Errorf("key file mode %v", fi.Mode().Perm())
	}
	if err := Rename(dir, "a", "b"); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKey(dir, "a"); err == nil {
		t.Error("old name still loads")
	}
	b, err := LoadKey(dir, "b")
	if err != nil || b.Name != "b" || !keysEqual(b.sshPub, k.sshPub) {
		t.Fatalf("renamed key: %v", err)
	}
	pubFile, _ := os.ReadFile(filepath.Join(dir, "b.pub"))
	if !strings.HasSuffix(strings.TrimSpace(string(pubFile)), " b") {
		t.Errorf("b.pub = %q", pubFile)
	}
	if err := Rename(dir, "b", "b"); err == nil {
		t.Error("rename onto itself succeeded")
	}
	if _, err := LoadKey(dir, "b"); err != nil {
		t.Fatalf("failed rename lost the key: %v", err)
	}

	// The algorithm comes from the key, not from the editable file.
	raw, _ := os.ReadFile(filepath.Join(dir, "b.json"))
	os.WriteFile(filepath.Join(dir, "b.json"), bytes.Replace(raw, []byte(`"ecdsa-p256"`), []byte(`"rsa-2048"`), 1), 0o600)
	if b, _ := LoadKey(dir, "b"); b == nil || b.Algorithm != ECDSAP256 {
		t.Error("algorithm taken from file")
	}
	// Unknown auth modes are rejected rather than treated as "none".
	os.WriteFile(filepath.Join(dir, "b.json"), bytes.Replace(raw, []byte(`"auth": "none"`), []byte(`"auth": "nope"`), 1), 0o600)
	if _, err := LoadKey(dir, "b"); err == nil {
		t.Error("unknown auth accepted")
	}
	os.WriteFile(filepath.Join(dir, "b.json"), raw, 0o600)

	if err := DeleteKey(dir, "b"); err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("files left after delete: %v", left)
	}
}

func TestKeysBoundToTPM(t *testing.T) {
	a, b := newTestTPM(t), newTestTPM(t)
	pub, priv, err := a.CreateKey(ECDSAP256, nil)
	if err != nil {
		t.Fatal(err)
	}
	digest := make([]byte, 32)
	if _, err := b.Sign(pub, priv, nil, digest, crypto.SHA256); err == nil {
		t.Error("key created on one TPM signed on another")
	}
	tampered := bytes.Clone(priv)
	tampered[len(tampered)-5] ^= 1
	if _, err := a.Sign(pub, tampered, nil, digest, crypto.SHA256); err == nil {
		t.Error("tampered private blob loaded")
	}
	if _, err := a.Sign(pub, priv, nil, digest, crypto.SHA256); err != nil {
		t.Fatal(err)
	}
}

func TestSocket(t *testing.T) {
	tpm := newTestTPM(t)
	socket := filepath.Join(t.TempDir(), "run", "agent.sock")
	os.MkdirAll(filepath.Dir(socket), 0o700)
	if err := os.WriteFile(socket, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(socket); err == nil {
		t.Fatal("Listen replaced a regular file")
	}
	os.Remove(socket)
	l, err := Listen(socket)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if fi, _ := os.Stat(socket); fi.Mode().Perm() != 0o600 {
		t.Errorf("socket mode %v", fi.Mode().Perm())
	}
	go (&Agent{TPM: tpm, Dir: t.TempDir(), Prompt: &fakePrompt{}}).Serve(l)
	c, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := agent.NewClient(c).List(); err != nil {
		t.Fatal(err)
	}
}

// --- signing targets ---------------------------------------------------------

func sshString(b []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(b)))
	return append(out, b...)
}

func userauth(user, method string, hostKey []byte) []byte {
	d := sshString([]byte("session-id"))
	d = append(d, msgUserAuthRequest)
	d = append(d, sshString([]byte(user))...)
	d = append(d, sshString([]byte("ssh-connection"))...)
	d = append(d, sshString([]byte(method))...)
	d = append(d, 1)
	d = append(d, sshString([]byte("ecdsa-sha2-nistp256"))...)
	d = append(d, sshString([]byte("blob"))...)
	if hostKey != nil {
		d = append(d, sshString(hostKey)...)
	}
	return d
}

func TestParseTarget(t *testing.T) {
	hostPub, _, _ := ed25519.GenerateKey(rand.Reader)
	hk, _ := ssh.NewPublicKey(hostPub)
	dir := t.TempDir()
	kh := filepath.Join(dir, "known_hosts")
	line := "github.com,140.82.121.4 " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hk)))
	hashed := "|1|c2FsdA==|aGFzaA== " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hk)))
	os.WriteFile(kh, []byte("# comment\n\n"+hashed+"\n"+line+"\n"), 0o600)

	sshsig := append([]byte("SSHSIG"), sshString([]byte("git"))...)
	sshsig = append(sshsig, sshString(nil)...)
	cases := []struct {
		name string
		data []byte
		want string
	}{
		{"login", userauth("git", "publickey", nil), "Log in to an SSH server as git"},
		{"hostbound", userauth("git", "publickey-hostbound-v00@openssh.com", hk.Marshal()), "Log in to github.com, 140.82.121.4 as git"},
		{"unknown host", userauth("root", "publickey-hostbound-v00@openssh.com", []byte("junk")), "Log in to server with an unparsable host key as root"},
		{"sshsig git", sshsig, "Sign a git commit or tag"},
		{"sshsig other", append([]byte("SSHSIG"), sshString([]byte("x\x1b[31m"))...), "Sign data (namespace x[31m)"},
		{"control chars in user", userauth("ev\nil", "publickey", nil), "Log in to an SSH server as evil"},
		{"trailing bytes", append(userauth("git", "publickey", nil), 0), "Sign data"},
		{"truncated", userauth("git", "publickey", nil)[:20], "Sign data"},
		{"bad method", userauth("git", "password", nil), "Sign data"},
		{"empty", nil, "Sign data"},
	}
	for _, c := range cases {
		if got := parseTarget(c.data).Describe([]string{kh}); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func FuzzParseTarget(f *testing.F) {
	f.Add(userauth("git", "publickey-hostbound-v00@openssh.com", []byte("hk")))
	f.Add([]byte("SSHSIG\x00\x00\x00\x03git"))
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, data []byte) {
		parseTarget(data).Describe(nil)
	})
}

func TestSetupSSHConfig(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(home, "run"))
	t.Setenv("SECRETIVE_TPM", filepath.Join(home, "no-tpm"))
	cfg := filepath.Join(home, ".ssh", "config")

	st, err := checkSetup()
	if err != nil || st.SSHConfig || st.Agent || st.TPM {
		t.Fatalf("fresh home: %+v, %v", st, err)
	}
	if err := fixSSHConfig(&st); err != nil {
		t.Fatal(err)
	}
	if st, _ = checkSetup(); !st.SSHConfig || st.OtherAgent != "" {
		t.Fatalf("after fix: %+v", st)
	}
	if fi, _ := os.Stat(cfg); fi.Mode().Perm() != 0o600 {
		t.Errorf("config mode %v", fi.Mode().Perm())
	}
	// Fixing again must not append a second block.
	before, _ := os.ReadFile(cfg)
	if err := fixSSHConfig(&st); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(cfg); !bytes.Equal(before, after) {
		t.Error("fix appended twice")
	}

	// A host-specific agent does not count; the catch-all one does: report
	// it, never overwrite it.
	other := []byte("Host *-ro\n  IdentityAgent none\nHost *\n  IdentityAgent = \"/opt/1password/agent.sock\"\n")
	os.WriteFile(cfg, other, 0o600)
	st, _ = checkSetup()
	if st.SSHConfig || st.OtherAgent != "/opt/1password/agent.sock" {
		t.Fatalf("other agent: %+v", st)
	}
	if err := fixSSHConfig(&st); err == nil {
		t.Error("fix overrode another agent")
	}
	if after, _ := os.ReadFile(cfg); !bytes.Equal(other, after) {
		t.Error("config with another agent was modified")
	}
}

func TestSanitize(t *testing.T) {
	// Control characters, and format characters such as the right-to-left
	// override U+202E that can make a prompt read differently than it is.
	if got := sanitize("a\x00b\x1b[0mc\u0085d\u202ee\u200bf", 100); got != "ab[0mcdef" {
		t.Errorf("got %q", got)
	}
	if got := sanitize("abcdef", 3); got != "abc…" {
		t.Errorf("got %q", got)
	}
}
