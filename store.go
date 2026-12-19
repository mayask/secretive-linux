package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Auth is what a key requires before each signature.
type Auth string

const (
	AuthNone    Auth = "none"    // no prompt
	AuthConfirm Auth = "confirm" // Yes/No dialog (enforced by the agent)
	AuthUser    Auth = "user"    // system authentication via polkit: password or fingerprint (enforced by the agent)
	AuthPIN     Auth = "pin"     // key PIN (enforced by the TPM)
)

var Auths = []Auth{AuthNone, AuthConfirm, AuthUser, AuthPIN}

func parseAuth(s string) (Auth, error) {
	for _, a := range Auths {
		if string(a) == s {
			return a, nil
		}
	}
	return "", fmt.Errorf("unknown authentication %q (one of none, confirm, user, pin)", s)
}

// Key is one TPM-wrapped key as stored on disk. Private is only usable by
// the TPM that created it; copying the file elsewhere yields nothing.
type Key struct {
	Name      string    `json:"name"`
	Algorithm Algorithm `json:"algorithm"`
	Auth      Auth      `json:"auth"`
	// Reuse is how long, in seconds, a successful authentication covers
	// further signatures with this key. 0 asks every time.
	Reuse int `json:"reuse,omitempty"`
	// AllowLocked permits signing while the desktop session is locked, for
	// unattended jobs.
	AllowLocked bool      `json:"allowLocked,omitempty"`
	Created     time.Time `json:"created"`
	Public      []byte    `json:"public"`  // TPM2B_PUBLIC
	Private     []byte    `json:"private"` // TPM2B_PRIVATE, wrapped by the SRK

	pub    crypto.PublicKey
	sshPub ssh.PublicKey
	cert   *ssh.Certificate // optional, from NAME-cert.pub
}

var validName = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}$`)

func checkName(name string) error {
	if !validName.MatchString(name) || strings.HasSuffix(name, "-cert") {
		return fmt.Errorf("invalid key name %q (letters, digits, '.', '_', '-'; up to 64)", name)
	}
	return nil
}

func storeDir() (string, error) {
	if d := os.Getenv("XDG_DATA_HOME"); d != "" {
		return filepath.Join(d, "secretive", "keys"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "share", "secretive", "keys"), nil
}

func (k *Key) decode() error {
	if _, err := parseAuth(string(k.Auth)); err != nil {
		return fmt.Errorf("key %q: %w", k.Name, err)
	}
	if k.Reuse < 0 {
		return fmt.Errorf("key %q: negative reuse", k.Name)
	}
	pub, err := PublicKey(k.Public)
	if err != nil {
		return fmt.Errorf("key %q: %w", k.Name, err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return err
	}
	// The stored algorithm is informational; the key itself is authoritative.
	switch p := pub.(type) {
	case *rsa.PublicKey:
		k.Algorithm = Algorithm(fmt.Sprintf("rsa-%d", p.N.BitLen()))
	case *ecdsa.PublicKey:
		k.Algorithm = Algorithm(fmt.Sprintf("ecdsa-p%d", p.Curve.Params().BitSize))
	}
	k.pub, k.sshPub = pub, sshPub
	return nil
}

// AuthorizedKey is the key in authorized_keys format, commented with its name.
func (k *Key) AuthorizedKey() string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k.sshPub))) + " " + k.Name
}

// LoadKeys reads every key in dir, sorted by name, with its certificate if
// present. Unreadable files are reported, not skipped silently.
func LoadKeys(dir string) ([]*Key, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, err
	}
	sort.Strings(paths)
	keys := make([]*Key, 0, len(paths))
	for _, p := range paths {
		k, err := readKey(p)
		if err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	return keys, nil
}

func readKey(path string) (*Key, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k := new(Key)
	if err := json.Unmarshal(b, k); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if k.Name+".json" != filepath.Base(path) {
		return nil, fmt.Errorf("%s: name %q does not match file name", path, k.Name)
	}
	if err := k.decode(); err != nil {
		return nil, err
	}
	cert, err := readCert(filepath.Join(filepath.Dir(path), k.Name+"-cert.pub"))
	if err != nil {
		return nil, fmt.Errorf("key %q: %w", k.Name, err)
	}
	if cert != nil && !keysEqual(cert.Key, k.sshPub) {
		return nil, fmt.Errorf("key %q: certificate is for a different key", k.Name)
	}
	k.cert = cert
	return k, nil
}

func readCert(path string) (*ssh.Certificate, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return parseCert(b)
}

func parseCert(b []byte) (*ssh.Certificate, error) {
	pub, _, _, _, err := ssh.ParseAuthorizedKey(b)
	if err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok {
		return nil, errors.New("not an OpenSSH certificate")
	}
	return cert, nil
}

func keysEqual(a, b ssh.PublicKey) bool {
	return string(a.Marshal()) == string(b.Marshal())
}

func LoadKey(dir, name string) (*Key, error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	k, err := readKey(filepath.Join(dir, name+".json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("no key named %q", name)
	}
	return k, err
}

// Save writes a new key and its .pub companion. It never overwrites: losing
// a wrapped private blob destroys the key for good.
func (k *Key) Save(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(k, "", "  ")
	if err != nil {
		return err
	}
	if err := writeNew(filepath.Join(dir, k.Name+".json"), append(b, '\n'), 0o600); err != nil {
		return err
	}
	return writeNew(filepath.Join(dir, k.Name+".pub"), []byte(k.AuthorizedKey()+"\n"), 0o644)
}

func writeNew(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// Rename moves a key, its .pub and its certificate to a new name. The new
// files are written before the old ones are removed.
func Rename(dir, from, to string) error {
	k, err := LoadKey(dir, from)
	if err != nil {
		return err
	}
	if err := checkName(to); err != nil {
		return err
	}
	k.Name = to
	if err := k.Save(dir); err != nil {
		return err
	}
	if k.cert != nil {
		if err := os.Rename(filepath.Join(dir, from+"-cert.pub"), filepath.Join(dir, to+"-cert.pub")); err != nil {
			return err
		}
	}
	return removeFiles(dir, from, false)
}

// SetCertificate installs (or with nil, removes) the certificate for a key.
func SetCertificate(dir, name string, certFile []byte) error {
	k, err := LoadKey(dir, name)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, name+"-cert.pub")
	if certFile == nil {
		return os.Remove(path)
	}
	cert, err := parseCert(certFile)
	if err != nil {
		return err
	}
	if !keysEqual(cert.Key, k.sshPub) {
		return fmt.Errorf("certificate is not for key %q", name)
	}
	tmp := path + ".tmp"
	os.Remove(tmp)
	if err := writeNew(tmp, ssh.MarshalAuthorizedKey(cert), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func DeleteKey(dir, name string) error {
	if _, err := LoadKey(dir, name); err != nil {
		return err
	}
	return removeFiles(dir, name, true)
}

func removeFiles(dir, name string, withCert bool) error {
	if err := os.Remove(filepath.Join(dir, name+".json")); err != nil {
		return err
	}
	exts := []string{".pub"}
	if withCert {
		exts = append(exts, "-cert.pub")
	}
	for _, ext := range exts {
		if err := os.Remove(filepath.Join(dir, name+ext)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}
