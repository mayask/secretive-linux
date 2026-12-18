package main

import (
	"crypto/ecdsa"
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

// Key is one TPM-wrapped key as stored on disk. Private is only usable by
// the TPM that created it; copying the file elsewhere yields nothing.
type Key struct {
	Name    string    `json:"name"`
	Confirm bool      `json:"confirm"` // ask before every signature
	PIN     bool      `json:"pin"`     // TPM-enforced authValue
	Created time.Time `json:"created"`
	Public  []byte    `json:"public"`  // TPM2B_PUBLIC
	Private []byte    `json:"private"` // TPM2B_PRIVATE, wrapped by the SRK

	pub    *ecdsa.PublicKey
	sshPub ssh.PublicKey
}

var validName = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}$`)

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
	pub, err := PublicKey(k.Public)
	if err != nil {
		return fmt.Errorf("key %q: %w", k.Name, err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return err
	}
	k.pub, k.sshPub = pub, sshPub
	return nil
}

// AuthorizedKey is the key in authorized_keys format, commented with its name.
func (k *Key) AuthorizedKey() string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k.sshPub))) + " " + k.Name
}

// LoadKeys reads every key in dir, sorted by name. Unreadable files are
// reported, not skipped silently.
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
	return k, k.decode()
}

func LoadKey(dir, name string) (*Key, error) {
	if !validName.MatchString(name) {
		return nil, fmt.Errorf("invalid key name %q", name)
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

func DeleteKey(dir, name string) error {
	if _, err := LoadKey(dir, name); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(dir, name+".json")); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(dir, name+".pub")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
