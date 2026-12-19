// Command secretive is an SSH agent whose keys are generated inside, and never
// leave, the TPM 2.0 chip: a Linux counterpart to Secretive for macOS.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const usage = `usage: secretive <command> [arguments]

  setup [-fix] [-json]       check TPM access, agent and ssh configuration;
                             -fix starts the agent at login and points
                             ~/.ssh/config at it
  agent [-socket PATH]       run the SSH agent
                             (default $XDG_RUNTIME_DIR/secretive/agent.sock)
  create [options] NAME      create a key in the TPM
      -algorithm A           ecdsa-p384, ecdsa-p521, rsa-3072, ecdsa-p256 (legacy),
                             rsa-2048 (legacy); default: the first of these
                             the TPM supports
      -auth A                before each use: none (default), confirm (dialog),
                             user (password/fingerprint via polkit), pin (TPM PIN)
      -reuse DURATION        let one authentication cover uses for DURATION (e.g. 5m)
      -allow-locked          allow use while the desktop session is locked
  list [-json]               list keys
  algorithms [-json]         list key types and whether this TPM supports them
  pubkey NAME                print the key in authorized_keys format
  rename OLD NEW             rename a key
  certificate NAME FILE      attach an OpenSSH certificate (offered alongside the key)
  certificate -remove NAME   detach it
  delete [-f] NAME           permanently destroy a key
  version                    print the version

Environment: SECRETIVE_TPM (default /dev/tpmrm0), SSH_ASKPASS.
`

// version is set at release build time with -ldflags "-X main.version=...".
var version = "dev"

func tpmPath() string {
	if p := os.Getenv("SECRETIVE_TPM"); p != "" {
		return p
	}
	return "/dev/tpmrm0"
}

func main() {
	log.SetFlags(0)
	log.SetPrefix("secretive: ")
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	var err error
	switch cmd {
	case "agent":
		socket := fs.String("socket", defaultSocket(), "")
		fs.Parse(args)
		log.SetFlags(log.LstdFlags)
		if os.Getenv("JOURNAL_STREAM") != "" {
			log.SetFlags(0) // journald timestamps already
		}
		err = runAgent(*socket)
	case "setup":
		fix := fs.Bool("fix", false, "")
		asJSON := fs.Bool("json", false, "")
		fs.Parse(args)
		err = setup(*asJSON, *fix)
	case "create":
		alg := fs.String("algorithm", "", "")
		auth := fs.String("auth", string(AuthNone), "")
		reuse := fs.Duration("reuse", 0, "")
		allowLocked := fs.Bool("allow-locked", false, "")
		fs.Parse(args)
		err = create(oneArg(fs), Algorithm(*alg), *auth, *reuse, *allowLocked)
	case "list":
		asJSON := fs.Bool("json", false, "")
		fs.Parse(args)
		err = list(*asJSON)
	case "algorithms":
		asJSON := fs.Bool("json", false, "")
		fs.Parse(args)
		err = algorithms(*asJSON)
	case "pubkey":
		fs.Parse(args)
		var k *Key
		if k, err = loadKey(oneArg(fs)); err == nil {
			fmt.Println(k.AuthorizedKey())
		}
	case "rename":
		fs.Parse(args)
		if fs.NArg() != 2 {
			fs.Usage()
			os.Exit(2)
		}
		err = withDir(func(dir string) error { return Rename(dir, fs.Arg(0), fs.Arg(1)) })
	case "certificate":
		remove := fs.Bool("remove", false, "")
		fs.Parse(args)
		err = certificate(fs, *remove)
	case "delete":
		force := fs.Bool("f", false, "")
		fs.Parse(args)
		err = remove(oneArg(fs), *force)
	case "version", "--version":
		fmt.Println("secretive", version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		log.Fatal(err)
	}
}

func oneArg(fs *flag.FlagSet) string {
	if fs.NArg() != 1 {
		fs.Usage()
		os.Exit(2)
	}
	return fs.Arg(0)
}

func withDir(f func(string) error) error {
	dir, err := storeDir()
	if err != nil {
		return err
	}
	return f(dir)
}

func loadKey(name string) (k *Key, err error) {
	err = withDir(func(dir string) error { k, err = LoadKey(dir, name); return err })
	return k, err
}

func create(name string, alg Algorithm, authName string, reuse time.Duration, allowLocked bool) error {
	if err := checkName(name); err != nil {
		return err
	}
	auth, err := parseAuth(authName)
	if err != nil {
		return err
	}
	if alg != "" {
		if _, err := alg.template(); err != nil {
			return err
		}
	}
	if reuse < 0 || (reuse > 0 && auth == AuthNone) {
		return errors.New("-reuse needs an -auth other than none")
	}
	dir, err := storeDir()
	if err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(dir, name+".json")); err == nil {
		return fmt.Errorf("key %q already exists", name)
	}
	t, err := OpenTPM(tpmPath())
	if err != nil {
		return err
	}
	defer t.Close()
	if alg == "" {
		if alg = t.Preferred(); alg == "" {
			return errors.New("this TPM supports none of the key types")
		}
	} else if !t.Supported(alg) {
		return fmt.Errorf("this TPM does not support %s (see secretive algorithms)", alg)
	}
	if alg.Legacy() {
		fmt.Fprintf(os.Stderr, "secretive: warning: %s is a legacy key type; prefer ecdsa-p384 where the TPM and servers allow it\n", alg)
	}
	var pin []byte
	if auth == AuthPIN {
		if pin, err = newPIN(name); err != nil {
			return err
		}
		defer clear(pin)
	}
	pub, priv, err := t.CreateKey(alg, pin)
	if err != nil {
		return err
	}
	k := &Key{
		Name: name, Algorithm: alg, Auth: auth, Reuse: int(reuse / time.Second), AllowLocked: allowLocked,
		Created: time.Now().UTC(), Public: pub, Private: priv,
	}
	if err := k.decode(); err != nil {
		return err
	}
	if err := k.Save(dir); err != nil {
		return err
	}
	fmt.Println(k.AuthorizedKey())
	return nil
}

func newPIN(name string) ([]byte, error) {
	pin, err := askPIN(fmt.Sprintf("Choose a PIN for new SSH key \"%s\"", name))
	if err != nil {
		return nil, err
	}
	// The authValue of a SHA-256 key is at most 32 bytes.
	if len(pin) < 4 || len(pin) > 32 {
		clear(pin)
		return nil, errors.New("PIN must be 4 to 32 bytes")
	}
	again, err := askPIN(fmt.Sprintf("Repeat the PIN for \"%s\"", name))
	if err != nil {
		clear(pin)
		return nil, err
	}
	defer clear(again)
	if !bytes.Equal(pin, again) {
		clear(pin)
		return nil, errors.New("PINs do not match")
	}
	return pin, nil
}

// keyInfo is the `list -json` schema, consumed by the GTK app.
type keyInfo struct {
	Name        string    `json:"name"`
	Algorithm   Algorithm `json:"algorithm"`
	Legacy      bool      `json:"legacy"`
	Auth        Auth      `json:"auth"`
	Reuse       int       `json:"reuse"`
	AllowLocked bool      `json:"allowLocked"`
	Fingerprint string    `json:"fingerprint"`
	PublicKey   string    `json:"publicKey"`
	Certificate string    `json:"certificate,omitempty"` // key ID of the attached certificate
	Created     time.Time `json:"created"`
}

func list(asJSON bool) error {
	dir, err := storeDir()
	if err != nil {
		return err
	}
	keys, err := LoadKeys(dir)
	if err != nil {
		return err
	}
	infos := make([]keyInfo, len(keys))
	for i, k := range keys {
		infos[i] = keyInfo{
			Name: k.Name, Algorithm: k.Algorithm, Legacy: k.Algorithm.Legacy(), Auth: k.Auth, Reuse: k.Reuse, AllowLocked: k.AllowLocked,
			Fingerprint: ssh.FingerprintSHA256(k.sshPub), PublicKey: k.AuthorizedKey(), Created: k.Created,
		}
		if k.cert != nil {
			infos[i].Certificate = sanitize(k.cert.KeyId, 64)
			if infos[i].Certificate == "" {
				infos[i].Certificate = "(no key ID)"
			}
		}
	}
	if asJSON {
		return json.NewEncoder(os.Stdout).Encode(infos)
	}
	w := bufio.NewWriter(os.Stdout)
	for _, k := range infos {
		var extra []string
		if k.Legacy {
			extra = append(extra, "legacy key type")
		}
		if k.Reuse > 0 {
			extra = append(extra, "reuse "+(time.Duration(k.Reuse)*time.Second).String())
		}
		if k.AllowLocked {
			extra = append(extra, "allow-locked")
		}
		if k.Certificate != "" {
			extra = append(extra, "cert "+k.Certificate)
		}
		fmt.Fprintf(w, "%-20s %-10s %-7s %s %s\n", k.Name, k.Algorithm, k.Auth, k.Fingerprint, strings.Join(extra, ", "))
	}
	return w.Flush()
}

func algorithms(asJSON bool) error {
	t, err := OpenTPM(tpmPath())
	if err != nil {
		return err
	}
	defer t.Close()
	type algInfo struct {
		Algorithm Algorithm `json:"algorithm"`
		Supported bool      `json:"supported"`
		Legacy    bool      `json:"legacy"`
	}
	infos := make([]algInfo, len(Algorithms))
	for i, a := range Algorithms {
		infos[i] = algInfo{a, t.Supported(a), a.Legacy()}
	}
	if asJSON {
		return json.NewEncoder(os.Stdout).Encode(infos)
	}
	for _, a := range infos {
		status := "supported"
		if !a.Supported {
			status = "not supported by this TPM"
		}
		if a.Legacy {
			status += " (legacy)"
		}
		fmt.Printf("%-12s %s\n", a.Algorithm, status)
	}
	return nil
}

func certificate(fs *flag.FlagSet, remove bool) error {
	if remove {
		name := oneArg(fs)
		return withDir(func(dir string) error { return SetCertificate(dir, name, nil) })
	}
	if fs.NArg() != 2 {
		fs.Usage()
		os.Exit(2)
	}
	b, err := os.ReadFile(fs.Arg(1))
	if err != nil {
		return err
	}
	return withDir(func(dir string) error { return SetCertificate(dir, fs.Arg(0), b) })
}

func remove(name string, force bool) error {
	dir, err := storeDir()
	if err != nil {
		return err
	}
	if _, err := LoadKey(dir, name); err != nil {
		return err
	}
	if !force {
		fmt.Fprintf(os.Stderr, "Permanently destroy key %q? It cannot be recovered. [y/N] ", name)
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if a := strings.TrimSpace(line); a != "y" && a != "Y" {
			return errors.New("not deleted")
		}
	}
	return DeleteKey(dir, name)
}
