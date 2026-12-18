// Command secretive is an SSH agent whose keys are generated inside, and never
// leave, the TPM 2.0 chip: a Linux counterpart to Secretive for macOS.
package main

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const usage = `usage: secretive <command> [arguments]

  agent  [-socket PATH]         run the SSH agent (default $XDG_RUNTIME_DIR/secretive/agent.sock)
  create [-confirm] [-pin] NAME create a TPM key; -confirm asks before each use,
                                -pin requires a TPM-enforced PIN for each use
  list                          list keys
  pubkey NAME                   print the key in authorized_keys format
  delete [-f] NAME              permanently destroy a key

Environment: SECRETIVE_TPM (default /dev/tpmrm0), SSH_ASKPASS.
`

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
	var err error
	switch cmd {
	case "agent":
		fs := newFlags(cmd)
		socket := fs.String("socket", defaultSocket(), "listen on `PATH`")
		fs.Parse(args)
		log.SetFlags(log.LstdFlags)
		err = runAgent(*socket)
	case "create":
		fs := newFlags(cmd)
		conf := fs.Bool("confirm", false, "ask before each use")
		pin := fs.Bool("pin", false, "require a PIN for each use")
		fs.Parse(args)
		err = create(oneArg(fs), *conf, *pin)
	case "list":
		newFlags(cmd).Parse(args)
		err = list()
	case "pubkey":
		fs := newFlags(cmd)
		fs.Parse(args)
		err = withKey(oneArg(fs), func(k *Key) error { fmt.Println(k.AuthorizedKey()); return nil })
	case "delete":
		fs := newFlags(cmd)
		force := fs.Bool("f", false, "do not ask for confirmation")
		fs.Parse(args)
		err = remove(oneArg(fs), *force)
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

func newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	return fs
}

func oneArg(fs *flag.FlagSet) string {
	if fs.NArg() != 1 {
		fs.Usage()
		os.Exit(2)
	}
	return fs.Arg(0)
}

func create(name string, conf, withPIN bool) error {
	if !validName.MatchString(name) {
		return fmt.Errorf("invalid key name %q (use letters, digits, '.', '_', '-')", name)
	}
	dir, err := storeDir()
	if err != nil {
		return err
	}
	if _, err := os.Stat(dir + "/" + name + ".json"); err == nil {
		return fmt.Errorf("key %q already exists", name)
	}
	var pin []byte
	if withPIN {
		if pin, err = newPIN(name); err != nil {
			return err
		}
		defer clear(pin)
	}
	t, err := OpenTPM(tpmPath())
	if err != nil {
		return err
	}
	defer t.Close()
	pub, priv, err := t.CreateKey(pin)
	if err != nil {
		return err
	}
	k := &Key{Name: name, Confirm: conf || withPIN, PIN: withPIN, Created: time.Now().UTC(), Public: pub, Private: priv}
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

func list() error {
	dir, err := storeDir()
	if err != nil {
		return err
	}
	keys, err := LoadKeys(dir)
	if err != nil {
		return err
	}
	for _, k := range keys {
		var flags []string
		if k.PIN {
			flags = append(flags, "pin")
		} else if k.Confirm {
			flags = append(flags, "confirm")
		}
		if len(flags) == 0 {
			flags = append(flags, "-")
		}
		fmt.Printf("%-20s %-8s %s\n", k.Name, strings.Join(flags, ","), ssh.FingerprintSHA256(k.sshPub))
	}
	return nil
}

func withKey(name string, f func(*Key) error) error {
	dir, err := storeDir()
	if err != nil {
		return err
	}
	k, err := LoadKey(dir, name)
	if err != nil {
		return err
	}
	return f(k)
}

func remove(name string, force bool) error {
	dir, err := storeDir()
	if err != nil {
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
