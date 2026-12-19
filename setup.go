package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// setupStatus is the `setup -json` schema, consumed by the GTK app.
type setupStatus struct {
	TPM        bool   `json:"tpm"`        // the TPM device is readable and writable
	Agent      bool   `json:"agent"`      // the agent answers on its socket
	SSHConfig  bool   `json:"sshConfig"`  // ~/.ssh/config points IdentityAgent at it
	OtherAgent string `json:"otherAgent"` // IdentityAgent already set to something else
	Kex        string `json:"kex"`        // key exchange ssh offers first; "" if ssh is missing
	Socket     string `json:"socket"`
	ConfigPath string `json:"configPath"`
}

func checkSetup() (setupStatus, error) {
	st := setupStatus{Socket: defaultSocket()}
	st.TPM = syscall.Access(tpmPath(), 0o6) == nil // R_OK|W_OK
	if out, err := exec.Command("ssh", "-G", "secretive-setup.invalid").Output(); err == nil {
		st.Kex = firstKex(out)
	}
	if c, err := net.DialTimeout("unix", st.Socket, time.Second); err == nil {
		c.Close()
		st.Agent = true
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return st, err
	}
	st.ConfigPath = filepath.Join(home, ".ssh", "config")
	if _, err := os.Stat(st.ConfigPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return st, nil
		}
		return st, err
	}
	// Let ssh resolve the config, as it would for an ordinary host: Host and
	// Match blocks, Include, first-match-wins and ~/${VAR} expansion. Host
	// patterns such as "*-ro" do not apply to it.
	out, err := exec.Command("ssh", "-F", st.ConfigPath, "-G", "secretive-setup.invalid").Output()
	if err != nil {
		return st, fmt.Errorf("ssh -G: %w", err)
	}
	switch v := sshOption(out, "identityagent"); v {
	case st.Socket:
		st.SSHConfig = true
	case "":
	default:
		st.OtherAgent = v
	}
	return st, nil
}

// setup reports what is missing. With fix, it enables and starts the agent's
// systemd user service and points ssh at the agent by appending a block to
// ~/.ssh/config. It never edits existing lines: if IdentityAgent is already
// set to something else, the user decides.
func setup(asJSON, fix bool) error {
	st, err := checkSetup()
	if err != nil {
		return err
	}
	if fix && !st.Agent {
		out, err := exec.Command("systemctl", "--user", "enable", "--now", "secretive-agent.service").CombinedOutput()
		if err != nil {
			return fmt.Errorf("start agent: %v: %s", err, strings.TrimSpace(string(out)))
		}
		for range 20 { // the service needs a moment to listen
			if st, err = checkSetup(); err != nil || st.Agent {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if err != nil {
			return err
		}
	}
	if fix {
		if err := fixSSHConfig(&st); err != nil {
			return err
		}
	}
	if asJSON {
		return json.NewEncoder(os.Stdout).Encode(st)
	}
	mark := func(ok bool) string {
		if ok {
			return "ok     "
		}
		return "MISSING"
	}
	fmt.Printf("%s TPM access (%s)\n", mark(st.TPM), tpmPath())
	if !st.TPM {
		fmt.Println("        install the secretive package, or: sudo usermod -aG tss $USER and log in again")
	}
	fmt.Printf("%s agent running (%s)\n", mark(st.Agent), st.Socket)
	if !st.Agent && !st.TPM {
		fmt.Println("        needs TPM access first")
	} else if !st.Agent {
		fmt.Println("        secretive setup -fix")
	}
	fmt.Printf("%s ssh uses the agent (%s)\n", mark(st.SSHConfig), st.ConfigPath)
	if !st.SSHConfig {
		if st.OtherAgent != "" {
			fmt.Printf("        IdentityAgent is set to %s; change it to %s\n", st.OtherAgent, st.Socket)
		} else {
			fmt.Println("        secretive setup -fix")
		}
	}
	switch {
	case st.Kex == "":
	case postQuantumKex(st.Kex):
		fmt.Printf("ok      ssh key exchange is post-quantum (%s)\n", st.Kex)
	default:
		fmt.Printf("WARNING ssh key exchange is not post-quantum (%s)\n", st.Kex)
		fmt.Println("        sessions recorded today could be decrypted by a future quantum computer;")
		fmt.Println("        use OpenSSH 9.0 or later without a KexAlgorithms override")
	}
	return nil
}

// sshOption returns the value of option name in ssh -G output.
func sshOption(cfg []byte, name string) string {
	for line := range strings.Lines(string(cfg)) {
		if v, ok := strings.CutPrefix(line, name+" "); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// firstKex returns the key exchange first in ssh -G output, the one ssh
// prefers and so negotiates with any server that supports it.
func firstKex(cfg []byte) string {
	first, _, _ := strings.Cut(sshOption(cfg, "kexalgorithms"), ",")
	return first
}

// postQuantumKex reports the hybrid ML-KEM and Streamlined NTRU Prime key
// exchanges, which protect sessions against later quantum decryption.
func postQuantumKex(name string) bool {
	return strings.HasPrefix(name, "mlkem") || strings.HasPrefix(name, "sntrup")
}

// fixSSHConfig points ssh at the agent unless it already is, or already
// uses another agent.
func fixSSHConfig(st *setupStatus) error {
	if st.SSHConfig {
		return nil
	}
	if st.OtherAgent != "" {
		return fmt.Errorf("%s already sets IdentityAgent %s; change it to %s yourself", st.ConfigPath, st.OtherAgent, st.Socket)
	}
	if err := appendSSHConfig(st.ConfigPath, st.Socket); err != nil {
		return err
	}
	st.SSHConfig = true
	return nil
}

func appendSSHConfig(path, socket string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	block := fmt.Sprintf("\n# Added by secretive: use TPM-backed keys for every host.\nHost *\n\tIdentityAgent %s\n", socket)
	if _, err := f.WriteString(block); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
