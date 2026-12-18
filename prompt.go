package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

// User interaction goes through standard desktop programs instead of a
// linked GUI toolkit: the OpenSSH askpass protocol (as ssh-agent uses for
// `ssh-add -c`), polkit's pkcheck, notify-send and busctl. Arguments are
// passed as argv, never through a shell.

// Prompter asks the user to authorize a signature. The agent holds one; tests
// substitute their own.
type Prompter interface {
	Confirm(prompt string) bool
	PIN(prompt string) ([]byte, error)
	// Authenticate runs system authentication (password or fingerprint) on
	// behalf of the client process pid.
	Authenticate(pid int32, key, request string) error
	Notify(summary, body string)
	SessionLocked() bool
}

const promptTimeout = 2 * time.Minute

// desktop is the real Prompter. Prompts are serialized so a flood of
// requests produces one dialog at a time, never a stack to click through.
type desktop struct{ mu sync.Mutex }

var askpassCandidates = []string{
	"/usr/libexec/openssh/ssh-askpass", // Fedora, RHEL
	"/usr/lib/ssh/ssh-askpass",         // Arch
	"/usr/bin/ssh-askpass",             // Debian, Ubuntu
}

func askpassPath() (string, error) {
	if p := os.Getenv("SSH_ASKPASS"); p != "" {
		return p, nil
	}
	for _, p := range askpassCandidates {
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	return "", errors.New("no ssh-askpass found; install one or set SSH_ASKPASS")
}

func askpassCmd(ctx context.Context, prompt, mode string) (*exec.Cmd, error) {
	p, err := askpassPath()
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, p, prompt)
	env := make([]string, 0, len(os.Environ())+1)
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, "SSH_ASKPASS_PROMPT=") {
			env = append(env, e)
		}
	}
	if mode != "" {
		env = append(env, "SSH_ASKPASS_PROMPT="+mode)
	}
	cmd.Env = env
	return cmd, nil
}

// Confirm shows a yes/no dialog. Any failure or timeout counts as "no".
func (d *desktop) Confirm(prompt string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), promptTimeout)
	defer cancel()
	cmd, err := askpassCmd(ctx, prompt, "confirm")
	if err != nil {
		return false
	}
	return cmd.Run() == nil
}

// PIN shows a hidden-entry dialog and returns what was typed.
func (d *desktop) PIN(prompt string) ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return askPIN(prompt)
}

func askPIN(prompt string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), promptTimeout)
	defer cancel()
	cmd, err := askpassCmd(ctx, prompt, "")
	if err != nil {
		return nil, err
	}
	out, err := cmd.Output()
	if err != nil {
		clear(out)
		return nil, err
	}
	pin := bytes.TrimRight(out, "\r\n")
	if len(pin) == 0 {
		return nil, errors.New("empty PIN")
	}
	return pin, nil
}

// polkitAction is declared in contrib/io.github.mayask.secretive.policy.
const polkitAction = "io.github.mayask.secretive.use-key"

// Authenticate asks polkit whether the client process may use the key. The
// action requires the user to authenticate as themselves every time, through
// the session's polkit agent: password, or fingerprint where PAM has fprintd.
// The subject is pinned by pid, start time and uid, so a recycled pid fails.
// polkit only lets privileged callers pass details into its dialog, so the
// key and request are shown in a notification alongside it.
func (d *desktop) Authenticate(pid int32, key, request string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.Notify("Authenticate to use SSH key \""+key+"\"", request)
	start, err := procStartTime(int(pid))
	if err != nil {
		return fmt.Errorf("client process: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), promptTimeout)
	defer cancel()
	subject := fmt.Sprintf("%d,%d,%d", pid, start, os.Getuid())
	out, err := exec.CommandContext(ctx, "pkcheck",
		"--action-id", polkitAction, "--process", subject, "--allow-user-interaction").CombinedOutput()
	if err != nil {
		return fmt.Errorf("polkit: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func procStartTime(pid int) (uint64, error) {
	f, err := procStatFields(pid)
	if err != nil {
		return 0, err
	}
	// After the comm field: state(0) ppid(1) ... starttime is field 22 of
	// stat, index 19 here.
	if len(f) < 20 {
		return 0, errors.New("short /proc stat")
	}
	return strconv.ParseUint(f[19], 10, 64)
}

var markup = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

// Notify shows a desktop notification if notify-send is available. The
// body is escaped because notification servers may render markup.
func (d *desktop) Notify(summary, body string) {
	p, err := exec.LookPath("notify-send")
	if err != nil {
		return
	}
	cmd := exec.Command(p, "--app-name=Secretive", "--icon=dialog-password", "--", summary, markup.Replace(body))
	if cmd.Start() == nil {
		go cmd.Wait()
	}
}

// SessionLocked reports logind's LockedHint for the user's graphical
// session ("auto" resolves to it from a service outside any session). It
// reports false where logind or the property is unavailable.
func (d *desktop) SessionLocked() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "busctl", "get-property", "org.freedesktop.login1",
		"/org/freedesktop/login1/session/auto", "org.freedesktop.login1.Session", "LockedHint").Output()
	return err == nil && strings.TrimSpace(string(out)) == "b true"
}
