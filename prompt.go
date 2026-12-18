package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"strings"
)

// User interaction goes through the standard OpenSSH askpass protocol (the
// same one ssh-agent uses for `ssh-add -c`) and notify-send, so Secretive
// links no GUI toolkit. Arguments are passed as argv, never through a shell.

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

func askpassCmd(prompt, mode string) (*exec.Cmd, error) {
	p, err := askpassPath()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(p, prompt)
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

// confirm shows a yes/no dialog. Any failure counts as "no".
func confirm(prompt string) bool {
	cmd, err := askpassCmd(prompt, "confirm")
	if err != nil {
		return false
	}
	return cmd.Run() == nil
}

// askPIN shows a hidden-entry dialog and returns what was typed.
func askPIN(prompt string) ([]byte, error) {
	cmd, err := askpassCmd(prompt, "")
	if err != nil {
		return nil, err
	}
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	pin := bytes.TrimRight(out, "\r\n")
	if len(pin) == 0 {
		return nil, errors.New("empty PIN")
	}
	return pin, nil
}

var markup = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

// notify shows a desktop notification if notify-send is available. The
// body is escaped because notification servers may render markup.
func notify(summary, body string) {
	p, err := exec.LookPath("notify-send")
	if err != nil {
		return
	}
	cmd := exec.Command(p, "--app-name=Secretive", "--icon=dialog-password", "--", summary, markup.Replace(body))
	if cmd.Start() == nil {
		go cmd.Wait()
	}
}
