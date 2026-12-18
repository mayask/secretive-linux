package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"
)

// Target describes what a signature request is for, decoded from the data
// to be signed. It feeds prompts and notifications so the user approves
// "log in to github.com as git", not an opaque blob. Decoding is best effort:
// the agent signs what it is given either way, like ssh-agent.
type Target struct {
	Kind      string // "login", "sshsig" or "" (unrecognised)
	User      string // login: remote user name
	HostKey   []byte // login: server host key, when the client sent it (publickey-hostbound)
	Namespace string // sshsig: namespace, e.g. "git" or "file"
}

const msgUserAuthRequest = 50

// parseTarget recognises the two formats OpenSSH asks agents to sign:
// a user authentication request (RFC 4252 §7, plus OpenSSH's
// publickey-hostbound-v00 extension carrying the server host key), and an
// SSHSIG blob (PROTOCOL.sshsig) from `ssh-keygen -Y sign`.
func parseTarget(data []byte) Target {
	if rest, ok := bytes.CutPrefix(data, []byte("SSHSIG")); ok {
		r := reader(rest)
		ns, err := r.str()
		if err == nil && len(ns) > 0 {
			return Target{Kind: "sshsig", Namespace: string(ns)}
		}
		return Target{}
	}
	r := reader(data)
	if _, err := r.str(); err != nil { // session identifier
		return Target{}
	}
	if b, err := r.byte(); err != nil || b != msgUserAuthRequest {
		return Target{}
	}
	user, err1 := r.str()
	service, err2 := r.str()
	method, err3 := r.str()
	hasSig, err4 := r.byte()
	_, err5 := r.str() // public key algorithm
	_, err6 := r.str() // public key blob
	if err := errors.Join(err1, err2, err3, err4, err5, err6); err != nil ||
		string(service) != "ssh-connection" || hasSig != 1 {
		return Target{}
	}
	t := Target{Kind: "login", User: string(user)}
	switch string(method) {
	case "publickey":
	case "publickey-hostbound-v00@openssh.com":
		hk, err := r.str()
		if err != nil {
			return Target{}
		}
		t.HostKey = hk
	default:
		return Target{}
	}
	if len(r) != 0 {
		return Target{}
	}
	return t
}

// Describe renders the target for a human, resolving the host key to host
// names through known_hosts when possible.
func (t Target) Describe(knownHosts []string) string {
	switch t.Kind {
	case "login":
		host := "an SSH server"
		if t.HostKey != nil {
			host = "server " + hostKeyFingerprint(t.HostKey)
			if names := lookupHost(t.HostKey, knownHosts); names != "" {
				host = names
			}
		}
		return "Log in to " + host + " as " + sanitize(t.User, 64)
	case "sshsig":
		switch t.Namespace {
		case "git":
			return "Sign a git commit or tag"
		case "file":
			return "Sign a file"
		}
		return "Sign data (namespace " + sanitize(t.Namespace, 64) + ")"
	}
	return "Sign data"
}

func hostKeyFingerprint(blob []byte) string {
	k, err := ssh.ParsePublicKey(blob)
	if err != nil {
		return "with an unparsable host key"
	}
	return ssh.FingerprintSHA256(k)
}

func defaultKnownHosts() []string {
	files := []string{"/etc/ssh/ssh_known_hosts"}
	if home, err := os.UserHomeDir(); err == nil {
		files = append(files, filepath.Join(home, ".ssh", "known_hosts"))
	}
	return files
}

// lookupHost returns the comma-separated plain host names that known_hosts
// lists for hostKey. Hashed entries (HashKnownHosts) cannot be reversed and
// are ignored.
func lookupHost(hostKey []byte, files []string) string {
	var names []string
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(bytes.NewReader(data))
		sc.Buffer(nil, 1<<20)
		for sc.Scan() {
			marker, hosts, key, _, _, err := ssh.ParseKnownHosts(sc.Bytes())
			if err != nil || marker != "" || !bytes.Equal(key.Marshal(), hostKey) {
				continue
			}
			for _, h := range hosts {
				if strings.HasPrefix(h, "|") || strings.ContainsAny(h, "*?!") {
					continue
				}
				names = append(names, sanitize(h, 64))
			}
		}
	}
	if len(names) > 3 {
		names = append(names[:3], "…")
	}
	return strings.Join(names, ", ")
}

// reader decodes SSH wire-format fields with bounds checks.
type reader []byte

var errShort = errors.New("short data")

func (r *reader) byte() (byte, error) {
	if len(*r) < 1 {
		return 0, errShort
	}
	b := (*r)[0]
	*r = (*r)[1:]
	return b, nil
}

func (r *reader) str() ([]byte, error) {
	if len(*r) < 4 {
		return nil, errShort
	}
	n := binary.BigEndian.Uint32(*r)
	if uint64(n) > uint64(len(*r)-4) {
		return nil, errShort
	}
	s := (*r)[4 : 4+n]
	*r = (*r)[4+n:]
	return s, nil
}
