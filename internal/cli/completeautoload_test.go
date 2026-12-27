package cli_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/agentnative-labs/agent-guard/internal/cli"
)

// Homebrew installs the script as fpath/_agent-guard, so the first Tab runs the file as that function.
func TestZshCompletionAutoloaded(t *testing.T) {
	zsh := lookShell(t, zshShell)
	e := newShellEnv(t, fakeAgentGuard)
	fpath := filepath.Join(e.dir, "fpath")
	if err := os.Mkdir(fpath, 0o755); err != nil {
		t.Fatal(err)
	}
	script, ok := cli.CompletionScript("zsh")
	if !ok {
		t.Fatal("no zsh script")
	}
	if err := os.WriteFile(filepath.Join(fpath, "_agent-guard"), []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	const body = `fpath=("$1" $fpath); autoload -Uz compinit; compinit -u -d "$2"
_describe() { while [[ $1 == -* ]]; do [[ $1 == -t ]] && shift; shift; done; print -rl -- "${(@P)2}"; }
words=(agent-guard check --agent ''); CURRENT=4
${_comps[agent-guard]}
${_comps[agent-guard]}`
	out, errOut, err := e.run(t, zsh, "-f", "-c", body, "zsh", fpath, filepath.Join(e.dir, "zcompdump"))
	const agents = "explorer:readonly\nimplementer:writer\n"
	if err != nil || errOut != "" || out != agents+agents {
		t.Fatalf("%v stdout %q stderr %q", err, out, errOut)
	}
}
