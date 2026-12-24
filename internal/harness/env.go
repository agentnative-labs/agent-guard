package harness

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"time"

	"github.com/agentnative-labs/agent-guard/internal/policy"
)

const (
	versionTimeout = 5 * time.Second
	sampleTimeout  = 10 * time.Second
	waitDelay      = time.Second

	shellName = "sh"
	shellFlag = "-c"
)

// HookResult is the outcome of running an installed hook command once.
type HookResult struct {
	ExitCode int
	Stdout   string
	Stderr   string
	TimedOut bool
	// Err is set when the command could not be started.
	Err error
}

// Env holds every host dependency, so tests can replace it.
type Env struct {
	LookPath   func(file string) (string, error)
	Executable func() (string, error)
	Now        func() time.Time
	// ClaudeVersion returns the output of `claude --version`.
	ClaudeVersion func() (string, error)
	// RunHook runs command through sh -c with stdin and the working directory dir.
	RunHook func(command string, stdin []byte, dir string) HookResult
	// LoadPolicy loads and validates the global policy.
	LoadPolicy func() error
}

// DefaultEnv is the real host.
func DefaultEnv() Env {
	return Env{
		LookPath:      exec.LookPath,
		Executable:    os.Executable,
		Now:           time.Now,
		ClaudeVersion: claudeVersion,
		RunHook:       runHook,
		LoadPolicy: func() error {
			_, err := policy.Load()
			return err
		},
	}
}

func claudeVersion() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), versionTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, claudeBinary, claudeVersionFlag)
	cmd.WaitDelay = waitDelay
	out, err := cmd.Output()
	return string(out), err
}

func runHook(command string, stdin []byte, dir string) HookResult {
	ctx, cancel := context.WithTimeout(context.Background(), sampleTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, shellName, shellFlag, command)
	cmd.Dir = dir
	cmd.Stdin = bytes.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.WaitDelay = waitDelay
	err := cmd.Run()

	res := HookResult{Stdout: stdout.String(), Stderr: stderr.String()}
	var exit *exec.ExitError
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		res.TimedOut = true
	case errors.As(err, &exit):
		res.ExitCode = exit.ExitCode()
	case err != nil:
		res.Err = err
	}
	return res
}
