# agent-guard

agent-guard is one policy and one decision engine for the shell commands that AI coding agents run. You write the rules once, map each agent (architect, explorer, implementer, and so on) to a role, and a thin adapter per harness asks agent-guard before every shell command.

It also keeps agent commands away from protected paths (by default `~/.ssh`, `~/.aws`, `~/.gnupg` and `~/.config/gh`), judged on the command text alone.

It is a guardrail against accidental writes and careless reads, not a security sandbox. It does not stop a hostile process, and it does not cover file edit tools, network access or MCP tools. See [Limitations](#limitations).

## How it works

1. The harness calls `agent-guard hook ...` before each shell command and passes the command, the working directory and, when the harness has one, the agent name.
2. agent-guard parses the command into a real shell syntax tree (pipes, lists, subshells, `bash -c` strings, and so on).
3. Every simple command in the tree must be allowed by the agent's role. Constructs it cannot analyse safely are denied for restricted roles.
4. A denial comes back with a reason the model can act on, so the agent can fix the command or hand the work to another agent.

`agent-guard check` shows the same decision by hand. Example, with the global policy mapping `explorer` to `readonly`:

```
$ agent-guard check --agent explorer -- rm -rf build
denied (agent explorer, role readonly)
project: github.com/example/my-repo
repo file: none
denied: role readonly, command "rm -rf build": "rm" is not in this role's allowlist. For reads, use an allowlisted read command; for file changes, delegate to a writer agent.
```

`check` exits 0 when the command is allowed and 1 when it is denied.

## Supported harnesses

| Harness | Status | Agent identity |
|---|---|---|
| Claude Code | Hook in `settings.json` (`PreToolUse`, matcher `Bash`), installed by `agent-guard install` | Yes, per agent |
| pi | TypeScript extension written by `agent-guard install` | Yes, per agent |
| Codex CLI | Hook in `hooks.json`, installed by `agent-guard install` | Through `install --agent NAME`, unless the payload carries one. The name is baked into the global hooks file, so it is one role for every Codex session on the machine until `install` runs again with another `--agent` |
| OpenCode | Export only: `agent-guard export opencode` prints native permission rules. Lossy, see [Limitations](#limitations) | No |
| Anything else | Manual, see [Other harnesses](#other-harnesses-manual-setup) | Whatever your shim passes |

Claude Code does not send the agent name for a session it has moved to the background, so that session would fall to `default_role`. A launcher that starts `claude --agent NAME` can also export `AGENT_GUARD_ACTIVE_AGENT=NAME`, which reaches the background session. A shell function for your profile:

```sh
claude_as() { AGENT_GUARD_ACTIVE_AGENT="$1" claude --agent "$@"; }
```

For every harness the identity is the payload's, else the `--agent NAME` flag of `hook`, else `AGENT_GUARD_ACTIVE_AGENT` when it is set and not blank, else none (`default_role`). The variable is read from the hook process environment only, must be a valid agent name (an invalid value blocks the command), and is unrelated to assignments inside the checked command, which stay denied for restricted roles (a `for` or `select` loop variable with an ordinary, non-reserved lowercase name is allowed).

The variable is a fallback, and its source is not under agent-guard's control. The hook reads it from the environment the harness gives it, so anything that can set that environment can choose the fallback identity, including harness settings files that define environment variables (for example a project level Claude Code settings file with an `env` section, which a repository can ship). It never overrides an identity carried by the payload or the `--agent` flag, and a shell command run by an agent cannot change it for later calls. If sessions without an identity should not be trusted, set `default_role` to a restricted role.

Codex CLI has two caveats. It lets the command run when a hook fails or times out, so agent-guard cannot fail closed there. And it only runs a hook after you trust it with `/hooks` inside Codex.

## Install

On macOS, install with Homebrew:

```
brew install --cask agentnative-labs/tap/agent-guard
```

Needs Homebrew 7.0.11 or later (`brew update`). The cask removes the quarantine attribute itself. The cask is tested on macOS; on Linux take the archive.

Prebuilt archives for macOS and Linux (amd64 and arm64) are on the [releases page](https://github.com/agentnative-labs/agent-guard/releases). Each archive is named `agent-guard_<version>_<os>_<arch>.tar.gz` and contains the `agent-guard` binary and the `LICENSE` file; `checksums.txt` holds the SHA-256 sums. Extract the archive and put the binary in a directory on your `PATH`.

The macOS binaries are not notarized. If macOS blocks the first run of a manually downloaded binary, remove the quarantine attribute:

```
xattr -d com.apple.quarantine agent-guard
```

Or build from source with [mise](https://mise.jdx.dev):

```
mise install
mise run build
```

The binary is `bin/agent-guard`.

With either method, the installed hooks store the binary's absolute path unless `agent-guard` on your `PATH` is the binary you are running, so put the binary somewhere stable first (for example a directory on your `PATH`) and run `agent-guard install` from there.

`mise run snapshot` builds archives for macOS and Linux (amd64 and arm64) into `dist/` without publishing anything.

### Shell completion

A Homebrew install sets completion up itself (see [Homebrew shell completion](https://docs.brew.sh/Shell-Completion)):

- zsh needs only `compinit`, with Homebrew's `site-functions` directory on `fpath`; `eval "$(brew shellenv)"` before `compinit` arranges that.
- bash needs the `bash-completion` package (`bash-completion@2` for Homebrew's bash 4 or newer) loaded from its `$(brew --prefix)/etc/profile.d/bash_completion.sh`, or a startup file that sources the files in `$(brew --prefix)/etc/bash_completion.d`.

The lines below are for other installs.

zsh, in `~/.zshrc` after `compinit`:

```
source <(agent-guard completion zsh)
```

bash, in `~/.bashrc`:

```
eval "$(agent-guard completion bash)"
```

bash uses `eval` because macOS `/bin/bash` 3.2 reads nothing from `source <(...)`; the bash-completion package is not needed.

It completes commands, flags, harness names, shell names, and agent names read from your policy (for `--agent`).

## Quick start

1. See which harnesses agent-guard finds on this machine:

   ```
   agent-guard detect
   ```

2. Wire them up. `install` shows the plan, asks before writing, and backs up the files it changes:

   ```
   agent-guard install
   ```

3. Run `agent-guard edit` to edit `~/.config/agent-guard/policy.yaml` (`XDG_CONFIG_HOME` is honoured) in `$VISUAL` or `$EDITOR` and validate it afterwards; `agent-guard path` prints the location. GUI editors need a wait flag, for example `export EDITOR="code --wait"`. The hook and the other commands that load the file create it on first use with commented examples; `agent-guard check` never creates it and, when it is missing, prints `agent-guard: note: no global policy file exists at PATH; the built-in policy was used`. Map your agents to roles there. See [Policy](#policy).

4. Check that every hook is wired and a sample decision works:

   ```
   agent-guard doctor
   ```

5. See why a command is allowed or denied:

   ```
   agent-guard check --agent explorer -- git log
   ```

More options:

- `agent-guard install --print` prints the snippet instead of writing it. Use it when another tool owns the harness config, for example dotfiles scripts that rewrite `~/.claude/settings.json`.
- `--harness claude,pi,codex` limits `install`, `uninstall` and `doctor` to some harnesses. A harness named this way is processed even when `detect` does not find it (its path comes from `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `PI_CODING_AGENT_DIR` or the default), and `install` says so in the plan.
- `agent-guard install --harness codex --agent NAME` sets the role identity for Codex, which does not tell agent-guard which agent is running. The name is written into the global Codex hooks file, so every Codex session on the machine uses that one role until you run `install` again with another `--agent`.
- `agent-guard uninstall` removes the hooks. It keeps your policy file.

## Policy

The global policy lives at `~/.config/agent-guard/policy.yaml`. The built-in roles are:

- `readonly`: a fixed allowlist of read commands (`ls`, `cat`, `grep`, `jq`, and others, including the lookups `which`, `type`, `command -v` and the dry run `agent-guard check`), with argument-aware rules for `git` (read-only subcommands), `sed` (print scripts only), `awk`, `xargs`, `sort`, `uniq`, `yq`, `fd`, `rg`, `file` and `printf` (no options before the format, since `-v` assigns a shell variable; write `printf -- FORMAT ...` when the format starts with a dash; numeric conversions such as `%d` take only literal numbers and `%n` is denied). `test` and `[` are allowed for file tests (`test -f FILE`), string tests (`test -n TEXT`, `[ A = B ]`) and comparisons of literal integers, with literal arguments; `-v`, `-t`, `-o` and `-a` are not available. Parameter expansions are limited to `$NAME`, `${NAME}`, special parameters, `${#NAME}`, default, alternative and error operators, prefix or suffix removal and `${NAME/a/b}`, and array assignments are denied. A `for` or `select` loop variable may be a safe-list name (such as `LANG` or `TZ`) or an ordinary lowercase name such as `f` or `file` that is not reserved (see DESIGN.md, for example `path` or `http_proxy`); any other name is denied. It also allows `shellcheck`, `node` only as `node --check FILE` (`check-only`), and `bash`/`sh` only as `bash -n FILE` to check syntax (`syntax-only`; `bash -c 'COMMAND'` is still decided by its inner commands). Under `readonly`, `xargs` only runs commands that a plain allow entry permits, because a rule cannot check the operands that arrive from stdin, so `fd -e go | xargs rg foo` is denied.
- `writer`: every command allowed, except commands that name a protected path.
- `unrestricted`: every command allowed, protected paths included (`ignore_protected_paths: true`).

A session with no agent identity, or an agent that is not mapped, uses `default_role`, which is `unrestricted` unless you change it.

The starter file has every example commented out. Enabled, it looks like this:

```yaml
version: 1
default_role: unrestricted

# Commands denied for every agent and role; no other layer can lift them.
deny_always:
  - git push
  - git commit
  - git reset --hard
  # ... the starter lists more: other git writes, package publishing, kubectl

# Paths no agent command may name; added to the built-in list.
protected_paths:
  - ~/.kube
  - ~/.docker/config.json

# Extend the built-in roles or define new ones.
roles:
  readonly:
    allow:
      - make test
    deny:
      - cat .env
  researcher:
    extends: readonly
    rules:
      curl: fetch-only
  admin:
    extends: writer
    ignore_protected_paths: true

# Map agent names (the harness's agent type) to roles.
agents:
  researcher: researcher
  architect: readonly
  explorer: readonly
  reviewer: readonly
  goldfish: readonly
  implementer: writer

# Personal per-project additions, keyed by the origin remote or the absolute project path.
projects:
  github.com/example/my-repo:
    roles:
      readonly:
        allow:
          - ./scripts/lint
```

A role defined with `extends` (here `researcher`) inherits the final allow entries, deny entries and rules of its parent, including anything later layers add to the parent, and then adds its own. `extends` is accepted only where a role is first defined, so it cannot re-parent a built-in role.

A role maps a command to a rule under `rules:`. The rule names are `read-only` (git), `print-only` (sed), `no-exec-no-redirect` (awk), `inner-command-checked` (xargs), `stdin-only` (uniq), `no-output-file` (sort), `no-assign` (printf), `file-and-string-tests` (test), `file-and-string-tests-bracket` (`[`), `no-inplace` (yq), `no-exec` (fd), `no-preprocessor` (rg), `no-compile` (file), `check-only` (node), `syntax-only` (bash, sh) and `fetch-only` (curl). `fetch-only` is opt-in and not part of the built-in `readonly` role: it limits curl to read-only HTTP(S) fetches from an allowlist of options, so network access stays your decision. URLs must be written with an explicit `http://` or `https://` scheme and without braces or brackets. An explicit allow entry for a command still wins over its rule.

`deny_always` is a floor that applies to every role, including `unrestricted`. It is checked first, it matches `git` with its global options skipped (`git -C x push` matches `git push`), it also checks the command run by `xargs`, and it can only be set in the built-in and global policies, never by a project.

`protected_paths` lists directories and files that no agent command may name. The built-in list is `~/.ssh`, `~/.aws`, `~/.gnupg` and `~/.config/gh`; entries in the global policy are added to it (built-in entries cannot be removed), each entry must be absolute or start with `~/`, and neither the root nor the home directory itself is accepted. Protected paths are checked next to `deny_always`, before allow entries and rules, for every role that does not set `ignore_protected_paths: true`, so they also apply to `writer` and to roles that allow `*`. Only the built-in `unrestricted` role is exempt by default, which leaves the main session (default role `unrestricted`) unaffected. A role defined with `extends` inherits `ignore_protected_paths` from its parent unless it sets its own value. Neither key can be set by a project. A command is denied when any word names a protected path or something under it: an argument, an attached option value (`--key=~/.ssh/id`), an assignment, a loop list or a redirection target, written with `~`, `$HOME`, `~USER`, the absolute path, a brace expansion, a glob such as `~/.s*/id_rsa`, or a relative path from the working directory or a `cd` target. Matching ignores case.

Allow and deny entries match on the parsed command as token prefixes: `git diff` matches `git diff --stat` but not `git difftool`. `*` means any command, and a role that allows `*` is unrestricted.

Layers apply in this order, lowest to highest: the built-in policy, the global policy, the trusted repository file, and the matching `projects:` entry of the global policy. A higher layer wins over a lower one regardless of allow or deny; within one layer a matching deny wins over allow. A trusted repository file can therefore lift an allow or a deny that the global roles set, though never a `deny_always`.

## Project rules

A repository can carry its own rules.

1. `agent-guard init` writes a starter `.agent-guard.yaml` at the project root (the git root of the current directory, or pass a directory).
2. Edit it. It can extend existing roles with `allow` and `deny`, define new roles with `define_roles` (with `extends`), and map agents to roles with `agents`. It cannot set `deny_always` or `rules`.
3. `agent-guard trust` shows the file and asks you to approve it. It is interactive only: run it yourself in a terminal. The file is ignored entirely until then, and any change to it needs trusting again. `agent-guard untrust` removes the approval. Approving the file means accepting that its rules can override your global roles (never `deny_always`), so read it before you trust it.

The alternative for rules that are only yours is a `projects:` entry in the global policy (see the example above). It needs no trust step because you own that file. When a denial happens while an untrusted repository file exists, the message tells the model that the file was skipped.

## Other harnesses (manual setup)

For a harness that agent-guard does not support, you can wire it by hand with a small shim that calls `agent-guard hook generic` before each shell command.

### The generic contract

`agent-guard hook generic [--agent NAME]` reads one JSON object from stdin with these exact keys:

| Key | Type | Meaning |
|---|---|---|
| `command` | string, required | The shell command about to run. An empty or blank command is a failure (exit 2). |
| `cwd` | string, optional | Working directory of the command. Defaults to the working directory of the `agent-guard` process. |
| `agent` | string, optional | The agent name. When it is missing or empty, the `--agent NAME` flag is used instead, then the `AGENT_GUARD_ACTIVE_AGENT` environment variable. |

Result:

- Exit 0 with no output: allow.
- Exit 2: block. The reason for the model is on stderr. Its first line starts `agent-guard: blocked`, then comes one line per denied command or construct with its cause, then each piece of advice once, for example:

  ```
  agent-guard: blocked for agent explorer (role readonly)
  - rm -rf build: "rm" is not in this role's allowlist
  - bash scripts/build.sh: bash was blocked: in this role bash and sh may only be used as `bash -n FILE` to check syntax, or as `bash -c 'COMMAND'` whose inner commands are checked individually
  - git push: matches the deny_always entry "git push" (global policy)
  For reads, use an allowlisted read command; for file changes, delegate to a writer agent.
  This is blocked for every role; do not retry it, ask the user to run it.
  ```

- Any failure (invalid JSON, missing, empty or blank `command`, a key of the wrong type, a policy error) is also exit 2, with a message on stderr starting `agent-guard: guard failure, command blocked`. The hook fails closed.

`generic` is only a hook name. It is not a harness for `install`, `uninstall`, `doctor`, `detect` or `--harness`. `hook codex` and `hook pi` use the same exit code contract. `hook claude` does not: it reports a block, and a guard failure, as a Claude Code JSON decision on stdout (`permissionDecision` `deny` with the same text as `permissionDecisionReason`) and exits 0, so Claude Code shows the model the reason without the hook command line.

### What a shim must do

1. Find the place where the harness lets code run before a shell tool call (a hook, plugin or extension).
2. Pass the command, the working directory and, if the harness exposes one, the agent name.
3. Block the call whenever the exit code is not 0, and show stderr to the model so it can react.
4. Treat a missing `agent-guard` binary, a failure to build the payload and a timeout as a block.

A harness without agent identity can pass a fixed role instead: `agent-guard hook generic --agent NAME`.

### Minimal shim

This POSIX shell script takes the command as exactly one argument and the agent from `GUARD_AGENT`. It blocks when the argument count is not one or the argument is empty or blank. It needs `jq` to build the JSON safely. Wrap the call in your harness's own timeout, and treat a timeout as a block.

Pass the full shell command string exactly as the harness will run it, as one argument. Joining several arguments loses their quoting, so the text that is checked would differ from the text that runs.

```sh
#!/bin/sh
# Usage: guard-shim.sh 'FULL SHELL COMMAND'  (exactly one argument). Optional: GUARD_AGENT.
# Exit 0 means the harness may run the command; anything else means block it.

block() {
  printf '%s\n' "$1" >&2
  exit 2
}

command -v agent-guard >/dev/null 2>&1 || block "agent-guard: binary not found, every shell command is blocked. Do not retry; tell the user."
command -v jq >/dev/null 2>&1 || block "agent-guard: jq not found, command blocked. Do not retry; tell the user."

[ "$#" -eq 1 ] || block "agent-guard: expected exactly one argument, the full shell command string; command blocked."
shell_command=$1
case $shell_command in
  *[![:space:]]*) ;;
  *) block "agent-guard: the command is empty, command blocked." ;;
esac

payload=$(jq -n --arg command "$shell_command" --arg cwd "$PWD" --arg agent "${GUARD_AGENT:-}" \
  '{command: $command, cwd: $cwd, agent: $agent}') || block "agent-guard: could not build the payload, command blocked."

printf '%s' "$payload" | agent-guard hook generic || exit 2
```

With `explorer` mapped to `readonly`, `GUARD_AGENT=explorer ./guard-shim.sh 'ls -la'` exits 0 silently, and `GUARD_AGENT=explorer ./guard-shim.sh 'rm -rf build'` exits 2 and prints the denial reason on stderr. The shim also exits 2 with a message for no argument, an empty or blank argument, two or more arguments (`./guard-shim.sh ls -la`), and a `PATH` without `agent-guard`. A command with single quotes, double quotes and a newline is checked as the exact text of the one argument: the two lines `echo 'a b' "c d"` and `ls` exit 0, and the same two lines with `rm x` as the second one exit 2 with the denial.

`jq` replaces bytes that are not valid UTF-8, so the checked text would differ from what runs. Have the harness or the shim block such a command instead of checking it.

### Prompt for your coding agent

Give this to a coding agent to have it write the integration for your harness. Replace HARNESS_NAME first.

```
Goal: wire the coding harness HARNESS_NAME to agent-guard, so that every shell command the agent runs is first checked by `agent-guard hook generic`. agent-guard is already installed and on PATH.

Contract of `agent-guard hook generic [--agent NAME]`:
- Stdin: one JSON object with exactly these keys: "command" (string, required, the shell command about to run), "cwd" (string, optional, the working directory of the command), "agent" (string, optional, the name of the calling agent when the harness exposes one). Build the JSON with a real JSON encoder, never by string concatenation.
- Exit 0 with no output: allow. The command may run.
- Exit 2: block. The reason for the model is on stderr. Show that stderr to the model verbatim.
- An empty or blank command is rejected with exit 2.
- Any failure inside agent-guard is also exit 2.
- If the harness has no agent identity, pass a fixed role with `--agent NAME`; ask me which name to use.

Requirements:
- Fail closed. Block the command when the exit code is anything other than 0, when the agent-guard binary cannot be found or started, and when the call times out. Also block when the shim cannot extract the command or cannot build the payload. When blocking because the binary is missing, say so in the message the model sees.
- Pass the command as the exact single string the harness will execute, never a re-joined argument list.
- Do not change the command in any way and do not auto-approve anything. The shim only allows or blocks; the harness's own permission prompts must keep working.
- Only shell command tool calls are checked. Do not intercept other tools.

Steps:
1. Find and read the harness's own documentation for pre-tool hooks (hook, plugin or extension that runs before a shell tool call, and how it blocks the call and returns a message). Quote the documentation page you used.
2. If the harness has no such mechanism, stop and tell me. The only option then is native permission rules; `agent-guard export opencode` shows what such an export looks like.
3. Show me the files you plan to write and their contents, and wait for my approval before writing anything.
4. Write the integration.
5. Verify with `agent-guard check`: first confirm the policy outcome for a command that must be allowed (for example `agent-guard check --agent NAME -- ls`, expected exit 0) and one that must be denied (for example `agent-guard check --agent NAME -- rm -rf /tmp/agent-guard-test`, expected exit 1, using an agent mapped to the readonly role). Then run both commands through the harness and show that the first runs and the second is blocked with the reason visible.
```

For a harness without any pre-tool hook, the only option is the harness's native permission rules. `agent-guard export opencode` prints per-agent native rules in OpenCode's shape, as an example of what such an export looks like (it is lossy, see [Limitations](#limitations)).

## Commands

```
detect [--harness h,...]                    list supported harnesses found on this machine
install [--harness h,...] [--agent NAME] [--yes] [--print]
                                            add the guard hook to each detected harness, or print the snippet;
                                            a harness named with --harness is set up even when not detected;
                                            --agent sets the role for harnesses without agent identity (codex)
uninstall [--harness h,...] [--yes]         remove the guard hook from each detected harness;
                                            a harness named with --harness is processed even when not detected
doctor [--harness h,...]                    check that each hook is wired and a sample decision works;
                                            a harness named with --harness is checked even when not detected
check --agent NAME [--cwd DIR] -- COMMAND   decide and explain a shell command
test [FILE]                                 run a YAML table of policy test cases
hook HARNESS [--agent NAME]                 harness entry point, reads the hook payload on stdin;
                                            --agent is the identity when the payload carries none, then $AGENT_GUARD_ACTIVE_AGENT;
                                            HARNESS is claude, codex, pi, or generic (the neutral JSON contract
                                            for a hand-written shim: command, cwd, agent)
export HARNESS [--cwd DIR]                  write native per-agent permission rules as JSON to stdout
                                            (supported: opencode); lossy, what patterns cannot express is denied
path [--dir]                                print the global policy file path (or its directory with --dir)
edit                                        open the global policy in $VISUAL or $EDITOR, then validate it
version                                     print the version (also --version)
help                                        print this help (also --help, -h)
completion SHELL                            print a shell completion script (zsh or bash)
init [DIR]                                  write a starter .agent-guard.yaml at the project root (default .)
trust [DIR]                                 review and approve the project's .agent-guard.yaml (default .)
untrust [DIR]                               remove the approvals of the project's .agent-guard.yaml (default .)
```

## Limitations

- It is not a sandbox. It guards shell commands that an agent sends through the hook; it does not cover file edit tools, network or MCP tools, and a determined process can get around it.
- An agent with a `writer` or `unrestricted` role can edit the policy file, or a repository file, itself.
- The OpenCode export is lossy: for restricted roles the export never allows more than the engine does, except for three protected path cases: unquoted globs such as `~/.s*/id_rsa`, relative names reached only through the working directory, and non-canonical spellings such as a different letter case or doubled slashes (`~/.SSH`, `~//.ssh`), since OpenCode patterns are case-sensitive and literal while the engine is not. A further exception concerns shell variables: if OpenCode matches each simple command on its own (the per-command reading the repository models), patterns cannot deny constructs that are not simple commands, so `for`/`select` loop variables, C-style `for (( ))` loops, `(( ))`, `let`, `[[ ]]`, `coproc` and named file descriptor input redirects (`{NAME}<file`) followed by another command pass (for example `for PATH in /tmp/x; do ls; done`); if it matches the whole string, the separator patterns catch them. Assigning parameter expansions inside an allowed command (`echo ${X:=v}`) pass under both readings, and so do the other denied expansion forms (`echo ${X:0:3}`, `echo ${!X}`, `echo $HOME[1]`). How OpenCode really matches is not yet verified. Restricted roles also lose some commands that patterns cannot express, and unrestricted roles get only the literal `deny_always` patterns as a best-effort floor that quoting or wrappers can get around. Protected paths are exported as text patterns (`~/`, `$HOME/`, `${HOME}/` and absolute forms); restricted roles additionally deny any command that mentions the home-relative name of a protected path (for example `.ssh`), which over-denies on purpose.
- Protected paths are checked on the command text only. There is no symlink resolution, and a path held in a variable other than `HOME`, built by a command substitution, completed at run time by an expansion such as `$_` or a loop variable (`for f in .ssh; do cat ~/$f/id_rsa; done`), or passed through `xargs` is not seen. Programs that read those directories by themselves (`ssh`, `aws`, `gh`, `git` over SSH) are not blocked. Over-denials are expected: a command that merely mentions a protected path in text, such as a commit message or a search pattern containing `~/.ssh`, is denied, and so is a remote path such as `host:~/.ssh/authorized_keys` or a here-document whose body mentions a protected path. A word too complex to analyse (too many brace expansion results or expansion variants, a very long word) and shells nested too deeply are denied as well.
- A command on a parent of a protected path is not blocked: `grep -r x ~`, `rg foo ~` or `tar czf home.tgz ~` can still read inside it.
- Shell options that change glob behavior (bash `dotglob` and `GLOBIGNORE`, zsh `globdots`) are only partly covered: a pattern such as `~/?ssh` is treated as able to match a dot directory, but a segment that is just `*` is not, so `cat ~/*/id_rsa` is allowed.
- Relative paths are resolved against the working directory the harness reports and against `cd` and `pushd` targets in the same command. A `cd` inside a loop body is followed once, not once per iteration. When the working directory is the home directory, a relative word such as `.ssh` is denied in any position.
- Commands are parsed in bash mode. zsh-only expansion forms that are literal text to that parser, such as `$=NAME`, are passed to rules as literals.
- The reserved loop variable names are a fixed list (given in DESIGN.md); other names that a shell or program gives meaning to, including names that a user's own shell configuration makes special (for example arrays tied with `typeset -T`), are not known to it.
- On a role with a wildcard allow entry (`*`), deny entries guard against mistakes and are not a security boundary. The engine sees through git global options (`git -C x push`), the exact three-word `bash -c 'git push'` and `sh -c 'git push'` forms, and, for `deny_always` only, a literally typed `xargs git push`; it does not see operands that reach a command from stdin (`echo push | xargs git`), wrappers such as `env` or `command`, other shell forms such as `bash -lc`, or scripts the role can write. A boundary needs an allowlist role such as `readonly`.
- A role that allows `*` and is not exempt still allows a command that cannot be parsed unless its raw text names a protected path or one of its whitespace separated pieces resolves to one against the working directory or the home directory.
- Harness file tools (read, edit) are not covered by agent-guard, protected paths included; use the harness's own permissions for them.
- Codex CLI runs the command when its hook fails or times out, so there agent-guard fails open. Codex also only runs a hook after you trust it with `/hooks`.
- Not yet verified against the real tools: the Codex hook payload shape and the effect of exit 2 in a real session, whether OpenCode matches whole command strings or each command of a pipeline, and the pi extension inside a real pi session.
- curl reads `~/.curlrc` by itself unless `-q` is given as the first option, so options set there (such as an output file) are not seen by the `fetch-only` rule.
- With `-L`, curl itself may follow a redirect to FTP, which the `fetch-only` rule cannot see.
- Gemini CLI is not implemented.
- Repository policy has no monorepo subdirectory scoping.

## Development

```
mise run build      # build bin/agent-guard
mise run test       # go test ./...
mise run lint       # golangci-lint run
mise run fmt        # golangci-lint fmt
mise run snapshot   # build all release targets into dist/ without publishing
```

Releases are published by running the `release` workflow from the Actions tab with a version such as `0.2.0`. It tags the built commit as `v0.2.0` and publishes the archives. A release that is not a prerelease also writes `Casks/agent-guard.rb` to agentnative-labs/homebrew-tap, which needs the `TAP_GITHUB_TOKEN` Actions secret (a token with Contents write on the tap repository). GoReleaser publishes the GitHub release before it pushes the cask, so a token that is expired or lacks Contents write access leaves the release published and the tap unchanged, with the job failed. To recover, fix the secret and either release the next patch version, or delete the release and its tag on GitHub and run the workflow again with the same version.

The engine's case table is `internal/engine/testdata/readonly_cases.yaml` (command, agent, expected decision), run against `internal/engine/testdata/readonly_policy.yaml` by `internal/engine/cases_test.go`. `agent-guard test [FILE]` runs your own case file against your own policy; without a FILE it reads `policy-tests.yaml` next to the global policy file:

```yaml
cases:
  - command: ls
    agent: explorer
    expect: allow
  - command: rm x
    agent: explorer
    expect: deny
```

Each case may also set `cwd`. The command prints a summary such as `2 cases, 2 passed, 0 failed`, and exits 1 when any case fails.

For the full design (decision rules, adapters, project layering, failure handling), see [DESIGN.md](DESIGN.md).

## License

MIT. See [LICENSE](LICENSE).
