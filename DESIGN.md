# agent-guard design

Status: implemented for Claude Code, pi and Codex CLI, plus an OpenCode export. Gemini CLI is not implemented.

## Problem

AI coding harnesses (Claude Code, pi, OpenCode, Codex, Gemini CLI) each have their own permission format. Running the same agent roles (architect, explorer, reviewer, goldfish, implementer) across them means writing the same shell rules several times, in several formats, and keeping them in sync. Some formats are pattern based and cannot express rules such as "sed only with a print script" or "xargs only when the inner command is allowed".

agent-guard is one policy, one decision engine, and thin adapters per harness. A rule is written once; an agent is mapped to a role in one line.

## Goals (v1)

- Decide allow or deny for a shell command, given the agent name, the working directory, and the policy.
- Per-agent roles where the harness exposes agent identity.
- Per-project overrides, with a trust step for files that live in a repository.
- Install, uninstall, and diagnose the hook in each detected harness.
- Explain every decision (which layer and which rule allowed or denied it).

## Non-goals (v1)

- File read, edit and write tools. Harness-native permissions already cover them (tool lists, protected paths); agent-guard's `protected_paths` applies to shell commands only.
- Which agent may call which subagent.
- Network or MCP policy.
- OS-level sandboxing. agent-guard is a guardrail against accidental writes, not a security boundary against a hostile process.

## Language and tooling

- Go, single static binary.
- Shell parsing with `mvdan.cc/sh/v3/syntax` (full syntax tree: pipes, lists, subshells, command and process substitution, heredocs, `bash -c` and `sh -c` strings re-parsed).
- Policy files in YAML.
- Development toolchain managed with mise (`mise.toml` pins Go and dev tools; tasks for build, test, lint, fmt and release checks run through `mise run`).
- Releases with goreleaser (macOS and Linux, amd64 and arm64). The config exists; there is no Homebrew tap.
- The pi adapter is a TypeScript extension, because pi's plugin system is TypeScript. It only calls the binary. It is embedded in the binary and written by `install`. There is no OpenCode shim.

## CLI

```
agent-guard detect    [--harness h,...]     list supported harnesses found on this machine
agent-guard install   [--harness h,...] [--agent NAME] [--yes] [--print]
                                            --agent sets the role of harnesses without agent identity (Codex only)
agent-guard uninstall [--harness h,...] [--yes]
agent-guard doctor    [--harness h,...]     check that each hook is wired and a sample decision works
agent-guard check --agent NAME [--cwd DIR] -- COMMAND
                                            decide and explain, for manual testing
agent-guard hook HARNESS [--agent NAME]     entry point the harnesses call; reads the harness's stdin format
                                            --agent is the identity when the payload carries none, then $AGENT_GUARD_ACTIVE_AGENT
                                            HARNESS is claude, codex, pi or generic (neutral contract, see below)
agent-guard export HARNESS [--cwd DIR]      write native per-agent permission rules to stdout (opencode only)
agent-guard path [--dir]                    print the global policy file path (or its directory with --dir)
agent-guard edit                            open the global policy in $VISUAL or $EDITOR, then validate it
agent-guard init [DIR]                      write a starter repository policy file at the project root of DIR (default .)
agent-guard trust [DIR]                     approve the repository policy file in DIR (default .)
agent-guard untrust [DIR]
agent-guard test [FILE]                     run policy test cases (command, agent, expected decision)
agent-guard version                         print the version (also --version)
agent-guard help                            print the usage text to stdout (also --help, -h)
agent-guard completion SHELL                print a zsh or bash completion script
```

Completion has one source, a Go table of commands, flags and value kinds (a test compares it with the real flag sets and the usage text). `completion SHELL` renders the zsh or bash script from it, so names and descriptions are baked in and quoted. The scripts get agent names from the hidden `__complete agents` callback, which resolves the policy without creating it, writes nothing, and prints nothing on stdout or stderr on any failure, because it runs on every Tab.

`install` detects harnesses, shows what it will change, and asks unless `--yes` is given. It is idempotent, marks its own entries, and backs files up before changing them (it refuses to overwrite a pi extension file it did not write). `--print` prints the snippet instead of writing it, for setups where another tool owns the config file (for example dotfiles scripts that rewrite `~/.claude/settings.json` wholesale).

Without `--harness`, `install`, `uninstall` and `doctor` process only detected harnesses. A harness named with `--harness` is always processed, detected or not, because its target path comes from its environment variable or default; `install` prints a note when it sets up an undetected harness. `detect` is unchanged.

## Generic hook contract

`agent-guard hook generic [--agent NAME]` is a hook name only, not a harness in the install registry (`install`, `uninstall`, `doctor`, `detect` and `--harness` do not know it). It lets a hand-written shim for an unsupported harness call the binary before each shell command, and shares its parser with `hook pi`. An empty or blank `command` is a failure for `hook generic` (exit 2, a guard failure saying the shim probably failed to extract the command), while `hook pi` allows it. Stdin is one JSON object with the exact keys `command` (string, required), `cwd` (string, optional, default the process directory) and `agent` (string, optional; `--agent` is the fallback). Exit 0 with no output allows, exit 2 blocks with the reason on stderr, and any failure is exit 2 with the guard failure message.

## Decisions and failure handling

- A command is allowed only if every simple command in its syntax tree is allowed (each pipeline stage, each list element, each `bash -c` or `sh -c` payload, nested at most four levels). `zsh -c` payloads are not re-parsed; `zsh` is an ordinary command that a restricted role must allow explicitly.
- Constructs the engine cannot analyse safely are denied for restricted roles: command or process substitution, output redirection other than to `/dev/null` or a file descriptor, arithmetic and test constructs (`(( ))`, `$(( ))`, C-style `for (( ))` loops, `let`, `[[ ]]`), extended globs, function definitions, and an environment assignment prefix (`A=1 cmd`), a standalone assignment (`A=1; cmd`), a `for`/`select` loop variable, a named file descriptor redirect (`{NAME}<file`), `coproc` (which sets `NAME`, or `COPROC` without a name) or an assigning parameter expansion (`${X:=v}`, `${X=v}`, anywhere in a word) unless every variable is in a small safe list (`LANG`, `LANGUAGE`, `TZ`, `NO_COLOR`, `TERM`, `COLUMNS`, `LINES`, and any `LC_*`). A `for`/`select` loop variable may also have an ordinary lowercase name matching `[a-z_][a-z0-9_]*`, except the names zsh or common programs give meaning to: `path`, `cdpath`, `fpath`, `module_path`, `histchars`, `dirstack`, `argv`, `_`, the zsh special hashes `options`, `commands`, `functions`, `dis_functions`, `aliases`, `dis_aliases`, `galiases`, `dis_galiases`, `saliases`, `dis_saliases`, `nameddirs`, `mapfile`, the tied arrays `manpath` and `mailpath`, and the proxy variables `http_proxy`, `https_proxy`, `ftp_proxy`, `all_proxy`. A loop variable is therefore either a safe-list name or an ordinary lowercase name that is not reserved; any other name, including an uppercase or mixed-case one outside the safe list, is denied. A command name built by an expansion is denied as well. Parameter expansions are limited to `$NAME`, `${NAME}`, special parameters, `${#NAME}`, the operators `-`, `:-`, `+`, `:+`, `?`, `:?`, `%`, `%%`, `#`, `##` and replacement (`${NAME/a/b}`, `${NAME//a/b}`), and array or subscripted assignments (`A[i]=v`, `A=(...)`) are denied even for safe-list names, because subscripts, slices, indirection and `@` operators can evaluate arithmetic or run code, and zsh evaluates `$NAME[...]`, `$#NAME[...]`, `$+NAME[...]`, `$=NAME[...]`, `$~NAME[...]` and `$^NAME[...]` (flags may combine, as in `$=~NAME[...]`) without braces.
- Argument-aware rules for commands that are only safe in some forms, all in the built-in `readonly` role: `sed` (print scripts only, no `-i`), `awk` (no `system()`, no output redirection or pipes, only `-F`/`-v`), `xargs` (options `-0 -r -t` and `-n -P -L -I -d -s VALUE` only; with `-I` the placeholder may only appear in trailing arguments, which are treated like operands from stdin; xargs only runs a command allowed by a plain allow entry and never a command governed by a rule, because the rule cannot check operands that come from stdin; it also refuses a command when a deny entry could match once operands are appended; `sed`/`awk`/`curl`/`node`/`bash`/`sh` are refused even where a role allows them plainly), `git` (read-only subcommands, no `--output`), `uniq` (stdin only), `sort` (no `-o`, `--output`, `--compress-program`), `printf` (`no-assign`: no option before the format, because `-v` assigns a shell variable and shells parse printf options differently; the first argument must be a literal without an unquoted glob; `printf -- FORMAT ...` is allowed; with a format of only `%s`, `%b`, `%q`, `%c` and `%%` later arguments may contain expansions; any other conversion, a `*` width or precision or an escape that could produce `%` needs literal numbers as arguments, because zsh evaluates them as arithmetic, and `%n` is denied), `test` and `[` (`file-and-string-tests` and `file-and-string-tests-bracket`: literal arguments only, optionally after one leading `!`: none, one string, a file or string test such as `-f FILE` or `-n TEXT`, `A = B`, `A != B`, `-nt`, `-ot`, `-ef`, or `-eq`-style comparisons of literal integers; `-v`, `-R`, `-o`, `-t`, `-a`, parentheses and longer forms are denied, and `[` must end with a separate `]`), `yq` (no `-i`, `-s`), `fd` (no `-x`), `rg` (no `--pre`), `file` (no `-C`), `node` (`check-only`: exactly `node --check FILE` or `node -c FILE`), `bash` and `sh` (`syntax-only`: exactly `bash -n FILE`; for these and `node` the file operand starts with neither `-` nor `+`, since `+n` would turn no-exec back off and run stdin; only the exact three-word literal form `bash -c PAYLOAD` or `sh -c PAYLOAD` is re-parsed before any rule is consulted, and any other `-c` shape reaches the rule and is denied). `shellcheck` is a plain allow entry, and so is `type`. `command` is allowed only as the plain allow entries `command -v` and `command -V`, because bare `command` runs its argument. `agent-guard` is allowed only as `agent-guard check`, the dry run, which has no side effects; the other subcommands change trust, hooks or policy, write files, or run other programs. The entry matches the bare name on `PATH` only, not `./bin/agent-guard` or an absolute path. One more rule is opt-in and not in `readonly`: `curl` (`fetch-only`, an allowlist of read options, URLs only with an explicit `http://` or `https://` scheme and without braces or brackets, `GET`/`HEAD` only, no output files, uploads or request bodies, no `-H @file` header files and no cookie files: `--cookie` needs a literal `name=value`; like `sed`/`awk` it is refused under `xargs`). Rules other than `no-assign` reject non-literal arguments (any expansion, and brace expansion) and unquoted globs in file operands where an expansion could become a flag.
- An explicit allow entry for a rule-governed command wins over its rule.
- A parse error denies for restricted roles and allows for unrestricted ones. A `bash -c` or `sh -c` payload that fails to parse is an unparsable-payload denial for restricted roles, and the analysis of the outer command is kept.
- Every deny carries a model-readable reason, so the agent can fix the command or delegate instead of assuming the whole tool is banned.
- The denial text starts with `agent-guard: blocked for agent NAME (role ROLE)`, lists each denied command or construct as `- SOURCE: CAUSE`, then each distinct advice once in first-appearance order, then the note about an untrusted repository file when it applies. `agent-guard check` keeps printing the cause and advice together on each line.
- Output protocol is a property of each hook adapter. `hook claude` reports a deny as a `PreToolUse` JSON decision on stdout (`hookSpecificOutput` with `permissionDecision` `deny` and the denial text as `permissionDecisionReason`, HTML escaping off) with exit 0, because exit 2 makes Claude Code show the whole wrapper command before stderr; it never emits `allow` or `ask`, and when stdout cannot be written it falls back to exit 2 with stderr. `hook codex`, `hook pi` and `hook generic` exit 2 with the text on stderr, since Codex lets the command run on a malformed hook response. A bad harness name or bad flags on the `hook` command line are decided before an adapter is known and always use exit 2 with stderr.
- Guard failure blocks. Every adapter reports an `agent-guard: guard failure, command blocked` message on any failure (bad payload, policy error, panic) through its output protocol, so it fails closed regardless of harness settings. Claude Code also gets `onFailure: "block"` for crashes and timeouts. Installed hook commands are a small shell wrapper that tells the model when the binary is missing, instead of an opaque failure.
- A session with no agent identity uses `default_role` (default `unrestricted`).

## Harness adapters

| Harness | Mechanism | Agent identity | Notes |
|---|---|---|---|
| Claude Code | One global `PreToolUse` hook in `settings.json`, matcher `Bash`, `timeout` 10 seconds, `onFailure: "block"` (Claude Code 2.1.295 or later), wrapper command ending in `agent-guard hook claude` | Yes: `agent_type` (subagents and `--agent` sessions) | Replaces per-agent frontmatter hooks |
| pi | Embedded TypeScript extension written by `install` to `<agent dir>/extensions/agent-guard/index.ts` (`PI_CODING_AGENT_DIR`, default `~/.pi/agent`). It calls `agent-guard hook pi` for shell tool calls and blocks when the binary fails | Yes: `PI_OPEN_AGENTS_NAME`, else the active agent session entry | Replaces the shared bash rules in `permissions.json` and the git-guard extension. The extension is not a shell wrapper, it carries its own missing-binary message |
| Codex CLI | `PreToolUse` hook in `$CODEX_HOME/hooks.json` (default `~/.codex`), wrapper command ending in `agent-guard hook codex`, with `--agent NAME` appended when an agent is set | The payload when it carries an agent, else the `--agent` flag (one role per session) | Codex lets the command run when a hook fails or times out, and runs a hook only after the user trusts it with `/hooks` |
| OpenCode | Export only: `agent-guard export opencode` prints per-agent native permission rules as JSON, notes on stderr | No: the plugin hook does not expose the calling agent | See below |
| Gemini CLI | Not implemented. Its `BeforeTool` hook exists and carries no agent identity | No | |

Identity resolution is the same for every adapter: the payload's identity when non-empty, else the `--agent NAME` flag of `hook`, else the `AGENT_GUARD_ACTIVE_AGENT` environment variable of the hook process when set and not blank (trimmed), else none (`default_role`). The variable is validated like `install --agent` (`hook.ValidateAgentName`); an invalid value is a guard failure that names the variable. It exists because Claude Code sends `agent_type` for `--agent` sessions and subagents but not for a session it has moved to its background daemon, which respawns the session without the flag; the launcher's environment does reach that session, so `AGENT_GUARD_ACTIVE_AGENT=NAME claude --agent NAME` keeps the role. Assignments inside the checked command never set the identity.

The variable is a fallback whose source agent-guard does not control: the hook reads the environment the harness gives it, so anything that can set that environment can choose the fallback identity, including harness settings files that define environment variables (for example a project level Claude Code settings file with an `env` section, which a repository can ship). It never overrides an identity carried by the payload or the `--agent` flag, and a shell command run by an agent cannot change it for later calls. Deployments that should not trust sessions without an identity set `default_role` to a restricted role.

OpenCode export is lossy by design and, for restricted roles, never allows more than the engine does, except for three protected path cases (unquoted globs such as `~/.s*/id_rsa`, relative names reached only through the working directory, and non-canonical spellings such as a different letter case or doubled slashes, since OpenCode patterns are case-sensitive and literal while the engine is not) and the shell variable cases below. Under the per-command reading the repository models, OpenCode matches its native rules per simple command, so constructs that are not simple commands cannot be denied by exported patterns: `for`/`select` loop variables, C-style `for (( ))` loops, `(( ))`, `let`, `[[ ]]` and `coproc` followed by another command (for example `for PATH in /tmp/x; do ls; done`). Named file descriptor input redirects followed by another command (`true {PATH}</dev/null; ls`) pass the same way, since no exported pattern denies `{NAME}<`. Under the whole-string reading the separator patterns catch all of these. Assigning parameter expansions inside an allowed command (`echo ${X:=v}`, `cat ${F:=a.txt}`) are allowed under both readings, and so are the other denied expansion forms (`echo ${X:0:3}`, `echo ${!X}`, `echo ${X@P}`, `echo $HOME[1]`). All of this depends on how OpenCode really matches commands, which is not yet verified; `TestExportKnownGaps` pins the modelled verdicts. Restricted roles are exported as a deny-all base followed by their allow entries, the rule-governed commands that patterns can express (`git` read-only, `rg` without `--pre`), the role deny entries, quoting guards, and a deny for shell separators and substitution characters. Skipped, and reported on stderr: allow entries with pattern characters, allow entries shadowed by a deny entry, and rule-governed commands other than those two. If OpenCode matches whole command strings, restricted roles lose pipelines and lists. Unrestricted roles get only the literal `deny_always` patterns, a best-effort floor that quoting or wrappers can get around, so OpenCode does not enforce the floor for them. The top level and every agent whose role is not exempt also get `*FORM*` denies for the `~/`, `$HOME/`, `${HOME}/` and absolute forms of each protected path, last; these are textual and the absolute forms tie the output to this machine's home directory. Restricted, non-exempt agents also get one `*SEGMENTS*` deny per protected path after those, where SEGMENTS is the path relative to home (or the last path segment outside home), which catches quote splicing such as `"$HOME"/.ssh` and `../.ssh` at the price of denying any command that mentions such a name. Unrestricted agents, exempt agents and the top level keep the textual forms only.

## Policy

The built-in policy ships roles (`readonly`, `writer`, `unrestricted`) and default protected paths (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config/gh`): no `agents`, no `deny_always`. The global policy at `~/.config/agent-guard/policy.yaml` (`XDG_CONFIG_HOME` is honoured) is created from a commented starter on first use by the hook and the other commands that load it; `agent-guard check` never creates it and, when it is missing, decides without it and prints `agent-guard: note: no global policy file exists at PATH; the built-in policy was used`. Every example in it is commented out until the user enables it.

```yaml
version: 1
default_role: unrestricted

deny_always:            # floor: no layer can lift these
  - git push
  - git commit
  - git reset --hard

roles:                  # extend the built-in roles or define new ones
  readonly:
    allow:
      - make test
    deny:
      - cat .env
  writer:
    allow: ["*"]
  researcher:
    extends: readonly
    allow: [curl]

agents:
  researcher: researcher
  architect: readonly
  explorer: readonly
  reviewer: readonly
  goldfish: readonly
  implementer: writer

projects:               # personal per-project entries, trusted because the user owns this file
  github.com/example/my-repo:
    roles:
      readonly:
        allow: ["./scripts/lint"]
```

Global roles may use `extends: ROLE`, with the same semantics and implementation as `extends` in `define_roles`: inheritance is resolved after all layers merge, so the child gets its parent's final entries and rules, each keeping its original layer. `extends` is accepted only where a role is first defined: a role that already exists in a lower layer cannot be re-parented. The parent must be defined in the same file or a lower layer, and cycles are an error.

Allow and deny entries match on parsed argv as token prefixes (`git diff` matches `git diff --stat`, not `git difftool`). `*` means any command. A role with an allow `*` is unrestricted.

Layers extend each other: an entry of a higher layer is added to the role, and when several entries match a command the one from the highest layer wins, with deny winning within a layer and then the longer entry. `deny_always` is a separate floor, defined only in the built-in and global files. It is checked first for every role, matches `git` with its global options skipped (`git -C x push` matches `git push`), and also checks the command run by `xargs`.

`protected_paths` is checked together with `deny_always`, before role entries and rules, for every role whose `ignore_protected_paths` is not true (only the built-in `unrestricted` sets it; `extends` inherits it unless the child sets its own). Like `deny_always`, it comes from the built-in and global files only, layers append, and project layers cannot decode either key. The check works on command text and never touches the file system: the parser collects every word it walks (arguments, assignment values, loop and case words, array elements, redirection targets; not heredoc bodies) with quoting removed, `$HOME` in any form as a home marker, other expansions as an opaque marker, a leading unquoted tilde kept, unquoted braces expanded up to a limit, and the default word of `${X:-w}` style expansions and the replacement word of `${X/pat/repl}` considered as alternative texts. A word is denied when it resolves (home expanded, `~+` and `~-` treated as bases, globs compared segment by segment, extended globs as wildcards) to a protected path or below, or when its text contains a spelling of one (absolute, `~/`, `~USER/`, `$HOME`, `${HOME}`) anywhere in the word, so only the right boundary applies. Path suffixes that follow `=`, `:`, `,`, `@` or a short option letter inside a word, and the pieces between those separators, are tested as paths too (`--key=~/.ssh/id`, `-f~/.ssh/id`, `-v ../.ssh:/k`). Here-document bodies get the text test only. When an analysis limit is hit (brace results, expansion variants, path candidates, parts or length of one word), the word is too complex and the command is denied.

Relative words are joined with the cwd and with every directory change before their position. `cd`, `pushd`, `builtin cd` and `command cd` are resolved in order, each against all bases known before it, so chains such as `cd ~; cd .ssh` resolve; a two-operand `cd OLD NEW` also adds each base with OLD replaced by NEW, as zsh does. A change inside a subshell, a command or process substitution or a pipeline stage other than the last (zsh runs the last one in the current shell) ends with that construct. The set of bases is capped at 256; a command that exceeds the cap is denied. A nested `bash -c` payload that fails to parse keeps the outer analysis and, like a command that fails to parse as a whole, gets the text test plus the path test on its whitespace and separator delimited pieces against the bases and the home directory; payloads nested deeper than the limit are denied. Comparisons use simple case folding, so `~/.SSH` and `~/.ſsh` match. The home directory and user name are read once at load from the environment; when the home directory is unknown, only home-relative spellings match, and when the user name is unknown, every `~NAME/` counts as home. A parent of a protected path (`ls ~`) is not denied. Shell options that change glob behavior are only partly covered: a wildcard segment with other characters (`~/?ssh`, `~/*sh`) may match a dot directory, a segment that is just `*` may not. Accepted over-denials: a command that only mentions a protected path in text (`echo ~/.ssh`) and remote paths such as `host:~/.ssh/id`.

## Project overrides

### Sources

| Source | Purpose | Trust |
|---|---|---|
| `projects:` in the global policy | Personal additions | Trusted (user-owned file) |
| `.agent-guard.yaml` at the project root | Rules shared with the team | Ignored until `agent-guard trust` records its SHA-256; any change requires trusting again |

Trust records live in `~/.config/agent-guard/trust.json` (project key, file path, hash, time), keyed by project and content hash, so a clone or worktree of the same remote shares an approval. `agent-guard trust` is interactive only: it needs a terminal, shows the file with non-printable characters escaped, and asks for confirmation. `untrust` removes a project's records.

A repository file is ignored (`check` says why) when it is a symlink, not a regular file, unreadable, or larger than 1 MiB. An untrusted repository file is ignored entirely, including its deny rules; the block message tells the model that the file was skipped.

### Project identity

From the hook's `cwd`, walk up to the git root and use the lowercased normalized `origin` URL (`host/owner/repo`), so clones and worktrees share rules. Fallback: the real path of the git root, then of the directory itself. `projects:` keys are normalized the same way and match case-insensitively; a key that is an absolute path matches exactly and must be the real path of the root.

### Layering

Lowest to highest precedence:

1. Built-in role definitions shipped with the binary.
2. Global policy roles.
3. Repository file, only when trusted.
4. Global `projects:` entry for this project.

`deny_always` comes from layers 1 and 2 only, so no project layer can lift it.

### What a project file can do

```yaml
# .agent-guard.yaml
version: 1
roles:                  # extend existing roles
  readonly:
    allow: ["./dev lint", "./dev test", "./dev ps"]
  writer:
    allow: ["./dev", docker]
define_roles:           # new project roles
  prod-readonly:
    extends: readonly
    allow: [gl, dbr]
agents:                 # map project agents to roles
  ops: prod-readonly
  auditor: readonly
```

1. Extend an existing role with `allow` and `deny` entries.
2. Define a new role; `extends` inherits the parent's allow and deny entries and rules.
3. Map agents, including project-local agents, to roles.

Project layers cannot set `rules` or `deny_always`. A `projects:` entry may not reference a role that only a repository file defines, so a repository file can never make the global policy invalid. There is no monorepo subdirectory scoping in v1.

`agent-guard check` reports the layer and rule behind each decision, for example `allowed: repo file (trusted), role readonly, rule "./dev lint"`.

## Testing

- Unit tests for the parser walk and for each argument-aware rule.
- A case table (command, agent, cwd, expected decision), ported from the original `readonly-guard.test.mjs` cases, run against the engine.
- Adapter contract tests: feed each harness's documented stdin payload (fixtures in `internal/hook/testdata`) to `agent-guard hook HARNESS` and assert exit code and output shape, including the fail-closed paths.
- An export safety test: under two readings of OpenCode matching (whole command string, and each raw simple command), the exported rules never allow a command the engine denies.
- A smoke test that loads the pi extension with a fake `pi` object and a stub binary under node, when node can run TypeScript directly; otherwise it is skipped.
- `agent-guard test` runs user-supplied case files against their own policy.

## Migration from the current dotfiles setup

1. Port the current guard rules and test cases into the built-in `readonly` role (done) and the case table.
2. Claude Code: replace the four agent frontmatter hooks with the global hook. The dotfiles setup scripts rewrite `settings.json` wholesale, so dotfiles carries the snippet from `agent-guard install --print`.
3. pi: `agent-guard install --harness pi` writes the extension; drop the shared bash rules from `permissions.json` and the git-guard extension.
4. OpenCode: translate the output of `agent-guard export opencode` into its permission config.
5. Move `backend/.claude/readonly-guard.json` into a `projects:` entry or a trusted `.agent-guard.yaml`.

## Open questions

- Codex: verify the real `PreToolUse` payload shape (the command shape and agent identity are undocumented) and the effect of exit 2 on a real session.
- OpenCode: verify whether it matches whole command strings or each command of a pipeline.
- pi: verify the extension inside a real pi session (tool names, session entries, `/reload`).
- Add Gemini CLI?
