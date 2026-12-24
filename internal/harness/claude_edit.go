package harness

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"

	"github.com/agentnative-labs/agent-guard/internal/hook"
)

const (
	keyHooks      = "hooks"
	keyPreToolUse = "PreToolUse"
	keyMatcher    = "matcher"
	keyType       = "type"
	keyCommand    = "command"
	keyTimeout    = "timeout"
	keyOnFailure  = "onFailure"

	typeCommand    = "command"
	matcherBash    = "Bash"
	onFailureBlock = "block"

	hookTimeoutSeconds = 10

	itemHook = "hook"

	duplicateKeyFmt = "duplicate %q key: %s uses the last one, so it cannot be edited safely"
	invalidJSONFmt  = "%s: not valid JSON (a comment or trailing comma is rejected by %s too)"
	mustBeArrayFmt  = "%s must be an array"

	emptyObject = "{}"
	listFormat  = "[%s]"
	indentUnit  = "  "
	fileEnd     = "\n"
	jsonSpace   = " \t\r\n"
	pathDot     = "."
	appendIndex = ".-1"
	indexFmt    = ".%d"

	// plainWords is `program hook HARNESS`; plainAgentWords adds `--agent NAME`.
	plainWords      = 3
	plainAgentWords = 5
)

var (
	errHooksType = errors.New(keyHooks + " must be an object")
	errRootType  = errors.New("the top level must be an object")
)

// hookFile is a JSON hooks file in the Claude Code shape, which Codex shares: hooks.EVENT is a list of matcher groups, each with a list of hook entries.
type hookFile struct {
	// harness is the plan name and the harness word in the hook command.
	harness string
	// display names the product in messages.
	display string
	path    func() (string, error)
	event   string
	matcher string
	// fields are the entry keys after type and command, in the order they are written.
	fields []field
	// agent is baked into the command as --agent NAME; agentOK makes such a command recognizable at all.
	agent   string
	agentOK bool
	// installNote is shown after an install changed the file.
	installNote string
}

func (f hookFile) eventPath() string {
	return keyHooks + pathDot + f.event
}

func (f hookFile) groupPath(group int) string {
	return f.eventPath() + fmt.Sprintf(indexFmt, group)
}

func (f hookFile) entryPath(group, index int) string {
	return f.groupPath(group) + pathDot + keyHooks + fmt.Sprintf(indexFmt, index)
}

// scanKeys calls visit for every member of the JSON object in raw; a value that is not an object has no members.
func scanKeys(raw []byte, visit func(key string, value []byte) error) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return err
	}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		key, _ := tok.(string)
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return err
		}
		if err := visit(key, value); err != nil {
			return err
		}
	}
	return nil
}

// checkDuplicateKeys rejects a repeated hooks or hooks.EVENT key: gjson and sjson use the first one, the harness the last.
func (f hookFile) checkDuplicateKeys(data []byte) error {
	hooksSeen := false
	return scanKeys(data, func(key string, value []byte) error {
		if key != keyHooks {
			return nil
		}
		if hooksSeen {
			return fmt.Errorf(duplicateKeyFmt, keyHooks, f.display)
		}
		hooksSeen = true
		eventSeen := false
		return scanKeys(value, func(key string, _ []byte) error {
			if key != f.event {
				return nil
			}
			if eventSeen {
				return fmt.Errorf(duplicateKeyFmt, f.eventPath(), f.display)
			}
			eventSeen = true
			return nil
		})
	})
}

type field struct {
	key   string
	value any
}

// matches reports whether the entry holds this field's value with the same JSON type.
func (fl field) matches(entry gjson.Result) bool {
	got := entry.Get(fl.key)
	switch want := fl.value.(type) {
	case int:
		return got.Type == gjson.Number && got.Int() == int64(want)
	case string:
		return got.String() == want
	default:
		return false
	}
}

// marshalRaw encodes value without HTML escaping: sjson would write > and & as > and &, which is unreadable in a hand-kept file.
func marshalRaw(value any) ([]byte, error) {
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimRight(out.Bytes(), fileEnd), nil
}

// setValue sets path to value in data, keeping a []byte value as raw JSON.
func setValue(data []byte, path string, value any) ([]byte, error) {
	raw, ok := value.([]byte)
	if !ok {
		var err error
		if raw, err = marshalRaw(value); err != nil {
			return nil, err
		}
	}
	return sjson.SetRawBytes(data, path, raw)
}

func buildObject(fields ...field) ([]byte, error) {
	b := []byte(emptyObject)
	var err error
	for _, f := range fields {
		if b, err = setValue(b, f.key, f.value); err != nil {
			return nil, err
		}
	}
	return b, nil
}

func (f hookFile) entryJSON(command string) ([]byte, error) {
	return buildObject(append([]field{{keyType, typeCommand}, {keyCommand, command}}, f.fields...)...)
}

func (f hookFile) groupJSON(entry []byte) ([]byte, error) {
	return buildObject(
		field{keyMatcher, f.matcher},
		field{keyHooks, []byte(fmt.Sprintf(listFormat, entry))},
	)
}

func (f hookFile) snippetJSON(command string) ([]byte, error) {
	entry, err := f.entryJSON(command)
	if err != nil {
		return nil, err
	}
	group, err := f.groupJSON(entry)
	if err != nil {
		return nil, err
	}
	return buildObject(field{f.eventPath(), []byte(fmt.Sprintf(listFormat, group))})
}

func indented(compact []byte) ([]byte, error) {
	var out bytes.Buffer
	if err := json.Indent(&out, compact, "", indentUnit); err != nil {
		return nil, err
	}
	out.WriteString(fileEnd)
	return out.Bytes(), nil
}

func (f hookFile) snippet(env Env) (string, error) {
	command, err := f.hookCommand(env)
	if err != nil {
		return "", err
	}
	compact, err := f.snippetJSON(command)
	if err != nil {
		return "", err
	}
	out, err := indented(compact)
	return string(out), err
}

// ownEntry is a hook object that runs agent-guard hook HARNESS.
type ownEntry struct {
	Group   int
	Index   int
	Path    string
	Matcher string
	Command string
	Raw     gjson.Result
}

// ownProgramNames are the base names that identify this program in a hook command: the canonical name and the running executable's file name.
func ownProgramNames(env Env) []string {
	names := []string{guardBinary}
	if exe, err := env.Executable(); err == nil {
		names = append(names, filepath.Base(exe))
	}
	return names
}

// splitWrapper returns the exec tail of a wrapper command whose head is exactly a guard this tool generates, with any message and any path.
func splitWrapper(command string) (tail string, ok bool) {
	// The guard path and the program path are quoted words that may contain the separator, so every split is tried.
	for _, at := range separatorIndexes(command, execSeparator) {
		if isGuardHead(command[:at]) {
			return command[at+len(execSeparator):], true
		}
	}
	return "", false
}

func isGuardHead(head string) bool {
	body, ok := strings.CutSuffix(head, fmt.Sprintf(guardFailureEnd, hook.ExitBlock))
	if !ok {
		return false
	}
	// The path and the message are quoted words that may contain the separator, so every split is tried.
	for _, at := range separatorIndexes(body, guardOr) {
		if isGuardTest(body[:at]) && isMessagePrint(body[at+len(guardOr):]) {
			return true
		}
	}
	return false
}

func separatorIndexes(s, sep string) []int {
	var out []int
	for i := 0; i <= len(s); {
		at := strings.Index(s[i:], sep)
		if at < 0 {
			break
		}
		out = append(out, i+at)
		i += at + 1
	}
	return out
}

// isGuardTest accepts `[ -x WORD ]` with exactly one shell word, or the fixed `command -v agent-guard` test.
func isGuardTest(s string) bool {
	if s == guardBare {
		return true
	}
	rest, ok := strings.CutPrefix(s, guardPathPrefix)
	if !ok {
		return false
	}
	rest, ok = strings.CutSuffix(rest, guardPathSuffix)
	if !ok {
		return false
	}
	words, ok := splitWords(rest)
	return ok && len(words) == 1
}

// isMessagePrint accepts echo or printf '%s\n' followed by exactly one quoted word.
func isMessagePrint(s string) bool {
	for _, printer := range messageCommands {
		rest, ok := strings.CutPrefix(s, printer+wordSeparator)
		if !ok || rest == "" || (rest[0] != singleQuote && rest[0] != doubleQuote) {
			continue
		}
		if words, ok := splitWords(rest); ok && len(words) == 1 {
			return true
		}
	}
	return false
}

// plainCommand is the `program hook HARNESS` part of an own command: the exec tail of a wrapper, or the command itself in the legacy plain form.
func plainCommand(command string) string {
	if tail, ok := splitWrapper(command); ok {
		return tail
	}
	return command
}

// isOwnCommand reports whether command is the wrapper or the legacy plain form of `[path/]<program> hook HARNESS [--agent WORD]`.
func (f hookFile) isOwnCommand(command string, names []string) bool {
	return f.isPlainOwnCommand(plainCommand(command), names)
}

// isPlainOwnCommand reports whether command is `[path/]<program> hook HARNESS`, with the program word possibly quoted and its base name one of names, followed by `--agent WORD` only where the harness takes one.
func (f hookFile) isPlainOwnCommand(command string, names []string) bool {
	words, ok := splitWords(command)
	if !ok {
		return false
	}
	switch {
	case len(words) == plainWords:
	case f.agentOK && len(words) == plainAgentWords && words[plainWords] == agentFlagWord:
	default:
		return false
	}
	return slices.Contains(names, filepath.Base(words[0])) &&
		words[1] == hookSubcommand &&
		words[2] == f.harness
}

// ownEntries lists the own hook entries in file order. It rejects a document whose hooks or hooks.EVENT has an unexpected type.
func (f hookFile) ownEntries(data []byte, names []string) ([]ownEntry, error) {
	root := gjson.ParseBytes(data)
	if !root.IsObject() {
		return nil, errRootType
	}
	if h := root.Get(keyHooks); h.Exists() && !h.IsObject() {
		return nil, errHooksType
	}
	pre := root.Get(f.eventPath())
	if pre.Exists() && !pre.IsArray() {
		return nil, fmt.Errorf(mustBeArrayFmt, f.eventPath())
	}
	var out []ownEntry
	gi := 0
	pre.ForEach(func(_, group gjson.Result) bool {
		defer func() { gi++ }()
		hooks := group.Get(keyHooks)
		if !group.IsObject() || !hooks.IsArray() {
			return true
		}
		hi := 0
		hooks.ForEach(func(_, h gjson.Result) bool {
			defer func() { hi++ }()
			if h.IsObject() && h.Get(keyType).String() == typeCommand && f.isOwnCommand(h.Get(keyCommand).String(), names) {
				out = append(out, ownEntry{
					Group:   gi,
					Index:   hi,
					Path:    f.entryPath(gi, hi),
					Matcher: group.Get(keyMatcher).String(),
					Command: h.Get(keyCommand).String(),
					Raw:     h,
				})
			}
			return true
		})
		return true
	})
	return out, nil
}

func (f hookFile) entryMatches(e gjson.Result, command string) bool {
	if e.Get(keyCommand).String() != command {
		return false
	}
	for _, fl := range f.fields {
		if !fl.matches(e) {
			return false
		}
	}
	return true
}

// removeEntries deletes entries (in file order) and then every matcher group they leave empty.
func (f hookFile) removeEntries(data []byte, entries []ownEntry) ([]byte, error) {
	var err error
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		if data, err = sjson.DeleteBytes(data, e.Path); err != nil {
			return nil, err
		}
		group := f.groupPath(e.Group)
		if hooks := gjson.GetBytes(data, group+pathDot+keyHooks); hooks.IsArray() && len(hooks.Array()) == 0 {
			if data, err = sjson.DeleteBytes(data, group); err != nil {
				return nil, err
			}
		}
	}
	return data, nil
}

func raws(entries []ownEntry) []string {
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = e.Raw.Raw
	}
	return out
}

// readValid reads the hooks file and rejects invalid JSON and duplicate keys; a missing file is not an error.
func (f hookFile) readValid() (settingsFile, error) {
	path, err := f.path()
	if err != nil {
		return settingsFile{}, err
	}
	file, err := readSettings(path)
	if err != nil {
		return file, err
	}
	if file.Exists && !json.Valid(file.Data) {
		return file, fmt.Errorf(invalidJSONFmt, path, f.display)
	}
	if file.Exists {
		if err := f.checkDuplicateKeys(file.Data); err != nil {
			return file, fmt.Errorf("%s: %w", path, err)
		}
	}
	return file, nil
}

func (f hookFile) plan(env Env, install bool) (Plan, error) {
	plan := Plan{Harness: f.harness, Item: itemHook}
	if install {
		plan.Note = f.installNote
	}
	file, err := f.readValid()
	if err != nil {
		return plan, err
	}
	plan.Path, plan.Target, plan.Created, plan.mode, plan.original = file.Path, file.Target, !file.Exists, file.Mode, file.Data
	var edited []byte
	if install {
		edited, err = f.installEdit(&plan, file, env)
	} else {
		edited, err = f.uninstallEdit(&plan, file, env)
	}
	if err != nil {
		return plan, fmt.Errorf("%s: %w", file.Path, err)
	}
	if plan.Change != ChangeNone {
		if !json.Valid(edited) {
			return plan, fmt.Errorf("%s: refusing to write invalid JSON", file.Path)
		}
		plan.content = keepTrailingSpace(edited, file.Data)
	}
	return plan, nil
}

// keepTrailingSpace restores the whitespace after the closing brace, which sjson drops.
func keepTrailingSpace(edited, original []byte) []byte {
	if len(original) == 0 {
		return edited
	}
	trailing := original[len(bytes.TrimRight(original, jsonSpace)):]
	return append(bytes.TrimRight(edited, jsonSpace), trailing...)
}

func (f hookFile) installEdit(plan *Plan, file settingsFile, env Env) ([]byte, error) {
	var entries []ownEntry
	keepAt := -1
	if file.Exists {
		var err error
		if entries, err = f.ownEntries(file.Data, ownProgramNames(env)); err != nil {
			return nil, err
		}
		// Only an entry under the expected matcher counts; every other own entry is misplaced or a duplicate.
		keepAt = slices.IndexFunc(entries, func(e ownEntry) bool { return e.Matcher == f.matcher })
		// Dropping an installed agent could turn a restricted session into one with the default role.
		if f.agentOK && f.agent == "" {
			if f.agent, err = installedAgent(entries, keepAt); err != nil {
				return nil, err
			}
		}
	}
	plan.UsesAgent, plan.Agent = f.agentOK, f.agent
	command, err := f.hookCommand(env)
	if err != nil {
		return nil, err
	}
	entry, err := f.entryJSON(command)
	if err != nil {
		return nil, err
	}
	if !file.Exists {
		plan.Change, plan.New = ChangeAdd, string(entry)
		snippet, err := f.snippetJSON(command)
		if err != nil {
			return nil, err
		}
		return indented(snippet)
	}
	var rest []ownEntry
	for i, e := range entries {
		if i != keepAt {
			rest = append(rest, e)
		}
	}

	data := file.Data
	changed := false
	var keptNew string
	if keepAt >= 0 {
		kept := entries[keepAt]
		keptNew = kept.Raw.Raw
		if !f.entryMatches(kept.Raw, command) {
			for _, s := range append([]field{{keyCommand, command}}, f.fields...) {
				if data, err = setValue(data, kept.Path+pathDot+s.key, s.value); err != nil {
					return nil, err
				}
			}
			keptNew = gjson.GetBytes(data, kept.Path).Raw
			changed = true
		}
	}
	if len(rest) > 0 {
		if data, err = f.removeEntries(data, rest); err != nil {
			return nil, err
		}
		plan.Removed = raws(rest)
		changed = true
	}
	if keepAt < 0 {
		return f.addEntry(plan, data, entry)
	}
	if !changed {
		return nil, nil
	}
	plan.Change, plan.Old, plan.New = ChangeUpdate, entries[keepAt].Raw.Raw, keptNew
	return data, nil
}

// installedAgent is the --agent NAME of the kept own entry, or else of the first own entry that has one.
func installedAgent(entries []ownEntry, keepAt int) (string, error) {
	order := slices.Clone(entries)
	if keepAt >= 0 {
		order = append([]ownEntry{entries[keepAt]}, order...)
	}
	for _, e := range order {
		words, ok := splitWords(plainCommand(e.Command))
		if !ok || len(words) != plainAgentWords {
			continue
		}
		name := words[plainWords+1]
		if err := hook.ValidateAgentName(name); err != nil {
			return "", fmt.Errorf("installed hook: %w; run uninstall, then install with --%s", err, hook.AgentFlag)
		}
		return name, nil
	}
	return "", nil
}

func (f hookFile) addEntry(plan *Plan, data, entry []byte) ([]byte, error) {
	group, err := f.groupJSON(entry)
	if err != nil {
		return nil, err
	}
	if gjson.GetBytes(data, f.eventPath()).Exists() {
		data, err = sjson.SetRawBytes(data, f.eventPath()+appendIndex, group)
	} else {
		data, err = sjson.SetRawBytes(data, f.eventPath(), []byte(fmt.Sprintf(listFormat, group)))
	}
	if err != nil {
		return nil, err
	}
	plan.Change, plan.New = ChangeAdd, string(entry)
	return data, nil
}

func (f hookFile) uninstallEdit(plan *Plan, file settingsFile, env Env) ([]byte, error) {
	if !file.Exists {
		return nil, nil
	}
	entries, err := f.ownEntries(file.Data, ownProgramNames(env))
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, nil
	}
	data, err := f.removeEntries(file.Data, entries)
	if err != nil {
		return nil, err
	}
	if pre := gjson.GetBytes(data, f.eventPath()); pre.IsArray() && len(pre.Array()) == 0 {
		if data, err = sjson.DeleteBytes(data, f.eventPath()); err != nil {
			return nil, err
		}
	}
	if h := gjson.GetBytes(data, keyHooks); h.IsObject() && len(h.Map()) == 0 {
		if data, err = sjson.DeleteBytes(data, keyHooks); err != nil {
			return nil, err
		}
	}
	plan.Change, plan.Removed = ChangeRemove, raws(entries)
	return data, nil
}
