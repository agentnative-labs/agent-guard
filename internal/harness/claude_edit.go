package harness

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"

	"github.com/semiherdogan/agent-guard/internal/hook"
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

	duplicateKeyFmt = "duplicate %q key: Claude Code uses the last one, so it cannot be edited safely"

	emptyObject = "{}"
	listFormat  = "[%s]"
	indentUnit  = "  "
	fileEnd     = "\n"
	jsonSpace   = " \t\r\n"

	preToolUsePath = keyHooks + "." + keyPreToolUse
	appendPath     = preToolUsePath + ".-1"
	groupPathFmt   = preToolUsePath + ".%d"
	entryPathFmt   = groupPathFmt + "." + keyHooks + ".%d"
)

var (
	errHooksType      = errors.New(keyHooks + " must be an object")
	errPreToolUseType = errors.New(keyHooks + "." + keyPreToolUse + " must be an array")
	errRootType       = errors.New("the top level must be an object")
)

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

// checkDuplicateKeys rejects a repeated hooks or hooks.PreToolUse key: gjson and sjson use the first one, Claude Code the last.
func checkDuplicateKeys(data []byte) error {
	hooksSeen := false
	return scanKeys(data, func(key string, value []byte) error {
		if key != keyHooks {
			return nil
		}
		if hooksSeen {
			return fmt.Errorf(duplicateKeyFmt, keyHooks)
		}
		hooksSeen = true
		preSeen := false
		return scanKeys(value, func(key string, _ []byte) error {
			if key != keyPreToolUse {
				return nil
			}
			if preSeen {
				return fmt.Errorf(duplicateKeyFmt, preToolUsePath)
			}
			preSeen = true
			return nil
		})
	})
}

type field struct {
	key   string
	value any
}

func buildObject(fields ...field) ([]byte, error) {
	b := []byte(emptyObject)
	var err error
	for _, f := range fields {
		if raw, ok := f.value.([]byte); ok {
			b, err = sjson.SetRawBytes(b, f.key, raw)
		} else {
			b, err = sjson.SetBytes(b, f.key, f.value)
		}
		if err != nil {
			return nil, err
		}
	}
	return b, nil
}

func entryJSON(command string) ([]byte, error) {
	return buildObject(
		field{keyType, typeCommand},
		field{keyCommand, command},
		field{keyTimeout, hookTimeoutSeconds},
		field{keyOnFailure, onFailureBlock},
	)
}

func groupJSON(entry []byte) ([]byte, error) {
	return buildObject(
		field{keyMatcher, matcherBash},
		field{keyHooks, []byte(fmt.Sprintf(listFormat, entry))},
	)
}

func snippetJSON(command string) ([]byte, error) {
	entry, err := entryJSON(command)
	if err != nil {
		return nil, err
	}
	group, err := groupJSON(entry)
	if err != nil {
		return nil, err
	}
	return buildObject(field{preToolUsePath, []byte(fmt.Sprintf(listFormat, group))})
}

func indented(compact []byte) ([]byte, error) {
	var out bytes.Buffer
	if err := json.Indent(&out, compact, "", indentUnit); err != nil {
		return nil, err
	}
	out.WriteString(fileEnd)
	return out.Bytes(), nil
}

func claudeSnippet(env Env) (string, error) {
	command, err := hookCommand(env)
	if err != nil {
		return "", err
	}
	compact, err := snippetJSON(command)
	if err != nil {
		return "", err
	}
	out, err := indented(compact)
	return string(out), err
}

// ownEntry is a hook object that runs agent-guard hook claude.
type ownEntry struct {
	Group   int
	Index   int
	Matcher string
	Command string
	Raw     gjson.Result
}

func (e ownEntry) path() string {
	return fmt.Sprintf(entryPathFmt, e.Group, e.Index)
}

// ownProgramNames are the base names that identify this program in a hook command: the canonical name and the running executable's file name.
func ownProgramNames(env Env) []string {
	names := []string{guardBinary}
	if exe, err := env.Executable(); err == nil {
		names = append(names, filepath.Base(exe))
	}
	return names
}

// isOwnCommand reports whether command is `[path/]<program> hook claude`, with the program word possibly quoted and its base name one of names.
func isOwnCommand(command string, names []string) bool {
	words, ok := splitWords(command)
	return ok && len(words) == 3 &&
		slices.Contains(names, filepath.Base(words[0])) &&
		words[1] == hookSubcommand &&
		words[2] == hook.HarnessClaude
}

// ownEntries lists the own hook entries in file order. It rejects a document whose hooks or PreToolUse has an unexpected type.
func ownEntries(data []byte, names []string) ([]ownEntry, error) {
	root := gjson.ParseBytes(data)
	if !root.IsObject() {
		return nil, errRootType
	}
	if h := root.Get(keyHooks); h.Exists() && !h.IsObject() {
		return nil, errHooksType
	}
	pre := root.Get(preToolUsePath)
	if pre.Exists() && !pre.IsArray() {
		return nil, errPreToolUseType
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
			if h.IsObject() && h.Get(keyType).String() == typeCommand && isOwnCommand(h.Get(keyCommand).String(), names) {
				out = append(out, ownEntry{
					Group:   gi,
					Index:   hi,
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

func entryMatches(e gjson.Result, command string) bool {
	timeout := e.Get(keyTimeout)
	return e.Get(keyCommand).String() == command &&
		timeout.Type == gjson.Number && timeout.Int() == hookTimeoutSeconds &&
		e.Get(keyOnFailure).String() == onFailureBlock
}

// removeEntries deletes entries (in file order) and then every matcher group they leave empty.
func removeEntries(data []byte, entries []ownEntry) ([]byte, error) {
	var err error
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		if data, err = sjson.DeleteBytes(data, e.path()); err != nil {
			return nil, err
		}
		group := fmt.Sprintf(groupPathFmt, e.Group)
		if hooks := gjson.GetBytes(data, group+"."+keyHooks); hooks.IsArray() && len(hooks.Array()) == 0 {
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

func planClaude(env Env, install bool) (Plan, error) {
	plan := Plan{Harness: hook.HarnessClaude}
	path, err := claudeSettingsPath()
	if err != nil {
		return plan, err
	}
	file, err := readSettings(path)
	if err != nil {
		return plan, err
	}
	plan.Path, plan.Target, plan.Created, plan.mode, plan.original = path, file.Target, !file.Exists, file.Mode, file.Data
	if file.Exists && !json.Valid(file.Data) {
		return plan, fmt.Errorf("%s: not valid JSON (a comment or trailing comma is rejected by Claude Code too)", path)
	}
	if file.Exists {
		if err := checkDuplicateKeys(file.Data); err != nil {
			return plan, fmt.Errorf("%s: %w", path, err)
		}
	}
	var edited []byte
	if install {
		edited, err = installEdit(&plan, file, env)
	} else {
		edited, err = uninstallEdit(&plan, file, env)
	}
	if err != nil {
		return plan, fmt.Errorf("%s: %w", path, err)
	}
	if plan.Change != ChangeNone {
		if !json.Valid(edited) {
			return plan, fmt.Errorf("%s: refusing to write invalid JSON", path)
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

func installEdit(plan *Plan, file settingsFile, env Env) ([]byte, error) {
	command, err := hookCommand(env)
	if err != nil {
		return nil, err
	}
	entry, err := entryJSON(command)
	if err != nil {
		return nil, err
	}
	if !file.Exists {
		plan.Change, plan.New = ChangeAdd, string(entry)
		snippet, err := snippetJSON(command)
		if err != nil {
			return nil, err
		}
		return indented(snippet)
	}
	entries, err := ownEntries(file.Data, ownProgramNames(env))
	if err != nil {
		return nil, err
	}
	// Only an entry under a Bash matcher counts; every other own entry is misplaced or a duplicate.
	keepAt := slices.IndexFunc(entries, func(e ownEntry) bool { return e.Matcher == matcherBash })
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
		if !entryMatches(kept.Raw, command) {
			sets := []field{
				{keyCommand, command},
				{keyTimeout, hookTimeoutSeconds},
				{keyOnFailure, onFailureBlock},
			}
			for _, s := range sets {
				if data, err = sjson.SetBytes(data, kept.path()+"."+s.key, s.value); err != nil {
					return nil, err
				}
			}
			keptNew = gjson.GetBytes(data, kept.path()).Raw
			changed = true
		}
	}
	if len(rest) > 0 {
		if data, err = removeEntries(data, rest); err != nil {
			return nil, err
		}
		plan.Removed = raws(rest)
		changed = true
	}
	if keepAt < 0 {
		return addEntry(plan, data, entry)
	}
	if !changed {
		return nil, nil
	}
	plan.Change, plan.Old, plan.New = ChangeUpdate, entries[keepAt].Raw.Raw, keptNew
	return data, nil
}

func addEntry(plan *Plan, data, entry []byte) ([]byte, error) {
	group, err := groupJSON(entry)
	if err != nil {
		return nil, err
	}
	if gjson.GetBytes(data, preToolUsePath).Exists() {
		data, err = sjson.SetRawBytes(data, appendPath, group)
	} else {
		data, err = sjson.SetRawBytes(data, preToolUsePath, []byte(fmt.Sprintf(listFormat, group)))
	}
	if err != nil {
		return nil, err
	}
	plan.Change, plan.New = ChangeAdd, string(entry)
	return data, nil
}

func uninstallEdit(plan *Plan, file settingsFile, env Env) ([]byte, error) {
	if !file.Exists {
		return nil, nil
	}
	entries, err := ownEntries(file.Data, ownProgramNames(env))
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, nil
	}
	data, err := removeEntries(file.Data, entries)
	if err != nil {
		return nil, err
	}
	if pre := gjson.GetBytes(data, preToolUsePath); pre.IsArray() && len(pre.Array()) == 0 {
		if data, err = sjson.DeleteBytes(data, preToolUsePath); err != nil {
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
