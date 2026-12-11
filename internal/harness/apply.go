package harness

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

const (
	dirMode  os.FileMode = 0o755
	fileMode os.FileMode = 0o644

	backupInfix       = ".agent-guard-backup-"
	backupTimeLayout  = "20060102T150405Z"
	backupAttemptFmt  = "%s-%d"
	maxBackupAttempts = 100
	tempPattern       = ".agent-guard-*.tmp"
)

// ErrChanged reports that the settings file is not what the plan was computed from.
var ErrChanged = errors.New("the file changed since it was read; nothing was written, run the command again")

// Apply writes the planned content and returns the backup path, which is empty when the file did not exist. A plan without a change writes nothing.
func (p Plan) Apply(now time.Time) (string, error) {
	if p.Change == ChangeNone {
		return "", nil
	}
	if err := p.checkUnchanged(); err != nil {
		return "", err
	}
	if p.DeletesFile {
		return "", p.deleteFile()
	}
	dir := filepath.Dir(p.Target)
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return "", err
	}
	var backup string
	if !p.Created && !p.SkipsBackup {
		var err error
		if backup, err = p.writeBackup(now); err != nil {
			return "", err
		}
	}
	if err := writeAtomic(p.Target, p.content, p.mode, p.Created); err != nil {
		return backup, err
	}
	return backup, nil
}

// checkUnchanged re-reads the file and fails when it is no longer what the plan was computed from.
func (p Plan) checkUnchanged() error {
	file, err := readSettings(p.Path)
	if err != nil {
		return err
	}
	if file.Exists == p.Created || !bytes.Equal(file.Data, p.original) {
		return fmt.Errorf("%s: %w", p.Path, ErrChanged)
	}
	return nil
}

// deleteFile removes Path itself, so a symbolic link goes but its target stays, and then its directory when that is left empty.
func (p Plan) deleteFile() error {
	if err := os.Remove(p.Path); err != nil {
		return err
	}
	dir := filepath.Dir(p.Path)
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) > 0 {
		return err
	}
	return os.Remove(dir)
}

func (p Plan) writeBackup(now time.Time) (string, error) {
	base := p.Target + backupInfix + now.UTC().Format(backupTimeLayout)
	for attempt := 1; attempt <= maxBackupAttempts; attempt++ {
		path := base
		if attempt > 1 {
			path = fmt.Sprintf(backupAttemptFmt, base, attempt)
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, p.mode)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		_, werr := f.Write(p.original)
		// The creation mode is filtered by the umask, so set it explicitly.
		cerr := f.Chmod(p.mode)
		if clerr := f.Close(); werr != nil || cerr != nil || clerr != nil {
			_ = os.Remove(path)
			return "", errors.Join(werr, cerr, clerr)
		}
		return path, nil
	}
	return "", fmt.Errorf("no free backup name next to %s", p.Target)
}

// writeAtomic replaces path with data. With exclusive it creates the file instead and fails with ErrChanged when one appeared.
func writeAtomic(path string, data []byte, mode os.FileMode, exclusive bool) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), tempPattern)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	_, werr := tmp.Write(data)
	cerr := tmp.Chmod(mode)
	serr := tmp.Sync()
	if clerr := tmp.Close(); werr != nil || cerr != nil || serr != nil || clerr != nil {
		return errors.Join(werr, cerr, serr, clerr)
	}
	if !exclusive {
		return os.Rename(tmp.Name(), path)
	}
	// A hard link fails when the name exists, unlike a rename.
	err = os.Link(tmp.Name(), path)
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%s: %w", path, ErrChanged)
	}
	return err
}
