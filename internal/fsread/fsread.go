// Package fsread reads small files without ever blocking on a FIFO or device and without unbounded reads.
package fsread

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"syscall"
)

// Links says whether the final path component may be a symbolic link.
type Links int

const (
	FollowLinks Links = iota + 1
	NoFollowLinks
)

const openFlags = os.O_RDONLY | syscall.O_NONBLOCK

var (
	ErrNotFound   = errors.New("does not exist")
	ErrNotRegular = errors.New("is not a regular file")
	// ErrSymlink is reported for a symbolic link under NoFollowLinks; it is also an ErrNotRegular.
	ErrSymlink  = fmt.Errorf("is a symbolic link: %w", ErrNotRegular)
	ErrTooLarge = errors.New("is too large")
)

// Read returns the content of the regular file at path if it is at most limit bytes. Other failures are returned as the underlying error.
func Read(path string, limit int64, links Links) ([]byte, error) {
	flags := openFlags
	if links == NoFollowLinks {
		flags |= syscall.O_NOFOLLOW
	}
	// O_NONBLOCK keeps open from waiting for a FIFO writer; the type check below runs on the opened descriptor, so a swap cannot slip past it.
	f, err := os.OpenFile(path, flags, 0)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, ErrNotFound
	case links == NoFollowLinks && errors.Is(err, syscall.ELOOP):
		return nil, ErrSymlink
	case err != nil:
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, ErrNotRegular
	}
	if info.Size() > limit {
		return nil, ErrTooLarge
	}
	// The file can grow after fstat; reading one byte past the limit detects that.
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, ErrTooLarge
	}
	return data, nil
}
