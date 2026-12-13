package identity

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"

	"ssh-gate/internal/storage/sqlite"
)

// A nonempty lock survives owner changes and distinguishes a missing
// registry from the first start. Never unlink the lock on shutdown.
const ownerMarker = "ssh-gate identity v1\n"

type ownedStore struct {
	Store
	dir, lock *os.File
}

func (s *ownedStore) Close() error {
	var err error
	if s.Store != nil {
		err = s.Store.Close()
	}
	if s.lock != nil {
		err = errors.Join(err, s.lock.Close())
	}
	return errors.Join(err, s.dir.Close())
}

func privateFile(info os.FileInfo) bool {
	stat := info.Sys().(*syscall.Stat_t)
	return info.Mode() == 0600 && int(stat.Uid) == os.Geteuid() && stat.Nlink == 1
}

func lockOwner(f *os.File) error {
	err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) {
		return ErrBusy
	}
	return err
}

func openOwnedStore(stateDir string) (Store, error) {
	dir := filepath.Join(stateDir, "identity")
	if !filepath.IsAbs(dir) {
		return nil, errors.New("identity directory must be absolute")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(dir, unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	s := &ownedStore{dir: f}
	if err := s.open(); err != nil {
		return nil, errors.Join(err, s.Close())
	}
	return s, nil
}

func (s *ownedStore) open() error {
	info, err := s.dir.Stat()
	if err != nil {
		return err
	}
	if info.Mode() != os.ModeDir|0700 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return errors.New("unsafe identity directory")
	}
	// The directory lock survives removal or replacement of owner.lock.
	// Keep both locks through SQLite recovery, all writes and Close.
	if err := lockOwner(s.dir); err != nil {
		return err
	}
	path := filepath.Join(s.dir.Name(), "state.db")
	info, err = os.Lstat(path)
	first := errors.Is(err, os.ErrNotExist)
	if err != nil && !first {
		return err
	}
	if !first && !privateFile(info) {
		return errors.New("unsafe identity database")
	}
	flags := os.O_RDWR | unix.O_NOFOLLOW | unix.O_NONBLOCK
	if first {
		flags |= os.O_CREATE
	}
	s.lock, err = os.OpenFile(filepath.Join(s.dir.Name(), "owner.lock"), flags, 0600)
	if err != nil {
		return err
	}
	if err := lockOwner(s.lock); err != nil {
		return err
	}
	info, err = s.lock.Stat()
	if err != nil {
		return err
	}
	if !privateFile(info) {
		return errors.New("unsafe identity owner lock")
	}

	if first {
		if info.Size() != 0 {
			return errors.New("missing identity database")
		}
		db, err := sqlite.Open(path)
		if err != nil {
			return err
		}
		s.Store = db
		// Commit the initial schema before marking the pair. An interrupted
		// bootstrap with a database but no valid marker fails closed.
		if _, err := s.lock.WriteString(ownerMarker); err != nil {
			return err
		}
	} else {
		var marker [len(ownerMarker)]byte
		if _, err := s.lock.ReadAt(marker[:], 0); err != nil || info.Size() != int64(len(marker)) || string(marker[:]) != ownerMarker {
			return errors.New("invalid identity owner marker")
		}
		db, err := sqlite.OpenExisting(path)
		if err != nil {
			return err
		}
		s.Store = db
	}
	// Retry synchronization even if a previous owner lost power or failed
	// to sync. No operation can commit before both names are durable.
	if err := s.lock.Sync(); err != nil {
		return err
	}
	if err := s.dir.Sync(); err != nil {
		return err
	}
	// MkdirAll may have just added identity to the service state directory.
	parent, err := os.Open(filepath.Dir(s.dir.Name()))
	if err != nil {
		return err
	}
	return errors.Join(parent.Sync(), parent.Close())
}
