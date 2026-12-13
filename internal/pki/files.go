package pki

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
)

type ownership struct {
	uid, gid, serviceUID, serviceGID int
}

func administrator() (ownership, error) {
	if os.Geteuid() != 0 {
		return ownership{}, fmt.Errorf("PKI requires root: %w", os.ErrPermission)
	}
	service, err := user.Lookup("ssh-gate")
	if err != nil {
		return ownership{}, err
	}
	uid, err := strconv.Atoi(service.Uid)
	if err != nil || uid <= 0 {
		return ownership{}, errors.New("invalid ssh-gate user")
	}
	group, err := user.LookupGroup("ssh-gate")
	if err != nil {
		return ownership{}, err
	}
	gid, err := strconv.Atoi(group.Gid)
	if err != nil || gid < 0 || service.Gid != group.Gid {
		return ownership{}, errors.New("invalid ssh-gate group")
	}
	return ownership{serviceUID: uid, serviceGID: gid}, nil
}

type files struct {
	dir string
	ownership
}

func (o ownership) canTraverse(mode os.FileMode, uid, gid int) bool {
	switch {
	case uid == o.serviceUID:
		return mode&0100 != 0
	case gid == o.serviceGID:
		return mode&0010 != 0
	default:
		return mode&0001 != 0
	}
}

// Check every component before using it as a parent. In a sticky directory
// (e.g. /tmp), the next component must still belong to root or the caller.
func (o ownership) checkPath(path string, allowSticky, create bool) error {
	if path != "/" {
		if err := o.checkPath(filepath.Dir(path), true, create); err != nil {
			return err
		}
	}
	info, err := os.Lstat(path)
	if create && errors.Is(err, os.ErrNotExist) {
		return o.mkdir(path, 0750, o.serviceGID)
	}
	if err != nil {
		return err
	}
	stat := info.Sys().(*syscall.Stat_t)
	uid := int(stat.Uid)
	writable := info.Mode()&0022 != 0
	if !info.IsDir() || uid != 0 && uid != o.uid || writable && !(allowSticky && info.Mode()&os.ModeSticky != 0) {
		return fmt.Errorf("unsafe PKI path: %s", path)
	}
	if !o.canTraverse(info.Mode(), uid, int(stat.Gid)) {
		return &os.PathError{Op: "ssh-gate traverse", Path: path, Err: os.ErrPermission}
	}
	return nil
}

func (o ownership) check(path string, info os.FileInfo, mode os.FileMode, gid int) error {
	stat := info.Sys().(*syscall.Stat_t)
	if int(stat.Uid) != o.uid || int(stat.Gid) != gid || info.Mode() != mode || !info.IsDir() && stat.Nlink != 1 {
		return fmt.Errorf("unsafe PKI owner, mode or link: %s", path)
	}
	return nil
}

// Start with owner-only access. Apply the final mode to the open descriptor
// after setting the group, regardless of the caller's umask.
func setAccess(f *os.File, mode os.FileMode, gid int) error {
	if err := f.Chown(-1, gid); err != nil {
		return err
	}
	return f.Chmod(mode)
}

func (o ownership) mkdir(path string, mode os.FileMode, gid int) error {
	err := os.Mkdir(path, 0700)
	if errors.Is(err, os.ErrExist) {
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		return o.check(path, info, mode|os.ModeDir, gid)
	}
	if err != nil {
		return err
	}
	dir, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer dir.Close()
	return setAccess(dir, mode, gid)
}

func (f files) initDirs() error {
	if err := f.checkPath(filepath.Dir(f.dir), false, true); err != nil {
		return err
	}
	for _, path := range []string{f.dir, filepath.Join(f.dir, "server")} {
		if err := f.mkdir(path, 0750, f.serviceGID); err != nil {
			return err
		}
	}
	for _, name := range []string{"private", "exports"} {
		if err := f.mkdir(filepath.Join(f.dir, name), 0700, f.gid); err != nil {
			return err
		}
	}
	return nil
}

func (f files) access(name string) (os.FileMode, int) {
	if filepath.Dir(name) == "server" {
		return 0640, f.serviceGID
	}
	return 0600, f.gid
}

func (f files) read(name string) ([]byte, error) {
	path := filepath.Join(f.dir, name)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	mode, gid := f.access(name)
	if err := f.check(path, info, mode, gid); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(info, opened) {
		return nil, fmt.Errorf("PKI file changed: %s", path)
	}
	return io.ReadAll(file)
}

func (f files) create(name string, data []byte) error {
	path := filepath.Join(f.dir, name)
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	mode, gid := f.access(name)
	if _, err = file.Write(data); err == nil {
		err = setAccess(file, mode, gid)
	}
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}
