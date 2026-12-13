package monitoring

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"

	"ssh-gate/internal/lifecycle"
)

type blockedLog struct {
	bytes.Buffer
	once             sync.Once
	entered, release chan struct{}
}

func (l *blockedLog) write(ctx context.Context, p []byte) error {
	l.once.Do(func() { close(l.entered) })
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-l.release:
	}
	_, err := l.Buffer.Write(p)
	return err
}

func TestDaemonJournal(t *testing.T) {
	stderr := &blockedLog{entered: make(chan struct{}), release: make(chan struct{})}
	j := startJournal(nil, stderr.write)
	j.Service.Info("first")
	select {
	case <-stderr.entered:
	case <-time.After(time.Second):
		t.Fatal("writer did not start")
	}
	// Make both queues tiny while the only reader is waiting in Write.
	j.normal = make(chan logRecord, 1)
	j.priority = make(chan logRecord, 2)
	j.Access.Info("last admitted")
	j.Access.Info("dropped")
	j.Service.Error("priority")
	j.Service.Warn(strings.Repeat("x", maxLogRecord))
	if j.dropped[1].Load() != 1 {
		t.Fatal("full queue did not drop access record")
	}
	close(stderr.release)
	if err := j.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	out := stderr.String()
	if strings.Contains(out, "xxxx") || !strings.Contains(out, "log record too large") || !strings.Contains(out, `"dropped":1`) || !strings.Contains(out, "ssh-gate-access") ||
		!strings.Contains(out, "priority") || !strings.Contains(out, "last admitted") || strings.Index(out, "priority") > strings.Index(out, "last admitted") {
		t.Fatal(out)
	}
}

func TestDaemonJournalCancelled(t *testing.T) {
	stderr := &blockedLog{entered: make(chan struct{}), release: make(chan struct{})}
	j := startJournal(nil, stderr.write)
	j.Service.Info("blocked")
	select {
	case <-stderr.entered:
	case <-time.After(time.Second):
		t.Fatal("writer did not start")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := j.Shutdown(ctx); !errors.Is(err, context.Canceled) || errors.Is(err, lifecycle.ErrNotStopped) {
		t.Fatal(err)
	}
	select {
	case <-j.done:
	default:
		t.Fatal("journal still writing")
	}
	if err := j.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestDaemonJournalStalledFile(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		entered, release := make(chan struct{}), make(chan struct{})
		j := startJournal(nil, func(context.Context, []byte) error {
			close(entered)
			// A regular file write may ignore cancellation and O_NONBLOCK.
			<-release
			return nil
		})
		defer func() {
			close(release)
			select {
			case <-j.done:
			case <-time.After(time.Second):
				t.Error("writer did not stop after release")
			}
		}()
		j.Service.Error("stalled")
		<-entered
		result := make(chan error, 1)
		go func() { result <- j.Close() }()
		select {
		case err := <-result:
			if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, lifecycle.ErrNotStopped) {
				t.Fatal(err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("journal close blocked by file write")
		}
		select {
		case <-j.done:
			t.Fatal("journal reported a live writer as stopped")
		default:
		}
	})
}

func TestDaemonJournalDatagram(t *testing.T) {
	r := logRecord{1, slog.LevelWarn, []byte("first\nsecond\n")}
	header := []byte("PRIORITY=4\nSYSLOG_IDENTIFIER=ssh-gate-access\nMESSAGE\n")
	b := r.datagram()
	if !bytes.HasPrefix(b, header) || binary.LittleEndian.Uint64(b[len(header):]) != 12 || string(b[len(header)+8:]) != "first\nsecond\n" {
		t.Fatal(string(b))
	}
	t.Chdir(t.TempDir())
	addr := &net.UnixAddr{Name: "journal.sock", Net: "unixgram"}
	l, err := net.ListenUnixgram("unixgram", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := net.DialUnix("unixgram", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	j := startJournal(c, func(_ context.Context, b []byte) error { _, err := stderr.Write(b); return err })
	j.Service.Error("failed")
	l.SetReadDeadline(time.Now().Add(time.Second))
	var data [1024]byte
	n, err := l.Read(data[:])
	if err != nil || !bytes.HasPrefix(data[:n], []byte("PRIORITY=3\nSYSLOG_IDENTIFIER=ssh-gate\n")) {
		t.Fatal(err, string(data[:n]))
	}
	c.Close()
	j.Service.Warn("fallback")
	j.Close()
	if !strings.Contains(stderr.String(), "fallback") {
		t.Fatal(stderr.String())
	}
}

func TestDaemonJournalBlockedPipe(t *testing.T) {
	for _, fallback := range []bool{false, true} {
		t.Run(map[bool]string{false: "stderr", true: "fallback"}[fallback], func(t *testing.T) {
			read, write, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer read.Close()
			defer write.Close()
			// Match an inherited, blocking stderr descriptor, with no reader.
			fd, err := syscall.Dup(int(write.Fd()))
			if err != nil {
				t.Fatal(err)
			}
			if err := syscall.SetNonblock(fd, true); err != nil {
				t.Fatal(err)
			}
			var data [65536]byte
			for {
				if _, err := syscall.Write(fd, data[:]); errors.Is(err, syscall.EAGAIN) {
					break
				} else if err != nil {
					t.Fatal(err)
				}
			}
			if err := syscall.SetNonblock(fd, false); err != nil {
				t.Fatal(err)
			}
			file := os.NewFile(uintptr(fd), "inherited stderr")
			defer file.Close()
			var conn *net.UnixConn
			if fallback {
				t.Chdir(t.TempDir())
				addr := &net.UnixAddr{Name: "absent.sock", Net: "unixgram"}
				l, err := net.ListenUnixgram("unixgram", addr)
				if err != nil {
					t.Fatal(err)
				}
				defer l.Close()
				conn, err = net.DialUnix("unixgram", nil, addr)
				if err != nil {
					t.Fatal(err)
				}
				conn.Close()
			}
			j := newJournal(conn, file)
			j.Service.Error("unread")
			if fallback {
				err = j.Close()
			} else {
				ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
				defer cancel()
				err = j.Shutdown(ctx)
			}
			if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, lifecycle.ErrNotStopped) {
				t.Fatal(err)
			}
			select {
			case <-j.done:
			case <-time.After(100 * time.Millisecond):
				t.Fatal("journal worker still blocked after shutdown")
			}
			if flags, err := unix.FcntlInt(file.Fd(), unix.F_GETFL, 0); err != nil || flags&unix.O_NONBLOCK != 0 {
				t.Fatal("changed caller's stderr", flags, err)
			}
		})
	}
}
