package monitoring

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"ssh-gate/internal/lifecycle"
)

const maxLogRecord = 16 << 10

var identifiers = [...]string{"ssh-gate", "ssh-gate-access"}

// Journal has one writer per sink. Neither a full journal socket nor a
// stalled stderr can make proxy handlers wait for the sink.
type Journal struct {
	Service, Access  *slog.Logger
	mu               sync.Mutex
	stopped          bool
	normal, priority chan logRecord
	stop, done       chan struct{}
	conn             *net.UnixConn
	stderr           func(context.Context, []byte) error
	writes           context.Context
	abort            context.CancelFunc
	fallback         chan logRecord
	dropped          [2]atomic.Uint64
}

type logRecord struct {
	index int
	level slog.Level
	data  []byte
}

type journalWriter struct {
	owner *Journal
	index int
}

func NewJournal(stderr *os.File) *Journal {
	var conn *net.UnixConn
	if stderr == os.Stderr && os.Getenv("JOURNAL_STREAM") != "" {
		var st syscall.Stat_t
		if syscall.Fstat(int(os.Stderr.Fd()), &st) == nil && os.Getenv("JOURNAL_STREAM") == fmt.Sprintf("%d:%d", st.Dev, st.Ino) {
			conn, _ = net.DialUnix("unixgram", nil, &net.UnixAddr{Name: "/run/systemd/journal/socket", Net: "unixgram"})
		}
	}
	return newJournal(conn, stderr)
}

func newJournal(conn *net.UnixConn, stderr *os.File) *Journal {
	return startJournal(conn, func(ctx context.Context, data []byte) error {
		return writeStderr(ctx, stderr, data)
	})
}

func startJournal(conn *net.UnixConn, stderr func(context.Context, []byte) error) *Journal {
	j := &Journal{normal: make(chan logRecord, 960), priority: make(chan logRecord, 64),
		stop: make(chan struct{}), done: make(chan struct{}), conn: conn, stderr: stderr}
	j.writes, j.abort = context.WithCancel(context.Background())
	j.Service = slog.New(slog.NewJSONHandler(journalWriter{j, 0}, nil))
	j.Access = slog.New(slog.NewJSONHandler(journalWriter{j, 1}, nil))
	if conn != nil {
		j.fallback = make(chan logRecord, 64)
	}
	go j.run()
	return j
}

func (w journalWriter) Write(p []byte) (int, error) {
	n := len(p)
	if n > maxLogRecord {
		p = fmt.Appendf(nil, "{\"level\":\"WARN\",\"msg\":\"log record too large\",\"original_length\":%d}\n", n)
	}
	var header struct{ Level slog.Level }
	_ = json.Unmarshal(p, &header)
	j := w.owner
	q := j.normal
	if header.Level >= slog.LevelWarn {
		q = j.priority
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.stopped || len(q) == cap(q) {
		j.dropped[w.index].Add(1)
		return n, nil
	}
	q <- logRecord{w.index, header.Level, bytes.Clone(p)}
	return n, nil
}

func (j *Journal) run() {
	defer close(j.done)
	defer j.abort()
	if j.conn != nil {
		defer j.conn.Close()
		finished := make(chan struct{})
		go func() {
			defer close(finished)
			for r := range j.fallback {
				if j.writes.Err() != nil {
					return
				}
				_ = j.stderr(j.writes, r.data)
			}
		}()
		defer func() { close(j.fallback); <-finished }()
	}
	var nextReport time.Time
	for j.writes.Err() == nil {
		var r logRecord
		select {
		case r = <-j.priority:
		default:
			select {
			case r = <-j.priority:
			case r = <-j.normal:
			case <-j.stop:
				if len(j.priority)+len(j.normal) == 0 {
					return
				}
				continue
			}
		}
		if j.send(r) && time.Now().After(nextReport) {
			for i := range j.dropped {
				if n := j.dropped[i].Swap(0); n != 0 {
					data := fmt.Appendf(nil, "{\"level\":\"WARN\",\"msg\":\"log records dropped\",\"ident\":%q,\"dropped\":%d}\n", identifiers[i], n)
					j.send(logRecord{i, slog.LevelWarn, data})
					nextReport = time.Now().Add(time.Minute)
				}
			}
		}
	}
}

func (j *Journal) send(r logRecord) bool {
	if j.conn == nil {
		return j.stderr(j.writes, r.data) == nil
	}
	_ = j.conn.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := j.conn.Write(r.datagram()); err == nil {
		return true
	}
	select {
	case j.fallback <- r:
	default:
		j.dropped[r.index].Add(1)
	}
	return false
}

// Inherited stderr often has no Go poll descriptor and SetWriteDeadline
// cannot interrupt its Write. Try each write in nonblocking mode and wait
// for space outside the syscall so that shutdown can cancel either sink.
func writeStderr(ctx context.Context, file *os.File, data []byte) error {
	raw, err := file.SyscallConn()
	if err != nil {
		return err
	}
	for len(data) != 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		var n int
		var writeErr error
		if err := raw.Control(func(fd uintptr) { n, writeErr = tryWrite(fd, data) }); err != nil {
			return err
		}
		if n > 0 {
			data = data[n:]
		}
		switch {
		case writeErr == nil, errors.Is(writeErr, unix.EINTR):
		case errors.Is(writeErr, unix.EAGAIN):
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(10 * time.Millisecond):
			}
		default:
			return writeErr
		}
	}
	return nil
}

func tryWrite(fd uintptr, data []byte) (int, error) {
	flags, err := unix.FcntlInt(fd, unix.F_GETFL, 0)
	if err != nil {
		return 0, err
	}
	if flags&unix.O_NONBLOCK == 0 {
		if err := unix.SetNonblock(int(fd), true); err != nil {
			return 0, err
		}
		defer unix.SetNonblock(int(fd), false)
	}
	return unix.Write(int(fd), data)
}

// Use the native binary form of MESSAGE, including for multiline data.
func (r logRecord) datagram() []byte {
	priority := 6
	switch {
	case r.level >= slog.LevelError:
		priority = 3
	case r.level >= slog.LevelWarn:
		priority = 4
	case r.level < slog.LevelInfo:
		priority = 7
	}
	msg := bytes.TrimSuffix(r.data, []byte("\n"))
	b := strconv.AppendInt([]byte("PRIORITY="), int64(priority), 10)
	b = append(b, "\nSYSLOG_IDENTIFIER="...)
	b = append(b, identifiers[r.index]...)
	b = append(b, "\nMESSAGE\n"...)
	b = binary.LittleEndian.AppendUint64(b, uint64(len(msg)))
	b = append(b, msg...)
	return append(b, '\n')
}

func (j *Journal) Shutdown(ctx context.Context) error {
	j.mu.Lock()
	if !j.stopped {
		j.stopped = true
		close(j.stop)
	}
	j.mu.Unlock()
	select {
	case <-j.done:
		return nil
	case <-ctx.Done():
		j.abort()
		if j.conn != nil {
			_ = j.conn.Close()
		}
		// O_NONBLOCK does not interrupt a stalled regular file write.
		// Give both workers time to confirm cancellation, then return
		// control to the daemon even if a syscall is still in progress.
		select {
		case <-j.done:
			return ctx.Err()
		case <-time.After(250 * time.Millisecond):
			return fmt.Errorf("journal write: %w: %w", lifecycle.ErrNotStopped, ctx.Err())
		}
	}
}

func (j *Journal) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := j.Shutdown(ctx); err != nil {
		return fmt.Errorf("journal shutdown: %w", err)
	}
	return nil
}
