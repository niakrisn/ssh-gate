package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os/user"
	"strconv"
)

// Call returns a response for both successful and rejected commands.
// A transport error after submission does not establish whether Apply committed.
func Call(ctx context.Context, path string, req Request) (Response, error) {
	if !supported {
		return Response{}, errUnsupported
	}
	return call(ctx, path, req, checkService)
}

func checkService(conn net.Conn) error {
	uid, err := peerUID(conn)
	if err != nil {
		return err
	}
	service, err := user.Lookup("ssh-gate")
	if err != nil {
		return errors.New("cannot identify ssh-gate service account")
	}
	if uid == 0 || strconv.FormatUint(uint64(uid), 10) != service.Uid {
		return errors.New("unexpected control service UID")
	}
	return nil
}

func call(ctx context.Context, path string, req Request, check func(net.Conn) error) (Response, error) {
	if err := checkSocketPath(path); err != nil {
		return Response{}, err
	}
	data, err := json.Marshal(req)
	if err != nil {
		return Response{}, err
	}
	if len(data) > maxRequest {
		return Response{}, errors.New("control request too large")
	}
	ctx, cancel := context.WithTimeout(ctx, opTimeout+2*ioTimeout)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://unix"+endpoint, bytes.NewReader(data))
	if err != nil {
		return Response{}, err
	}
	r.Header.Set("Content-Type", "application/json")
	tr := &http.Transport{
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: 8 << 10,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: ioTimeout}
			conn, err := d.DialContext(ctx, "unix", path)
			if err != nil {
				return nil, err
			}
			if err := check(conn); err != nil {
				conn.Close()
				return nil, err
			}
			return conn, nil
		},
	}
	res, err := tr.RoundTrip(r)
	if err != nil {
		return Response{}, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	if err != nil {
		return Response{}, err
	}
	var resp Response
	if len(body) > maxResponse || json.Unmarshal(body, &resp) != nil || res.StatusCode != resp.Code {
		return Response{}, errors.New("invalid control response")
	}
	if resp.Code == http.StatusOK {
		if resp.Error != "" || resp.Result == nil {
			return Response{}, errors.New("invalid control result")
		}
	} else if resp.Code < 400 || resp.Error == "" {
		return Response{}, errors.New("invalid control response")
	}
	return resp, nil
}
