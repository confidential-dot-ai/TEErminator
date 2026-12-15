package proxy

import (
	"errors"
	"net"
	"sync"
)

// upgradedConns holds the connections a protocol switch took over, which
// http.Server.Shutdown leaves open.
type upgradedConns struct {
	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
}

// add tracks conn until it is closed; after closeAll, it closes conn at once.
func (u *upgradedConns) add(conn net.Conn) net.Conn {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		_ = conn.Close() // the tunnel has stopped: the connection is refused, not used
		return conn
	}
	if u.conns == nil {
		u.conns = make(map[net.Conn]struct{})
	}
	u.conns[conn] = struct{}{}
	return &upgradedConn{Conn: conn, set: u}
}

func (u *upgradedConns) closeAll() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.closed = true
	for conn := range u.conns {
		_ = conn.Close() // the connection is being dropped; a close error changes nothing
	}
	clear(u.conns)
}

type upgradedConn struct {
	net.Conn
	set *upgradedConns
}

func (c *upgradedConn) Close() error {
	c.set.mu.Lock()
	delete(c.set.conns, c.Conn)
	c.set.mu.Unlock()
	return c.Conn.Close()
}

// CloseWrite passes on a half-close, which httputil.ReverseProxy looks for to
// keep the other direction open after the remote finishes.
func (c *upgradedConn) CloseWrite() error {
	conn, ok := c.Conn.(interface{ CloseWrite() error })
	if !ok {
		return errors.ErrUnsupported
	}
	return conn.CloseWrite()
}
