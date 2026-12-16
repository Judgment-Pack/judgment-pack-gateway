package httpsource

import (
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"time"
)

// Connection is owned by one serial adapter worker. ClientConn sends on
// exactly one socket. A failed request never enters Transport's retry loop.
type Connection struct {
	cc         *http.ClientConn
	roots      *x509.CertPool
	generation [32]byte
	expires    time.Time
}

func (c *Connection) Close() {
	if c.cc != nil {
		c.cc.Close()
	}
	*c = Connection{}
}

func (c *Connection) attach(p *prepared, r *http.Request) error {
	if r.URL.Scheme != "https" || r.URL.Host != p.base.Host || p.signer != nil {
		return errors.New("connection reuse requires a fixed HTTPS origin and static credential")
	}
	proxy, err := http.ProxyFromEnvironment(r)
	if err != nil {
		return errors.New("invalid proxy configuration")
	}
	if proxy != nil {
		c.Close()
		return nil
	}
	key := sha256.Sum256([]byte(r.URL.Host + "\x00" + p.credName + "\x00" + p.credValue))
	if c.cc != nil && (!c.roots.Equal(p.transport.TLSClientConfig.RootCAs) || key != c.generation || c.cc.Err() != nil || !time.Now().Before(c.expires)) {
		c.Close()
	}
	if c.cc == nil {
		p.transport.DisableKeepAlives = false
		p.transport.Proxy = nil
		cc, err := p.transport.NewClientConn(r.Context(), "https", net.JoinHostPort(r.URL.Hostname(), r.URL.Port()))
		if err != nil {
			return errors.New("the endpoint connection could not be established")
		}
		c.cc = cc
		c.roots = p.transport.TLSClientConfig.RootCAs
		c.generation = key
		c.expires = time.Now().Add(time.Minute)
	}
	p.client.Transport = c.cc
	return nil
}
