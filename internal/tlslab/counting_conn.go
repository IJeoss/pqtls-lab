package tlslab

import "net"

type countingConn struct {
	net.Conn
	readBytes    int64
	writtenBytes int64
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.readBytes += int64(n)

	return n, err
}

func (c *countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.writtenBytes += int64(n)

	return n, err
}
