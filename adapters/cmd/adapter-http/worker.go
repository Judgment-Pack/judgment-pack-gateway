package main

import (
	"adapters/httpsource"
	"bytes"
	"encoding/binary"
	"io"
)

// The first 16 bytes identify a single exchange. The engine sends a
// length-prefixed canonical request and receives status and bounded stdout.
// Never retain a worker after any failed acquisition.
func worker(args []string, in io.Reader, out io.Writer) int {
	var conn httpsource.Connection
	defer conn.Close()
	for {
		var header [20]byte
		if _, err := io.ReadFull(in, header[:]); err == io.EOF {
			return 0
		} else if err != nil {
			return 1
		}
		size := binary.BigEndian.Uint32(header[16:])
		if size == 0 || size > 1<<20 {
			return 1
		}
		request := make([]byte, size)
		if _, err := io.ReadFull(in, request); err != nil {
			return 1
		}
		var result bytes.Buffer
		status := runOnce(args, bytes.NewReader(request), &result, io.Discard, &conn)
		binary.BigEndian.PutUint32(header[16:], uint32(result.Len()))
		if _, err := out.Write(header[:]); err != nil {
			return 1
		}
		if _, err := out.Write([]byte{byte(status)}); err != nil {
			return 1
		}
		if _, err := result.WriteTo(out); err != nil {
			return 1
		}
		if status != 0 {
			return 0
		}
	}
}
