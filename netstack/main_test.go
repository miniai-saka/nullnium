package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"testing"
)

func TestFrameLimits(t *testing.T) {
	for _, size := range []uint32{0, 65536, ^uint32(0)} {
		var frame [4]byte
		binary.BigEndian.PutUint32(frame[:], size)
		if _, err := readFrame(bytes.NewReader(frame[:]), make([]byte, maxPacket)); err == nil {
			t.Fatalf("accepted length %d", size)
		}
	}
	var stream bytes.Buffer
	if err := writeFrame(&stream, []byte{1, 2, 3}); err != nil {
		t.Fatal(err)
	}
	packet, err := readFrame(&stream, make([]byte, 8))
	if err != nil || !bytes.Equal(packet, []byte{1, 2, 3}) {
		t.Fatal("frame changed")
	}
}

type forbiddenDialer struct{ t *testing.T }

func (d forbiddenDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	d.t.Error("unsupported SOCKS request attempted to dial")
	return nil, errors.New("forbidden")
}

func TestRejectUDPAssociation(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	go serveSOCKS(server, forbiddenDialer{t})
	client.Write([]byte{5, 1, 0})
	var reply [10]byte
	client.Read(reply[:2])
	client.Write([]byte{5, 3, 0, 1})
	if _, err := client.Read(reply[:]); err != nil || reply[1] != 7 {
		t.Fatal("UDP association was not rejected")
	}
}
