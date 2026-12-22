// Copyright (c) 2026 miniai-saka. Licensed under the MIT license.
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"

	"golang.zx2c4.com/wireguard/tun/netstack"
)

const maxPacket = 65535

func readFrame(r io.Reader, buffer []byte) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(header[:])
	if n == 0 || n > uint32(len(buffer)) {
		return nil, errors.New("invalid frame length")
	}
	_, err := io.ReadFull(r, buffer[:n])
	return buffer[:n], err
}

func writeFrame(w io.Writer, packet []byte) error {
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(packet)))
	if _, err := w.Write(header[:]); err != nil {
		return err
	}
	_, err := w.Write(packet)
	return err
}

type dialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

type routedDialer struct {
	stack  *netstack.Net
	full   bool
	routes []netip.Prefix
}

func (r routedDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	addresses, err := r.stack.LookupContextHost(ctx, host)
	if err != nil {
		return nil, err
	}
	for _, value := range addresses {
		ip, err := netip.ParseAddr(value)
		if err != nil || !ip.Is4() {
			continue
		}
		allowed := r.full
		for _, prefix := range r.routes {
			allowed = allowed || prefix.Contains(ip)
		}
		if allowed {
			return r.stack.DialContext(ctx, "tcp4", net.JoinHostPort(ip.String(), port))
		}
	}
	return nil, errors.New("destination outside tunnel routes")
}

// Only CONNECT is supported. UDP association and IPv6 cannot escape to the host.
func serveSOCKS(client net.Conn, stack dialer) {
	defer client.Close()
	client.SetDeadline(time.Now().Add(30 * time.Second))
	var header [4]byte
	if _, err := io.ReadFull(client, header[:2]); err != nil || header[0] != 5 {
		return
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(client, methods); err != nil {
		return
	}
	noAuth := false
	for _, method := range methods {
		noAuth = noAuth || method == 0
	}
	if !noAuth {
		client.Write([]byte{5, 255})
		return
	}
	if _, err := client.Write([]byte{5, 0}); err != nil {
		return
	}
	if _, err := io.ReadFull(client, header[:]); err != nil || header[0] != 5 || header[2] != 0 {
		return
	}
	if header[1] != 1 {
		client.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch header[3] {
	case 1:
		var ip [4]byte
		if _, err := io.ReadFull(client, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 3:
		if _, err := io.ReadFull(client, header[:1]); err != nil || header[0] == 0 {
			return
		}
		name := make([]byte, int(header[0]))
		if _, err := io.ReadFull(client, name); err != nil {
			return
		}
		host = string(name)
		if strings.ContainsAny(host, "\x00\r\n:/") {
			return
		}
	default:
		client.Write([]byte{5, 8, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	if _, err := io.ReadFull(client, header[:2]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(header[:2])
	if port == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	remote, err := stack.DialContext(ctx, "tcp4", net.JoinHostPort(host, strconv.Itoa(int(port))))
	if err != nil {
		client.Write([]byte{5, 4, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer remote.Close()
	if _, err := client.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	client.SetDeadline(time.Time{})
	var finished sync.WaitGroup
	finished.Add(1)
	go func() {
		defer finished.Done()
		io.Copy(remote, client)
		if half, ok := remote.(interface{ CloseWrite() error }); ok {
			half.CloseWrite()
		} else {
			remote.Close()
		}
	}()
	io.Copy(client, remote)
	client.Close()
	remote.Close()
	finished.Wait()
}

func run() error {
	ip := flag.String("ip", "", "tunnel IPv4 address")
	dns := flag.String("dns", "", "tunnel DNS addresses")
	mtu := flag.Int("mtu", 1360, "inner MTU")
	fullRoute := flag.String("full-route", "true", "browser default route")
	routeList := flag.String("routes", "", "permitted IPv4 networks")
	probeTarget := flag.String("probe-target", "", "optional local ICMP diagnostic")
	flag.Parse()
	address, err := netip.ParseAddr(*ip)
	if err != nil || !address.Is4() || *mtu < 576 || *mtu > 1400 {
		return errors.New("invalid tunnel configuration")
	}
	var servers []netip.Addr
	for _, entry := range strings.Split(*dns, ",") {
		value, err := netip.ParseAddr(entry)
		if err != nil || !value.Is4() || value.IsUnspecified() || value.IsLoopback() {
			return errors.New("invalid tunnel DNS")
		}
		servers = append(servers, value)
	}
	device, stack, err := netstack.CreateNetTUN([]netip.Addr{address}, servers, *mtu)
	if err != nil {
		return err
	}
	defer device.Close()
	policy := routedDialer{stack: stack, full: *fullRoute == "true"}
	for _, text := range strings.FieldsFunc(*routeList, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\r' || r == '\t' }) {
		prefix, err := netip.ParsePrefix(text)
		if err != nil || !prefix.Addr().Is4() {
			return errors.New("invalid network")
		}
		policy.routes = append(policy.routes, prefix.Masked())
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer listener.Close()
	ready, _ := json.Marshal(map[string]int{"port": listener.Addr().(*net.TCPAddr).Port})
	if err := writeFrame(os.Stdout, ready); err != nil {
		return err
	}
	failures := make(chan error, 3)
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				failures <- err
				return
			}
			go serveSOCKS(client, policy)
		}
	}()
	go func() {
		buffer := make([]byte, maxPacket)
		for {
			packet, err := readFrame(os.Stdin, buffer)
			if err != nil {
				failures <- err
				return
			}
			if len(packet) < 20 || packet[0]>>4 != 4 {
				failures <- errors.New("invalid IP packet")
				return
			}
			// The stack retains packet storage after Write returns.
			owned := append([]byte(nil), packet...)
			if _, err := device.Write([][]byte{owned}, 0); err != nil {
				failures <- err
				return
			}
		}
	}()
	go func() {
		buffers := [][]byte{make([]byte, maxPacket)}
		sizes := make([]int, 1)
		for {
			if _, err := device.Read(buffers, sizes, 0); err != nil {
				failures <- err
				return
			}
			if err := writeFrame(os.Stdout, buffers[0][:sizes[0]]); err != nil {
				failures <- err
				return
			}
		}
	}()
	if *probeTarget != "" {
		go func() {
			target, err := netip.ParseAddr(*probeTarget)
			if *probeTarget == "dns" && len(servers) > 0 {
				target, err = servers[0], nil
			}
			if err != nil || !target.Is4() {
				return
			}
			connection, err := stack.DialPingAddr(netip.Addr{}, target)
			if err != nil {
				fmt.Fprintln(os.Stderr, "ICMP socket failed")
				return
			}
			defer connection.Close()
			for sequence, size := range []int{16, 1200, *mtu - 28} {
				connection.SetReadDeadline(time.Now().Add(5 * time.Second))
				data := make([]byte, size)
				for i := range data {
					data[i] = byte(i)
				}
				message, _ := (&icmp.Message{Type: ipv4.ICMPTypeEcho, Code: 0, Body: &icmp.Echo{ID: 1024, Seq: sequence + 1, Data: data}}).Marshal(nil)
				_, writeErr := connection.Write(message)
				buffer := make([]byte, maxPacket)
				n, readErr := connection.Read(buffer)
				response, parseErr := icmp.ParseMessage(1, buffer[:n])
				ok := writeErr == nil && readErr == nil && parseErr == nil && response.Type == ipv4.ICMPTypeEchoReply
				if ok {
					echo, isEcho := response.Body.(*icmp.Echo)
					ok = isEcho && echo.Seq == sequence+1 && bytes.Equal(echo.Data, data)
				}
				fmt.Fprintf(os.Stderr, "ICMP bytes=%d ok=%t write=%v read=%v\n", size+28, ok, writeErr, readErr)
			}
		}()
	}
	return <-failures
}

func main() {
	if err := run(); err != nil && !errors.Is(err, io.EOF) {
		fmt.Fprintln(os.Stderr, "netstack stopped")
		os.Exit(1)
	}
}
