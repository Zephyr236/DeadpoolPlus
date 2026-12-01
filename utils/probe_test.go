package utils

import (
	"net"
	"testing"
	"time"
)

// 本地起一个假 SOCKS5 端口：只回应握手，验证探测能识别
func TestProbeSocks5(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("无法监听本地端口")
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 3)
				if _, err := c.Read(buf); err == nil && buf[0] == 0x05 {
					c.Write([]byte{0x05, 0x00})
				}
			}(c)
		}
	}()
	addr := ln.Addr().String()
	if !probeProxyProtocol("socks5", addr, 2*time.Second) {
		t.Error("应识别出 SOCKS5")
	}
	if probeProxyProtocol("socks5", "127.0.0.1:1", 500*time.Millisecond) {
		t.Error("关闭端口不应识别为 SOCKS5")
	}
}

// 本地起一个假 HTTP 代理：回应 HTTP/1.1 200
func TestProbeHTTP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip()
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 128)
				c.Read(buf)
				c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
			}(c)
		}
	}()
	if !probeProxyProtocol("http", ln.Addr().String(), 2*time.Second) {
		t.Error("应识别出 HTTP 代理")
	}
}

func TestExpandProtocolVariantsDedup(t *testing.T) {
	// 带前缀的保持原样；裸地址会探测后展开或退回 http
	in := []string{"socks5://1.1.1.1:1080", "127.0.0.1:1"}
	out := expandProtocolVariants(in, 500*time.Millisecond)
	found := false
	for _, v := range out {
		if v == "socks5://1.1.1.1:1080" {
			found = true
		}
	}
	if !found {
		t.Error("已有前缀的条目应保留")
	}
	if len(out) < 2 {
		t.Errorf("裸地址应产生至少一个变体，实际 %v", out)
	}
}
