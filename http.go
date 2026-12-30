package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"
)

const (
	headerVersion      = "X-Quasar-Signature-Version"
	headerCryptography = "X-Quasar-Signature-Cryptography"
	headerSignature    = "X-Quasar-Signature"

	defaultBaseURL = "https://quasar.yandex.net"
	schemeName     = "graveflowerroxy"
	schemeVersion  = "2"
	defaultDNS     = "1.1.1.1"
)

// fuck CryptographyClient::addSignatureHeaders =3
func signatureHeaders(sig []byte) map[string]string {
	enc := url.QueryEscape(base64.StdEncoding.EncodeToString(sig))
	return map[string]string{
		headerVersion:      schemeVersion,
		headerCryptography: schemeName,
		headerSignature:    enc,
	}
}

func dnsDialer(dns string) *net.Resolver {
	if dns == "" {
		return net.DefaultResolver
	}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: 5 * time.Second}
			return d.DialContext(ctx, network, net.JoinHostPort(dns, "53"))
		},
	}
}

func newHTTPClient(dns string, insecure bool) *http.Client {
	resolver := dnsDialer(dns)
	dialer := &net.Dialer{Timeout: 15 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := resolver.LookupHost(ctx, host)
			if err != nil {
				return nil, err
			}
			var lastErr error
			for _, ip := range ips {
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip, port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}
	if insecure {
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	return &http.Client{Timeout: 30 * time.Second, Transport: transport}
}

// doSend signs the query with the device keymaster and performs a signed get
func doSend(rc requestContext, endpoint, query string) error {
	sig, err := rc.km.Sign([]byte(query))
	if err != nil {
		return err
	}
	h := signatureHeaders(sig)
	path := endpoint
	if query != "" {
		path += "?" + query
	}
	req, err := http.NewRequest("GET", rc.baseURL+"/"+path, nil)
	if err != nil {
		return err
	}
	for name, val := range h {
		req.Header.Set(name, val)
	}
	resp, err := rc.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	fmt.Printf("HTTP %d\n%s\n", resp.StatusCode, body)
	return nil
}
