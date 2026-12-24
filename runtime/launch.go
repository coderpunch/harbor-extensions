// SPDX-License-Identifier: Apache-2.0

// Static launcher for the upstream Harbor commands and loopback health probes.
package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const defaultCA = "/etc/ssl/certs/ca-certificates.crt"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 || (args[0] != "core" && args[0] != "jobservice") {
		return fmt.Errorf("expected core or jobservice")
	}
	jobs := args[0] == "jobservice"
	if len(args) == 2 && args[1] == "health" {
		return probe(jobs)
	}
	base := os.Getenv("SSL_CERT_FILE")
	if base == "" {
		base = defaultCA
	}
	extra, err := certificates("/etc/harbor/ssl", "/harbor_cust_cert")
	if err != nil {
		return err
	}
	if len(extra) > 0 {
		path, err := bundle(base, extra)
		if err != nil {
			return err
		}
		defer os.Remove(path) // only reached on a failed exec
		if err = os.Setenv("SSL_CERT_FILE", path); err != nil {
			return err
		}
	}
	command := []string{"/harbor/harbor_" + args[0]}
	if jobs {
		command = append(command, "-c", "/etc/jobservice/config.yml")
	}
	command = append(command, args[1:]...)
	return syscall.Exec(command[0], command, os.Environ())
}

// Preserve the upstream mount conventions, including Kubernetes Secret links.
// Do not add unrelated keys or leaf certificates from internal TLS mounts.
func certificates(internal, custom string) ([]string, error) {
	var paths []string
	for _, dir := range []string{internal, custom} {
		entries, err := os.ReadDir(dir)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".") {
				continue
			}
			path := filepath.Join(dir, e.Name())
			if dir == internal {
				if e.Name() != "ca.crt" {
					if !e.IsDir() {
						continue
					}
					path = filepath.Join(path, "ca.crt")
				}
			} else {
				switch filepath.Ext(path) {
				case ".crt", ".ca", ".ca-bundle", ".pem":
				default:
					continue
				}
			}
			st, err := os.Stat(path)
			if os.IsNotExist(err) && dir == internal && e.IsDir() {
				continue
			}
			if err != nil {
				return nil, err
			}
			if st.Mode().IsRegular() {
				paths = append(paths, path)
			}
		}
	}
	return paths, nil
}

// Use an exclusive file with mode 0600. The system trust store is read-only.
func bundle(base string, extra []string) (string, error) {
	out, err := os.CreateTemp("", "harbor-ca-*.pem")
	if err != nil {
		return "", err
	}
	for _, path := range append([]string{base}, extra...) {
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			err = readErr
			break
		}
		if _, err = out.Write(append(data, '\n')); err != nil {
			break
		}
	}
	closeErr := out.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(out.Name())
		return "", err
	}
	return out.Name(), nil
}

func probe(jobs bool) error {
	path := "/api/v2.0/ping"
	if jobs {
		path = "/api/v1/stats"
	}
	// Connect only to the fixed local listener. Never use an environment proxy
	// or follow redirects with the Jobservice client certificate.
	tr := &http.Transport{DisableKeepAlives: true}
	client := &http.Client{Timeout: 5 * time.Second, Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	request := func(host string) error {
		res, err := client.Get(host + path)
		if err != nil {
			return err
		}
		defer res.Body.Close()
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
		if res.StatusCode/100 != 2 {
			return fmt.Errorf("health endpoint returned %d", res.StatusCode)
		}
		return nil
	}
	if request("http://127.0.0.1:8080") == nil {
		return nil
	}
	// As with Harbor's local curl -k probe, the service certificate is issued
	// for a service hostname rather than the fixed loopback address.
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}
	if jobs {
		key, err := tls.LoadX509KeyPair("/etc/harbor/ssl/job_service.crt", "/etc/harbor/ssl/job_service.key")
		if err != nil {
			return err
		}
		cfg.Certificates = []tls.Certificate{key}
	}
	client.Transport = &http.Transport{DisableKeepAlives: true, TLSClientConfig: cfg}
	return request("https://127.0.0.1:8443")
}
