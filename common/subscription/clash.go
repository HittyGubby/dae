/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package subscription

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/sirupsen/logrus"
	"gopkg.in/yaml.v3"
)

// clashConfig is the part of a Clash/mihomo profile that carries nodes.
// Rules, groups and DNS settings belong to the client, so only proxies are read.
type clashConfig struct {
	Proxies []map[string]any `yaml:"proxies"`
}

// ResolveSubscriptionAsClash turns a Clash/mihomo subscription into share
// links. dae's dialers are built from links, so a YAML profile is translated
// rather than parsed twice: every protocol still goes through the link parser
// that already validates it.
func ResolveSubscriptionAsClash(log *logrus.Logger, b []byte) (nodes []string, err error) {
	log.Debugln("Try to resolve as clash")
	if !bytes.Contains(b, []byte("proxies:")) {
		return nil, fmt.Errorf("payload has no proxies section")
	}
	var cfg clashConfig
	if err := yaml.Unmarshal(b, &cfg); err != nil {
		return nil, fmt.Errorf("failed to unmarshal clash yaml: %w", err)
	}
	if len(cfg.Proxies) == 0 {
		return nil, fmt.Errorf("clash profile has no proxies")
	}
	for _, proxy := range cfg.Proxies {
		link, err := clashProxyToLink(proxy)
		if err != nil {
			log.Debugf("skip clash proxy %q: %v", clashStr(proxy, "name"), err)
			continue
		}
		if link == "" {
			continue
		}
		nodes = append(nodes, link)
	}
	if len(nodes) == 0 {
		return nil, fmt.Errorf("clash profile resolved to 0 usable proxies")
	}
	return nodes, nil
}

// clashProxyToLink maps one Clash proxy to the share link dae's dialers accept.
// An empty link means the entry is not a node (direct/block/reject).
func clashProxyToLink(p map[string]any) (string, error) {
	name := clashStr(p, "name")
	host := clashStr(p, "server")
	port := clashInt(p, "port")
	typ := strings.ToLower(clashStr(p, "type"))
	if typ == "" {
		return "", fmt.Errorf("missing type")
	}
	switch typ {
	case "direct", "block", "reject", "dns", "compatible":
		return "", nil
	}
	if host == "" || port <= 0 {
		return "", fmt.Errorf("missing server/port")
	}
	hostport := net.JoinHostPort(host, strconv.Itoa(port))
	insecure := clashBool(p, "skip-cert-verify")

	switch typ {
	case "ss":
		cipher := clashStr(p, "cipher")
		if cipher == "" {
			cipher = "aes-128-gcm"
		}
		password := clashStr(p, "password")
		if password == "" {
			return "", fmt.Errorf("missing password")
		}
		query := url.Values{}
		if plugin, value := clashSSPlugin(p); plugin != "" {
			query.Set("plugin", value)
		}
		userinfo := base64.RawURLEncoding.EncodeToString([]byte(cipher + ":" + password))
		u := url.URL{
			Scheme:   "ss",
			User:     url.User(userinfo),
			Host:     hostport,
			RawQuery: query.Encode(),
			Fragment: name,
		}
		return u.String(), nil

	case "vmess":
		uuid := clashStr(p, "uuid")
		if uuid == "" {
			return "", fmt.Errorf("missing uuid")
		}
		network := clashStr(p, "network")
		if network == "" {
			network = "tcp"
		}
		wsOpts := clashSub(p, "ws-opts")
		headers := clashSub(wsOpts, "headers")
		wsHost := clashStr(headers, "Host")
		if wsHost == "" {
			wsHost = clashStr(headers, "host")
		}
		vmess := map[string]any{
			"v":    "2",
			"ps":   name,
			"add":  host,
			"port": strconv.Itoa(port),
			"id":   uuid,
			"aid":  strconv.Itoa(clashInt(p, "alterId")),
			"scy":  firstNonEmpty(clashStr(p, "cipher"), "auto"),
			"net":  network,
			"type": "none",
			"host": wsHost,
			"path": clashStr(wsOpts, "path"),
		}
		if clashBool(p, "tls") {
			vmess["tls"] = "tls"
		}
		if sni := clashStr(p, "servername"); sni != "" {
			vmess["sni"] = sni
		}
		if alpn := joinStrings(clashStrSlice(p, "alpn")); alpn != "" {
			vmess["alpn"] = alpn
		}
		if fp := clashStr(p, "client-fingerprint"); fp != "" {
			vmess["fp"] = fp
		}
		if network == "grpc" {
			vmess["path"] = clashStr(clashSub(p, "grpc-opts"), "grpc-service-name")
		}
		raw, err := json.Marshal(vmess)
		if err != nil {
			return "", err
		}
		return "vmess://" + base64.StdEncoding.EncodeToString(raw), nil

	case "vless":
		uuid := clashStr(p, "uuid")
		if uuid == "" {
			return "", fmt.Errorf("missing uuid")
		}
		network := clashStr(p, "network")
		if network == "" {
			network = "tcp"
		}
		query := url.Values{}
		query.Set("encryption", "none")
		query.Set("type", network)
		if flow := clashStr(p, "flow"); flow != "" {
			query.Set("flow", flow)
		}
		reality := clashSub(p, "reality-opts")
		sni := clashStr(p, "servername")
		fp := clashStr(p, "client-fingerprint")
		switch {
		case len(reality) > 0:
			query.Set("security", "reality")
			if v := clashStr(reality, "public-key"); v != "" {
				query.Set("pbk", v)
			}
			if v := clashStr(reality, "short-id"); v != "" {
				query.Set("sid", v)
			}
			if sni != "" {
				query.Set("sni", sni)
			}
			if fp != "" {
				query.Set("fp", fp)
			}
		case clashBool(p, "tls"):
			query.Set("security", "tls")
			if sni != "" {
				query.Set("sni", sni)
			}
			if fp != "" {
				query.Set("fp", fp)
			}
		}
		if network == "ws" {
			wsOpts := clashSub(p, "ws-opts")
			headers := clashSub(wsOpts, "headers")
			if v := clashStr(wsOpts, "path"); v != "" {
				query.Set("path", v)
			}
			if v := firstNonEmpty(clashStr(headers, "Host"), clashStr(headers, "host")); v != "" {
				query.Set("host", v)
			}
		}
		if network == "grpc" {
			if v := clashStr(clashSub(p, "grpc-opts"), "grpc-service-name"); v != "" {
				query.Set("serviceName", v)
			}
		}
		if insecure {
			query.Set("allowInsecure", "1")
		}
		u := url.URL{
			Scheme:   "vless",
			User:     url.User(uuid),
			Host:     hostport,
			RawQuery: query.Encode(),
			Fragment: name,
		}
		return u.String(), nil

	case "trojan":
		password := clashStr(p, "password")
		if password == "" {
			return "", fmt.Errorf("missing password")
		}
		query := url.Values{}
		if sni := clashStr(p, "sni"); sni != "" {
			query.Set("sni", sni)
		}
		if insecure {
			query.Set("allowInsecure", "1")
		}
		if alpn := joinStrings(clashStrSlice(p, "alpn")); alpn != "" {
			query.Set("alpn", alpn)
		}
		if network := clashStr(p, "network"); network != "" && network != "tcp" {
			query.Set("type", network)
		}
		u := url.URL{
			Scheme:   "trojan",
			User:     url.User(password),
			Host:     hostport,
			RawQuery: query.Encode(),
			Fragment: name,
		}
		return u.String(), nil

	case "hysteria2", "hy2":
		password := clashStr(p, "password")
		if password == "" {
			return "", fmt.Errorf("missing password")
		}
		query := url.Values{}
		if sni := clashStr(p, "sni"); sni != "" {
			query.Set("sni", sni)
		}
		if insecure {
			query.Set("insecure", "1")
		}
		if obfs := clashStr(p, "obfs"); obfs != "" {
			query.Set("obfs", obfs)
		}
		if obfsPassword := clashStr(p, "obfs-password"); obfsPassword != "" {
			query.Set("obfs-password", obfsPassword)
		}
		u := url.URL{
			Scheme:   "hysteria2",
			User:     url.User(password),
			Host:     hostport,
			RawQuery: query.Encode(),
			Fragment: name,
		}
		return u.String(), nil

	case "tuic":
		uuid := clashStr(p, "uuid")
		password := clashStr(p, "password")
		if uuid == "" {
			return "", fmt.Errorf("missing uuid")
		}
		query := url.Values{}
		if sni := clashStr(p, "sni"); sni != "" {
			query.Set("sni", sni)
		}
		if alpn := joinStrings(clashStrSlice(p, "alpn")); alpn != "" {
			query.Set("alpn", alpn)
		}
		if v := clashStr(p, "congestion-controller"); v != "" {
			query.Set("congestion_control", v)
		}
		if v := clashStr(p, "udp-relay-mode"); v != "" {
			query.Set("udp_relay_mode", v)
		}
		if insecure {
			query.Set("allow_insecure", "1")
		}
		u := url.URL{
			Scheme:   "tuic",
			User:     url.UserPassword(uuid, password),
			Host:     hostport,
			RawQuery: query.Encode(),
			Fragment: name,
		}
		return u.String(), nil

	case "anytls":
		password := clashStr(p, "password")
		if password == "" {
			return "", fmt.Errorf("missing password")
		}
		query := url.Values{}
		if sni := clashStr(p, "sni"); sni != "" {
			query.Set("sni", sni)
		}
		if insecure {
			query.Set("insecure", "1")
		}
		u := url.URL{
			Scheme:   "anytls",
			User:     url.User(password),
			Host:     hostport,
			RawQuery: query.Encode(),
			Fragment: name,
		}
		return u.String(), nil

	case "socks5", "socks":
		u := url.URL{Scheme: "socks5", Host: hostport, Fragment: name}
		if user := clashStr(p, "username"); user != "" {
			u.User = url.UserPassword(user, clashStr(p, "password"))
		}
		return u.String(), nil

	case "http", "https":
		scheme := "http"
		if typ == "https" || clashBool(p, "tls") {
			scheme = "https"
		}
		u := url.URL{Scheme: scheme, Host: hostport, Fragment: name}
		if user := clashStr(p, "username"); user != "" {
			u.User = url.UserPassword(user, clashStr(p, "password"))
		}
		return u.String(), nil
	}

	return "", fmt.Errorf("unsupported clash type %q", typ)
}

// clashSSPlugin maps Clash's plugin/plugin-opts pair to a SIP003 plugin
// string. Unknown plugins keep their name so the link still describes the node
// and the dialer reports the unsupported plugin itself.
func clashSSPlugin(p map[string]any) (plugin, value string) {
	plugin = clashStr(p, "plugin")
	if plugin == "" {
		return "", ""
	}
	opts := clashSub(p, "plugin-opts")
	switch plugin {
	case "obfs":
		mode := firstNonEmpty(clashStr(opts, "mode"), "http")
		parts := []string{"obfs-local", "obfs=" + mode}
		if host := clashStr(opts, "host"); host != "" {
			parts = append(parts, "obfs-host="+host)
		}
		return plugin, strings.Join(parts, ";")
	case "v2ray-plugin":
		parts := []string{"v2ray-plugin", "mode=websocket"}
		if host := clashStr(opts, "host"); host != "" {
			parts = append(parts, "host="+host)
		}
		if clashBool(opts, "tls") {
			parts = append(parts, "tls")
		}
		return plugin, strings.Join(parts, ";")
	default:
		return plugin, plugin
	}
}

func clashStr(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	switch v := m[key].(type) {
	case string:
		return v
	case int:
		return strconv.Itoa(v)
	case int64:
		return strconv.FormatInt(v, 10)
	case float64:
		return strconv.Itoa(int(v))
	case bool:
		return strconv.FormatBool(v)
	default:
		return ""
	}
}

func clashInt(m map[string]any, key string) int {
	if m == nil {
		return 0
	}
	switch v := m[key].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	case string:
		n, _ := strconv.Atoi(v)
		return n
	default:
		return 0
	}
}

func clashBool(m map[string]any, key string) bool {
	if m == nil {
		return false
	}
	switch v := m[key].(type) {
	case bool:
		return v
	case string:
		return v == "true" || v == "1"
	default:
		return false
	}
}

func clashSub(m map[string]any, key string) map[string]any {
	if m == nil {
		return nil
	}
	if sub, ok := m[key].(map[string]any); ok {
		return sub
	}
	return nil
}

func clashStrSlice(m map[string]any, key string) []string {
	if m == nil {
		return nil
	}
	raw, ok := m[key].([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		if s, ok := v.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func joinStrings(values []string) string {
	return strings.Join(values, ",")
}
