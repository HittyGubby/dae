/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package subscription

import (
	"strings"
	"testing"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

func TestResolveSubscriptionAsClash(t *testing.T) {
	profile := []byte(`
proxies:
  - name: ss-one
    type: ss
    server: 203.0.113.10
    port: 8388
    cipher: aes-128-gcm
    password: secret
  - name: vmess-ws
    type: vmess
    server: vm.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    alterId: 0
    cipher: auto
    tls: true
    servername: vm.example.com
    network: ws
    ws-opts:
      path: /ray
      headers:
        Host: vm.example.com
  - name: vless-reality
    type: vless
    server: vl.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    flow: xtls-rprx-vision
    tls: true
    servername: www.example.com
    client-fingerprint: chrome
    reality-opts:
      public-key: PUBKEY
      short-id: abcd
  - name: hy2
    type: hysteria2
    server: hy.example.com
    port: 8443
    password: pw
    sni: hy.example.com
    skip-cert-verify: true
  - name: tuic-one
    type: tuic
    server: tuic.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    password: pw
    alpn: [h3]
    congestion-controller: bbr
  - name: anytls-one
    type: anytls
    server: at.example.com
    port: 443
    password: pw
    sni: at.example.com
  - name: trojan-one
    type: trojan
    server: tj.example.com
    port: 443
    password: pw
    sni: tj.example.com
  - name: socks
    type: socks5
    server: 198.51.100.5
    port: 1080
    username: u
    password: p
  - name: reject-me
    type: reject
proxy-groups:
  - name: Proxy
    type: select
    proxies: [ss-one]
`)

	nodes, err := ResolveSubscriptionAsClash(logrus.New(), profile)
	require.NoError(t, err)
	require.Len(t, nodes, 8)

	require.True(t, strings.HasPrefix(nodes[0], "ss://"), nodes[0])
	require.True(t, strings.HasPrefix(nodes[1], "vmess://"), nodes[1])
	require.Contains(t, nodes[2], "vless://11111111-2222-3333-4444-555555555555@vl.example.com:443")
	require.Contains(t, nodes[2], "security=reality")
	require.Contains(t, nodes[2], "pbk=PUBKEY")
	require.Contains(t, nodes[2], "sid=abcd")
	require.Contains(t, nodes[3], "hysteria2://pw@hy.example.com:8443")
	require.Contains(t, nodes[3], "insecure=1")
	require.Contains(t, nodes[4], "tuic://11111111-2222-3333-4444-555555555555:pw@tuic.example.com:443")
	require.Contains(t, nodes[5], "anytls://pw@at.example.com:443")
	require.Contains(t, nodes[6], "trojan://pw@tj.example.com:443")
	require.Contains(t, nodes[7], "socks5://u:p@198.51.100.5:1080")
}

func TestResolveSubscriptionAsClashRejectsNonClash(t *testing.T) {
	_, err := ResolveSubscriptionAsClash(logrus.New(), []byte("ss://YWVzLTEyOC1nY206c2VjcmV0@203.0.113.10:8388#n"))
	require.Error(t, err)
}
