package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func keyPaths() []string {
	var out []string
	if v := os.Getenv("RLOG_KEY"); v != "" {
		out = append(out, v)
	}
	h := homeDir()
	out = append(out,
		filepath.Join(h, ".rsh", "id"),
		filepath.Join(h, ".ssh", "id_ed25519"),
	)
	return out
}

func findKeyPath() (string, error) {
	for _, p := range keyPaths() {
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			return p, nil
		}
	}
	return "", fmt.Errorf("не найден ed25519-ключ (%s)", strings.Join(keyPaths(), ", "))
}

func parseOpenSSHKey(path string) (ed25519.PrivateKey, string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "OPENSSH PRIVATE KEY" {
		return nil, "", fmt.Errorf("%s: нужен openssh ed25519 private key", path)
	}
	data := block.Bytes
	magic := []byte("openssh-key-v1\x00")
	if len(data) < len(magic) || !bytes.Equal(data[:len(magic)], magic) {
		return nil, "", fmt.Errorf("%s: не openssh-key-v1", path)
	}
	off := len(magic)
	rd := func() ([]byte, error) {
		if off+4 > len(data) {
			return nil, fmt.Errorf("truncated key")
		}
		n := int(binary.BigEndian.Uint32(data[off : off+4]))
		off += 4
		if n < 0 || off+n > len(data) {
			return nil, fmt.Errorf("truncated key blob")
		}
		s := data[off : off+n]
		off += n
		return s, nil
	}
	cipher, err := rd()
	if err != nil {
		return nil, "", err
	}
	if string(cipher) != "none" {
		return nil, "", fmt.Errorf("ключ запаролен — rlog пока не умеет such keys")
	}
	if _, err = rd(); err != nil { // kdfname
		return nil, "", err
	}
	if _, err = rd(); err != nil { // kdfopts
		return nil, "", err
	}
	if off+4 > len(data) {
		return nil, "", fmt.Errorf("truncated key header")
	}
	nkeys := binary.BigEndian.Uint32(data[off : off+4])
	off += 4
	if nkeys != 1 {
		return nil, "", fmt.Errorf("ожидается один ключ")
	}
	if _, err = rd(); err != nil { // public blob
		return nil, "", err
	}
	privBlob, err := rd()
	if err != nil {
		return nil, "", err
	}
	p := 0
	prd := func() ([]byte, error) {
		if p+4 > len(privBlob) {
			return nil, fmt.Errorf("truncated private blob")
		}
		n := int(binary.BigEndian.Uint32(privBlob[p : p+4]))
		p += 4
		if n < 0 || p+n > len(privBlob) {
			return nil, fmt.Errorf("truncated private blob field")
		}
		s := privBlob[p : p+n]
		p += n
		return s, nil
	}
	if p+8 > len(privBlob) {
		return nil, "", fmt.Errorf("bad private blob")
	}
	c1 := binary.BigEndian.Uint32(privBlob[p : p+4])
	c2 := binary.BigEndian.Uint32(privBlob[p+4 : p+8])
	p += 8
	if c1 != c2 {
		return nil, "", fmt.Errorf("bad key check")
	}
	ktype, err := prd()
	if err != nil || string(ktype) != "ssh-ed25519" {
		return nil, "", fmt.Errorf("нужен ed25519, получен %q", ktype)
	}
	pubRaw, err := prd()
	if err != nil {
		return nil, "", err
	}
	privRaw, err := prd()
	if err != nil {
		return nil, "", err
	}
	if len(pubRaw) != 32 || len(privRaw) != 64 {
		return nil, "", fmt.Errorf("bad key length")
	}
	priv := ed25519.NewKeyFromSeed(privRaw[:32])
	return priv, sshAuthorizedKey(pubRaw), nil
}

func sshAuthorizedKey(raw []byte) string {
	var buf bytes.Buffer
	name := []byte("ssh-ed25519")
	_ = binary.Write(&buf, binary.BigEndian, uint32(len(name)))
	buf.Write(name)
	_ = binary.Write(&buf, binary.BigEndian, uint32(len(raw)))
	buf.Write(raw)
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(buf.Bytes())
}

func readDeviceToken() string {
	if v := os.Getenv("RLOG_DEVICE_TOKEN"); v != "" {
		return strings.TrimSpace(v)
	}
	for _, p := range []string{deviceTokenPath(), filepath.Join(homeDir(), ".rsh", ".device_token")} {
		if b, err := os.ReadFile(p); err == nil {
			if t := strings.TrimSpace(string(b)); t != "" {
				return t
			}
		}
	}
	return ""
}

func saveDeviceToken(t string) error {
	if err := os.MkdirAll(configDir(), 0o700); err != nil {
		return err
	}
	return os.WriteFile(deviceTokenPath(), []byte(strings.TrimSpace(t)+"\n"), 0o600)
}

func promptLine(label string) string {
	fmt.Fprint(os.Stderr, label)
	s, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	return strings.TrimSpace(s)
}

func loginFlow(interactive bool) error {
	cfg := loadConfig()
	path, err := findKeyPath()
	if err != nil {
		return err
	}
	priv, pub, err := parseOpenSSHKey(path)
	if err != nil {
		return err
	}
	var totp string
	for attempt := 0; attempt < 2; attempt++ {
		ts := time.Now().Unix()
		msg := fmt.Sprintf("rival-auth-v1|%s|%d", pub, ts)
		payload := map[string]any{
			"pubkey":       pub,
			"ts":           ts,
			"sig":          hex.EncodeToString(ed25519.Sign(priv, []byte(msg))),
			"device_token": readDeviceToken(),
		}
		if totp != "" {
			payload["totp"] = totp
		}
		code, body, err := postJSON(cfg.AuthEndpoint+"/v1/auth", payload, 15*time.Second)
		if err != nil {
			return err
		}
		var ar struct {
			Token       string `json:"token"`
			Role        string `json:"role"`
			Exp         int64  `json:"exp"`
			DeviceToken string `json:"device_token"`
			Need2FA     bool   `json:"need_2fa"`
			Error       string `json:"error"`
		}
		_ = json.Unmarshal(body, &ar)
		if code == 200 && ar.Need2FA {
			if !interactive {
				return fmt.Errorf("нужна 2FA — выполни `rlog login` в интерактивном режиме")
			}
			totp = promptLine("код 2FA (или recovery-код): ")
			continue
		}
		if code != 200 || ar.Token == "" {
			e := ar.Error
			if e == "" {
				e = strings.TrimSpace(string(body))
			}
			return fmt.Errorf("auth failed (%d): %s", code, e)
		}
		a := AuthState{Token: ar.Token, Role: ar.Role, Exp: ar.Exp}
		if err := saveAuth(a); err != nil {
			return err
		}
		if ar.DeviceToken != "" {
			_ = saveDeviceToken(ar.DeviceToken)
			a.DeviceToken = ar.DeviceToken
		}
		fmt.Printf("вошёл как %s (role=%s, до %s)\n", pubComment(pub), ar.Role,
			time.Unix(ar.Exp, 0).Format("2006-01-02 15:04"))
		return nil
	}
	return fmt.Errorf("2FA не подтверждена")
}

func pubComment(pub string) string {
	fields := strings.Fields(pub)
	if len(fields) < 3 {
		return pub
	}
	return strings.Join(fields[2:], " ")
}

func postJSON(url string, payload any, timeout time.Duration) (int, []byte, error) {
	b, _ := json.Marshal(payload)
	client := &http.Client{Timeout: timeout}
	resp, err := client.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, body, nil
}
