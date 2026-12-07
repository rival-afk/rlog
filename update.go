package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type releaseFile struct {
	OS     string `json:"os"`
	Arch   string `json:"arch"`
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type releaseManifest struct {
	Version    string        `json:"version"`
	ReleasedAt string        `json:"released_at"`
	Endpoint   string        `json:"endpoint"`
	Files      []releaseFile `json:"files"`
}

func checkRelease(cfg Config) (releaseManifest, error) {
	var rel releaseManifest
	resp, err := http.Get(cfg.Endpoint + "/cli/version")
	if err != nil {
		return rel, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return rel, fmt.Errorf("version endpoint: HTTP %d", resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return rel, err
	}
	return rel, nil
}

func parseVer(s string) [3]int {
	var out [3]int
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	parts := strings.Split(s, ".")
	for i := 0; i < 3 && i < len(parts); i++ {
		n, _ := strconv.Atoi(parts[i])
		out[i] = n
	}
	return out
}

func newerVersion(a, b string) bool {
	x, y := parseVer(a), parseVer(b)
	for i := 0; i < 3; i++ {
		if x[i] != y[i] {
			return x[i] > y[i]
		}
	}
	return false
}

func pickReleaseFile(rel releaseManifest) *releaseFile {
	for i := range rel.Files {
		f := &rel.Files[i]
		if f.OS == runtime.GOOS && f.Arch == runtime.GOARCH {
			return f
		}
	}
	return nil
}

func maybeAutoUpdate(cfg Config, cmd string) {
	switch cmd {
	case "update", "version", "config", "uninstall", "help", "completion", "login", "whoami":
		return
	}
	if !cfg.AutoUpdate || time.Since(cfg.LastUpdateCheck) < 24*time.Hour {
		return
	}
	cfg.LastUpdateCheck = time.Now()
	_ = saveConfig(cfg)
	rel, err := checkRelease(cfg)
	if err != nil {
		return
	}
	if !newerVersion(rel.Version, version) {
		return
	}
	fmt.Fprintf(os.Stderr, "rlog: доступна версия %s (текущая %s)\n", rel.Version, version)
	if pickReleaseFile(rel) == nil {
		fmt.Fprintf(os.Stderr, "rlog: нет сборки для %s/%s\n", runtime.GOOS, runtime.GOARCH)
		return
	}
	if err := doUpdate(rel); err != nil {
		fmt.Fprintf(os.Stderr, "rlog: автообновление не удалось: %v\n", err)
		return
	}
	fmt.Fprintf(os.Stderr, "rlog: обновлён до %s\n", rel.Version)
}

func doUpdate(rel releaseManifest) error {
	f := pickReleaseFile(rel)
	if f == nil {
		return fmt.Errorf("нет сборки для %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	dir := filepath.Dir(exe)
	tmp := filepath.Join(dir, ".rlog-update-"+strconv.FormatInt(time.Now().UnixNano(), 36))
	client := &http.Client{Timeout: 120 * time.Second}
	resp, err := client.Get(f.URL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("download: HTTP %d", resp.StatusCode)
	}
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(out, h), resp.Body)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); !strings.EqualFold(got, f.SHA256) {
		os.Remove(tmp)
		return fmt.Errorf("checksum не совпал: %s != %s", got, f.SHA256)
	}
	if err := os.Rename(tmp, exe); err != nil {
		newPath := exe + ".new"
		if runtime.GOOS == "windows" {
			_ = os.Rename(tmp, newPath)
			return fmt.Errorf("Windows: закрой rlog и переименуй %s в %s", newPath, exe)
		}
		os.Remove(tmp)
		return err
	}
	return nil
}

func cmdUpdate(args []string) {
	checkOnly := false
	for _, a := range args {
		if a == "--check" || a == "-n" {
			checkOnly = true
		}
	}
	cfg := loadConfig()
	rel, err := checkRelease(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "rlog update: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("locals=%s latest=%s released=%s\n", version, rel.Version, rel.ReleasedAt)
	if checkOnly {
		if newerVersion(rel.Version, version) {
			fmt.Println("update available")
		} else {
			fmt.Println("up to date")
		}
		return
	}
	if !newerVersion(rel.Version, version) {
		fmt.Println("уже актуально")
		return
	}
	if err := doUpdate(rel); err != nil {
		fmt.Fprintf(os.Stderr, "rlog update: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("обновлён: %s -> %s\n", version, rel.Version)
	cfg.LastUpdateCheck = time.Now()
	_ = saveConfig(cfg)
}
