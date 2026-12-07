package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"
)

var version = "dev"

// На Android/Termux часто нет /etc/resolv.conf, и статический Go-бинарник
// не может резолвить домены. Используем публичные DNS как fallback.
func init() {
	if _, err := os.Stat("/etc/resolv.conf"); err == nil {
		return
	}
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			var last error
			for _, srv := range []string{"8.8.8.8:53", "1.1.1.1:53", "9.9.9.9:53"} {
				c, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "udp", srv)
				if err == nil {
					return c, nil
				}
				last = err
			}
			return nil, last
		},
	}
}

type sample struct {
	Time    time.Time         `json:"time"`
	Project string            `json:"project"`
	Auth    string            `json:"auth"`
	Level   string            `json:"level"`
	Message string            `json:"message"`
	Stack   string            `json:"stack"`
	File    string            `json:"file"`
	Line    int               `json:"line"`
	Context map[string]string `json:"context"`
}

type group struct {
	ID        string           `json:"id"`
	Level     string           `json:"level"`
	Message   string           `json:"message"`
	Count     int64            `json:"count"`
	FirstSeen time.Time        `json:"first_seen"`
	LastSeen  time.Time        `json:"last_seen"`
	Projects  map[string]int64 `json:"projects"`
	Samples   []sample         `json:"samples"`
}

type stats struct {
	Groups         int      `json:"groups"`
	Events         int64    `json:"events"`
	Projects       []string `json:"projects"`
	Bytes          int64    `json:"bytes"`
	MaxBytes       int64    `json:"max_bytes"`
	RetentionHours int      `json:"retention_hours"`
	Fuzzy          float64  `json:"fuzzy_threshold"`
}

func apiRequest(method, path string, query url.Values, payload any, allowRetry bool) []byte {
	cfg := loadConfig()
	u := cfg.Endpoint + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	var body io.Reader
	if payload != nil {
		b, _ := json.Marshal(payload)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, u, body)
	if err != nil {
		fatal(err)
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	a := loadAuth()
	if tokenValid(a) {
		req.Header.Set("Authorization", "Bearer "+a.Token)
	}
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		fatal(err)
	}
	out, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode == 401 && allowRetry && a.Token != "" {
		if err := loginFlow(false); err == nil {
			return apiRequest(method, path, query, payload, false)
		}
		fmt.Fprintln(os.Stderr, "rlog: сессия истекла — выполни `rlog login`")
		os.Exit(1)
	}
	if resp.StatusCode >= 400 {
		fmt.Fprintf(os.Stderr, "rlog: HTTP %d: %s", resp.StatusCode, out)
		os.Exit(1)
	}
	return out
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "rlog:", err)
	os.Exit(1)
}

func humanSize(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1fM", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1fK", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%dB", n)
	}
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Format("01-02 15:04:05")
}

func oneLine(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) > max {
		return string(r[:max-1]) + "…"
	}
	return s
}

func projectsLine(m map[string]int64) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return strings.Join(keys, ",")
}

func usage() {
	fmt.Print(`rlog — логи крашей и ошибок log.rival-afk.com

установка:
  curl -fsSL https://log.rival-afk.com/install.sh | sh

команды:
  rlog login                  войти через аккаунт rival-auth (SSH-ключ + 2FA)
  rlog whoami                 текущая сессия
  rlog logout                 забыть токен
  rlog stats [--json]         сводка
  rlog ls [-p] [-l] [-q] [-n] [--sort count] [--json]
  rlog get <id> [--json]      группа целиком с семплами
  rlog tail [-n 30] [-f] [-p] [-l]
  rlog send [-p проект] [-l error] <сообщение...>
  rlog config show|set <ключ> <значение>|reset
  rlog update [--check]       обновить утилиту
  rlog version                локальная и последняя версия
  rlog completion bash|zsh|fish
  rlog install                показать команду установки
  rlog uninstall              удалить утилиту и конфиг

env: RLOG_ENDPOINT, RLOG_AUTH_ENDPOINT, RLOG_HOME, RLOG_KEY,
     RLOG_TOKEN, RLOG_DEVICE_TOKEN, RLOG_PROJECT, RLOG_NO_UPDATE=1
`)
}

func main() {
	cfg := loadConfig()
	args := os.Args[1:]
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		usage()
		return
	}
	cmd := args[0]
	args = args[1:]
	maybeAutoUpdate(cfg, cmd)

	switch cmd {
	case "stats":
		fs := flag.NewFlagSet("stats", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "raw JSON")
		fs.Parse(args)
		raw := apiRequest("GET", "/api/v1/stats", nil, nil, true)
		if *asJSON {
			os.Stdout.Write(raw)
			return
		}
		var s stats
		json.Unmarshal(raw, &s)
		fmt.Printf("groups=%d events=%d disk=%s/%s retention=%dd fuzzy=%.2f projects=[%s]\n",
			s.Groups, s.Events, humanSize(s.Bytes), humanSize(s.MaxBytes),
			s.RetentionHours/24, s.Fuzzy, strings.Join(s.Projects, ","))

	case "ls":
		fs := flag.NewFlagSet("ls", flag.ExitOnError)
		var project, level, query, sortBy string
		var limit int
		asJSON := fs.Bool("json", false, "raw JSON")
		fs.StringVar(&project, "p", "", "project")
		fs.StringVar(&project, "project", "", "project")
		fs.StringVar(&level, "l", "", "level")
		fs.StringVar(&level, "level", "", "level")
		fs.StringVar(&query, "q", "", "search")
		fs.StringVar(&query, "query", "", "search")
		fs.IntVar(&limit, "n", 30, "limit")
		fs.StringVar(&sortBy, "sort", "last", "last|count")
		fs.Parse(args)
		q := url.Values{}
		if project != "" {
			q.Set("project", project)
		}
		if level != "" {
			q.Set("level", level)
		}
		if query != "" {
			q.Set("q", query)
		}
		q.Set("limit", fmt.Sprint(limit))
		q.Set("sort", sortBy)
		raw := apiRequest("GET", "/api/v1/groups", q, nil, true)
		if *asJSON {
			os.Stdout.Write(raw)
			return
		}
		var out struct {
			Groups []group `json:"groups"`
		}
		json.Unmarshal(raw, &out)
		if len(out.Groups) == 0 {
			fmt.Println("нет логов")
			return
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tLVL\tCOUNT\tLAST\tPROJECTS\tMESSAGE")
		for _, g := range out.Groups {
			fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%s\t%s\n",
				g.ID, g.Level, g.Count, fmtTime(g.LastSeen),
				oneLine(projectsLine(g.Projects), 30), oneLine(g.Message, 90))
		}
		w.Flush()

	case "get":
		fs := flag.NewFlagSet("get", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "raw JSON")
		fs.Parse(args)
		if fs.NArg() != 1 {
			fmt.Fprintln(os.Stderr, "нужен id: rlog get <id>")
			os.Exit(2)
		}
		id := fs.Arg(0)
		raw := apiRequest("GET", "/api/v1/group/"+url.PathEscape(id), nil, nil, true)
		if *asJSON {
			os.Stdout.Write(raw)
			return
		}
		var g group
		json.Unmarshal(raw, &g)
		fmt.Printf("%s  %s  count=%d  first=%s  last=%s  projects=[%s]\n",
			g.ID, g.Level, g.Count, fmtTime(g.FirstSeen), fmtTime(g.LastSeen), projectsLine(g.Projects))
		fmt.Printf("message: %s\n", g.Message)
		for i, s := range g.Samples {
			fmt.Printf("\n--- sample %d: %s [%s] %s", i+1, fmtTime(s.Time), s.Project, s.Level)
			if s.Auth != "" {
				fmt.Printf(" by %s", s.Auth)
			}
			fmt.Println(" ---")
			fmt.Println(s.Message)
			if s.Stack != "" {
				fmt.Println(s.Stack)
			}
			if s.File != "" {
				fmt.Printf("  at %s:%d\n", s.File, s.Line)
			}
			for k, v := range s.Context {
				fmt.Printf("  %s=%s\n", k, v)
			}
		}

	case "tail":
		fs := flag.NewFlagSet("tail", flag.ExitOnError)
		var project, level string
		var n int
		var follow bool
		fs.StringVar(&project, "p", "", "project")
		fs.StringVar(&project, "project", "", "project")
		fs.StringVar(&level, "l", "", "level")
		fs.StringVar(&level, "level", "", "level")
		fs.IntVar(&n, "n", 30, "count")
		fs.BoolVar(&follow, "f", false, "follow")
		fs.Parse(args)
		q := url.Values{"limit": {"100"}}
		if project != "" {
			q.Set("project", project)
		}
		if level != "" {
			q.Set("level", level)
		}
		seen := map[string]bool{}
		printNew := func() {
			raw := apiRequest("GET", "/api/v1/groups", q, nil, true)
			var out struct {
				Groups []group `json:"groups"`
			}
			json.Unmarshal(raw, &out)
			all := make([]sample, 0)
			for _, g := range out.Groups {
				for _, s := range g.Samples {
					sig := g.ID + "|" + s.Time.Format(time.RFC3339Nano) + "|" + s.Message
					if !seen[sig] {
						all = append(all, s)
						seen[sig] = true
					}
				}
			}
			sort.Slice(all, func(i, j int) bool { return all[i].Time.After(all[j].Time) })
			if len(all) > n {
				all = all[:n]
			}
			for i := len(all) - 1; i >= 0; i-- {
				s := all[i]
				fmt.Printf("%s  [%s]  %-16s %s\n", fmtTime(s.Time), s.Level, s.Project, oneLine(s.Message, 160))
			}
		}
		printNew()
		if follow {
			for {
				time.Sleep(2 * time.Second)
				printNew()
			}
		}

	case "send":
		if len(args) < 1 {
			fmt.Fprintln(os.Stderr, "использование: rlog send [-p проект] [-l уровень] <сообщение...>")
			os.Exit(2)
		}
		fs := flag.NewFlagSet("send", flag.ExitOnError)
		var project, level string
		fs.StringVar(&project, "p", cfg.Project, "project")
		fs.StringVar(&project, "project", cfg.Project, "project")
		fs.StringVar(&level, "l", "error", "level")
		fs.StringVar(&level, "level", "error", "level")
		fs.Parse(args)
		rest := fs.Args()
		if len(rest) >= 2 && isLevel(rest[1]) {
			project, level = rest[0], rest[1]
			rest = rest[2:]
		}
		if project == "" {
			project = "unknown"
		}
		if len(rest) == 0 {
			fmt.Fprintln(os.Stderr, "пустое сообщение")
			os.Exit(2)
		}
		resp := apiRequest("POST", "/api/v1/ingest", nil, map[string]any{
			"project": project,
			"level":   level,
			"message": strings.Join(rest, " "),
		}, true)
		os.Stdout.Write(resp)

	case "login":
		if err := loginFlow(true); err != nil {
			fmt.Fprintln(os.Stderr, "rlog login:", err)
			os.Exit(1)
		}
	case "logout":
		if err := os.Remove(authPath()); err != nil && !os.IsNotExist(err) {
			fatal(err)
		}
		fmt.Println("токен удалён")
	case "whoami":
		raw := apiRequest("GET", "/api/v1/whoami", nil, nil, true)
		os.Stdout.Write(raw)

	case "config":
		cmdConfig(args)
	case "update":
		cmdUpdate(args)
	case "version":
		rel, err := checkRelease(cfg)
		if err != nil {
			fmt.Printf("local=%s (не удалось получить latest: %v)\n", version, err)
			return
		}
		fmt.Printf("local=%s latest=%s\n", version, rel.Version)
	case "install":
		fmt.Println("curl -fsSL https://log.rival-afk.com/install.sh | sh")
	case "completion":
		cmdCompletion(args)
	case "uninstall":
		exe, _ := os.Executable()
		if p, err := filepath.EvalSymlinks(exe); err == nil {
			exe = p
		}
		_ = os.RemoveAll(configDir())
		_ = os.Remove(exe)
		fmt.Printf("удалены %s и %s\n", exe, configDir())
	default:
		fmt.Fprintf(os.Stderr, "неизвестная команда %q\n\n", cmd)
		usage()
		os.Exit(2)
	}
}

func isLevel(s string) bool {
	switch strings.ToLower(s) {
	case "debug", "info", "warn", "warning", "error", "fatal", "panic", "crash":
		return true
	}
	return false
}

func cmdConfig(args []string) {
	cfg := loadConfig()
	if len(args) == 0 || args[0] == "show" {
		b, _ := json.MarshalIndent(map[string]any{
			"endpoint": cfg.Endpoint,
			"auth_endpoint": cfg.AuthEndpoint,
			"project": cfg.Project,
			"auto_update": cfg.AutoUpdate,
			"last_update_check": cfg.LastUpdateCheck,
			"config": configPath(),
			"auth": authPath(),
		}, "", "  ")
		os.Stdout.Write(append(b, '\n'))
		return
	}
	if args[0] == "reset" {
		_ = os.Remove(configPath())
		fmt.Println("конфиг сброшен")
		return
	}
	if args[0] == "set" && len(args) >= 3 {
		switch args[1] {
		case "endpoint":
			cfg.Endpoint = trimSlash(args[2])
		case "auth_endpoint":
			cfg.AuthEndpoint = trimSlash(args[2])
		case "project":
			cfg.Project = args[2]
		case "auto-update", "auto_update":
			cfg.AutoUpdate = strings.EqualFold(args[2], "true") || args[2] == "1"
		default:
			fmt.Fprintf(os.Stderr, "неизвестный ключ %q\n", args[1])
			os.Exit(2)
		}
		if err := saveConfig(cfg); err != nil {
			fatal(err)
		}
		fmt.Println("сохранено")
		return
	}
	fmt.Fprintln(os.Stderr, "config show | config set <endpoint|auth_endpoint|project|auto-update> <value> | config reset")
	os.Exit(2)
}

func cmdCompletion(args []string) {
	shell := "bash"
	if len(args) > 0 {
		shell = args[0]
	}
	switch shell {
	case "bash":
		fmt.Print(`_rlog(){ local cur=${COMP_WORDS[COMP_CWORD]}; COMPREPLY=($(compgen -W "login whoami logout stats ls get tail send config update version install uninstall completion help" -- "$cur")); }; complete -F _rlog rlog
`)
	case "zsh":
		fmt.Print(`#compdef rlog
compdef '_arguments "1: :(login whoami logout stats ls get tail send config update version install uninstall completion help)"' rlog
`)
	case "fish":
		fmt.Print(`complete -c rlog -f -a 'login whoami logout stats ls get tail send config update version install uninstall completion help'
`)
	default:
		fmt.Fprintln(os.Stderr, "completion bash|zsh|fish")
		os.Exit(2)
	}
}
