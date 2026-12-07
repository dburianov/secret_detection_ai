// secret-scan — minimal stdlib-only CLI client for the AI Secret Detection
// service.
//
// Usage:
//
//	export SECRETSCAN_URL="https://secretscan.example.com"   # default: http://localhost:8000
//	export SECRETSCAN_TOKEN="<client token>"                 # required
//	export SECRETSCAN_CALLBACK_URL="https://ci.example/hook" # optional
//	export SECRETSCAN_CALLBACK_SECRET="<hmac secret>"        # optional
//
//	secret-scan [--no-poll] [--poll-interval 3] [--poll-timeout 600] \
//	    [--exclude PAT]... [--extra-prompt TEXT] push-file FILE [FILE...]
//	secret-scan push-folder DIR
//	secret-scan push-repo GIT_URL [--ref BRANCH] [--base-ref BASE] [--git-token TOKEN]
//	secret-scan status JOB_ID
//	secret-scan version
//
// Exit codes: 0 = scan completed without blocking findings,
//
//	1 = blocking findings detected,
//	2 = client/transport error.
//
// Note: Go's flag package requires flags BEFORE the subcommand.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const defaultURL = "http://localhost:8000"
const version = "0.0.1"

var excludedDirNames = map[string]bool{
	".git": true, "node_modules": true, "__pycache__": true, ".venv": true,
	"venv": true, "dist": true, "build": true, "coverage": true,
	"vendor": true, ".terraform": true,
}

// excludeList implements flag.Value for repeatable --exclude flags.
type excludeList []string

func (l *excludeList) String() string     { return strings.Join(*l, ",") }
func (l *excludeList) Set(v string) error { *l = append(*l, v); return nil }

type mpFile struct {
	field    string
	filename string
	data     []byte
}

type jobSummary struct {
	Status string `json:"status"`
	Report *struct {
		Status           string `json:"status"`
		BlockingFindings int    `json:"blocking_findings"`
	} `json:"report"`
}

func envOr(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func usage() {
	fmt.Fprintf(os.Stderr, `Usage: secret-scan [flags] <command> [args]

Commands:
  push-file FILE [FILE...]   upload files for scanning
  push-folder DIR            archive and upload a folder
  push-repo GIT_URL          scan a git repository by URL
  status JOB_ID              fetch a job's status/report
  version                    print client version

Flags:
`)
	flag.PrintDefaults()
}

func doRequest(client *http.Client, method, url, token string, body io.Reader, contentType string) ([]byte, error) {
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("User-Agent", "secret-scan-client/1.0 (go)")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d from %s: %s", resp.StatusCode, url, truncate(string(data), 500))
	}
	return data, nil
}

func buildMultipart(fields map[string]string, files []mpFile) (string, []byte, error) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	for name, value := range fields {
		if err := w.WriteField(name, value); err != nil {
			return "", nil, err
		}
	}
	for _, f := range files {
		part, err := w.CreateFormFile(f.field, f.filename)
		if err != nil {
			return "", nil, err
		}
		if _, err := part.Write(f.data); err != nil {
			return "", nil, err
		}
	}
	if err := w.Close(); err != nil {
		return "", nil, err
	}
	return w.FormDataContentType(), buf.Bytes(), nil
}

func optionsJSON(excludes []string, extraPrompt string) string {
	if len(excludes) == 0 && extraPrompt == "" {
		return ""
	}
	opts := map[string]interface{}{}
	if len(excludes) > 0 {
		opts["exclude_paths"] = excludes
	}
	if extraPrompt != "" {
		opts["extra_prompt"] = extraPrompt
	}
	data, err := json.Marshal(opts)
	if err != nil {
		return ""
	}
	return string(data)
}

func tarGzDirectory(dir string) ([]byte, string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, "", err
	}
	info, err := os.Stat(abs)
	if err != nil || !info.IsDir() {
		return nil, "", fmt.Errorf("directory not found: %s", dir)
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	name := filepath.Base(abs)
	err = filepath.Walk(abs, func(path string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if fi.IsDir() {
			if excludedDirNames[fi.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !fi.Mode().IsRegular() {
			return nil // skip symlinks and special files
		}
		rel, err := filepath.Rel(abs, path)
		if err != nil {
			return err
		}
		hdr, err := tar.FileInfoHeader(fi, "")
		if err != nil {
			return err
		}
		hdr.Name = filepath.ToSlash(filepath.Join(name, rel))
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(tw, f)
		return err
	})
	if err != nil {
		return nil, "", err
	}
	if err := tw.Close(); err != nil {
		return nil, "", err
	}
	if err := gz.Close(); err != nil {
		return nil, "", err
	}
	return buf.Bytes(), name, nil
}

func pushFile(client *http.Client, base, token, callbackURL, callbackSecret string,
	excludes []string, extraPrompt string, paths []string) ([]byte, error) {

	if len(paths) == 0 {
		return nil, fmt.Errorf("usage: push-file FILE [FILE...]")
	}
	var files []mpFile
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("file not found: %s", p)
		}
		files = append(files, mpFile{"files", filepath.Base(p), data})
	}
	fields := map[string]string{}
	if callbackURL != "" {
		fields["callback_url"] = callbackURL
	}
	if callbackSecret != "" {
		fields["callback_secret"] = callbackSecret
	}
	if opts := optionsJSON(excludes, extraPrompt); opts != "" {
		fields["options"] = opts
	}
	contentType, body, err := buildMultipart(fields, files)
	if err != nil {
		return nil, err
	}
	return doRequest(client, "POST", base+"/v1/scan/file", token, bytes.NewReader(body), contentType)
}

func pushFolder(client *http.Client, base, token, callbackURL, callbackSecret string,
	excludes []string, extraPrompt string, dir string) ([]byte, error) {

	data, name, err := tarGzDirectory(dir)
	if err != nil {
		return nil, err
	}
	fields := map[string]string{"filename": name + ".tar.gz"}
	if callbackURL != "" {
		fields["callback_url"] = callbackURL
	}
	if callbackSecret != "" {
		fields["callback_secret"] = callbackSecret
	}
	if opts := optionsJSON(excludes, extraPrompt); opts != "" {
		fields["options"] = opts
	}
	contentType, body, err := buildMultipart(fields, []mpFile{{"archive", name + ".tar.gz", data}})
	if err != nil {
		return nil, err
	}
	return doRequest(client, "POST", base+"/v1/scan/archive", token, bytes.NewReader(body), contentType)
}

func pushRepo(client *http.Client, base, token, callbackURL, callbackSecret string,
	excludes []string, extraPrompt string, repoURL, ref, baseRef, gitToken string) ([]byte, error) {

	payload := map[string]interface{}{"url": repoURL}
	if ref != "" {
		payload["ref"] = ref
	}
	if baseRef != "" {
		payload["base_ref"] = baseRef
	}
	if gitToken == "" {
		gitToken = os.Getenv("SECRETSCAN_GIT_TOKEN")
	}
	if gitToken != "" {
		payload["git_token"] = gitToken
	}
	if callbackURL != "" {
		payload["callback_url"] = callbackURL
	}
	if callbackSecret != "" {
		payload["callback_secret"] = callbackSecret
	}
	if opts := optionsJSON(excludes, extraPrompt); opts != "" {
		var parsed interface{}
		if err := json.Unmarshal([]byte(opts), &parsed); err == nil {
			payload["options"] = parsed
		}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return doRequest(client, "POST", base+"/v1/scan/repository", token, bytes.NewReader(body), "application/json")
}

func printIndented(data []byte) {
	var buf bytes.Buffer
	if err := json.Indent(&buf, data, "", "  "); err != nil {
		fmt.Println(string(data))
		return
	}
	fmt.Println(buf.String())
}

// finishFromJob prints the raw job JSON and maps it to an exit code:
// 0 = clean (ok/warn), 1 = blocking findings (fail), 2 = failed/unknown.
func finishFromJob(data []byte) int {
	printIndented(data)
	var job jobSummary
	if err := json.Unmarshal(data, &job); err != nil {
		fmt.Fprintln(os.Stderr, "ERROR: cannot parse job response")
		return 2
	}
	switch job.Status {
	case "completed":
		if job.Report != nil && job.Report.Status == "fail" {
			fmt.Fprintln(os.Stderr, "RESULT: blocking findings detected (exit 1)")
			return 1
		}
		fmt.Fprintln(os.Stderr, "RESULT: scan finished (status="+reportStatus(job)+")")
		return 0
	case "failed":
		fmt.Fprintln(os.Stderr, "RESULT: job failed (exit 2)")
		return 2
	default:
		fmt.Fprintln(os.Stderr, "ERROR: unexpected job status: "+job.Status)
		return 2
	}
}

func reportStatus(job jobSummary) string {
	if job.Report != nil {
		return job.Report.Status
	}
	return "?"
}

func pollJob(client *http.Client, base, token, jobID string, interval, timeout float64) int {
	deadline := time.Now().Add(time.Duration(timeout * float64(time.Second)))
	for {
		data, err := doRequest(client, "GET", base+"/v1/jobs/"+jobID, token, nil, "")
		if err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			return 2
		}
		var job jobSummary
		if err := json.Unmarshal(data, &job); err == nil {
			switch job.Status {
			case "completed", "failed":
				return finishFromJob(data)
			case "queued", "running":
				if time.Now().After(deadline) {
					fmt.Fprintf(os.Stderr, "ERROR: timed out after %.0fs waiting for %s\n", timeout, jobID)
					return 2
				}
				time.Sleep(time.Duration(interval * float64(time.Second)))
				continue
			}
		}
		return finishFromJob(data)
	}
}

func main() {
	base := envOr("SECRETSCAN_URL", defaultURL)
	token := os.Getenv("SECRETSCAN_TOKEN")
	callbackURL := os.Getenv("SECRETSCAN_CALLBACK_URL")
	callbackSecret := os.Getenv("SECRETSCAN_CALLBACK_SECRET")

	var excludes excludeList
	pollInterval := flag.Float64("poll-interval", 3.0, "seconds between status polls")
	pollTimeout := flag.Float64("poll-timeout", 600.0, "seconds to wait for a job to finish")
	noPoll := flag.Bool("no-poll", false, "print the acceptance response and exit without waiting")
	extraPrompt := flag.String("extra-prompt", "", "extra instructions appended to the system prompt")
	ref := flag.String("ref", "", "git branch/tag to scan (push-repo)")
	baseRef := flag.String("base-ref", "", "scan only files changed since this base ref (push-repo)")
	gitToken := flag.String("git-token", "", "token for private repos (push-repo; env: SECRETSCAN_GIT_TOKEN)")
	flag.Var(&excludes, "exclude", "exclude path pattern (repeatable)")
	flag.Usage = usage
	flag.Parse()

	args := flag.Args()
	if len(args) == 0 {
		usage()
		os.Exit(2)
	}
	cmd, rest := args[0], args[1:]
	if cmd == "-h" || cmd == "--help" || cmd == "help" {
		usage()
		os.Exit(0)
	}
	if cmd == "version" {
		fmt.Println("secret-scan-go", version)
		os.Exit(0)
	}
	if token == "" {
		fmt.Fprintln(os.Stderr, "ERROR: SECRETSCAN_TOKEN is not set")
		os.Exit(2)
	}

	base = strings.TrimRight(base, "/")
	client := &http.Client{Timeout: 120 * time.Second}

	var (
		data []byte
		err  error
	)
	switch cmd {
	case "push-file":
		data, err = pushFile(client, base, token, callbackURL, callbackSecret, excludes, *extraPrompt, rest)
	case "push-folder":
		if len(rest) != 1 {
			fmt.Fprintln(os.Stderr, "ERROR: usage: push-folder DIR")
			os.Exit(2)
		}
		data, err = pushFolder(client, base, token, callbackURL, callbackSecret, excludes, *extraPrompt, rest[0])
	case "push-repo":
		if len(rest) != 1 {
			fmt.Fprintln(os.Stderr, "ERROR: usage: push-repo GIT_URL")
			os.Exit(2)
		}
		data, err = pushRepo(client, base, token, callbackURL, callbackSecret, excludes, *extraPrompt,
			rest[0], *ref, *baseRef, *gitToken)
	case "status":
		if len(rest) != 1 {
			fmt.Fprintln(os.Stderr, "ERROR: usage: status JOB_ID")
			os.Exit(2)
		}
		data, err = doRequest(client, "GET", base+"/v1/jobs/"+rest[0], token, nil, "")
		if err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(2)
		}
		os.Exit(finishFromJob(data))
	case "-h", "--help", "help":
		usage()
		os.Exit(0)
	default:
		fmt.Fprintln(os.Stderr, "ERROR: unknown command: "+cmd)
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(2)
	}

	var accepted struct {
		JobID string `json:"job_id"`
	}
	if err := json.Unmarshal(data, &accepted); err != nil || accepted.JobID == "" {
		fmt.Fprintln(os.Stderr, "ERROR: no job_id in response")
		printIndented(data)
		os.Exit(2)
	}
	fmt.Fprintf(os.Stderr, "Job accepted: %s\n", accepted.JobID)
	if *noPoll {
		printIndented(data)
		os.Exit(0)
	}
	os.Exit(pollJob(client, base, token, accepted.JobID, *pollInterval, *pollTimeout))
}
