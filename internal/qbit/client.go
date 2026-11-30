// Package qbit is a minimal qBittorrent Web API client used to add, inspect,
// and manage torrents.
package qbit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Torrent represents a qBittorrent torrent entry.
type Torrent struct {
	Name        string  `json:"name"`
	Hash        string  `json:"hash"`
	Progress    float64 `json:"progress"`
	State       string  `json:"state"`
	TotalSize   int64   `json:"total_size"`
	DLSpeed     int64   `json:"dlspeed"`
	ETA         int     `json:"eta"`
	SavePath    string  `json:"save_path"`
	ContentPath string  `json:"content_path"`
}

// TorrentFile represents a file within a torrent.
type TorrentFile struct {
	Name     string  `json:"name"`
	Size     int64   `json:"size"`
	Progress float64 `json:"progress"` // 0.0–1.0 from qBittorrent
	Priority int     `json:"priority"`
	Index    int     `json:"index"`
}

// Client is a qBittorrent API client. Auth is either a session cookie
// (username/password) or a Bearer API key (qBittorrent ≥ 5.2).
type Client struct {
	mu            sync.Mutex
	client        *http.Client
	baseURL       string
	user          string
	pass          string
	apiKey        string
	authenticated bool
}

// New creates a cookie-auth qBittorrent client.
func New(baseURL, user, pass string) *Client {
	return newClient(baseURL, user, pass, "")
}

// NewWithAPIKey creates a Bearer-auth client (qBittorrent ≥ 5.2 WebAPI).
// See https://github.com/qbittorrent/qBittorrent/wiki/API-Key-Authentication-(≥v5.2.0)
func NewWithAPIKey(baseURL, apiKey string) *Client {
	return newClient(baseURL, "", "", apiKey)
}

func newClient(baseURL, user, pass, apiKey string) *Client {
	jar, _ := cookiejar.New(nil)
	return &Client{
		client: &http.Client{
			Jar:     jar,
			Timeout: 15 * time.Second,
		},
		baseURL: strings.TrimRight(baseURL, "/"),
		user:    user,
		pass:    pass,
		apiKey:  apiKey,
	}
}

// Login authenticates with qBittorrent.
func (c *Client) Login() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.login()
}

func (c *Client) login() bool {
	if c.apiKey != "" {
		return c.probeAPIKey()
	}
	data := url.Values{
		"username": {c.user},
		"password": {c.pass},
	}
	resp, err := c.client.PostForm(c.baseURL+"/api/v2/auth/login", data)
	if err != nil {
		slog.Error("qBittorrent login failed", "error", err)
		return false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	// qBittorrent <= 5.1 replies 200 with "Ok." on success and 200 with
	// "Fails." on bad credentials, so a bare 2xx status is not proof of
	// authentication. qBittorrent >= 5.2 replies 204 with an empty body on
	// success and 401 on bad credentials.
	c.authenticated = string(body) == "Ok." ||
		(resp.StatusCode == http.StatusNoContent && len(body) == 0)
	return c.authenticated
}

// probeAPIKey checks Bearer auth against a non-auth endpoint. API keys must
// not call /auth/login (rejected by qBittorrent).
func (c *Client) probeAPIKey() bool {
	req, err := http.NewRequest("GET", c.baseURL+"/api/v2/app/version", nil)
	if err != nil {
		slog.Error("qBittorrent API key probe failed", "error", err)
		c.authenticated = false
		return false
	}
	c.setAuth(req)
	resp, err := c.client.Do(req)
	if err != nil {
		slog.Error("qBittorrent API key probe failed", "error", err)
		c.authenticated = false
		return false
	}
	defer resp.Body.Close()
	c.authenticated = is2xx(resp.StatusCode)
	if !c.authenticated {
		slog.Error("qBittorrent API key rejected", "status", resp.StatusCode)
	}
	return c.authenticated
}

func (c *Client) setAuth(req *http.Request) {
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}
}

// canReauth reports whether a 403 is worth a second attempt. A session cookie
// expires, so logging in again and retrying can succeed. A Bearer key does
// not: it is fixed for the life of the process, so the retry re-sends the same
// rejected key and the only thing it produces is a second error line. The
// watcher polls every 30s, which turns one mistyped key into thousands of
// ERROR lines a day and buries the failures that matter.
func (c *Client) canReauth() bool {
	return c.apiKey == ""
}

func (c *Client) postForm(path string, data url.Values) (*http.Response, error) {
	req, err := http.NewRequest("POST", c.baseURL+path, strings.NewReader(data.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	c.setAuth(req)
	return c.client.Do(req)
}

// is2xx reports whether an HTTP status code indicates success. qBittorrent
// >= 5.2 returns 204 instead of 200 for responses with no body, so exact
// comparisons against 200 break against newer versions.
func is2xx(code int) bool {
	return code >= 200 && code < 300
}

const maxLogBody = 256

func logBody(body []byte) string {
	s := strings.TrimSpace(string(body))
	if len(s) <= maxLogBody {
		return s
	}
	return s[:maxLogBody] + "…"
}

// addAccepted reports whether a torrents/add response indicates the torrent
// was accepted. qBittorrent <= 5.1 replies 200 with a plain "Ok." body
// ("Fails." on error); qBittorrent >= 5.2 replies with a JSON body like
// {"added_torrent_ids":[...],"success_count":1,"pending_count":0,
// "failure_count":0} and uses 409 for rejected requests.
func addAccepted(statusCode int, body []byte) bool {
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "Ok." {
		return true
	}
	if !is2xx(statusCode) {
		return false
	}
	var result struct {
		SuccessCount *int `json:"success_count"`
		PendingCount *int `json:"pending_count"`
	}
	if err := json.Unmarshal(body, &result); err == nil && result.SuccessCount != nil {
		accepted := *result.SuccessCount
		if result.PendingCount != nil {
			accepted += *result.PendingCount
		}
		return accepted > 0
	}
	// 2xx with an empty non-JSON body (e.g. a bare 204): nothing indicates
	// failure, so treat it as accepted.
	return trimmed == ""
}

func (c *Client) ensureAuth() {
	if !c.authenticated {
		c.login()
	}
}

// AddTorrent adds a torrent to qBittorrent.
func (c *Client) AddTorrent(torrentURL, title, savePath, category string) bool {
	return c.AddTorrentOpts(torrentURL, title, savePath, category, false)
}

// logSafeURL keeps a URL usable in a log line without leaking the API key that
// Prowlarr puts in the query string of every download link.
func logSafeURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "<unparsable>"
	}
	return u.Scheme + "://" + u.Host + u.Path
}

// resolveSource turns a download URL into something qBittorrent can consume.
//
// Prowlarr answers magnet-only indexers (1337x, TorrentDownload, ...) with a 301
// whose Location is a magnet: URI. qBittorrent's urls= parameter does not follow
// that redirect: the request is accepted, the torrent is reported as pending, and
// it is then dropped, so the grab silently never starts. Sonarr handles the same
// case by following the hops itself and switching to its magnet flow when the
// redirect target is a magnet, which is what this does.
//
// Returns either a magnet URI, or the raw .torrent bytes for a multipart upload,
// or neither when the source cannot be read.
func (c *Client) resolveSource(rawURL string) (string, []byte) {
	if strings.HasPrefix(strings.ToLower(rawURL), "magnet:") {
		return rawURL, nil
	}
	noRedirect := &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	current := rawURL
	for hop := 0; hop < maxSourceHops; hop++ {
		req, err := http.NewRequest(http.MethodGet, current, nil)
		if err != nil {
			return "", nil
		}
		resp, err := noRedirect.Do(req)
		if err != nil {
			slog.Warn("torrent source fetch failed", "url", logSafeURL(current), "error", err)
			return "", nil
		}
		loc := resp.Header.Get("Location")
		if resp.StatusCode >= 300 && resp.StatusCode < 400 && loc != "" {
			resp.Body.Close()
			if strings.HasPrefix(strings.ToLower(loc), "magnet:") {
				// Indexers HTML-escape the ampersands between trackers.
				slog.Info("torrent source redirected to magnet", "hop", hop+1)
				return html.UnescapeString(loc), nil
			}
			base, err := url.Parse(current)
			if err != nil {
				return "", nil
			}
			next, err := base.Parse(loc)
			if err != nil {
				return "", nil
			}
			current = next.String()
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxSourceBytes))
		resp.Body.Close()
		if err != nil {
			return "", nil
		}
		// A bencoded .torrent always starts with the dict marker 'd'.
		if len(body) > 0 && body[0] == 'd' {
			return "", body
		}
		slog.Warn("torrent source was neither a magnet nor a .torrent",
			"url", logSafeURL(current), "status", resp.StatusCode, "bytes", len(body))
		return "", nil
	}
	slog.Warn("torrent source exceeded redirect limit", "url", logSafeURL(rawURL))
	return "", nil
}

const (
	// maxSourceHops bounds redirect chasing so a redirect loop cannot hang a grab.
	maxSourceHops = 5
	// maxSourceBytes caps the .torrent we are willing to hold in memory.
	maxSourceBytes = 8 << 20
)

// postAdd sends torrents/add as a form (url or magnet) or as a multipart upload
// when the .torrent bytes were fetched up front.
func (c *Client) postAdd(data url.Values, torrentFile []byte) (*http.Response, error) {
	if torrentFile == nil {
		return c.postForm("/api/v2/torrents/add", data)
	}
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	part, err := w.CreateFormFile("torrents", "release.torrent")
	if err != nil {
		return nil, err
	}
	if _, err := part.Write(torrentFile); err != nil {
		return nil, err
	}
	for k := range data {
		if err := w.WriteField(k, data.Get(k)); err != nil {
			return nil, err
		}
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost, c.baseURL+"/api/v2/torrents/add", &buf)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", w.FormDataContentType())
	c.setAuth(req)
	return c.client.Do(req)
}

// AddTorrentOpts adds a torrent. When hold is true no payload downloads until
// the caller starts it, so file priorities can be set first. A magnet has to run
// to fetch its metadata - added stopped it reports no files, indefinitely - so it
// is added running and stops itself once metadata arrives (qBittorrent 4.5+). A
// .torrent already carries its metadata and that stop condition would never
// fire, so it is added stopped.
func (c *Client) AddTorrentOpts(torrentURL, title, savePath, category string, hold bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ensureAuth()

	source, torrentFile := c.resolveSource(torrentURL)
	if source == "" && torrentFile == nil {
		// Could not read the source ourselves: a private tracker, an unreachable
		// indexer, or a host only the download client can reach. Handing the URL
		// over unchanged is what happened before this change and still works for
		// links that really do serve a .torrent.
		slog.Warn("could not resolve torrent source, passing the URL to qBittorrent unchanged", "title", title)
		source = torrentURL
	}
	sourceKind := "file"
	if torrentFile == nil {
		sourceKind = "url"
	}

	data := url.Values{
		"savepath": {savePath},
		"category": {category},
	}
	if source != "" {
		data.Set("urls", source)
	}
	if hold {
		if strings.HasPrefix(strings.ToLower(source), "magnet:") {
			data.Set("stopCondition", "MetadataReceived")
		} else {
			// qBittorrent ≤4.x uses paused; ≥5 prefers stopped. Send both.
			data.Set("paused", "true")
			data.Set("stopped", "true")
		}
	}
	resp, err := c.postAdd(data, torrentFile)
	if err != nil {
		slog.Error("qBittorrent add torrent failed", "error", err, "source", sourceKind)
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode == 403 && c.canReauth() {
		c.login()
		resp2, err := c.postAdd(data, torrentFile)
		if err != nil {
			return false
		}
		defer resp2.Body.Close()
		body, _ := io.ReadAll(resp2.Body)
		ok := addAccepted(resp2.StatusCode, body)
		if !ok {
			slog.Warn("qBittorrent add rejected", "status", resp2.StatusCode, "body", logBody(body), "source", sourceKind)
		}
		return ok
	}
	body, _ := io.ReadAll(resp.Body)
	ok := addAccepted(resp.StatusCode, body)
	if !ok {
		slog.Warn("qBittorrent add rejected", "status", resp.StatusCode, "body", logBody(body), "source", sourceKind)
	}
	return ok
}

// filePriorityBatch caps the indexes in one filePrio request. A shared archive
// holds thousands of files, and one oversized request can outlast the client
// timeout while qBittorrent is still applying it.
const filePriorityBatch = 1000

// SetFilePriority sets the download priority for the given file indexes.
// Priority 0 skips the file; 1 is normal.
func (c *Client) SetFilePriority(hash string, indexes []int, priority int) bool {
	if hash == "" {
		return false
	}
	if len(indexes) == 0 {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ensureAuth()

	for start := 0; start < len(indexes); start += filePriorityBatch {
		batch := indexes[start:min(start+filePriorityBatch, len(indexes))]
		ids := make([]string, len(batch))
		for i, idx := range batch {
			ids[i] = fmt.Sprintf("%d", idx)
		}
		data := url.Values{
			"hash":     {hash},
			"id":       {strings.Join(ids, "|")},
			"priority": {fmt.Sprintf("%d", priority)},
		}
		status := c.postWithReauth("/api/v2/torrents/filePrio", data)
		if !is2xx(status) {
			slog.Warn("qBittorrent filePrio failed", "hash", hash, "status", status, "count", len(batch), "priority", priority)
			return false
		}
	}
	return true
}

// RenameTorrent sets the display name of a torrent in qBittorrent.
func (c *Client) RenameTorrent(hash, name string) bool {
	if hash == "" || strings.TrimSpace(name) == "" {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ensureAuth()

	data := url.Values{
		"hash": {hash},
		"name": {name},
	}
	status := c.postWithReauth("/api/v2/torrents/rename", data)
	if !is2xx(status) {
		slog.Warn("qBittorrent rename failed", "hash", hash, "name", name, "status", status)
		return false
	}
	return true
}

// StartTorrent resumes a stopped/paused torrent.
func (c *Client) StartTorrent(hash string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ensureAuth()

	data := url.Values{"hashes": {hash}}
	status := c.postWithReauth("/api/v2/torrents/start", data)
	if status == http.StatusNotFound {
		status = c.postWithReauth("/api/v2/torrents/resume", data)
	}
	return is2xx(status)
}

// GetTorrents returns torrents, optionally filtered by category. An error means
// the client could not be read, which is a different answer from it holding
// nothing: a caller acting on absence has to tell the two apart.
func (c *Client) GetTorrents(category string) ([]Torrent, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ensureAuth()

	u := c.baseURL + "/api/v2/torrents/info"
	if category != "" {
		u += "?category=" + url.QueryEscape(category)
	}
	return c.doGetJSON(u)
}

// GetTorrentFiles returns the file list for a torrent. A nil return means the
// list could not be read, which callers cannot tell apart from a torrent that
// reports no files - so every exit that loses the answer says so in the log.
// Callers deciding what to keep on disk must treat nil as "unknown", not as
// "nothing was selected".
func (c *Client) GetTorrentFiles(hash string) []TorrentFile {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ensureAuth()

	u := fmt.Sprintf("%s/api/v2/torrents/files?hash=%s", c.baseURL, hash)
	resp, err := c.doGet(u)
	if err != nil {
		slog.Error("qBittorrent file list unreadable", "hash", hash, "error", err)
		return nil
	}
	defer resp.Body.Close()

	if resp.StatusCode == 403 {
		c.login()
		resp2, err := c.doGet(u)
		if err != nil {
			slog.Error("qBittorrent file list unreadable after reauth", "hash", hash, "error", err)
			return nil
		}
		defer resp2.Body.Close()
		if !is2xx(resp2.StatusCode) {
			slog.Error("qBittorrent file list rejected after reauth", "hash", hash, "status", resp2.StatusCode)
			return nil
		}
		return decodeTorrentFiles(hash, resp2.Body)
	}
	if !is2xx(resp.StatusCode) {
		slog.Error("qBittorrent file list rejected", "hash", hash, "status", resp.StatusCode)
		return nil
	}
	return decodeTorrentFiles(hash, resp.Body)
}

// decodeTorrentFiles keeps a malformed body from reaching a caller as an empty
// selection, which would read as "the user wanted none of this".
func decodeTorrentFiles(hash string, body io.Reader) []TorrentFile {
	var files []TorrentFile
	if err := json.NewDecoder(body).Decode(&files); err != nil {
		slog.Error("qBittorrent file list undecodable", "hash", hash, "error", err)
		return nil
	}
	return files
}

// DeleteTorrent deletes a torrent from qBittorrent.
func (c *Client) DeleteTorrent(hash string, deleteFiles bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ensureAuth()

	delStr := "false"
	if deleteFiles {
		delStr = "true"
	}
	data := url.Values{
		"hashes":      {hash},
		"deleteFiles": {delStr},
	}
	resp, err := c.postForm("/api/v2/torrents/delete", data)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode == 403 && c.canReauth() {
		c.login()
		resp2, err := c.postForm("/api/v2/torrents/delete", data)
		if err != nil {
			return false
		}
		defer resp2.Body.Close()
		return is2xx(resp2.StatusCode)
	}
	return is2xx(resp.StatusCode)
}

// StopTorrent halts a torrent, leaving it and its data in the client.
func (c *Client) StopTorrent(hash string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ensureAuth()

	data := url.Values{"hashes": {hash}}
	// qBittorrent >= 5.0 calls this endpoint stop; earlier versions only
	// have pause, and answer 404 for stop.
	status := c.postWithReauth("/api/v2/torrents/stop", data)
	if status == http.StatusNotFound {
		status = c.postWithReauth("/api/v2/torrents/pause", data)
	}
	return is2xx(status)
}

// postWithReauth posts a form, retrying once with a fresh session if the
// cookie has expired, and returns 0 if the request could not be made.
// Callers hold c.mu.
func (c *Client) postWithReauth(path string, data url.Values) int {
	resp, err := c.postForm(path, data)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !c.canReauth() {
		return resp.StatusCode
	}
	c.login()
	resp2, err := c.postForm(path, data)
	if err != nil {
		return 0
	}
	defer resp2.Body.Close()
	return resp2.StatusCode
}

func (c *Client) doGet(u string) (*http.Response, error) {
	req, err := http.NewRequest("GET", u, nil)
	if err != nil {
		return nil, err
	}
	c.setAuth(req)
	return c.client.Do(req)
}

func (c *Client) doGetJSON(u string) ([]Torrent, error) {
	resp, err := c.doGet(u)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == 403 {
		c.login()
		resp2, err := c.doGet(u)
		if err != nil {
			return nil, err
		}
		defer resp2.Body.Close()
		if !is2xx(resp2.StatusCode) {
			return nil, fmt.Errorf("HTTP %d", resp2.StatusCode)
		}
		var torrents []Torrent
		err = json.NewDecoder(resp2.Body).Decode(&torrents)
		return torrents, err
	}
	if !is2xx(resp.StatusCode) {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var torrents []Torrent
	err = json.NewDecoder(resp.Body).Decode(&torrents)
	return torrents, err
}
