package routes

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
)

type subItem struct {
	ID       string `json:"id"`
	Provider string `json:"provider"`
	Label    string `json:"label"`
	URL      string `json:"url"`
}

type subCacheEntry struct {
	items     []subItem
	expiresAt time.Time
}

type subProvider struct {
	name  string
	movie func(imdbID string) string
	tv    func(imdbID string, season, ep int) string
	limit int
}

var (
	subMu     sync.RWMutex
	subCache  = map[string]subCacheEntry{}
	subClient = &http.Client{Timeout: 7 * time.Second}

	reIMDbID   = regexp.MustCompile(`^tt\d{5,12}$`)
	reIMDbFind = regexp.MustCompile(`tt\d{5,12}`)
	reSRTTs  = regexp.MustCompile(`(\d{2}:\d{2}:\d{2}),(\d{3})`)
	reSExx   = regexp.MustCompile(`(?i)\bS(\d{1,2})E(\d{1,2})\b`)

	subProviders = []subProvider{
		{
			name:  "OS Pro",
			movie: func(id string) string { return fmt.Sprintf("https://opensubtitles.stremio.homes/en/ai-translated=false|from=all|auto-adjustment=false/subtitles/movie/%s.json", id) },
			tv:    func(id string, s, e int) string { return fmt.Sprintf("https://opensubtitles.stremio.homes/en/ai-translated=false|from=all|auto-adjustment=false/subtitles/series/%s:%d:%d.json", id, s, e) },
			limit: 6,
		},
		{
			name:  "OS v3",
			movie: func(id string) string { return fmt.Sprintf("https://opensubtitles-v3.strem.io/subtitles/movie/%s.json", id) },
			tv:    func(id string, s, e int) string { return fmt.Sprintf("https://opensubtitles-v3.strem.io/subtitles/series/%s:%d:%d.json", id, s, e) },
			limit: 6,
		},
		{
			name:  "SubSense",
			movie: func(id string) string { return fmt.Sprintf("https://subsense.nepiraw.com/n0r3/subtitles/movie/%s.json", id) },
			tv:    func(id string, s, e int) string { return fmt.Sprintf("https://subsense.nepiraw.com/n0r3/subtitles/series/%s:%d:%d.json", id, s, e) },
			limit: 6,
		},
	}
)

func extractIMDbID(imdbURL string) string {
	return reIMDbFind.FindString(imdbURL)
}

func parseSeasonEp(filename string) (int, int) {
	m := reSExx.FindStringSubmatch(filename)
	if len(m) != 3 {
		return 0, 0
	}
	s, _ := strconv.Atoi(m[1])
	e, _ := strconv.Atoi(m[2])
	return s, e
}

func isAllowedSubHost(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" {
		return false
	}
	h := strings.ToLower(u.Hostname())
	return strings.HasSuffix(h, ".strem.io") ||
		h == "strem.io" ||
		strings.HasSuffix(h, ".stremio.homes") ||
		h == "stremio.homes" ||
		strings.HasSuffix(h, ".nepiraw.com") ||
		h == "nepiraw.com" ||
		strings.HasSuffix(h, ".opensubtitles.org") ||
		strings.HasSuffix(h, ".opensubtitles.com")
}

func srtToVTT(srt string) string {
	srt = strings.TrimPrefix(srt, "\uFEFF")
	srt = strings.ReplaceAll(srt, "\r\n", "\n")
	srt = strings.ReplaceAll(srt, "\r", "\n")
	srt = reSRTTs.ReplaceAllString(srt, "$1.$2")
	return "WEBVTT\n\n" + strings.TrimSpace(srt) + "\n"
}

func subPrettyLabel(provider, id string, idx int) string {
	if parts := strings.Split(id, "|"); len(parts) >= 3 && strings.TrimSpace(parts[2]) != "" {
		rel := strings.TrimSpace(parts[2])
		if len(rel) > 42 {
			rel = rel[:42] + "…"
		}
		return fmt.Sprintf("%s #%d · %s", provider, idx, rel)
	}
	if strings.Contains(strings.ToLower(id), "ytssubs") {
		return fmt.Sprintf("YTS #%d", idx)
	}
	return fmt.Sprintf("%s #%d", provider, idx)
}

func querySubProvider(ctx context.Context, p subProvider, imdbID string, season, ep int) []subItem {
	endpoint := p.movie(imdbID)
	if season > 0 && ep > 0 {
		endpoint = p.tv(imdbID, season, ep)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := subClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		if resp != nil {
			_ = resp.Body.Close()
		}
		return nil
	}
	defer resp.Body.Close()

	var payload struct {
		Subtitles []struct {
			ID   string `json:"id"`
			Lang string `json:"lang"`
			URL  string `json:"url"`
		} `json:"subtitles"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&payload); err != nil {
		return nil
	}

	var out []subItem
	for _, s := range payload.Subtitles {
		lang := strings.ToLower(strings.TrimSpace(s.Lang))
		if lang != "eng" && lang != "en" && lang != "english" {
			continue
		}
		if !isAllowedSubHost(s.URL) {
			continue
		}
		n := len(out) + 1
		out = append(out, subItem{
			ID:       s.ID,
			Provider: p.name,
			Label:    subPrettyLabel(p.name, s.ID, n),
			URL:      s.URL,
		})
		if len(out) >= p.limit {
			break
		}
	}
	return out
}

func fetchENSubs(ctx context.Context, imdbID string, season, ep int) []subItem {
	if !reIMDbID.MatchString(imdbID) {
		return nil
	}
	key := fmt.Sprintf("%s:%d:%d", imdbID, season, ep)
	subMu.RLock()
	if ce, ok := subCache[key]; ok && time.Now().Before(ce.expiresAt) {
		subMu.RUnlock()
		return ce.items
	}
	subMu.RUnlock()

	results := make([][]subItem, len(subProviders))
	var wg sync.WaitGroup
	for i, p := range subProviders {
		wg.Add(1)
		go func(idx int, prov subProvider) {
			defer wg.Done()
			pctx, pcancel := context.WithTimeout(ctx, 6*time.Second)
			defer pcancel()
			results[idx] = querySubProvider(pctx, prov, imdbID, season, ep)
		}(i, p)
	}
	wg.Wait()

	seen := map[string]bool{}
	var items []subItem
	for _, list := range results {
		for _, it := range list {
			if seen[it.URL] {
				continue
			}
			seen[it.URL] = true
			items = append(items, it)
		}
	}

	ttl := 6 * time.Hour
	if len(items) == 0 {
		ttl = 20 * time.Minute
	}
	subMu.Lock()
	subCache[key] = subCacheEntry{items: items, expiresAt: time.Now().Add(ttl)}
	subMu.Unlock()
	return items
}

func getSubsSearchRoute(ctx *gin.Context) {
	imdbID := strings.TrimSpace(ctx.Query("imdb"))
	if !reIMDbID.MatchString(imdbID) {
		ctx.String(http.StatusBadRequest, "invalid imdb id")
		return
	}
	season, _ := strconv.Atoi(ctx.Query("s"))
	ep, _ := strconv.Atoi(ctx.Query("e"))
	rctx, cancel := context.WithTimeout(ctx.Request.Context(), 8*time.Second)
	defer cancel()
	items := fetchENSubs(rctx, imdbID, season, ep)
	if items == nil {
		items = []subItem{}
	}
	ctx.JSON(http.StatusOK, gin.H{"subtitles": items})
}

func getSubsVTTRoute(ctx *gin.Context) {
	rawURL := strings.TrimSpace(ctx.Query("u"))
	if !isAllowedSubHost(rawURL) {
		ctx.String(http.StatusForbidden, "forbidden subtitle host")
		return
	}
	rctx, cancel := context.WithTimeout(ctx.Request.Context(), 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodGet, rawURL, nil)
	if err != nil {
		ctx.String(http.StatusBadRequest, "bad request")
		return
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := subClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		if resp != nil {
			_ = resp.Body.Close()
		}
		ctx.String(http.StatusBadGateway, "subtitle fetch failed")
		return
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		ctx.String(http.StatusBadGateway, "subtitle read failed")
		return
	}
	ctx.Header("Cache-Control", "public, max-age=3600")
	ctx.Data(http.StatusOK, "text/vtt; charset=utf-8", []byte(srtToVTT(string(body))))
}

// resolveIMDbFallback looks up an IMDb ID via Cinemeta (zero-key) when TMDB is unreachable.
func resolveIMDbFallback(ctx context.Context, title, year string, isTV bool) string {
	title = strings.TrimSpace(title)
	if len(title) < 2 {
		return ""
	}
	kind := "movie"
	if isTV {
		kind = "series"
	}
	qURL := fmt.Sprintf("https://v3-cinemeta.strem.io/catalog/%s/top/search=%s.json", kind, url.PathEscape(title))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, qURL, nil)
	if err != nil {
		return ""
	}
	resp, err := subClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		if resp != nil {
			_ = resp.Body.Close()
		}
		return ""
	}
	defer resp.Body.Close()
	var payload struct {
		Metas []struct {
			ID          string `json:"id"`
			IMDbID      string `json:"imdb_id"`
			ReleaseInfo string `json:"releaseInfo"`
		} `json:"metas"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 512<<10)).Decode(&payload) != nil {
		return ""
	}
	first := ""
	for _, m := range payload.Metas {
		id := extractIMDbID(m.IMDbID)
		if id == "" {
			id = extractIMDbID(m.ID)
		}
		if id == "" {
			continue
		}
		if first == "" {
			first = id
		}
		if year == "" || strings.HasPrefix(m.ReleaseInfo, year) {
			return id
		}
	}
	return first
}
