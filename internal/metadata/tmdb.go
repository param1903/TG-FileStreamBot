package metadata

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

type Info struct {
	Title     string   `json:"title"`
	Year      string   `json:"year"`
	Rating    string   `json:"rating"`
	Genres    []string `json:"genres"`
	Plot      string   `json:"plot"`
	Cast      []string `json:"cast"`
	PosterURL string   `json:"poster_url"`
	IMDbURL   string   `json:"imdb_url"`
	MediaType string   `json:"media_type"` // movie | tv
}

type cacheEntry struct {
	info      *Info
	expiresAt time.Time
}

var (
	cacheMu    sync.RWMutex
	memCache   = make(map[string]cacheEntry)
	httpClient = &http.Client{Timeout: 5 * time.Second}

	reTV      = regexp.MustCompile(`(?i)\bS(\d{1,2})E(\d{1,2})\b`)
	reYear    = regexp.MustCompile(`\b(19\d{2}|20\d{2})\b`)
	reCleanup = regexp.MustCompile(`(?i)\b(2160p|1080p|720p|480p|4k|uhd|hdr10\+?|hdr|dv|dolby|atmos|bluray|bdrip|brrip|web-?dl|webrip|hdrip|dvdrip|remux|x264|x265|h\.?264|h\.?265|hevc|av1|aac|ac3|eac3|dts|ddp5\.1|truehd|10bit|8bit|proper|repack|extended|unrated|dual|hindi|english|eng|multi|esub|msubs?|yify|rarbg|amzn|nf|dsnp|hmax|atvp|jc|zee5)\b.*$`)
	reSeps    = regexp.MustCompile(`[._\-]+`)
	reSpaces  = regexp.MustCompile(`\s{2,}`)
)

// ParseTitle cleans a raw filename into a searchable title, optional year, and whether it looks like a TV episode.
func ParseTitle(filename string) (title string, year string, isTV bool) {
	base := strings.TrimSuffix(filename, filepath.Ext(filename))
	base = reSeps.ReplaceAllString(base, " ")
	if m := reTV.FindStringIndex(base); m != nil {
		isTV = true
		base = base[:m[0]]
	}
	if ym := reYear.FindString(base); ym != "" {
		year = ym
		if idx := strings.Index(base, ym); idx > 0 {
			base = base[:idx]
		}
	}
	base = reCleanup.ReplaceAllString(base, "")
	base = strings.Trim(base, " []()-_")
	base = reSpaces.ReplaceAllString(base, " ")
	return strings.TrimSpace(base), year, isTV
}

// Fetch looks up metadata from TMDB (preferred) or OMDb (fallback) with a 24h in-memory cache.
func Fetch(ctx context.Context, filename, tmdbKey, omdbKey string) *Info {
	if tmdbKey == "" && omdbKey == "" {
		return nil
	}
	title, year, isTV := ParseTitle(filename)
	if len(title) < 2 {
		return nil
	}
	cacheKey := strings.ToLower(fmt.Sprintf("%s|%s|%t", title, year, isTV))
	cacheMu.RLock()
	if ce, ok := memCache[cacheKey]; ok && time.Now().Before(ce.expiresAt) {
		cacheMu.RUnlock()
		return ce.info
	}
	cacheMu.RUnlock()

	var info *Info
	if tmdbKey != "" {
		info = fetchTMDB(ctx, title, year, isTV, tmdbKey)
	}
	if info == nil && omdbKey != "" {
		info = fetchOMDb(ctx, title, year, isTV, omdbKey)
	}

	ttl := 24 * time.Hour
	if info == nil {
		ttl = 30 * time.Second
	}
	cacheMu.Lock()
	memCache[cacheKey] = cacheEntry{info: info, expiresAt: time.Now().Add(ttl)}
	cacheMu.Unlock()
	return info
}

func httpDoRetry(ctx context.Context, req *http.Request) (*http.Response, error) {
	resp, err := httpClient.Do(req)
	if err == nil {
		return resp, nil
	}
	if ctx.Err() != nil {
		return nil, err
	}
	time.Sleep(150 * time.Millisecond)
	return httpClient.Do(req.Clone(ctx))
}

func fetchTMDB(ctx context.Context, title, year string, isTV bool, apiKey string) *Info {
	mediaType := "movie"
	if isTV {
		mediaType = "tv"
	}
	q := url.Values{}
	q.Set("api_key", apiKey)
	q.Set("query", title)
	if year != "" {
		if isTV {
			q.Set("first_air_date_year", year)
		} else {
			q.Set("year", year)
		}
	}
	searchURL := fmt.Sprintf("https://api.themoviedb.org/3/search/%s?%s", mediaType, q.Encode())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, searchURL, nil)
	if err != nil {
		return nil
	}
	resp, err := httpDoRetry(ctx, req)
	if err != nil || resp.StatusCode != http.StatusOK {
		if resp != nil {
			_ = resp.Body.Close()
		}
		return nil
	}
	defer resp.Body.Close()

	var sr struct {
		Results []struct {
			ID           int     `json:"id"`
			Title        string  `json:"title"`
			Name         string  `json:"name"`
			Overview     string  `json:"overview"`
			PosterPath   string  `json:"poster_path"`
			VoteAverage  float64 `json:"vote_average"`
			ReleaseDate  string  `json:"release_date"`
			FirstAirDate string  `json:"first_air_date"`
		} `json:"results"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&sr); err != nil || len(sr.Results) == 0 {
		return nil
	}
	top := sr.Results[0]
	info := &Info{
		Title:     top.Title,
		Plot:      top.Overview,
		MediaType: mediaType,
	}
	if info.Title == "" {
		info.Title = top.Name
	}
	date := top.ReleaseDate
	if date == "" {
		date = top.FirstAirDate
	}
	if len(date) >= 4 {
		info.Year = date[:4]
	}
	if top.VoteAverage > 0 {
		info.Rating = fmt.Sprintf("%.1f/10", top.VoteAverage)
	}
	if top.PosterPath != "" {
		info.PosterURL = "https://image.tmdb.org/t/p/w342" + top.PosterPath
	}

	// Fetch details + credits + external_ids
	detailURL := fmt.Sprintf("https://api.themoviedb.org/3/%s/%d?api_key=%s&append_to_response=credits,external_ids", mediaType, top.ID, url.QueryEscape(apiKey))
	dreq, err := http.NewRequestWithContext(ctx, http.MethodGet, detailURL, nil)
	if err == nil {
		dresp, derr := httpDoRetry(ctx, dreq)
		if derr == nil && dresp.StatusCode == http.StatusOK {
			defer dresp.Body.Close()
			var dr struct {
				Genres []struct {
					Name string `json:"name"`
				} `json:"genres"`
				Credits struct {
					Cast []struct {
						Name string `json:"name"`
					} `json:"cast"`
				} `json:"credits"`
				ExternalIDs struct {
					IMDbID string `json:"imdb_id"`
				} `json:"external_ids"`
				IMDbID string `json:"imdb_id"`
			}
			if json.NewDecoder(dresp.Body).Decode(&dr) == nil {
				for _, g := range dr.Genres {
					info.Genres = append(info.Genres, g.Name)
				}
				for i, c := range dr.Credits.Cast {
					if i >= 5 {
						break
					}
					info.Cast = append(info.Cast, c.Name)
				}
				imdb := dr.IMDbID
				if imdb == "" {
					imdb = dr.ExternalIDs.IMDbID
				}
				if imdb != "" {
					info.IMDbURL = "https://www.imdb.com/title/" + imdb + "/"
				}
			}
		} else if dresp != nil {
			_ = dresp.Body.Close()
		}
	}
	return info
}

func fetchOMDb(ctx context.Context, title, year string, isTV bool, apiKey string) *Info {
	q := url.Values{}
	q.Set("apikey", apiKey)
	q.Set("t", title)
	if year != "" {
		q.Set("y", year)
	}
	if isTV {
		q.Set("type", "series")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.omdbapi.com/?"+q.Encode(), nil)
	if err != nil {
		return nil
	}
	resp, err := httpDoRetry(ctx, req)
	if err != nil || resp.StatusCode != http.StatusOK {
		if resp != nil {
			_ = resp.Body.Close()
		}
		return nil
	}
	defer resp.Body.Close()

	var r struct {
		Response   string `json:"Response"`
		Title      string `json:"Title"`
		Year       string `json:"Year"`
		Genre      string `json:"Genre"`
		Actors     string `json:"Actors"`
		Plot       string `json:"Plot"`
		Poster     string `json:"Poster"`
		IMDbRating string `json:"imdbRating"`
		IMDbID     string `json:"imdbID"`
		Type       string `json:"Type"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil || r.Response != "True" {
		return nil
	}
	info := &Info{
		Title:     r.Title,
		Year:      r.Year,
		Plot:      r.Plot,
		MediaType: r.Type,
	}
	if r.IMDbRating != "" && r.IMDbRating != "N/A" {
		info.Rating = r.IMDbRating + "/10"
	}
	if r.Poster != "" && r.Poster != "N/A" {
		info.PosterURL = r.Poster
	}
	if r.Genre != "" && r.Genre != "N/A" {
		for _, g := range strings.Split(r.Genre, ",") {
			info.Genres = append(info.Genres, strings.TrimSpace(g))
		}
	}
	if r.Actors != "" && r.Actors != "N/A" {
		for _, a := range strings.Split(r.Actors, ",") {
			info.Cast = append(info.Cast, strings.TrimSpace(a))
		}
	}
	if r.IMDbID != "" && r.IMDbID != "N/A" {
		info.IMDbURL = "https://www.imdb.com/title/" + r.IMDbID + "/"
	}
	return info
}
