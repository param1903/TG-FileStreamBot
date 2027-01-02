package routes

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"EverythingSuckz/fsb/config"

	"github.com/gin-gonic/gin"
)

type audioTrack struct {
	Index    int    `json:"index"`
	Codec    string `json:"codec"`
	Channels int    `json:"channels"`
	Lang     string `json:"lang"`
	Label    string `json:"label"`
}

type audioCacheEntry struct {
	tracks    []audioTrack
	duration  float64
	expiresAt time.Time
}

var (
	audioMu    sync.RWMutex
	audioCache = map[string]audioCacheEntry{}

	audioLangNames = map[string]string{
		"eng": "English", "en": "English",
		"hin": "Hindi", "hi": "Hindi",
		"tam": "Tamil", "ta": "Tamil",
		"tel": "Telugu", "te": "Telugu",
		"mal": "Malayalam", "ml": "Malayalam",
		"kan": "Kannada", "kn": "Kannada",
		"ben": "Bengali", "bn": "Bengali",
		"mar": "Marathi", "mr": "Marathi",
		"jpn": "Japanese", "ja": "Japanese",
		"kor": "Korean", "ko": "Korean",
		"spa": "Spanish", "es": "Spanish",
		"fre": "French", "fra": "French", "fr": "French",
		"ger": "German", "deu": "German", "de": "German",
		"ita": "Italian", "it": "Italian",
		"rus": "Russian", "ru": "Russian",
		"chi": "Chinese", "zho": "Chinese", "zh": "Chinese",
		"por": "Portuguese", "pt": "Portuguese",
		"ara": "Arabic", "ar": "Arabic",
		"und": "Track",
	}
)

func audioLabel(idx int, lang, codec string, ch int) string {
	name := audioLangNames[strings.ToLower(strings.TrimSpace(lang))]
	if name == "" {
		if lang != "" {
			name = strings.ToUpper(lang)
		} else {
			name = fmt.Sprintf("Track %d", idx+1)
		}
	} else if name == "Track" {
		name = fmt.Sprintf("Track %d", idx+1)
	}
	chStr := ""
	if ch > 0 {
		chStr = fmt.Sprintf(" %dch", ch)
	}
	return fmt.Sprintf("%s (%s%s)", name, strings.ToUpper(codec), chStr)
}

func fsbLocalStreamURL(messageID, hash string) string {
	port := config.ValueOf.Port
	if port <= 0 {
		port = 8080
	}
	return fmt.Sprintf("http://127.0.0.1:%d/stream/%s?hash=%s", port, url.PathEscape(messageID), url.QueryEscape(hash))
}

func probeAudioTracks(ctx context.Context, messageID, hash string) ([]audioTrack, float64) {
	cacheKey := messageID + ":" + hash
	audioMu.RLock()
	if ce, ok := audioCache[cacheKey]; ok && time.Now().Before(ce.expiresAt) {
		audioMu.RUnlock()
		return ce.tracks, ce.duration
	}
	audioMu.RUnlock()

	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(pctx, "ffprobe",
		"-v", "quiet",
		"-print_format", "json",
		"-show_format",
		"-show_streams",
		"-select_streams", "a",
		fsbLocalStreamURL(messageID, hash),
	).Output()
	if err != nil {
		return nil, 0
	}
	var payload struct {
		Format struct {
			Duration string `json:"duration"`
		} `json:"format"`
		Streams []struct {
			CodecName string            `json:"codec_name"`
			Channels  int               `json:"channels"`
			Tags      map[string]string `json:"tags"`
		} `json:"streams"`
	}
	if json.Unmarshal(out, &payload) != nil {
		return nil, 0
	}
	dur, _ := strconv.ParseFloat(payload.Format.Duration, 64)
	tracks := make([]audioTrack, 0, len(payload.Streams))
	for i, s := range payload.Streams {
		lang := ""
		if s.Tags != nil {
			lang = s.Tags["language"]
		}
		tracks = append(tracks, audioTrack{
			Index:    i,
			Codec:    s.CodecName,
			Channels: s.Channels,
			Lang:     lang,
			Label:    audioLabel(i, lang, s.CodecName, s.Channels),
		})
	}
	ttl := 24 * time.Hour
	if len(tracks) == 0 {
		ttl = 5 * time.Minute
	}
	audioMu.Lock()
	audioCache[cacheKey] = audioCacheEntry{tracks: tracks, duration: dur, expiresAt: time.Now().Add(ttl)}
	audioMu.Unlock()
	return tracks, dur
}

func getAudioTracksRoute(ctx *gin.Context) {
	msgID := ctx.Param("messageID")
	hash := ctx.Query("hash")
	if msgID == "" || hash == "" {
		ctx.String(http.StatusBadRequest, "missing params")
		return
	}
	tracks, dur := probeAudioTracks(ctx.Request.Context(), msgID, hash)
	if tracks == nil {
		tracks = []audioTrack{}
	}
	ctx.JSON(http.StatusOK, gin.H{"tracks": tracks, "duration": dur})
}

func getAudioRemuxRoute(ctx *gin.Context) {
	msgID := ctx.Param("messageID")
	hash := ctx.Query("hash")
	if msgID == "" || hash == "" {
		ctx.String(http.StatusBadRequest, "missing params")
		return
	}
	trackIdx, _ := strconv.Atoi(ctx.Query("a"))
	if trackIdx < 0 || trackIdx > 32 {
		trackIdx = 0
	}
	startSec, _ := strconv.ParseFloat(ctx.Query("ss"), 64)
	if startSec < 0 {
		startSec = 0
	}

	args := []string{"-loglevel", "error", "-nostdin", "-reconnect", "1", "-reconnect_streamed", "1", "-reconnect_delay_max", "2", "-thread_queue_size", "1024"}
	if startSec > 0.5 {
		args = append(args, "-ss", fmt.Sprintf("%.2f", startSec), "-noaccurate_seek")
	}
	args = append(args,
		"-i", fsbLocalStreamURL(msgID, hash),
		"-map", "0:v:0",
		"-map", fmt.Sprintf("0:a:%d", trackIdx),
		"-c:v", "copy",
		"-c:a", "aac", "-b:a", "192k", "-ac", "2",
		"-af", "aresample=async=1",
		"-avoid_negative_ts", "make_zero",
		"-movflags", "frag_keyframe+empty_moov+default_base_moof",
		"-f", "mp4",
		"pipe:1",
	)

	cmd := exec.CommandContext(ctx.Request.Context(), "ffmpeg", args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		ctx.String(http.StatusInternalServerError, "remux failed")
		return
	}
	if err := cmd.Start(); err != nil {
		ctx.String(http.StatusInternalServerError, "ffmpeg start failed")
		return
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}()

	ctx.Header("Content-Type", "video/mp4")
	ctx.Header("Cache-Control", "no-store")
	ctx.Status(http.StatusOK)

	buf := make([]byte, 256*1024)
	flusher, _ := ctx.Writer.(http.Flusher)
	for {
		n, rerr := stdout.Read(buf)
		if n > 0 {
			if _, werr := ctx.Writer.Write(buf[:n]); werr != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if rerr != nil {
			return
		}
	}
}
