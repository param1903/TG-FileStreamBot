package routes

import (
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"EverythingSuckz/fsb/config"
	"EverythingSuckz/fsb/internal/bot"
	"EverythingSuckz/fsb/internal/linkstore"
	"EverythingSuckz/fsb/internal/metadata"
	"EverythingSuckz/fsb/internal/stats"
	"EverythingSuckz/fsb/internal/types"
	"EverythingSuckz/fsb/internal/utils"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func (e *allRoutes) LoadExtras(r *Route) {
	l := e.log.Named("Watch")
	defer l.Info("Loaded /trust, /watch, and /playlist routes")
	r.Engine.GET("/trust", getTrustRoute)
	r.Engine.GET("/watch/:messageID", getWatchRoute)
	r.Engine.HEAD("/watch/:messageID", getWatchRoute)
	r.Engine.GET("/playlist/:playlistID", getPlaylistRoute)
	r.Engine.GET("/subs/search", getSubsSearchRoute)
	r.Engine.GET("/subs/vtt", getSubsVTTRoute)
	r.Engine.GET("/audio/tracks/:messageID", getAudioTracksRoute)
	r.Engine.GET("/audio/remux/:messageID", getAudioRemuxRoute)
}

func clientIP(ctx *gin.Context) string {
	for _, h := range []string{"CF-Connecting-IP", "X-Real-IP", "X-Forwarded-For"} {
		v := strings.TrimSpace(ctx.GetHeader(h))
		if v != "" {
			if idx := strings.IndexByte(v, ','); idx > 0 {
				v = strings.TrimSpace(v[:idx])
			}
			return v
		}
	}
	return ctx.ClientIP()
}

func isHTTPS(ctx *gin.Context) bool {
	if ctx.Request.TLS != nil {
		return true
	}
	return strings.EqualFold(ctx.GetHeader("X-Forwarded-Proto"), "https")
}

func getTrustRoute(ctx *gin.Context) {
	uidStr := ctx.Query("u")
	expStr := ctx.Query("e")
	sig := ctx.Query("s")
	if uidStr == "" || expStr == "" || sig == "" {
		ctx.String(http.StatusBadRequest, "Missing trust parameters.")
		return
	}
	uid, err := strconv.ParseInt(uidStr, 10, 64)
	if err != nil {
		ctx.String(http.StatusBadRequest, "Invalid user id.")
		return
	}
	exp, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil {
		ctx.String(http.StatusBadRequest, "Invalid expiry.")
		return
	}
	if !linkstore.VerifyTrustURL(config.TrustSigningSecret(), uid, exp, sig) {
		ctx.String(http.StatusForbidden, "Invalid or expired trust link.")
		return
	}
	ip := clientIP(ctx)
	storedIP, _ := linkstore.TrustIP(ip, uid)
	cookieTok, err := linkstore.IssueTrustDevice(uid, ctx.GetHeader("User-Agent"))
	if err == nil && cookieTok != "" {
		http.SetCookie(ctx.Writer, &http.Cookie{
			Name:     linkstore.TrustCookieName,
			Value:    cookieTok,
			Path:     "/",
			MaxAge:   365 * 24 * 3600,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			Secure:   isHTTPS(ctx),
		})
	}
	page := fmt.Sprintf(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Device Trusted</title>
<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0b1120;color:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;padding:20px;}
.card{background:#111827;border:1px solid #1f2937;border-radius:14px;padding:28px;max-width:440px;width:100%%;text-align:center;}
h1{font-size:20px;margin:0 0 10px;}p{color:#94a3b8;font-size:14px;line-height:1.5;}code{background:#1e293b;padding:2px 6px;border-radius:6px;color:#38bdf8;}</style></head>
<body><div class="card"><h1>✅ Browser &amp; Network Trusted</h1>
<p>Saved trusted IP/prefix: <code>%s</code></p>
<p>A 1-year browser trust cookie has also been set. Future streams and downloads from this device won't be counted or trigger alerts.</p></div></body></html>`,
		html.EscapeString(storedIP),
	)
	ctx.Data(http.StatusOK, "text/html; charset=utf-8", []byte(page))
}

func getPlaylistRoute(ctx *gin.Context) {
	id, err := strconv.ParseInt(ctx.Param("playlistID"), 10, 64)
	if err != nil {
		ctx.String(http.StatusBadRequest, "Invalid playlist ID.")
		return
	}
	tok := ctx.Query("token")
	pl, items, err := linkstore.GetPlaylist(id)
	if err != nil || pl == nil {
		ctx.String(http.StatusNotFound, "Playlist not found.")
		return
	}
	if tok == "" || tok != pl.ShareToken {
		ctx.String(http.StatusForbidden, "Invalid playlist token.")
		return
	}
	var rows strings.Builder
	for i, it := range items {
		name := it.FileName
		if name == "" {
			name = fmt.Sprintf("File #%d", it.MessageID)
		}
		if it.Revoked || it.Token == "" {
			fmt.Fprintf(&rows, `<div class="ep disabled"><span class="num">%d</span><span class="title">%s</span><span class="badge">revoked</span></div>`,
				i+1, html.EscapeString(name))
			continue
		}
		watchURL := fmt.Sprintf("/watch/%d?hash=%s&pl=%d&pt=%s", it.MessageID, url.QueryEscape(it.Token), pl.ID, url.QueryEscape(pl.ShareToken))
		dlURL := fmt.Sprintf("/stream/%d?hash=%s&d=true", it.MessageID, url.QueryEscape(it.Token))
		fmt.Fprintf(&rows, `<div class="ep"><span class="num">%d</span><a class="title" href="%s">%s</a><a class="dl" href="%s">Download</a></div>`,
			i+1, html.EscapeString(watchURL), html.EscapeString(name), html.EscapeString(dlURL))
	}
	if rows.Len() == 0 {
		rows.WriteString(`<p class="empty">This playlist has no files yet.</p>`)
	}
	page := fmt.Sprintf(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>%s</title>
<style>body{margin:0;padding:24px;background:#0b1120;color:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;}
.wrap{max-width:780px;margin:0 auto;}h1{font-size:22px;margin:0 0 6px;}.sub{color:#94a3b8;font-size:13px;margin:0 0 20px;}
.ep{display:flex;align-items:center;gap:12px;background:#111827;border:1px solid #1f2937;border-radius:10px;padding:12px 14px;margin-bottom:8px;}
.ep.disabled{opacity:.55;}.num{min-width:28px;height:28px;border-radius:8px;background:#1e293b;display:flex;align-items:center;justify-content:center;font-size:13px;font-weight:600;color:#38bdf8;}
.title{flex:1;color:#f8fafc;text-decoration:none;font-weight:500;word-break:break-word;}.title:hover{color:#60a5fa;}
.dl,.badge{font-size:12px;padding:6px 10px;border-radius:7px;background:#1d4ed8;color:#fff;text-decoration:none;white-space:nowrap;}
.badge{background:#7f1d1d;}.empty{color:#94a3b8;}</style></head>
<body><div class="wrap"><h1>📜 %s</h1><p class="sub">%d item(s)</p>%s</div></body></html>`,
		html.EscapeString(pl.Title), html.EscapeString(pl.Title), len(items), rows.String(),
	)
	ctx.Data(http.StatusOK, "text/html; charset=utf-8", []byte(page))
}

func getWatchRoute(ctx *gin.Context) {
	messageID, err := strconv.Atoi(ctx.Param("messageID"))
	if err != nil {
		ctx.String(http.StatusBadRequest, "Invalid message ID.")
		return
	}
	authHash := ctx.Query("hash")
	if authHash == "" {
		ctx.String(http.StatusBadRequest, "Missing hash param.")
		return
	}

	worker := bot.GetNextWorker()
	defer worker.Release()

	file, err := utils.TimeFuncWithResult(log, "FileFromMessage", func() (*types.File, error) {
		return utils.FileFromMessage(ctx.Request.Context(), worker.Client, messageID)
	})
	if err != nil {
		ctx.String(http.StatusBadRequest, err.Error())
		return
	}
	expectedHash := utils.PackFile(file.FileName, file.FileSize, file.MimeType, file.ID)
	defaultHash := utils.GetShortHash(expectedHash)
	if !linkstore.ValidateHash(messageID, authHash, defaultHash) {
		ctx.String(http.StatusForbidden, "Invalid, revoked, or expired link.")
		return
	}

	if file.FileName != "" {
		_ = linkstore.SetFileName(messageID, file.FileName)
	}
	mimeType := file.MimeType
	if mimeType == "" {
		mimeType = "application/octet-stream"
	}
	streamPath := fmt.Sprintf("/stream/%d?hash=%s", messageID, url.QueryEscape(authHash))
	dlPath := streamPath + "&d=true"
	safeTitle := html.EscapeString(file.FileName)
	safeMime := html.EscapeString(mimeType)
	sizeLabel := stats.FormatBytes(file.FileSize)

	// Optional TMDB/OMDb metadata card
	metaHTML := ""
	imdbID := ""
	subSeason, subEp := parseSeasonEp(file.FileName)
	if info := metadata.Fetch(ctx.Request.Context(), file.FileName, config.ValueOf.TMDBAPIKey, config.ValueOf.OMDBAPIKey); info != nil {
		imdbID = extractIMDbID(info.IMDbURL)
		poster := ""
		if info.PosterURL != "" {
			poster = fmt.Sprintf(`<img class="poster" src="%s" alt="%s">`, html.EscapeString(info.PosterURL), html.EscapeString(info.Title))
		}
		var chips strings.Builder
		if info.Year != "" {
			fmt.Fprintf(&chips, `<span class="chip">%s</span>`, html.EscapeString(info.Year))
		}
		if info.Rating != "" {
			fmt.Fprintf(&chips, `<span class="chip star">⭐ %s</span>`, html.EscapeString(info.Rating))
		}
		for _, g := range info.Genres {
			fmt.Fprintf(&chips, `<span class="chip">%s</span>`, html.EscapeString(g))
		}
		castHTML := ""
		if len(info.Cast) > 0 {
			castHTML = fmt.Sprintf(`<div class="cast"><b>Cast:</b> %s</div>`, html.EscapeString(strings.Join(info.Cast, ", ")))
		}
		imdbBtn := ""
		if info.IMDbURL != "" {
			imdbBtn = fmt.Sprintf(`<a class="chip link" href="%s" target="_blank" rel="noopener">IMDb ↗</a>`, html.EscapeString(info.IMDbURL))
		}
		metaHTML = fmt.Sprintf(`<section class="meta-card">%s<div class="meta-body"><h2>%s</h2><div class="chips">%s%s</div><p class="plot">%s</p>%s</div></section>`,
			poster, html.EscapeString(info.Title), chips.String(), imdbBtn, html.EscapeString(info.Plot), castHTML)
	}
	if imdbID == "" && (strings.HasPrefix(mimeType, "video/") || strings.HasPrefix(mimeType, "audio/")) {
		title, year, isTV := metadata.ParseTitle(file.FileName)
		imdbID = resolveIMDbFallback(ctx.Request.Context(), title, year, isTV)
	}

	// Optional playlist episodes panel + next episode URL
	episodesHTML := ""
	nextURL := ""
	nextTitle := ""
	if plIDStr := ctx.Query("pl"); plIDStr != "" {
		if plID, perr := strconv.ParseInt(plIDStr, 10, 64); perr == nil {
			pt := ctx.Query("pt")
			if pl, items, gerr := linkstore.GetPlaylist(plID); gerr == nil && pl != nil && pt == pl.ShareToken {
				var list strings.Builder
				currentIdx := -1
				for i, it := range items {
					if it.MessageID == messageID {
						currentIdx = i
					}
					epName := it.FileName
					if epName == "" {
						epName = fmt.Sprintf("Episode %d", i+1)
					}
					cls := "ep-item"
					if it.MessageID == messageID {
						cls += " active"
					}
					epURL := fmt.Sprintf("/watch/%d?hash=%s&pl=%d&pt=%s", it.MessageID, url.QueryEscape(it.Token), pl.ID, url.QueryEscape(pl.ShareToken))
					if it.Revoked || it.Token == "" {
						fmt.Fprintf(&list, `<div class="%s disabled"><span>%d.</span> %s (revoked)</div>`, cls, i+1, html.EscapeString(epName))
					} else {
						fmt.Fprintf(&list, `<a class="%s" href="%s"><span>%d.</span> %s</a>`, cls, html.EscapeString(epURL), i+1, html.EscapeString(epName))
					}
				}
				if currentIdx >= 0 {
					for j := currentIdx + 1; j < len(items); j++ {
						if !items[j].Revoked && items[j].Token != "" {
							nextURL = fmt.Sprintf("/watch/%d?hash=%s&pl=%d&pt=%s", items[j].MessageID, url.QueryEscape(items[j].Token), pl.ID, url.QueryEscape(pl.ShareToken))
							nextTitle = items[j].FileName
							if nextTitle == "" {
								nextTitle = fmt.Sprintf("Episode %d", j+1)
							}
							break
						}
					}
				}
				plShare := fmt.Sprintf("/playlist/%d?token=%s", pl.ID, url.QueryEscape(pl.ShareToken))
				episodesHTML = fmt.Sprintf(`<section class="ep-panel"><div class="ep-head"><h3>📜 %s (%d)</h3><a href="%s">View All</a></div><div class="ep-list">%s</div></section>`,
					html.EscapeString(pl.Title), len(items), html.EscapeString(plShare), list.String())
			}
		}
	}

	var playerHTML string
	isVideo := strings.HasPrefix(mimeType, "video/")
	switch {
	case isVideo:
		playerHTML = fmt.Sprintf(`<div class="player-wrap" id="playerWrap">
  <video id="vid" controls autoplay playsinline preload="auto" crossorigin="anonymous">
    <source src="%s" type="%s">
    Your browser cannot play this format inline. Use VLC, IINA, or MX Player below.
  </video>
  <div class="seek-flash left" id="flashL">⏪ -10s</div>
  <div class="seek-flash right" id="flashR">+10s ⏩</div>
  <div class="osd" id="osd"></div>
  <div class="fs-bar" id="fsBar">
    <select id="fsAudio" aria-label="Audio track" style="display:none;"><option value="">🎧 Default</option></select>
    <select id="fsSpeed" aria-label="Playback speed">
      <option value="0.5">0.5x</option><option value="0.75">0.75x</option>
      <option value="1" selected>1x</option><option value="1.25">1.25x</option>
      <option value="1.5">1.5x</option><option value="2">2x</option>
    </select>
    <button id="fsToggleBtn" type="button" title="Fullscreen (F)">⛶</button>
  </div>
  <div class="lock-overlay" id="lockOverlay"><button id="unlockBtn" type="button">🔓 Tap to Unlock</button></div>
  <div class="remux-bar" id="remuxBar">
    <button id="rmPlay" type="button" aria-label="Play/Pause">⏸</button>
    <span id="remuxTime">0:00 / 0:00</span>
    <input id="remuxSeek" type="range" min="0" max="100" value="0" aria-label="Seek">
    <div class="vol-wrap">
      <button id="rmMute" type="button" aria-label="Mute">🔊</button>
      <input id="rmVol" type="range" min="0" max="1" step="0.05" value="1" aria-label="Volume">
    </div>
    <button id="rmFs" type="button" aria-label="Fullscreen">⛶</button>
  </div>
  <div class="next-card" id="nextCard" style="display:none;">
    <div class="next-title">Next: <b id="nextName"></b></div>
    <div class="next-sub">Playing in <span id="nextSec">10</span>s…</div>
    <div class="next-actions"><a id="playNowBtn" class="btn sm" href="#">Play Now</a><button id="cancelNextBtn" class="btn sec sm" type="button">Cancel</button></div>
  </div>
</div>`, html.EscapeString(streamPath), safeMime)
	case strings.HasPrefix(mimeType, "audio/"):
		playerHTML = fmt.Sprintf(`<audio id="vid" controls autoplay preload="metadata" style="width:100%%;"><source src="%s" type="%s"></audio>`, html.EscapeString(streamPath), safeMime)
	case strings.HasPrefix(mimeType, "image/"):
		playerHTML = fmt.Sprintf(`<img src="%s" alt="%s" style="max-width:100%%;max-height:78vh;border-radius:12px;">`, html.EscapeString(streamPath), safeTitle)
	case mimeType == "application/pdf":
		playerHTML = fmt.Sprintf(`<iframe src="%s" style="width:100%%;height:78vh;border:0;border-radius:12px;background:#fff;"></iframe>`, html.EscapeString(streamPath))
	default:
		playerHTML = fmt.Sprintf(`<div class="fallback">Inline preview is unavailable for <code>%s</code>. Use Download below.</div>`, safeMime)
	}

	videoTools := ""
	if isVideo {
		autoSubOpt := ""
		if imdbID != "" {
			autoSubOpt = `<select id="autoSubSel" class="btn sec sm" aria-label="English auto subtitles"><option value="">🌐 Auto Subs (EN)…</option></select>`
		}
		videoTools = `<div class="tools">
  <button class="btn sec sm" id="pipBtn" type="button">📺 PiP</button>
  <button class="btn sec sm" id="lockBtn" type="button">🔒 Lock</button>
  <button class="btn sec sm" id="nightBtn" type="button">🌙 Night</button>
  <select id="audioSel" class="btn sec sm" aria-label="Audio track" style="display:none;"><option value="">🎧 Audio (Default)</option></select>
  ` + autoSubOpt + `
  <label class="btn sec sm" style="cursor:pointer;">💬 Subtitles (.srt/.vtt)<input id="subInput" type="file" accept=".srt,.vtt" style="display:none;"></label>
  <select id="speedSel" class="btn sec sm" aria-label="Playback speed">
    <option value="0.5">0.5x</option><option value="0.75">0.75x</option>
    <option value="1" selected>1x</option><option value="1.25">1.25x</option>
    <option value="1.5">1.5x</option><option value="2">2x</option>
  </select>
</div>`
	}

	codecHint := ""
	if mimeType == "video/x-matroska" || mimeType == "video/x-msvideo" || mimeType == "video/avi" {
		codecHint = `<p class="hint">Tip: Browsers may not decode MKV/AVI audio/video natively. Use <b>MX Player</b>, <b>VLC</b>, or <b>IINA</b> below for smooth playback.</p>`
	}

	page := fmt.Sprintf(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>%s</title>
<style>
:root{--bg:#0b1120;--card:#111827;--border:#1f2937;--text:#f1f5f9;--muted:#94a3b8;--accent:#2563eb;}
body.night{--bg:#000;--card:#070709;--border:#18181b;filter:brightness(.82);}
*{box-sizing:border-box;}
body{margin:0;padding:18px;background:var(--bg);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;min-height:100vh;}
.wrap{max-width:1020px;margin:0 auto;}
h1{font-size:17px;font-weight:600;margin:0 0 6px;word-break:break-word;}
.sub{font-size:13px;color:var(--muted);margin:0 0 14px;}
.player-wrap{position:relative;background:#000;border-radius:12px;overflow:hidden;border:1px solid var(--border);}
video{width:100%%;max-height:76vh;display:block;background:#000;}
video::cue{background:rgba(0,0,0,.76);color:#fff;font-size:clamp(14px,2.2vw,20px);text-shadow:0 1px 3px rgba(0,0,0,.9);}
video::-webkit-media-text-track-container{transition:transform .2s ease;}
.player-wrap.remux-on video::-webkit-media-text-track-container{transform:translateY(-56px);}
.player-wrap.remux-on.bar-idle video::-webkit-media-text-track-container{transform:translateY(-14px);}
.player-wrap:fullscreen.remux-on video::-webkit-media-text-track-container,.player-wrap:-webkit-full-screen.remux-on video::-webkit-media-text-track-container{transform:translateY(-68px);}
.player-wrap:fullscreen.remux-on.bar-idle video::-webkit-media-text-track-container,.player-wrap:-webkit-full-screen.remux-on.bar-idle video::-webkit-media-text-track-container{transform:translateY(-22px);}
.seek-flash{position:absolute;top:50%%;transform:translateY(-50%%);background:rgba(15,23,42,.82);color:#fff;padding:10px 14px;border-radius:10px;font-weight:600;font-size:14px;opacity:0;pointer-events:none;transition:opacity .2s;z-index:8;}
.seek-flash.left{left:18px;}.seek-flash.right{right:18px;}.seek-flash.show{opacity:1;}
.osd{position:absolute;top:22px;left:50%%;transform:translateX(-50%%);background:rgba(15,23,42,.86);color:#fff;padding:9px 16px;border-radius:999px;font-weight:600;font-size:15px;opacity:0;pointer-events:none;transition:opacity .18s;z-index:12;border:1px solid rgba(255,255,255,.15);backdrop-filter:blur(6px);}
.osd.show{opacity:1;}
.fs-bar{position:absolute;top:14px;right:14px;display:flex;gap:6px;align-items:center;z-index:11;opacity:1;transition:opacity .25s;}
.fs-bar.idle{opacity:0;pointer-events:none;}
.fs-bar select,.fs-bar button{background:rgba(15,23,42,.78);color:#fff;border:1px solid rgba(255,255,255,.2);border-radius:8px;padding:6px 10px;font-size:13px;font-weight:600;cursor:pointer;backdrop-filter:blur(6px);font-family:inherit;}
.fs-bar select:hover,.fs-bar button:hover{background:rgba(30,41,59,.92);}
.player-wrap:fullscreen video,.player-wrap:-webkit-full-screen video{width:100vw;height:100vh;max-height:none;object-fit:contain;}
.player-wrap:fullscreen,.player-wrap:-webkit-full-screen{width:100vw;height:100vh;border:0;border-radius:0;display:flex;align-items:center;justify-content:center;background:#000;}
.lock-overlay{display:none;position:absolute;inset:0;background:rgba(0,0,0,.35);align-items:flex-end;justify-content:center;padding:24px;z-index:10;}
.lock-overlay.show{display:flex;}
.lock-overlay button{background:rgba(15,23,42,.9);color:#fff;border:1px solid #334155;padding:10px 18px;border-radius:999px;font-size:14px;font-weight:600;cursor:pointer;}
.remux-bar{display:none;position:absolute;left:0;right:0;bottom:0;align-items:center;gap:10px;padding:10px 14px;background:linear-gradient(to top,rgba(0,0,0,.86),rgba(0,0,0,.45),transparent);z-index:11;transition:opacity .25s;}
.remux-bar.show{display:flex;}
.remux-bar.idle{opacity:0;pointer-events:none;}
.remux-bar button{background:none;border:0;color:#fff;font-size:16px;cursor:pointer;padding:4px 6px;line-height:1;}
.remux-bar span{font-size:12.5px;color:#f1f5f9;font-variant-numeric:tabular-nums;white-space:nowrap;}
.remux-bar input[type=range]{flex:1;-webkit-appearance:none;appearance:none;background:rgba(255,255,255,.22);border-radius:999px;cursor:pointer;height:5px;outline:none;}
.remux-bar input[type=range]::-webkit-slider-thumb{-webkit-appearance:none;width:13px;height:13px;border-radius:50%%;background:#3b82f6;border:2px solid #fff;box-shadow:0 0 4px rgba(0,0,0,.45);}
.remux-bar input[type=range]::-moz-range-thumb{width:13px;height:13px;border-radius:50%%;background:#3b82f6;border:2px solid #fff;box-shadow:0 0 4px rgba(0,0,0,.45);}
.vol-wrap{display:inline-flex;align-items:center;gap:0;}
.vol-wrap #rmVol{width:0;opacity:0;padding:0;margin:0;flex:0 0 auto;pointer-events:none;transition:width .2s ease,opacity .2s ease,margin .2s ease;}
.vol-wrap:hover #rmVol,.vol-wrap:focus-within #rmVol{width:74px;opacity:1;margin:0 4px 0 2px;pointer-events:auto;}
.next-card{position:absolute;right:16px;bottom:62px;background:rgba(15,23,42,.94);border:1px solid #334155;border-radius:12px;padding:14px 16px;max-width:290px;z-index:9;}
.next-title{font-size:13px;margin-bottom:4px;}.next-sub{font-size:12px;color:#94a3b8;margin-bottom:10px;}.next-actions{display:flex;gap:8px;}
.tools,.actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px;}
.btn{display:inline-flex;align-items:center;gap:6px;padding:10px 15px;border-radius:9px;text-decoration:none;font-size:14px;font-weight:600;background:var(--accent);color:#fff;border:0;cursor:pointer;font-family:inherit;}
.btn.sec{background:#1e293b;color:#f1f5f9;border:1px solid #334155;}
.btn.sm{padding:7px 11px;font-size:12.5px;border-radius:8px;}
.hint{font-size:13px;color:#fbbf24;margin:10px 0 0;}
.fallback{padding:28px;background:var(--card);border:1px solid var(--border);border-radius:12px;color:#cbd5e1;}
.meta-card{display:flex;gap:16px;background:var(--card);border:1px solid var(--border);border-radius:12px;padding:14px;margin-top:16px;}
.poster{width:110px;border-radius:8px;object-fit:cover;flex-shrink:0;}
.meta-body h2{margin:0 0 8px;font-size:17px;}
.chips{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:8px;}
.chip{font-size:12px;padding:3px 8px;border-radius:999px;background:#1e293b;color:#cbd5e1;text-decoration:none;}
.chip.star{background:#422006;color:#fde047;}.chip.link{background:#78350f;color:#fef3c7;}
.plot{margin:0 0 8px;font-size:13px;color:#cbd5e1;line-height:1.45;}
.cast{font-size:12.5px;color:var(--muted);}
.ep-panel{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:14px;margin-top:16px;}
.ep-head{display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;}
.ep-head h3{margin:0;font-size:15px;}.ep-head a{color:#60a5fa;font-size:13px;text-decoration:none;}
.ep-list{display:grid;gap:6px;max-height:280px;overflow-y:auto;}
.ep-item{display:block;padding:9px 11px;border-radius:8px;background:#0f172a;color:#e2e8f0;text-decoration:none;font-size:13px;word-break:break-word;}
.ep-item.active{background:#1d4ed8;color:#fff;font-weight:600;}.ep-item.disabled{opacity:.5;}
@media(max-width:600px){.meta-card{flex-direction:column;}.poster{width:90px;}}
</style></head>
<body><div class="wrap">
<h1>%s</h1>
<div class="sub">%s &middot; %s</div>
%s
%s
%s
<div class="actions">
  <a class="btn" href="%s">⬇ Download</a>
  <button class="btn sec" id="copyBtn" type="button" data-path="%s">📋 Copy URL</button>
  <a class="btn sec" id="vlcBtn" href="#">VLC</a>
  <a class="btn sec" id="iinaBtn" href="#">IINA</a>
  <a class="btn sec" id="mxBtn" href="#">MX Player</a>
  <a class="btn sec" href="%s">Direct Stream</a>
</div>
%s
%s
</div>
<script>
(function(){
  var rel = %q;
  var full = window.location.origin + rel;
  var vlc = document.getElementById('vlcBtn');
  var iina = document.getElementById('iinaBtn');
  var mx = document.getElementById('mxBtn');
  if (vlc) vlc.href = 'vlc://' + full;
  if (iina) iina.href = 'iina://weblink?url=' + encodeURIComponent(full);
  if (mx) mx.href = 'intent:' + full + '#Intent;package=com.mxtech.videoplayer.ad;end';

  var copy = document.getElementById('copyBtn');
  if (copy) copy.addEventListener('click', function(){
    var ok = function(){ var t=copy.textContent; copy.textContent='✅ Copied!'; setTimeout(function(){copy.textContent=t;},1600); };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(full).then(ok).catch(function(){ fallbackCopy(full, ok); });
    } else fallbackCopy(full, ok);
  });
  function fallbackCopy(v, cb){
    var ta=document.createElement('textarea'); ta.value=v; ta.style.position='fixed'; ta.style.opacity='0';
    document.body.appendChild(ta); ta.select(); try{document.execCommand('copy');cb();}finally{ta.remove();}
  }

  var vid = document.getElementById('vid');
  if (!vid) return;

  // Resume playback position
  var posKey = 'fsb_pos_' + %d;
  try {
    var saved = parseFloat(localStorage.getItem(posKey) || '0');
    if (saved > 10) vid.addEventListener('loadedmetadata', function(){ if (saved < vid.duration - 15) vid.currentTime = saved; }, {once:true});
    setInterval(function(){ if (!vid.paused && vid.currentTime > 5) localStorage.setItem(posKey, String(vid.currentTime)); }, 4000);
  } catch(e){}

  // PiP, Night Mode, Lock, Speed
  var pip = document.getElementById('pipBtn');
  if (pip) pip.addEventListener('click', function(){
    if (document.pictureInPictureElement) document.exitPictureInPicture().catch(function(){});
    else if (vid.requestPictureInPicture) vid.requestPictureInPicture().catch(function(){});
  });
  var night = document.getElementById('nightBtn');
  if (night) night.addEventListener('click', function(){ document.body.classList.toggle('night'); });
  var lockBtn = document.getElementById('lockBtn'), lockOv = document.getElementById('lockOverlay'), unlockBtn = document.getElementById('unlockBtn');
  if (lockBtn && lockOv) lockBtn.addEventListener('click', function(){ lockOv.classList.add('show'); });
  if (unlockBtn && lockOv) unlockBtn.addEventListener('click', function(){ lockOv.classList.remove('show'); });
  var speed = document.getElementById('speedSel');
  var fsSpeed = document.getElementById('fsSpeed');
  var playerWrap = document.getElementById('playerWrap');
  var fsToggle = document.getElementById('fsToggleBtn');
  var fsBar = document.getElementById('fsBar');
  var osd = document.getElementById('osd'), osdTimer = null;

  function showOSD(msg){
    if (!osd) return;
    osd.textContent = msg;
    osd.classList.add('show');
    clearTimeout(osdTimer);
    osdTimer = setTimeout(function(){ osd.classList.remove('show'); }, 1100);
  }
  function fmtTime(t){
    t = Math.max(0, Math.floor(t || 0));
    var h = Math.floor(t/3600), m = Math.floor((t%%3600)/60), s = t%%60;
    return (h ? h+':' : '') + (h && m<10 ? '0' : '') + m + ':' + (s<10 ? '0' : '') + s;
  }
  function applySpeed(val){
    var v = parseFloat(val) || 1;
    vid.playbackRate = v;
    if (speed) speed.value = String(v);
    if (fsSpeed) fsSpeed.value = String(v);
    showOSD('⚡ ' + v + 'x');
  }
  if (speed) speed.addEventListener('change', function(){ applySpeed(speed.value); });
  if (fsSpeed) fsSpeed.addEventListener('change', function(){ applySpeed(fsSpeed.value); });

  function toggleWrapFullscreen(){
    var target = playerWrap || vid;
    if (document.fullscreenElement || document.webkitFullscreenElement) {
      if (document.exitFullscreen) document.exitFullscreen();
      else if (document.webkitExitFullscreen) document.webkitExitFullscreen();
    } else {
      if (target.requestFullscreen) target.requestFullscreen();
      else if (target.webkitRequestFullscreen) target.webkitRequestFullscreen();
    }
  }
  if (fsToggle) fsToggle.addEventListener('click', toggleWrapFullscreen);
  vid.addEventListener('dblclick', function(e){ e.preventDefault(); toggleWrapFullscreen(); });

  // Auto-hide top-right overlay bar when mouse is idle
  if (playerWrap && fsBar) {
    var idleTimer = null;
    function wakeBar(){
      fsBar.classList.remove('idle');
      if (remuxBar) remuxBar.classList.remove('idle');
      playerWrap.classList.remove('bar-idle');
      clearTimeout(idleTimer);
      idleTimer = setTimeout(function(){ if (!vid.paused) { fsBar.classList.add('idle'); if (remuxBar) remuxBar.classList.add('idle'); playerWrap.classList.add('bar-idle'); } }, 2500);
    }
    ['mousemove','touchstart','click'].forEach(function(ev){ playerWrap.addEventListener(ev, wakeBar, {passive:true}); });
    vid.addEventListener('pause', wakeBar);
    vid.addEventListener('play', wakeBar);
  }

  // Unified seek helper (works smoothly in BOTH direct and remux mode, with rapid-tap debounce for remux)
  var remuxSeekTimer = null, remuxSeekTarget = null;
  function isRemuxMode(){ return !!(audioSel && audioSel.value !== ''); }
  function getPlayPos(){
    if (isRemuxMode()) return remuxSeekTarget !== null ? remuxSeekTarget : (baseOffset + (vid.currentTime || 0));
    return vid.currentTime || 0;
  }
  function getPlayDur(){
    return isRemuxMode() ? (realDuration || 0) : (vid.duration || 0);
  }
  function seekBy(delta){
    var dur = getPlayDur() || 1e9;
    var next = Math.max(0, Math.min(dur, getPlayPos() + delta));
    if (delta >= 0) flash('flashR'); else flash('flashL');
    var label = (delta >= 0 ? '⏩ +' : '⏪ ') + delta + 's (' + fmtTime(next) + ')';
    if (!isRemuxMode()) {
      vid.currentTime = next;
      showOSD(label);
      return;
    }
    remuxSeekTarget = next;
    if (remuxSeek) remuxSeek.value = String(Math.floor(next));
    if (remuxTime && realDuration > 0) remuxTime.textContent = fmtTime(next) + ' / ' + fmtTime(realDuration);
    showOSD(label);
    clearTimeout(remuxSeekTimer);
    remuxSeekTimer = setTimeout(function(){
      var target = remuxSeekTarget;
      remuxSeekTarget = null;
      if (target !== null && isRemuxMode()) loadRemuxAt(audioSel.value, target, vid.paused);
    }, 260);
  }

  // Double-tap left/right +-10s seek
  var lastTap = 0;
  function flash(id){ var el=document.getElementById(id); if(!el)return; el.classList.add('show'); setTimeout(function(){el.classList.remove('show');},550); }
  vid.addEventListener('touchend', function(e){
    if (lockOv && lockOv.classList.contains('show')) return;
    var now = Date.now();
    if (now - lastTap < 280) {
      var x = e.changedTouches[0].clientX, rect = vid.getBoundingClientRect();
      if (x < rect.left + rect.width * 0.4) seekBy(-10);
      else if (x > rect.left + rect.width * 0.6) seekBy(10);
    }
    lastTap = now;
  });

  // Keyboard shortcuts with live on-screen HUD (works in fullscreen & remux mode too!)
  var speeds = [0.5, 0.75, 1, 1.25, 1.5, 2];
  document.addEventListener('keydown', function(e){
    var ae = document.activeElement;
    if (ae && (ae.tagName === 'TEXTAREA' || (ae.tagName === 'INPUT' && ['text','search','email','url','password','number'].indexOf((ae.type||'').toLowerCase()) !== -1))) return;
    if (e.code === 'Space') { e.preventDefault(); if (vid.paused) { vid.play().catch(function(){}); showOSD('▶ Play'); } else { vid.pause(); showOSD('⏸ Pause'); } }
    else if (e.code === 'ArrowRight') { e.preventDefault(); seekBy(10); }
    else if (e.code === 'ArrowLeft') { e.preventDefault(); seekBy(-10); }
    else if (e.code === 'ArrowUp') { e.preventDefault(); vid.muted = false; vid.volume = Math.min(1, Math.round((vid.volume + 0.05)*100)/100); showOSD('🔊 ' + Math.round(vid.volume*100) + '%%'); }
    else if (e.code === 'ArrowDown') { e.preventDefault(); vid.volume = Math.max(0, Math.round((vid.volume - 0.05)*100)/100); showOSD((vid.volume === 0 ? '🔇 ' : '🔉 ') + Math.round(vid.volume*100) + '%%'); }
    else if (e.key === 'f' || e.key === 'F') { e.preventDefault(); toggleWrapFullscreen(); }
    else if (e.key === 'm' || e.key === 'M') { vid.muted = !vid.muted; showOSD(vid.muted ? '🔇 Muted' : '🔊 ' + Math.round(vid.volume*100) + '%%'); }
    else if (e.key === ']') { var i = speeds.indexOf(vid.playbackRate); applySpeed(speeds[Math.min(speeds.length-1, (i===-1?2:i)+1)]); }
    else if (e.key === '[') { var j = speeds.indexOf(vid.playbackRate); applySpeed(speeds[Math.max(0, (j===-1?2:j)-1)]); }
  });

  // Client-side .srt / .vtt subtitle loader
  var subInput = document.getElementById('subInput');
  if (subInput) subInput.addEventListener('change', function(){
    var f = subInput.files && subInput.files[0]; if (!f) return;
    var reader = new FileReader();
    reader.onload = function(){
      var txt = String(reader.result || '');
      if (f.name.toLowerCase().endsWith('.srt')) {
        txt = 'WEBVTT\n\n' + txt.replace(/\r+/g,'').replace(/(\d{2}:\d{2}:\d{2}),(\d{3})/g,'$1.$2');
      }
      rawSubVTT = txt;
      rawSubLabel = f.name;
      mountShiftedSub();
      showOSD('💬 ' + f.name);
    };
    reader.readAsText(f);
  });

  // Multi-audio track switcher (ffprobe + ffmpeg live remux) with native-style overlay bar
  var audioSel = document.getElementById('audioSel');
  var fsAudio = document.getElementById('fsAudio');
  var remuxBar = document.getElementById('remuxBar');
  var rmPlay = document.getElementById('rmPlay');
  var rmMute = document.getElementById('rmMute');
  var rmVol = document.getElementById('rmVol');
  var rmFs = document.getElementById('rmFs');
  var remuxTime = document.getElementById('remuxTime');
  var remuxSeek = document.getElementById('remuxSeek');
  var baseOffset = 0, realDuration = 0, seekingRemux = false;
  var curAudioURL = rel;
  var rawSubVTT = '', rawSubLabel = '', prevSubURL = '';
  function parseVTTTs(ts){
    var p = ts.split(':');
    return parseInt(p[0],10)*3600 + parseInt(p[1],10)*60 + parseFloat(p[2]);
  }
  function fmtVTTTs(sec){
    if (sec < 0) sec = 0;
    var h = Math.floor(sec/3600), m = Math.floor((sec%%3600)/60), s = (sec%%60).toFixed(3);
    return (h<10?'0':'')+h+':'+(m<10?'0':'')+m+':'+(parseFloat(s)<10?'0':'')+s;
  }
  function buildShiftedVTT(src, offset){
    if (!offset || offset <= 0) return src;
    var norm = src.replace(/\r+/g, '');
    var blocks = norm.split(/\n{2,}/);
    var out = ['WEBVTT'];
    var tsRe = /^(\d{2}:\d{2}:\d{2}\.\d{3})\s*-->\s*(\d{2}:\d{2}:\d{2}\.\d{3})(.*)$/;
    for (var i = 0; i < blocks.length; i++) {
      var b = blocks[i].trim();
      if (!b || b.indexOf('WEBVTT') === 0 || b.indexOf('NOTE') === 0) continue;
      var lines = b.split('\n');
      var tsIdx = -1;
      for (var k = 0; k < Math.min(2, lines.length); k++) {
        if (tsRe.test(lines[k])) { tsIdx = k; break; }
      }
      if (tsIdx === -1) continue;
      var m = lines[tsIdx].match(tsRe);
      var na = parseVTTTs(m[1]) - offset;
      var nb = parseVTTTs(m[2]) - offset;
      if (nb <= 0) continue;
      var text = lines.slice(tsIdx + 1).join('\n').trim();
      if (!text) continue;
      out.push(fmtVTTTs(na) + ' --> ' + fmtVTTTs(nb) + m[3] + '\n' + text);
    }
    return out.join('\n\n') + '\n';
  }
  function mountShiftedSub(){
    var prev = vid.querySelector('track[data-managed="1"]');
    if (prev) prev.remove();
    if (prevSubURL) { try { URL.revokeObjectURL(prevSubURL); } catch(e){} prevSubURL = ''; }
    if (!rawSubVTT) return;
    var shifted = buildShiftedVTT(rawSubVTT, baseOffset);
    var blob = new Blob([shifted], {type:'text/vtt'});
    prevSubURL = URL.createObjectURL(blob);
    var track = document.createElement('track');
    track.kind = 'subtitles'; track.label = rawSubLabel || 'English';
    track.srclang = 'en'; track.default = true; track.setAttribute('data-managed', '1');
    track.src = prevSubURL;
    vid.appendChild(track);
    var showIt = function(){ if (track.track) track.track.mode = 'showing'; };
    track.addEventListener('load', showIt);
    setTimeout(showIt, 120);
  }
  vid.addEventListener('loadeddata', function(){ if (rawSubVTT) { var t = vid.querySelector('track[data-managed="1"]'); if (t && t.track) t.track.mode = 'showing'; } });
  vid.addEventListener('playing', function(){ if (rawSubVTT) { var t = vid.querySelector('track[data-managed="1"]'); if (t && t.track) t.track.mode = 'showing'; } });
  function syncRemuxIcons(){
    if (rmPlay) rmPlay.textContent = vid.paused ? '▶' : '⏸';
    if (rmMute) rmMute.textContent = (vid.muted || vid.volume === 0) ? '🔇' : '🔊';
    if (rmVol) rmVol.value = vid.muted ? '0' : String(vid.volume);
  }
  function loadRemuxAt(idx, sec, wasPaused){
    baseOffset = Math.max(0, Math.floor(sec));
    vid.src = '/audio/remux/' + fsMsgID + '?hash=' + encodeURIComponent(fsHash) + '&a=' + encodeURIComponent(idx) + '&ss=' + baseOffset;
    if (!wasPaused) vid.play().catch(function(){});
    mountShiftedSub();
    syncRemuxIcons();
  }
  function switchAudioTrack(idx){
    var target = baseOffset + (vid.currentTime || 0);
    var wasPaused = vid.paused;
    if (audioSel) audioSel.value = idx;
    if (fsAudio) fsAudio.value = idx;
    if (idx === '') {
      baseOffset = 0;
      vid.controls = true;
      if (remuxBar) remuxBar.classList.remove('show');
      if (playerWrap) playerWrap.classList.remove('remux-on');
      vid.src = curAudioURL;
      vid.addEventListener('loadedmetadata', function(){ if (target > 1) vid.currentTime = target; if (!wasPaused) vid.play().catch(function(){}); mountShiftedSub(); }, {once:true});
      showOSD('🎧 Default (Direct)');
    } else {
      vid.controls = false;
      if (remuxBar) { remuxBar.classList.add('show'); remuxBar.classList.remove('idle'); }
      if (playerWrap) { playerWrap.classList.add('remux-on'); playerWrap.classList.remove('bar-idle'); }
      loadRemuxAt(idx, target, wasPaused);
      var sel = audioSel || fsAudio;
      if (sel && sel.options[sel.selectedIndex]) showOSD(sel.options[sel.selectedIndex].textContent);
    }
  }
  if (rmPlay) rmPlay.addEventListener('click', function(){ if (vid.paused) vid.play().catch(function(){}); else vid.pause(); syncRemuxIcons(); });
  if (rmMute) rmMute.addEventListener('click', function(){ vid.muted = !vid.muted; syncRemuxIcons(); });
  if (rmVol) rmVol.addEventListener('input', function(){ vid.volume = parseFloat(rmVol.value); vid.muted = (vid.volume === 0); syncRemuxIcons(); });
  vid.addEventListener('volumechange', syncRemuxIcons);
  if (rmFs) rmFs.addEventListener('click', toggleWrapFullscreen);
  vid.addEventListener('click', function(){ if (audioSel && audioSel.value !== '') { if (vid.paused) vid.play().catch(function(){}); else vid.pause(); syncRemuxIcons(); } });
  vid.addEventListener('play', syncRemuxIcons);
  vid.addEventListener('pause', syncRemuxIcons);
  if (audioSel) {
    var fsMsgID = %d, fsHash = %q;
    fetch('/audio/tracks/' + fsMsgID + '?hash=' + encodeURIComponent(fsHash)).then(function(r){ return r.json(); }).then(function(d){
      var tracks = (d && d.tracks) || [];
      realDuration = parseFloat((d && d.duration) || '0') || 0;
      if (realDuration > 0 && remuxSeek) remuxSeek.max = String(Math.floor(realDuration));
      if (!tracks.length) return;
      var needsShow = tracks.length > 1;
      tracks.forEach(function(t){
        var c = (t.codec || '').toLowerCase();
        if (c === 'ac3' || c === 'eac3' || c === 'dts' || c === 'truehd' || c === 'flac') needsShow = true;
        var opt = document.createElement('option');
        opt.value = String(t.index);
        opt.textContent = '🎧 ' + t.label;
        audioSel.appendChild(opt);
        if (fsAudio) fsAudio.appendChild(opt.cloneNode(true));
      });
      if (needsShow) { audioSel.style.display = ''; if (fsAudio) fsAudio.style.display = ''; }
    }).catch(function(){});
    audioSel.addEventListener('change', function(){ switchAudioTrack(audioSel.value); audioSel.blur(); });
    if (fsAudio) fsAudio.addEventListener('change', function(){ switchAudioTrack(fsAudio.value); fsAudio.blur(); });
    if (remuxSeek) {
      remuxSeek.addEventListener('input', function(){ seekingRemux = true; if (remuxTime) remuxTime.textContent = fmtTime(remuxSeek.value) + ' / ' + fmtTime(realDuration); });
      remuxSeek.addEventListener('change', function(){ seekingRemux = false; if (audioSel.value !== '') { loadRemuxAt(audioSel.value, parseFloat(remuxSeek.value) || 0, vid.paused); showOSD('⏩ ' + fmtTime(remuxSeek.value)); } remuxSeek.blur(); });
    }
    setInterval(function(){
      if (!audioSel.value || !realDuration || seekingRemux) return;
      var pos = baseOffset + (vid.currentTime || 0);
      var bufEnd = pos;
      try {
        if (vid.buffered && vid.buffered.length) {
          bufEnd = baseOffset + vid.buffered.end(vid.buffered.length - 1);
        }
      } catch(e){}
      if (remuxSeek) {
        remuxSeek.value = String(Math.min(realDuration, Math.floor(pos)));
        var pp = Math.max(0, Math.min(100, (pos / realDuration) * 100));
        var bp = Math.max(pp, Math.min(100, (bufEnd / realDuration) * 100));
        remuxSeek.style.background = 'linear-gradient(to right,#3b82f6 0%%,#3b82f6 ' + pp.toFixed(2) + '%%,rgba(255,255,255,.55) ' + pp.toFixed(2) + '%%,rgba(255,255,255,.55) ' + bp.toFixed(2) + '%%,rgba(255,255,255,.22) ' + bp.toFixed(2) + '%%)';
        var ahead = Math.max(0, Math.floor(bufEnd - pos));
        remuxSeek.title = ahead > 0 ? ('Buffered +' + fmtTime(ahead) + ' ahead') : 'Buffering…';
      }
      if (remuxTime) remuxTime.textContent = fmtTime(pos) + ' / ' + fmtTime(realDuration);
    }, 500);
  }

  // Multi-provider English auto-subtitles
  var autoSubSel = document.getElementById('autoSubSel');
  var imdbID = %q, subSeason = %d, subEp = %d;
  if (autoSubSel && imdbID) {
    var qs = '/subs/search?imdb=' + encodeURIComponent(imdbID) + (subSeason > 0 && subEp > 0 ? '&s=' + subSeason + '&e=' + subEp : '');
    fetch(qs).then(function(r){ return r.json(); }).then(function(d){
      var list = (d && d.subtitles) || [];
      if (!list.length) { autoSubSel.options[0].textContent = '🌐 No EN subs found'; return; }
      autoSubSel.options[0].textContent = '🌐 Auto Subs (' + list.length + ' EN)';
      list.forEach(function(item){
        var opt = document.createElement('option');
        opt.value = item.url;
        opt.textContent = item.label || item.provider || 'English';
        autoSubSel.appendChild(opt);
      });
    }).catch(function(){ autoSubSel.options[0].textContent = '🌐 Subs unavailable'; });
    autoSubSel.addEventListener('change', function(){
      var u = autoSubSel.value;
      if (!u) { rawSubVTT = ''; mountShiftedSub(); return; }
      rawSubLabel = autoSubSel.options[autoSubSel.selectedIndex].textContent;
      fetch('/subs/vtt?u=' + encodeURIComponent(u)).then(function(r){ return r.text(); }).then(function(txt){
        rawSubVTT = txt;
        mountShiftedSub();
        showOSD('💬 ' + rawSubLabel);
      }).catch(function(){ showOSD('Subtitle load failed'); });
    });
  }

  // Auto next-episode countdown
  var nextUrl = %q, nextTitle = %q;
  if (nextUrl) {
    var card = document.getElementById('nextCard'), secEl = document.getElementById('nextSec'), playNow = document.getElementById('playNowBtn'), cancel = document.getElementById('cancelNextBtn'), nextName = document.getElementById('nextName');
    if (nextName) nextName.textContent = nextTitle;
    if (playNow) playNow.href = nextUrl;
    var timer = null;
    vid.addEventListener('ended', function(){
      if (!card) return;
      var s = 10; secEl.textContent = s; card.style.display = 'block';
      timer = setInterval(function(){ s--; secEl.textContent = s; if (s <= 0) { clearInterval(timer); window.location.href = nextUrl; } }, 1000);
    });
    if (cancel) cancel.addEventListener('click', function(){ if (timer) clearInterval(timer); card.style.display = 'none'; });
  }
})();
</script></body></html>`,
		safeTitle, safeTitle, html.EscapeString(sizeLabel), safeMime,
		playerHTML, videoTools, codecHint,
		html.EscapeString(dlPath), html.EscapeString(streamPath), html.EscapeString(streamPath),
		metaHTML, episodesHTML,
		streamPath, messageID, messageID, authHash, imdbID, subSeason, subEp, nextURL, nextTitle,
	)
	ctx.Data(http.StatusOK, "text/html; charset=utf-8", []byte(page))
}

// suppress unused zap warning if needed
var _ = zap.InfoLevel
