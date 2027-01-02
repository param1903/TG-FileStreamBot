package commands

import (
	"fmt"
	"strings"
	"time"

	"EverythingSuckz/fsb/config"
	"EverythingSuckz/fsb/internal/linkstore"
	"EverythingSuckz/fsb/internal/stats"
	"EverythingSuckz/fsb/internal/utils"

	"github.com/celestix/gotgproto/dispatcher"
	"github.com/celestix/gotgproto/dispatcher/handlers"
	"github.com/celestix/gotgproto/ext"
)

func (m *command) LoadStats(dispatcher dispatcher.Dispatcher) {
	log := m.log.Named("stats")
	defer log.Sugar().Info("Loaded")
	dispatcher.AddHandler(handlers.NewCommand("stats", sendStats))
}

func sendStats(ctx *ext.Context, u *ext.Update) error {
	senderID := effectiveSenderID(u)
	if !isOwner(senderID) {
		return dispatcher.EndGroups
	}
	msg := statsText()
	replyOwnerPrivateOrHere(ctx, u, senderID, msg)
	return dispatcher.EndGroups
}

func isOwner(userID int64) bool {
	return config.IsOwner(userID)
}

func statsText() string {
	active := 0
	var bots strings.Builder
	for _, b := range stats.Bots() {
		active += b.Active
		fmt.Fprintf(&bots, "\n• @%s (DC %d): %d active, %d total", b.Username, b.DC, b.Active, b.Total)
		if b.FloodWait > 0 {
			fmt.Fprintf(&bots, ", waiting %ds", int(b.FloodWait.Seconds())+1)
		}
	}
	total, failed := stats.Requests()
	var sb strings.Builder
	fmt.Fprintf(&sb, "📊 <b>FileStream Go Stats</b>\n\n")
	fmt.Fprintf(&sb, "• Uptime: <b>%s</b>\n", utils.TimeFormat(uint64(time.Since(stats.StartTime).Seconds())))
	fmt.Fprintf(&sb, "• Requests: <b>%d</b> (%d failed)\n", total, failed)
	fmt.Fprintf(&sb, "• Data served: <b>%s</b>  |  Active streams: <b>%d</b>\n", stats.FormatBytes(stats.BytesServed()), active)

	if ls, err := linkstore.GetStats(5); err == nil && ls != nil {
		fmt.Fprintf(&sb, "\n<b>Links:</b> Total <b>%d</b>  |  Active <b>%d</b>  |  Revoked <b>%d</b>  |  Expired <b>%d</b>\n",
			ls.Total, ls.Active, ls.Revoked, ls.Expired)
		fmt.Fprintf(&sb, "• Total downloads/streams: <b>%d</b>\n", ls.TotalDownloads)
		if len(ls.TopFiles) > 0 {
			sb.WriteString("\n<b>Top Files:</b>\n")
			now := float64(time.Now().Unix())
			for _, f := range ls.TopFiles {
				name := strings.TrimSpace(f.FileName)
				if name == "" || name == fmt.Sprintf("msg_%d", f.MessageID) {
					name = fmt.Sprintf("File #%d", f.MessageID)
				}
				if len(name) > 58 {
					name = name[:58] + "…"
				}
				noun := "downloads"
				if f.DownloadCount == 1 {
					noun = "download"
				}
				flag := ""
				if f.Revoked {
					flag = " [revoked]"
				} else if f.ExpiresAt != nil && now > *f.ExpiresAt {
					flag = " [expired]"
				}
				fmt.Fprintf(&sb, "• <b>%s</b> (<code>#%d</code>) — <b>%d %s</b>%s\n",
					escapeHTML(name), f.MessageID, f.DownloadCount, noun, flag)
			}
		}
	}
	if bots.Len() > 0 {
		sb.WriteString("\n<b>Workers:</b>")
		sb.WriteString(bots.String())
	}
	return sb.String()
}
