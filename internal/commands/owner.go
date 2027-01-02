package commands

import (
	"fmt"
	"html"
	"net/url"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"EverythingSuckz/fsb/config"
	"EverythingSuckz/fsb/internal/linkstore"
	"EverythingSuckz/fsb/internal/utils"

	"github.com/celestix/gotgproto/dispatcher"
	"github.com/celestix/gotgproto/dispatcher/handlers"
	"github.com/celestix/gotgproto/ext"
	"github.com/celestix/gotgproto/storage"
	"github.com/celestix/gotgproto/types"
	"github.com/gotd/td/telegram/message/styling"
	"github.com/gotd/td/tg"
)

var (
	authChatsMu sync.RWMutex
	authChats   map[int64]struct{}
)

func initAuthChats() {
	authChatsMu.Lock()
	defer authChatsMu.Unlock()
	if authChats != nil {
		return
	}
	authChats = make(map[int64]struct{})
	for _, id := range config.ValueOf.AuthorizedChats {
		authChats[id] = struct{}{}
	}
	if config.ValueOf.LogChannelID != 0 {
		id := config.ValueOf.LogChannelID
		if id > 0 {
			id = -1000000000000 - id
		}
		authChats[id] = struct{}{}
	}
}

func isAuthorizedChat(chatID int64) bool {
	initAuthChats()
	authChatsMu.RLock()
	defer authChatsMu.RUnlock()
	_, ok := authChats[chatID]
	return ok
}

func isAllowedUser(userID int64) bool {
	if isOwner(userID) {
		return true
	}
	if utils.Contains(config.ValueOf.AllowedUsers, userID) {
		return true
	}
	return linkstore.IsAuthorizedUser(userID)
}

func effectiveSenderID(u *ext.Update) int64 {
	if u.EffectiveUser() != nil {
		return u.EffectiveUser().ID
	}
	if u.EffectiveChat() != nil {
		return u.EffectiveChat().GetID()
	}
	return 0
}

func escapeHTML(s string) string {
	return html.EscapeString(s)
}

func replyHTML(ctx *ext.Context, u *ext.Update, text string, markup *tg.ReplyInlineMarkup, replyTo int) (*types.Message, error) {
	opts := &ext.ReplyOpts{
		NoWebpage:        true,
		Markup:           markup,
		ReplyToMessageId: replyTo,
	}
	// Send plain text stripped or styled; use raw MessagesSendMessage with HTML parse via styling
	return ctx.Reply(u, ext.ReplyTextStyledText(styling.Plain(stripTags(text))), opts)
}

func stripTags(s string) string {
	r := strings.NewReplacer(
		"<b>", "", "</b>", "",
		"<code>", "", "</code>", "",
		"<i>", "", "</i>", "",
		"&lt;", "<", "&gt;", ">", "&amp;", "&", "&quot;", `"`,
	)
	return r.Replace(s)
}

func replyOwnerPrivateOrHere(ctx *ext.Context, u *ext.Update, ownerID int64, text string) {
	chatID := u.EffectiveChat().GetID()
	peer := ctx.PeerStorage.GetPeerById(chatID)
	isPrivate := peer != nil && peer.Type == int(storage.TypeUser)
	if isPrivate {
		_, _ = replyHTML(ctx, u, text, nil, u.EffectiveMessage.ID)
		return
	}
	if _, err := ctx.SendMessage(ownerID, &tg.MessagesSendMessageRequest{
		Message: stripTags(text),
	}); err == nil {
		_, _ = replyHTML(ctx, u, "🔒 Sent to your DM.", nil, u.EffectiveMessage.ID)
	} else {
		_, _ = replyHTML(ctx, u, text, nil, u.EffectiveMessage.ID)
	}
}

func (m *command) LoadOwnerCommands(dispatcher dispatcher.Dispatcher) {
	log := m.log.Named("owner")
	defer log.Sugar().Info("Loaded owner/auth/playlist/vps commands")
	initAuthChats()

	dispatcher.AddHandler(handlers.NewCommand("help", helpCommand))
	dispatcher.AddHandler(handlers.NewCommand("trust", trustCommand))
	dispatcher.AddHandler(handlers.NewCommand("auth", authCommand))
	dispatcher.AddHandler(handlers.NewCommand("authorize", authCommand))
	dispatcher.AddHandler(handlers.NewCommand("unauth", unauthCommand))
	dispatcher.AddHandler(handlers.NewCommand("unauthorize", unauthCommand))
	dispatcher.AddHandler(handlers.NewCommand("users", usersCommand))
	dispatcher.AddHandler(handlers.NewCommand("authlist", usersCommand))
	dispatcher.AddHandler(handlers.NewCommand("chats", chatsCommand))
	dispatcher.AddHandler(handlers.NewCommand("revoke", revokeCommand))
	dispatcher.AddHandler(handlers.NewCommand("revokeall", revokeAllCommand))
	dispatcher.AddHandler(handlers.NewCommand("expire", expireCommand))
	dispatcher.AddHandler(handlers.NewCommand("playlist", playlistCommand))
	dispatcher.AddHandler(handlers.NewCommand("vps", vpsCommand))
	dispatcher.AddHandler(handlers.NewCommand("bots", vpsCommand))

	dispatcher.AddHandler(handlers.NewCallbackQuery(callbackMatchPrefix("revoke:", "regen:", "expire:", "revall:", "pldel:"), handleCallback))
}

func callbackMatchPrefix(prefixes ...string) func(cb *tg.UpdateBotCallbackQuery) bool {
	return func(cb *tg.UpdateBotCallbackQuery) bool {
		data := string(cb.Data)
		for _, p := range prefixes {
			if strings.HasPrefix(data, p) {
				return true
			}
		}
		return false
	}
}

func helpCommand(ctx *ext.Context, u *ext.Update) error {
	senderID := effectiveSenderID(u)
	owner := isOwner(senderID)
	allowed := isAllowedUser(senderID)
	var sb strings.Builder
	sb.WriteString("🤖 FileStream Go v3 Commands\n\n")
	sb.WriteString("Everyone (authorized groups):\n")
	sb.WriteString("• Post any file/media → Stream & Download links\n")
	sb.WriteString("• /help — show this menu\n")
	if allowed {
		sb.WriteString("\nAuthorized Users:\n")
		sb.WriteString("• Send any file in DM → private Stream & Download links\n")
		sb.WriteString("• /trust — trust browser cookie & IPv6 /64 (DM)\n")
		sb.WriteString("• /playlist — manage playlists & episodes\n")
	}
	if owner {
		sb.WriteString("\nOwner Commands:\n")
		sb.WriteString("• /auth <id> — authorize user or chat\n")
		sb.WriteString("• /unauth <id> — deauthorize user or chat\n")
		sb.WriteString("• /users (/authlist) — list owners & users with names\n")
		sb.WriteString("• /chats — list authorized groups & channels\n")
		sb.WriteString("• /stats — Go server stats & Top Files\n")
		sb.WriteString("• /revoke <msg_id> — revoke a single link\n")
		sb.WriteString("• /revokeall — revoke all active links (confirm)\n")
		sb.WriteString("• /expire <msg_id> <hours|off> — set/remove expiry\n")
		sb.WriteString("• /vps / /bots — VPS health & service status\n")
	}
	_, _ = replyHTML(ctx, u, sb.String(), nil, u.EffectiveMessage.ID)
	return dispatcher.EndGroups
}

func trustCommand(ctx *ext.Context, u *ext.Update) error {
	senderID := effectiveSenderID(u)
	if !isAllowedUser(senderID) {
		return dispatcher.EndGroups
	}
	exp := time.Now().Add(15 * time.Minute).Unix()
	sig := linkstore.SignTrustURL(config.TrustSigningSecret(), senderID, exp)
	trustURL := fmt.Sprintf("%s/trust?u=%d&e=%d&s=%s", strings.TrimRight(config.ValueOf.Host, "/"), senderID, exp, sig)
	text := fmt.Sprintf("🛡 Open this link in your browser to trust your device (1-year cookie + IPv6 /64):\n%s\n\nValid for 15 minutes.", trustURL)
	replyOwnerPrivateOrHere(ctx, u, senderID, text)
	return dispatcher.EndGroups
}

func authCommand(ctx *ext.Context, u *ext.Update) error {
	senderID := effectiveSenderID(u)
	if !isOwner(senderID) {
		return dispatcher.EndGroups
	}
	parts := strings.Fields(u.EffectiveMessage.Text)
	target := u.EffectiveChat().GetID()
	if len(parts) >= 2 {
		id, err := strconv.ParseInt(parts[1], 10, 64)
		if err != nil {
			_, _ = replyHTML(ctx, u, "Usage: /auth <user_id or -100chat_id>", nil, u.EffectiveMessage.ID)
			return dispatcher.EndGroups
		}
		target = id
	}
	if target < 0 {
		authChatsMu.Lock()
		authChats[target] = struct{}{}
		authChatsMu.Unlock()
		_, _ = replyHTML(ctx, u, fmt.Sprintf("✅ Authorized chat %d.", target), nil, u.EffectiveMessage.ID)
		return dispatcher.EndGroups
	}
	if err := linkstore.AddAuthorizedUser(target, senderID, ""); err != nil {
		_, _ = replyHTML(ctx, u, fmt.Sprintf("Error: %v", err), nil, u.EffectiveMessage.ID)
		return dispatcher.EndGroups
	}
	_, _ = replyHTML(ctx, u, fmt.Sprintf("✅ Authorized user %d.", target), nil, u.EffectiveMessage.ID)
	return dispatcher.EndGroups
}

func unauthCommand(ctx *ext.Context, u *ext.Update) error {
	senderID := effectiveSenderID(u)
	if !isOwner(senderID) {
		return dispatcher.EndGroups
	}
	parts := strings.Fields(u.EffectiveMessage.Text)
	target := u.EffectiveChat().GetID()
	if len(parts) >= 2 {
		id, err := strconv.ParseInt(parts[1], 10, 64)
		if err != nil {
			_, _ = replyHTML(ctx, u, "Usage: /unauth <user_id or -100chat_id>", nil, u.EffectiveMessage.ID)
			return dispatcher.EndGroups
		}
		target = id
	}
	if isOwner(target) {
		_, _ = replyHTML(ctx, u, "⛔ Refusing to remove an owner defined in OWNER_IDS.", nil, u.EffectiveMessage.ID)
		return dispatcher.EndGroups
	}
	if target < 0 {
		authChatsMu.Lock()
		delete(authChats, target)
		authChatsMu.Unlock()
		_, _ = replyHTML(ctx, u, fmt.Sprintf("🚫 Deauthorized chat %d.", target), nil, u.EffectiveMessage.ID)
		return dispatcher.EndGroups
	}
	removed, _ := linkstore.RemoveAuthorizedUser(target)
	if removed {
		_, _ = replyHTML(ctx, u, fmt.Sprintf("🚫 Deauthorized user %d.", target), nil, u.EffectiveMessage.ID)
	} else {
		_, _ = replyHTML(ctx, u, fmt.Sprintf("User %d was not in dynamic DB.", target), nil, u.EffectiveMessage.ID)
	}
	return dispatcher.EndGroups
}

func formatPeerUser(ctx *ext.Context, uid int64, fallback string) string {
	name := fallback
	username := ""
	if p := ctx.PeerStorage.GetPeerById(uid); p != nil {
		if p.AccessHash != 0 {
			if res, err := ctx.Raw.UsersGetUsers(ctx.Context, []tg.InputUserClass{
				&tg.InputUser{UserID: uid, AccessHash: p.AccessHash},
			}); err == nil && len(res) > 0 {
				if usr, ok := res[0].(*tg.User); ok {
					parts := []string{}
					if usr.FirstName != "" {
						parts = append(parts, usr.FirstName)
					}
					if usr.LastName != "" {
						parts = append(parts, usr.LastName)
					}
					if len(parts) > 0 {
						name = strings.Join(parts, " ")
					}
					username = usr.Username
				}
			}
		}
	}
	if name != "" && username != "" {
		return fmt.Sprintf("• %d — %s (@%s)", uid, name, username)
	}
	if name != "" {
		return fmt.Sprintf("• %d — %s", uid, name)
	}
	if username != "" {
		return fmt.Sprintf("• %d — (@%s)", uid, username)
	}
	return fmt.Sprintf("• %d — (name unavailable)", uid)
}

func usersCommand(ctx *ext.Context, u *ext.Update) error {
	senderID := effectiveSenderID(u)
	if !isOwner(senderID) {
		return dispatcher.EndGroups
	}
	var sb strings.Builder
	sb.WriteString("👥 Access List\n\nOwners (.env OWNER_IDS):\n")
	for _, oid := range config.AllOwners() {
		sb.WriteString(formatPeerUser(ctx, oid, "") + "\n")
	}
	sb.WriteString("\nStatic Allowed Users (.env ALLOWED_USERS):\n")
	if len(config.ValueOf.AllowedUsers) == 0 {
		sb.WriteString("• none\n")
	} else {
		for _, uid := range config.ValueOf.AllowedUsers {
			sb.WriteString(formatPeerUser(ctx, uid, "") + "\n")
		}
	}
	sb.WriteString("\nDynamic Authorized Users (DB via /auth):\n")
	if dyn, err := linkstore.ListAuthorizedUsers(); err == nil && len(dyn) > 0 {
		for _, du := range dyn {
			sb.WriteString(formatPeerUser(ctx, du.UserID, du.Label) + "\n")
		}
	} else {
		sb.WriteString("• none\n")
	}
	authChatsMu.RLock()
	cnt := len(authChats)
	authChatsMu.RUnlock()
	fmt.Fprintf(&sb, "\nAuthorized Chats: %d (use /chats)", cnt)
	replyOwnerPrivateOrHere(ctx, u, senderID, sb.String())
	return dispatcher.EndGroups
}

func chatsCommand(ctx *ext.Context, u *ext.Update) error {
	senderID := effectiveSenderID(u)
	if !isOwner(senderID) {
		return dispatcher.EndGroups
	}
	authChatsMu.RLock()
	defer authChatsMu.RUnlock()
	var sb strings.Builder
	sb.WriteString("💬 Authorized Chats\n\n")
	if len(authChats) == 0 {
		sb.WriteString("• none\n")
	} else {
		for cid := range authChats {
			fmt.Fprintf(&sb, "• %d\n", cid)
		}
	}
	replyOwnerPrivateOrHere(ctx, u, senderID, sb.String())
	return dispatcher.EndGroups
}

func revokeCommand(ctx *ext.Context, u *ext.Update) error {
	if !isOwner(effectiveSenderID(u)) {
		return dispatcher.EndGroups
	}
	parts := strings.Fields(u.EffectiveMessage.Text)
	if len(parts) != 2 {
		_, _ = replyHTML(ctx, u, "Usage: /revoke <message_id>", nil, u.EffectiveMessage.ID)
		return dispatcher.EndGroups
	}
	mid, err := strconv.Atoi(parts[1])
	if err != nil {
		_, _ = replyHTML(ctx, u, "Invalid message_id.", nil, u.EffectiveMessage.ID)
		return dispatcher.EndGroups
	}
	_ = linkstore.RevokeLink(mid, "")
	_, _ = replyHTML(ctx, u, fmt.Sprintf("🚫 Link %d revoked.\nMedia stays in storage — tap Regenerate on the file message if needed.", mid), nil, u.EffectiveMessage.ID)
	return dispatcher.EndGroups
}

func revokeAllCommand(ctx *ext.Context, u *ext.Update) error {
	if !isOwner(effectiveSenderID(u)) {
		return dispatcher.EndGroups
	}
	ls, err := linkstore.GetStats(1)
	if err != nil || ls.Active == 0 {
		_, _ = replyHTML(ctx, u, "✅ No active links to revoke.", nil, u.EffectiveMessage.ID)
		return dispatcher.EndGroups
	}
	markup := &tg.ReplyInlineMarkup{
		Rows: []tg.KeyboardButtonRow{
			{Buttons: []tg.KeyboardButtonClass{
				&tg.KeyboardButtonCallback{Text: fmt.Sprintf("⚠️ Revoke All (%d)", ls.Active), Data: []byte("revall:confirm")},
				&tg.KeyboardButtonCallback{Text: "✖️ Cancel", Data: []byte("revall:cancel")},
			}},
		},
	}
	_, _ = replyHTML(ctx, u, fmt.Sprintf("⚠️ Revoke ALL FileStream links?\n• Active: %d\n• Already revoked: %d\nMedia stays safely in storage — tap 🔄 Regenerate anytime.", ls.Active, ls.Revoked), markup, u.EffectiveMessage.ID)
	return dispatcher.EndGroups
}

func expireCommand(ctx *ext.Context, u *ext.Update) error {
	if !isOwner(effectiveSenderID(u)) {
		return dispatcher.EndGroups
	}
	parts := strings.Fields(u.EffectiveMessage.Text)
	if len(parts) != 3 {
		_, _ = replyHTML(ctx, u, "Usage: /expire <message_id> <hours|off>", nil, u.EffectiveMessage.ID)
		return dispatcher.EndGroups
	}
	mid, err := strconv.Atoi(parts[1])
	if err != nil {
		_, _ = replyHTML(ctx, u, "Invalid message_id.", nil, u.EffectiveMessage.ID)
		return dispatcher.EndGroups
	}
	val := strings.ToLower(parts[2])
	if val == "off" || val == "0" || val == "never" {
		_ = linkstore.SetExpiry(mid, nil)
		_, _ = replyHTML(ctx, u, fmt.Sprintf("♾ Removed expiry for link %d.", mid), nil, u.EffectiveMessage.ID)
		return dispatcher.EndGroups
	}
	hours, err := strconv.ParseFloat(val, 64)
	if err != nil || hours <= 0 {
		_, _ = replyHTML(ctx, u, "Hours must be a positive number or 'off'.", nil, u.EffectiveMessage.ID)
		return dispatcher.EndGroups
	}
	exp := float64(time.Now().Unix()) + hours*3600
	_ = linkstore.SetExpiry(mid, &exp)
	_, _ = replyHTML(ctx, u, fmt.Sprintf("⏳ Link %d will expire in %gh.", mid, hours), nil, u.EffectiveMessage.ID)
	return dispatcher.EndGroups
}

func playlistCommand(ctx *ext.Context, u *ext.Update) error {
	senderID := effectiveSenderID(u)
	if !isAllowedUser(senderID) {
		return dispatcher.EndGroups
	}
	parts := strings.Fields(u.EffectiveMessage.Text)
	base := strings.TrimRight(config.ValueOf.Host, "/")
	if len(parts) < 2 || strings.ToLower(parts[1]) == "list" {
		pls, _ := linkstore.ListPlaylists(senderID)
		var sb strings.Builder
		sb.WriteString("📜 My Playlists\n\n")
		if len(pls) == 0 {
			sb.WriteString("None yet.\n")
		} else {
			for _, pl := range pls {
				share := fmt.Sprintf("%s/playlist/%d?token=%s", base, pl.ID, url.QueryEscape(pl.ShareToken))
				fmt.Fprintf(&sb, "• #%d — %s (%d files)\n  %s\n", pl.ID, pl.Title, pl.ItemCount, share)
			}
		}
		sb.WriteString("\nCommands:\n/playlist new <title>\n/playlist quick [title]  (last 20 files)\n/playlist add <pl_id> <msg_id>\n/playlist remove <pl_id> <msg_id>\n/playlist rename <pl_id> <title>\n/playlist delete <pl_id>")
		_, _ = replyHTML(ctx, u, sb.String(), nil, u.EffectiveMessage.ID)
		return dispatcher.EndGroups
	}
	sub := strings.ToLower(parts[1])
	switch sub {
	case "new":
		title := strings.Join(parts[2:], " ")
		if title == "" {
			title = "My Playlist"
		}
		pl, err := linkstore.CreatePlaylist(senderID, title)
		if err != nil {
			_, _ = replyHTML(ctx, u, fmt.Sprintf("Error: %v", err), nil, u.EffectiveMessage.ID)
			return dispatcher.EndGroups
		}
		share := fmt.Sprintf("%s/playlist/%d?token=%s", base, pl.ID, url.QueryEscape(pl.ShareToken))
		_, _ = replyHTML(ctx, u, fmt.Sprintf("✅ Created playlist #%d: %s\nShare: %s\nAdd files: /playlist add %d <msg_id>", pl.ID, pl.Title, share, pl.ID), nil, u.EffectiveMessage.ID)
	case "quick":
		title := strings.Join(parts[2:], " ")
		if title == "" {
			title = "Last 20 Files"
		}
		pl, err := linkstore.CreatePlaylist(senderID, title)
		if err != nil {
			_, _ = replyHTML(ctx, u, fmt.Sprintf("Error: %v", err), nil, u.EffectiveMessage.ID)
			return dispatcher.EndGroups
		}
		recent, _ := linkstore.GetRecentLinks(20)
		for i := len(recent) - 1; i >= 0; i-- {
			_ = linkstore.AddPlaylistItem(pl.ID, recent[i].MessageID)
		}
		share := fmt.Sprintf("%s/playlist/%d?token=%s", base, pl.ID, url.QueryEscape(pl.ShareToken))
		_, _ = replyHTML(ctx, u, fmt.Sprintf("⚡ Created Quick Playlist #%d (%d files): %s\n%s", pl.ID, len(recent), pl.Title, share), nil, u.EffectiveMessage.ID)
	case "add":
		if len(parts) != 4 {
			_, _ = replyHTML(ctx, u, "Usage: /playlist add <pl_id> <msg_id>", nil, u.EffectiveMessage.ID)
			return dispatcher.EndGroups
		}
		plID, err1 := strconv.ParseInt(parts[2], 10, 64)
		msgID, err2 := strconv.Atoi(parts[3])
		if err1 != nil || err2 != nil {
			_, _ = replyHTML(ctx, u, "Invalid IDs.", nil, u.EffectiveMessage.ID)
			return dispatcher.EndGroups
		}
		_ = linkstore.AddPlaylistItem(plID, msgID)
		_, _ = replyHTML(ctx, u, fmt.Sprintf("✅ Added file #%d to playlist #%d.", msgID, plID), nil, u.EffectiveMessage.ID)
	case "remove":
		if len(parts) != 4 {
			_, _ = replyHTML(ctx, u, "Usage: /playlist remove <pl_id> <msg_id>", nil, u.EffectiveMessage.ID)
			return dispatcher.EndGroups
		}
		plID, err1 := strconv.ParseInt(parts[2], 10, 64)
		msgID, err2 := strconv.Atoi(parts[3])
		if err1 != nil || err2 != nil {
			_, _ = replyHTML(ctx, u, "Invalid IDs.", nil, u.EffectiveMessage.ID)
			return dispatcher.EndGroups
		}
		_ = linkstore.RemovePlaylistItem(plID, msgID)
		_, _ = replyHTML(ctx, u, fmt.Sprintf("🗑 Removed file #%d from playlist #%d.", msgID, plID), nil, u.EffectiveMessage.ID)
	case "rename":
		if len(parts) < 4 {
			_, _ = replyHTML(ctx, u, "Usage: /playlist rename <pl_id> <new title>", nil, u.EffectiveMessage.ID)
			return dispatcher.EndGroups
		}
		plID, err := strconv.ParseInt(parts[2], 10, 64)
		if err != nil {
			_, _ = replyHTML(ctx, u, "Invalid playlist ID.", nil, u.EffectiveMessage.ID)
			return dispatcher.EndGroups
		}
		title := strings.Join(parts[3:], " ")
		_ = linkstore.RenamePlaylist(plID, title)
		_, _ = replyHTML(ctx, u, fmt.Sprintf("✏️ Renamed playlist #%d to: %s", plID, title), nil, u.EffectiveMessage.ID)
	case "delete":
		if len(parts) != 3 {
			_, _ = replyHTML(ctx, u, "Usage: /playlist delete <pl_id>", nil, u.EffectiveMessage.ID)
			return dispatcher.EndGroups
		}
		plID, err := strconv.ParseInt(parts[2], 10, 64)
		if err != nil {
			_, _ = replyHTML(ctx, u, "Invalid playlist ID.", nil, u.EffectiveMessage.ID)
			return dispatcher.EndGroups
		}
		markup := &tg.ReplyInlineMarkup{
			Rows: []tg.KeyboardButtonRow{
				{Buttons: []tg.KeyboardButtonClass{
					&tg.KeyboardButtonCallback{Text: "🗑 Confirm Delete", Data: []byte(fmt.Sprintf("pldel:%d:yes", plID))},
					&tg.KeyboardButtonCallback{Text: "✖️ Cancel", Data: []byte(fmt.Sprintf("pldel:%d:no", plID))},
				}},
			},
		}
		_, _ = replyHTML(ctx, u, fmt.Sprintf("Delete playlist #%d?", plID), markup, u.EffectiveMessage.ID)
	default:
		_, _ = replyHTML(ctx, u, "Unknown subcommand. Use /playlist for help.", nil, u.EffectiveMessage.ID)
	}
	return dispatcher.EndGroups
}

func vpsCommand(ctx *ext.Context, u *ext.Update) error {
	senderID := effectiveSenderID(u)
	if !isOwner(senderID) {
		return dispatcher.EndGroups
	}
	out, _ := exec.Command("sh", "-c",
		`echo "Uptime: $(uptime -p)"; free -h | awk '/Mem:/{print "RAM: "$3" / "$2" ("$7" avail)"}'; df -h / | awk 'NR==2{print "Disk: "$3" / "$2" ("$5")"}'; echo ""; for s in catuserbot filestream cloudflared-tunnel; do echo "• $s: $(systemctl is-active $s 2>/dev/null || echo unknown)"; done; echo ""; docker ps --format "• docker {{.Names}}: {{.Status}}" 2>/dev/null || true`,
	).Output()
	replyOwnerPrivateOrHere(ctx, u, senderID, "🖥 VPS & Bots Health\n\n"+strings.TrimSpace(string(out)))
	return dispatcher.EndGroups
}

func handleCallback(ctx *ext.Context, u *ext.Update) error {
	cb := u.CallbackQuery
	if cb == nil {
		return dispatcher.EndGroups
	}
	if !isOwner(cb.UserID) {
		_, _ = ctx.Raw.MessagesSetBotCallbackAnswer(ctx.Context, &tg.MessagesSetBotCallbackAnswerRequest{
			QueryID: cb.QueryID,
			Message: "⛔ Only the bot owner can perform this action.",
			Alert:   true,
		})
		return dispatcher.EndGroups
	}
	data := string(cb.Data)
	answer := func(msg string) {
		_, _ = ctx.Raw.MessagesSetBotCallbackAnswer(ctx.Context, &tg.MessagesSetBotCallbackAnswerRequest{
			QueryID: cb.QueryID,
			Message: msg,
		})
	}
	switch {
	case data == "revall:cancel":
		answer("Cancelled")
		_, _ = ctx.EditMessage(u.EffectiveChat().GetID(), &tg.MessagesEditMessageRequest{
			ID:      cb.MsgID,
			Message: "❎ Cancelled — no links were revoked.",
		})
	case data == "revall:confirm":
		n, _ := linkstore.RevokeAllLinks()
		answer(fmt.Sprintf("Revoked %d link(s)", n))
		_, _ = ctx.EditMessage(u.EffectiveChat().GetID(), &tg.MessagesEditMessageRequest{
			ID:      cb.MsgID,
			Message: fmt.Sprintf("🚫 Revoked %d active link(s).\nMedia stays safely in storage — tap 🔄 Regenerate on any file message for a new link.", n),
		})
	case strings.HasPrefix(data, "pldel:"):
		parts := strings.Split(data, ":")
		if len(parts) == 3 && parts[2] == "yes" {
			id, _ := strconv.ParseInt(parts[1], 10, 64)
			_ = linkstore.DeletePlaylist(id)
			answer("Playlist deleted")
			_, _ = ctx.EditMessage(u.EffectiveChat().GetID(), &tg.MessagesEditMessageRequest{
				ID:      cb.MsgID,
				Message: fmt.Sprintf("🗑 Deleted playlist #%d.", id),
			})
		} else {
			answer("Cancelled")
			_, _ = ctx.EditMessage(u.EffectiveChat().GetID(), &tg.MessagesEditMessageRequest{
				ID:      cb.MsgID,
				Message: "❎ Cancelled — playlist kept.",
			})
		}
	case strings.HasPrefix(data, "revoke:"):
		mid, _ := strconv.Atoi(strings.TrimPrefix(data, "revoke:"))
		_ = linkstore.RevokeLink(mid, "")
		answer("Link revoked")
		_, _ = ctx.EditMessage(u.EffectiveChat().GetID(), &tg.MessagesEditMessageRequest{
			ID:          cb.MsgID,
			Message:     fmt.Sprintf("🚫 Link #%d revoked.\nMedia stays in storage — tap Regenerate for a new link.", mid),
			ReplyMarkup: buildLinkMarkup(mid, "", "", true),
		})
	case strings.HasPrefix(data, "regen:"):
		mid, _ := strconv.Atoi(strings.TrimPrefix(data, "regen:"))
		tok, _ := linkstore.IssueToken(mid, config.ValueOf.HashLength, "", nil)
		base := strings.TrimRight(config.ValueOf.Host, "/")
		streamLink := fmt.Sprintf("%s/stream/%d?hash=%s", base, mid, url.QueryEscape(tok))
		watchLink := fmt.Sprintf("%s/watch/%d?hash=%s", base, mid, url.QueryEscape(tok))
		dlLink := streamLink + "&d=true"
		answer("New link generated")
		_, _ = ctx.EditMessage(u.EffectiveChat().GetID(), &tg.MessagesEditMessageRequest{
			ID:          cb.MsgID,
			Message:     fmt.Sprintf("🔄 New Link Generated (#%d)\n\nWatch: %s\nDownload: %s", mid, watchLink, dlLink),
			ReplyMarkup: buildLinkMarkup(mid, watchLink, dlLink, false),
		})
	case strings.HasPrefix(data, "expire:"):
		parts := strings.Split(data, ":")
		if len(parts) == 3 {
			mid, _ := strconv.Atoi(parts[1])
			hrs, _ := strconv.ParseFloat(parts[2], 64)
			if hrs > 0 {
				exp := float64(time.Now().Unix()) + hrs*3600
				_ = linkstore.SetExpiry(mid, &exp)
				answer(fmt.Sprintf("Link #%d will expire in %gh", mid, hrs))
			}
		}
	}
	return dispatcher.EndGroups
}
