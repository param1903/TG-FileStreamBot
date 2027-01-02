package commands

import (
	"fmt"
	"net/url"
	"strings"

	"EverythingSuckz/fsb/config"
	"EverythingSuckz/fsb/internal/linkstore"
	"EverythingSuckz/fsb/internal/stats"
	"EverythingSuckz/fsb/internal/utils"

	"github.com/celestix/gotgproto/dispatcher"
	"github.com/celestix/gotgproto/dispatcher/handlers"
	"github.com/celestix/gotgproto/ext"
	"github.com/celestix/gotgproto/storage"
	"github.com/celestix/gotgproto/types"
	"github.com/gotd/td/tg"
)

func (m *command) LoadStream(dispatcher dispatcher.Dispatcher) {
	log := m.log.Named("stream")
	defer log.Sugar().Info("Loaded")
	dispatcher.AddHandler(handlers.NewMessage(nil, sendLink))
}

func supportedMediaFilter(m *types.Message) (bool, error) {
	if m.Media == nil {
		return false, dispatcher.EndGroups
	}
	switch m.Media.(type) {
	case *tg.MessageMediaDocument, *tg.MessageMediaPhoto:
		return true, nil
	case tg.MessageMediaClass:
		return false, dispatcher.EndGroups
	default:
		return false, nil
	}
}

func sendLink(ctx *ext.Context, u *ext.Update) error {
	if u.EffectiveMessage == nil || u.EffectiveMessage.Media == nil {
		return dispatcher.EndGroups
	}
	if strings.HasPrefix(u.EffectiveMessage.Text, "/") {
		return dispatcher.EndGroups
	}
	chatID := u.EffectiveChat().GetID()
	senderID := effectiveSenderID(u)
	peerChat := ctx.PeerStorage.GetPeerById(chatID)
	isPrivate := peerChat != nil && peerChat.Type == int(storage.TypeUser)

	if isPrivate {
		if !isAllowedUser(senderID) {
			ctx.Reply(u, ext.ReplyTextString("You are not allowed to use this bot."), nil)
			return dispatcher.EndGroups
		}
	} else {
		if !isAuthorizedChat(chatID) {
			return dispatcher.EndGroups
		}
	}

	supported, err := supportedMediaFilter(u.EffectiveMessage)
	if err != nil || !supported {
		if isPrivate {
			ctx.Reply(u, ext.ReplyTextString("Sorry, this message type is unsupported."), nil)
		}
		return dispatcher.EndGroups
	}

	if err := utils.SendPacer.Wait(ctx.Context, chatID); err != nil {
		return dispatcher.EndGroups
	}
	defer utils.SendPacer.Done(chatID)

	update, err := utils.ForwardMessages(ctx, chatID, config.ValueOf.LogChannelID, u.EffectiveMessage.ID)
	if err != nil {
		utils.Logger.Sugar().Error(err)
		ctx.Reply(u, ext.ReplyTextString(errorText(err)), nil)
		return dispatcher.EndGroups
	}
	if len(update.Updates) < 2 {
		ctx.Reply(u, ext.ReplyTextString("Error - unexpected update structure from Telegram"), nil)
		return dispatcher.EndGroups
	}
	msgIDUpdate, ok := update.Updates[0].(*tg.UpdateMessageID)
	if !ok {
		ctx.Reply(u, ext.ReplyTextString("Error - unexpected update type"), nil)
		return dispatcher.EndGroups
	}
	messageID := msgIDUpdate.ID
	newMsg, ok := update.Updates[1].(*tg.UpdateNewChannelMessage)
	if !ok {
		ctx.Reply(u, ext.ReplyTextString("Error - unexpected channel message update"), nil)
		return dispatcher.EndGroups
	}
	msg, ok := newMsg.Message.(*tg.Message)
	if !ok {
		ctx.Reply(u, ext.ReplyTextString("Error - unexpected message type"), nil)
		return dispatcher.EndGroups
	}
	file, err := utils.FileFromMedia(msg.Media)
	if err != nil {
		ctx.Reply(u, ext.ReplyTextString(fmt.Sprintf("Error - %s", err.Error())), nil)
		return dispatcher.EndGroups
	}

	hash, err := linkstore.IssueToken(messageID, config.ValueOf.HashLength, file.FileName, nil)
	if err != nil {
		fullHash := utils.PackFile(file.FileName, file.FileSize, file.MimeType, file.ID)
		hash = utils.GetShortHash(fullHash)
	}
	base := strings.TrimRight(config.ValueOf.Host, "/")
	streamLink := fmt.Sprintf("%s/stream/%d?hash=%s", base, messageID, url.QueryEscape(hash))
	watchLink := fmt.Sprintf("%s/watch/%d?hash=%s", base, messageID, url.QueryEscape(hash))
	dlLink := streamLink + "&d=true"

	text := fmt.Sprintf(
		"🎬 <b>%s</b>\n📦 Size: <code>%s</code>  |  ID: <code>%d</code>\n\n<b>Watch:</b> <code>%s</code>\n<b>Download:</b> <code>%s</code>",
		escapeHTML(file.FileName),
		stats.FormatBytes(file.FileSize),
		messageID,
		escapeHTML(watchLink),
		escapeHTML(dlLink),
	)
	markup := buildLinkMarkup(messageID, watchLink, dlLink, false)
	_, err = replyHTML(ctx, u, text, markup, u.EffectiveMessage.ID)
	if err != nil {
		utils.Logger.Sugar().Error(err)
	}
	return dispatcher.EndGroups
}

func buildLinkMarkup(msgID int, watchURL, dlURL string, revoked bool) *tg.ReplyInlineMarkup {
	if revoked {
		return &tg.ReplyInlineMarkup{
			Rows: []tg.KeyboardButtonRow{
				{Buttons: []tg.KeyboardButtonClass{
					&tg.KeyboardButtonCallback{Text: "🔄 Regenerate", Data: []byte(fmt.Sprintf("regen:%d", msgID))},
				}},
			},
		}
	}
	var rows []tg.KeyboardButtonRow
	if !strings.Contains(watchURL, "http://localhost") && watchURL != "" {
		rows = append(rows, tg.KeyboardButtonRow{
			Buttons: []tg.KeyboardButtonClass{
				&tg.KeyboardButtonURL{Text: "🎬 Stream", URL: watchURL},
				&tg.KeyboardButtonURL{Text: "⬇ Download", URL: dlURL},
			},
		})
	}
	rows = append(rows, tg.KeyboardButtonRow{
		Buttons: []tg.KeyboardButtonClass{
			&tg.KeyboardButtonCallback{Text: "🚫 Revoke", Data: []byte(fmt.Sprintf("revoke:%d", msgID))},
			&tg.KeyboardButtonCallback{Text: "🔄 Regen", Data: []byte(fmt.Sprintf("regen:%d", msgID))},
			&tg.KeyboardButtonCallback{Text: "⏳ 24h", Data: []byte(fmt.Sprintf("expire:%d:24", msgID))},
		},
	})
	return &tg.ReplyInlineMarkup{Rows: rows}
}

func errorText(err error) string {
	if hint, ok := utils.DescribeFloodWait(err); ok {
		return hint
	}
	return fmt.Sprintf("Error - %s", err.Error())
}
