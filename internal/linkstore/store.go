package linkstore

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "github.com/glebarez/sqlite"
)

const (
	TrustCookieName = "fs_trust"
	SessionWindow   = 30 * time.Minute
)

var (
	mu       sync.RWMutex
	dbHandle *sql.DB
	dbPath   string
)

type LinkState struct {
	MessageID     int
	Token         string
	Revoked       bool
	DownloadCount int
	LastIP        string
	FileName      string
	ExpiresAt     *float64
	UpdatedAt     float64
}

type Stats struct {
	Total          int
	Active         int
	Revoked        int
	Expired        int
	TotalDownloads int
	TopFiles       []LinkState
}

type AuthorizedUser struct {
	UserID    int64
	AddedBy   int64
	Label     string
	CreatedAt float64
}

type Playlist struct {
	ID         int64
	OwnerID    int64
	Title      string
	ShareToken string
	ItemCount  int
	CreatedAt  float64
	UpdatedAt  float64
}

type PlaylistItem struct {
	PlaylistID int64
	MessageID  int
	Position   int
	FileName   string
	Token      string
	Revoked    bool
	ExpiresAt  *float64
}

func Init(path string) error {
	if path == "" {
		path = "link_tokens.db"
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return err
	}
	db.SetMaxOpenConns(1)
	if err := initSchema(db); err != nil {
		_ = db.Close()
		return err
	}
	mu.Lock()
	if dbHandle != nil {
		_ = dbHandle.Close()
	}
	dbHandle = db
	dbPath = path
	mu.Unlock()
	return nil
}

func Close() error {
	mu.Lock()
	defer mu.Unlock()
	if dbHandle == nil {
		return nil
	}
	err := dbHandle.Close()
	dbHandle = nil
	return err
}

func Path() string {
	mu.RLock()
	defer mu.RUnlock()
	return dbPath
}

func getDB() (*sql.DB, error) {
	mu.RLock()
	db := dbHandle
	mu.RUnlock()
	if db == nil {
		return nil, fmt.Errorf("linkstore not initialized")
	}
	return db, nil
}

func initSchema(db *sql.DB) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS link_tokens (
			message_id INTEGER PRIMARY KEY,
			token TEXT NOT NULL,
			revoked INTEGER NOT NULL DEFAULT 0,
			updated_at REAL NOT NULL,
			download_count INTEGER NOT NULL DEFAULT 0,
			last_ip TEXT NOT NULL DEFAULT '',
			file_name TEXT NOT NULL DEFAULT '',
			expires_at REAL
		)`,
		`CREATE TABLE IF NOT EXISTS download_sessions (
			message_id INTEGER NOT NULL,
			ip TEXT NOT NULL,
			last_seen REAL NOT NULL,
			PRIMARY KEY (message_id, ip)
		)`,
		`CREATE TABLE IF NOT EXISTS trusted_ips (
			ip TEXT PRIMARY KEY,
			added_by INTEGER NOT NULL DEFAULT 0,
			created_at REAL NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS trusted_devices (
			token_hash TEXT PRIMARY KEY,
			added_by INTEGER NOT NULL DEFAULT 0,
			user_agent TEXT NOT NULL DEFAULT '',
			created_at REAL NOT NULL,
			last_seen REAL NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS authorized_users (
			user_id INTEGER PRIMARY KEY,
			added_by INTEGER NOT NULL DEFAULT 0,
			label TEXT NOT NULL DEFAULT '',
			created_at REAL NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS playlists (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			owner_id INTEGER NOT NULL,
			title TEXT NOT NULL,
			share_token TEXT NOT NULL,
			created_at REAL NOT NULL,
			updated_at REAL NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS playlist_items (
			playlist_id INTEGER NOT NULL,
			message_id INTEGER NOT NULL,
			position INTEGER NOT NULL DEFAULT 0,
			added_at REAL NOT NULL,
			PRIMARY KEY (playlist_id, message_id)
		)`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			return err
		}
	}
	return nil
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func nowUnix() float64 {
	return float64(time.Now().UnixNano()) / 1e9
}

// --- Link Tokens ---

func IssueToken(messageID, length int, fileName string, expiresAt *float64) (string, error) {
	db, err := getDB()
	if err != nil {
		return "", err
	}
	if length <= 0 {
		length = 6
	}
	tok := randomHex((length + 1) / 2)[:length]
	now := nowUnix()
	var exp any
	if expiresAt != nil {
		exp = *expiresAt
	}
	_, err = db.Exec(
		`INSERT INTO link_tokens (message_id, token, revoked, download_count, last_ip, file_name, expires_at, updated_at)
		 VALUES (?, ?, 0, 0, '', ?, ?, ?)
		 ON CONFLICT(message_id) DO UPDATE SET
			token = excluded.token,
			revoked = 0,
			download_count = 0,
			last_ip = '',
			file_name = CASE WHEN excluded.file_name != '' THEN excluded.file_name ELSE link_tokens.file_name END,
			expires_at = excluded.expires_at,
			updated_at = excluded.updated_at`,
		messageID, tok, fileName, exp, now,
	)
	if err != nil {
		return "", err
	}
	_, _ = db.Exec(`DELETE FROM download_sessions WHERE message_id = ?`, messageID)
	return tok, nil
}

func SetFileName(messageID int, fileName string) error {
	if strings.TrimSpace(fileName) == "" {
		return nil
	}
	db, err := getDB()
	if err != nil {
		return err
	}
	_, err = db.Exec(`UPDATE link_tokens SET file_name = ? WHERE message_id = ?`, fileName, messageID)
	return err
}

func SetExpiry(messageID int, expiresAt *float64) error {
	db, err := getDB()
	if err != nil {
		return err
	}
	var exp any
	if expiresAt != nil {
		exp = *expiresAt
	}
	_, err = db.Exec(`UPDATE link_tokens SET expires_at = ?, updated_at = ? WHERE message_id = ?`, exp, nowUnix(), messageID)
	return err
}

func RevokeLink(messageID int, fallbackToken string) error {
	db, err := getDB()
	if err != nil {
		return err
	}
	_, err = db.Exec(
		`INSERT INTO link_tokens (message_id, token, revoked, download_count, last_ip, updated_at)
		 VALUES (?, ?, 1, 0, '', ?)
		 ON CONFLICT(message_id) DO UPDATE SET revoked = 1, updated_at = excluded.updated_at`,
		messageID, fallbackToken, nowUnix(),
	)
	return err
}

func RevokeAllLinks() (int64, error) {
	db, err := getDB()
	if err != nil {
		return 0, err
	}
	res, err := db.Exec(`UPDATE link_tokens SET revoked = 1, updated_at = ? WHERE revoked = 0`, nowUnix())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func GetTokenState(messageID int) (*LinkState, error) {
	db, err := getDB()
	if err != nil {
		return nil, err
	}
	var st LinkState
	var revoked int
	var exp sql.NullFloat64
	err = db.QueryRow(
		`SELECT message_id, token, revoked, download_count, last_ip, file_name, expires_at, updated_at
		 FROM link_tokens WHERE message_id = ?`,
		messageID,
	).Scan(&st.MessageID, &st.Token, &revoked, &st.DownloadCount, &st.LastIP, &st.FileName, &exp, &st.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	st.Revoked = revoked != 0
	if exp.Valid {
		v := exp.Float64
		st.ExpiresAt = &v
	}
	return &st, nil
}

func ValidateHash(messageID int, provided, defaultHash string) bool {
	if provided == "" {
		return false
	}
	st, err := GetTokenState(messageID)
	if err == nil && st != nil {
		if st.Revoked || st.Token == "" {
			return false
		}
		if st.ExpiresAt != nil && nowUnix() > *st.ExpiresAt {
			return false
		}
		return hmac.Equal([]byte(provided), []byte(st.Token))
	}
	if defaultHash == "" {
		return false
	}
	return hmac.Equal([]byte(provided), []byte(defaultHash))
}

func RecordDownload(messageID int, ip string, fileName string) (count int, isNewSession bool, err error) {
	db, err := getDB()
	if err != nil {
		return 0, false, err
	}
	now := nowUnix()
	var lastSeen float64
	rowErr := db.QueryRow(`SELECT last_seen FROM download_sessions WHERE message_id = ? AND ip = ?`, messageID, ip).Scan(&lastSeen)
	isNewSession = rowErr == sql.ErrNoRows || (rowErr == nil && now-lastSeen > SessionWindow.Seconds())
	_, _ = db.Exec(
		`INSERT INTO download_sessions (message_id, ip, last_seen) VALUES (?, ?, ?)
		 ON CONFLICT(message_id, ip) DO UPDATE SET last_seen = excluded.last_seen`,
		messageID, ip, now,
	)
	if isNewSession {
		_, err = db.Exec(
			`UPDATE link_tokens
			 SET download_count = download_count + 1,
			     last_ip = ?,
			     file_name = CASE WHEN ? != '' THEN ? ELSE file_name END,
			     updated_at = ?
			 WHERE message_id = ?`,
			ip, fileName, fileName, now, messageID,
		)
		if err != nil {
			return 0, false, err
		}
	}
	_ = db.QueryRow(`SELECT download_count FROM link_tokens WHERE message_id = ?`, messageID).Scan(&count)
	return count, isNewSession, nil
}

func DecrementDownload(messageID int) error {
	db, err := getDB()
	if err != nil {
		return err
	}
	_, err = db.Exec(
		`UPDATE link_tokens SET download_count = CASE WHEN download_count > 0 THEN download_count - 1 ELSE 0 END WHERE message_id = ?`,
		messageID,
	)
	return err
}

func GetLastIP(messageID int) string {
	db, err := getDB()
	if err != nil {
		return ""
	}
	var ip string
	_ = db.QueryRow(`SELECT last_ip FROM link_tokens WHERE message_id = ?`, messageID).Scan(&ip)
	return ip
}

func GetStats(limit int) (*Stats, error) {
	db, err := getDB()
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 5
	}
	now := nowUnix()
	s := &Stats{}
	_ = db.QueryRow(`SELECT COUNT(*) FROM link_tokens`).Scan(&s.Total)
	_ = db.QueryRow(`SELECT COUNT(*) FROM link_tokens WHERE revoked = 1`).Scan(&s.Revoked)
	_ = db.QueryRow(`SELECT COUNT(*) FROM link_tokens WHERE revoked = 0 AND expires_at IS NOT NULL AND expires_at < ?`, now).Scan(&s.Expired)
	s.Active = s.Total - s.Revoked - s.Expired
	if s.Active < 0 {
		s.Active = 0
	}
	_ = db.QueryRow(`SELECT COALESCE(SUM(download_count), 0) FROM link_tokens`).Scan(&s.TotalDownloads)

	rows, err := db.Query(
		`SELECT message_id, token, revoked, download_count, last_ip, file_name, expires_at, updated_at
		 FROM link_tokens ORDER BY download_count DESC, updated_at DESC LIMIT ?`,
		limit,
	)
	if err != nil {
		return s, err
	}
	defer rows.Close()
	for rows.Next() {
		var st LinkState
		var rev int
		var exp sql.NullFloat64
		if err := rows.Scan(&st.MessageID, &st.Token, &rev, &st.DownloadCount, &st.LastIP, &st.FileName, &exp, &st.UpdatedAt); err != nil {
			continue
		}
		st.Revoked = rev != 0
		if exp.Valid {
			v := exp.Float64
			st.ExpiresAt = &v
		}
		s.TopFiles = append(s.TopFiles, st)
	}
	return s, nil
}

func GetRecentLinks(limit int) ([]LinkState, error) {
	db, err := getDB()
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 20
	}
	rows, err := db.Query(
		`SELECT message_id, token, revoked, download_count, last_ip, file_name, expires_at, updated_at
		 FROM link_tokens WHERE revoked = 0 ORDER BY message_id DESC LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LinkState
	for rows.Next() {
		var st LinkState
		var rev int
		var exp sql.NullFloat64
		if err := rows.Scan(&st.MessageID, &st.Token, &rev, &st.DownloadCount, &st.LastIP, &st.FileName, &exp, &st.UpdatedAt); err != nil {
			continue
		}
		st.Revoked = rev != 0
		if exp.Valid {
			v := exp.Float64
			st.ExpiresAt = &v
		}
		out = append(out, st)
	}
	return out, nil
}

// --- Trust IPs (IPv6 /64 prefix matching) & SHA-256 Trusted Devices ---

func NormalizeIP(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		if p, perr := netip.ParsePrefix(raw); perr == nil {
			return p.Masked().String()
		}
		return raw
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return addr.String()
	}
	prefix := netip.PrefixFrom(addr, 64).Masked()
	return prefix.String()
}

func TrustIP(ip string, addedBy int64) (string, error) {
	db, err := getDB()
	if err != nil {
		return "", err
	}
	norm := NormalizeIP(ip)
	if norm == "" {
		return "", fmt.Errorf("empty ip")
	}
	_, err = db.Exec(
		`INSERT INTO trusted_ips (ip, added_by, created_at) VALUES (?, ?, ?)
		 ON CONFLICT(ip) DO UPDATE SET added_by = excluded.added_by, created_at = excluded.created_at`,
		norm, addedBy, nowUnix(),
	)
	return norm, err
}

func IsTrustedIP(ip string) bool {
	db, err := getDB()
	if err != nil {
		return false
	}
	norm := NormalizeIP(ip)
	if norm == "" {
		return false
	}
	var found string
	if err := db.QueryRow(`SELECT ip FROM trusted_ips WHERE ip = ?`, norm).Scan(&found); err == nil {
		return true
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	rows, err := db.Query(`SELECT ip FROM trusted_ips`)
	if err != nil {
		return false
	}
	defer rows.Close()
	for rows.Next() {
		var saved string
		if err := rows.Scan(&saved); err != nil {
			continue
		}
		if p, err := netip.ParsePrefix(saved); err == nil {
			if p.Contains(addr) {
				return true
			}
			continue
		}
		if savedAddr, err := netip.ParseAddr(saved); err == nil {
			savedAddr = savedAddr.Unmap()
			if savedAddr == addr {
				return true
			}
			if addr.Is6() && savedAddr.Is6() {
				if netip.PrefixFrom(savedAddr, 64).Masked().Contains(addr) {
					return true
				}
			}
		}
	}
	return false
}

func hashToken(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

func IssueTrustDevice(addedBy int64, userAgent string) (string, error) {
	db, err := getDB()
	if err != nil {
		return "", err
	}
	tok := randomHex(32)
	now := nowUnix()
	if len(userAgent) > 200 {
		userAgent = userAgent[:200]
	}
	_, err = db.Exec(
		`INSERT INTO trusted_devices (token_hash, added_by, user_agent, created_at, last_seen) VALUES (?, ?, ?, ?, ?)`,
		hashToken(tok), addedBy, userAgent, now, now,
	)
	return tok, err
}

func IsTrustedDevice(rawToken string) bool {
	if rawToken == "" {
		return false
	}
	db, err := getDB()
	if err != nil {
		return false
	}
	h := hashToken(rawToken)
	var exists string
	if err := db.QueryRow(`SELECT token_hash FROM trusted_devices WHERE token_hash = ?`, h).Scan(&exists); err != nil {
		return false
	}
	_, _ = db.Exec(`UPDATE trusted_devices SET last_seen = ? WHERE token_hash = ?`, nowUnix(), h)
	return true
}

func SignTrustURL(secret string, userID int64, exp int64) string {
	mac := hmac.New(sha256.New, []byte(secret))
	payload := fmt.Sprintf("%d:%d", userID, exp)
	mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))[:24]
}

func VerifyTrustURL(secret string, userID int64, exp int64, sig string) bool {
	if sig == "" || time.Now().Unix() > exp {
		return false
	}
	expected := SignTrustURL(secret, userID, exp)
	return hmac.Equal([]byte(expected), []byte(sig))
}

// --- Dynamic Authorized Users ---

func AddAuthorizedUser(userID, addedBy int64, label string) error {
	db, err := getDB()
	if err != nil {
		return err
	}
	_, err = db.Exec(
		`INSERT INTO authorized_users (user_id, added_by, label, created_at) VALUES (?, ?, ?, ?)
		 ON CONFLICT(user_id) DO UPDATE SET added_by = excluded.added_by, label = CASE WHEN excluded.label != '' THEN excluded.label ELSE authorized_users.label END`,
		userID, addedBy, label, nowUnix(),
	)
	return err
}

func RemoveAuthorizedUser(userID int64) (bool, error) {
	db, err := getDB()
	if err != nil {
		return false, err
	}
	res, err := db.Exec(`DELETE FROM authorized_users WHERE user_id = ?`, userID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func IsAuthorizedUser(userID int64) bool {
	db, err := getDB()
	if err != nil {
		return false
	}
	var found int64
	return db.QueryRow(`SELECT user_id FROM authorized_users WHERE user_id = ?`, userID).Scan(&found) == nil
}

func ListAuthorizedUsers() ([]AuthorizedUser, error) {
	db, err := getDB()
	if err != nil {
		return nil, err
	}
	rows, err := db.Query(`SELECT user_id, added_by, label, created_at FROM authorized_users ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuthorizedUser
	for rows.Next() {
		var u AuthorizedUser
		if err := rows.Scan(&u.UserID, &u.AddedBy, &u.Label, &u.CreatedAt); err != nil {
			continue
		}
		out = append(out, u)
	}
	return out, nil
}

// --- Playlists & Episodes ---

func CreatePlaylist(ownerID int64, title string) (*Playlist, error) {
	db, err := getDB()
	if err != nil {
		return nil, err
	}
	title = strings.TrimSpace(title)
	if title == "" {
		title = "Untitled Playlist"
	}
	tok := randomHex(8)
	now := nowUnix()
	res, err := db.Exec(
		`INSERT INTO playlists (owner_id, title, share_token, created_at, updated_at) VALUES (?, ?, ?, ?, ?)`,
		ownerID, title, tok, now, now,
	)
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return &Playlist{
		ID:         id,
		OwnerID:    ownerID,
		Title:      title,
		ShareToken: tok,
		CreatedAt:  now,
		UpdatedAt:  now,
	}, nil
}

func ListPlaylists(ownerID int64) ([]Playlist, error) {
	db, err := getDB()
	if err != nil {
		return nil, err
	}
	rows, err := db.Query(
		`SELECT p.id, p.owner_id, p.title, p.share_token, p.created_at, p.updated_at,
		        (SELECT COUNT(*) FROM playlist_items pi WHERE pi.playlist_id = p.id) AS cnt
		 FROM playlists p
		 WHERE p.owner_id = ?
		 ORDER BY p.updated_at DESC`,
		ownerID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Playlist
	for rows.Next() {
		var pl Playlist
		if err := rows.Scan(&pl.ID, &pl.OwnerID, &pl.Title, &pl.ShareToken, &pl.CreatedAt, &pl.UpdatedAt, &pl.ItemCount); err != nil {
			continue
		}
		out = append(out, pl)
	}
	return out, nil
}

func GetPlaylist(id int64) (*Playlist, []PlaylistItem, error) {
	db, err := getDB()
	if err != nil {
		return nil, nil, err
	}
	var pl Playlist
	err = db.QueryRow(
		`SELECT id, owner_id, title, share_token, created_at, updated_at FROM playlists WHERE id = ?`,
		id,
	).Scan(&pl.ID, &pl.OwnerID, &pl.Title, &pl.ShareToken, &pl.CreatedAt, &pl.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	rows, err := db.Query(
		`SELECT pi.playlist_id, pi.message_id, pi.position,
		        COALESCE(lt.file_name, ''), COALESCE(lt.token, ''), COALESCE(lt.revoked, 0), lt.expires_at
		 FROM playlist_items pi
		 LEFT JOIN link_tokens lt ON lt.message_id = pi.message_id
		 WHERE pi.playlist_id = ?
		 ORDER BY pi.position ASC, pi.message_id ASC`,
		id,
	)
	if err != nil {
		return &pl, nil, err
	}
	defer rows.Close()
	var items []PlaylistItem
	for rows.Next() {
		var it PlaylistItem
		var rev int
		var exp sql.NullFloat64
		if err := rows.Scan(&it.PlaylistID, &it.MessageID, &it.Position, &it.FileName, &it.Token, &rev, &exp); err != nil {
			continue
		}
		it.Revoked = rev != 0
		if exp.Valid {
			v := exp.Float64
			it.ExpiresAt = &v
		}
		items = append(items, it)
	}
	pl.ItemCount = len(items)
	return &pl, items, nil
}

func RenamePlaylist(id int64, title string) error {
	db, err := getDB()
	if err != nil {
		return err
	}
	_, err = db.Exec(`UPDATE playlists SET title = ?, updated_at = ? WHERE id = ?`, strings.TrimSpace(title), nowUnix(), id)
	return err
}

func DeletePlaylist(id int64) error {
	db, err := getDB()
	if err != nil {
		return err
	}
	_, _ = db.Exec(`DELETE FROM playlist_items WHERE playlist_id = ?`, id)
	_, err = db.Exec(`DELETE FROM playlists WHERE id = ?`, id)
	return err
}

func AddPlaylistItem(playlistID int64, messageID int) error {
	db, err := getDB()
	if err != nil {
		return err
	}
	var maxPos int
	_ = db.QueryRow(`SELECT COALESCE(MAX(position), 0) FROM playlist_items WHERE playlist_id = ?`, playlistID).Scan(&maxPos)
	now := nowUnix()
	_, err = db.Exec(
		`INSERT INTO playlist_items (playlist_id, message_id, position, added_at) VALUES (?, ?, ?, ?)
		 ON CONFLICT(playlist_id, message_id) DO NOTHING`,
		playlistID, messageID, maxPos+1, now,
	)
	if err == nil {
		_, _ = db.Exec(`UPDATE playlists SET updated_at = ? WHERE id = ?`, now, playlistID)
	}
	return err
}

func RemovePlaylistItem(playlistID int64, messageID int) error {
	db, err := getDB()
	if err != nil {
		return err
	}
	_, err = db.Exec(`DELETE FROM playlist_items WHERE playlist_id = ? AND message_id = ?`, playlistID, messageID)
	if err == nil {
		_, _ = db.Exec(`UPDATE playlists SET updated_at = ? WHERE id = ?`, nowUnix(), playlistID)
	}
	return err
}

func ParseIDList(raw string) []int64 {
	var out []int64
	seen := make(map[int64]struct{})
	for part := range strings.SplitSeq(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if id, err := strconv.ParseInt(part, 10, 64); err == nil {
			if _, ok := seen[id]; !ok {
				seen[id] = struct{}{}
				out = append(out, id)
			}
		}
	}
	return out
}
