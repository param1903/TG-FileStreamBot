package linkstore

import (
	"path/filepath"
	"testing"
	"time"
)

func setupTestDB(t *testing.T) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "test.db")
	if err := Init(p); err != nil {
		t.Fatalf("Init failed: %v", err)
	}
	t.Cleanup(func() { _ = Close() })
}

func TestTokensRevokeAllAndRegenerate(t *testing.T) {
	setupTestDB(t)

	t1, err := IssueToken(10, 6, "Movie.mp4", nil)
	if err != nil || len(t1) != 6 {
		t.Fatalf("IssueToken failed: %q %v", t1, err)
	}
	t2, _ := IssueToken(20, 6, "", nil)
	if !ValidateHash(10, t1, "") || !ValidateHash(20, t2, "") {
		t.Fatalf("expected valid tokens")
	}

	if err := SetFileName(20, "Show.S01E01.mkv"); err != nil {
		t.Fatalf("SetFileName failed: %v", err)
	}
	if n, err := RevokeAllLinks(); err != nil || n != 2 {
		t.Fatalf("RevokeAllLinks got %d, %v", n, err)
	}
	if ValidateHash(10, t1, "") || ValidateHash(20, t2, "") {
		t.Fatalf("expected revoked tokens to fail")
	}

	// Regenerate restores link and preserves file_name
	t1New, _ := IssueToken(10, 6, "", nil)
	if !ValidateHash(10, t1New, "") {
		t.Fatalf("expected regenerated token valid")
	}
	st, _ := GetTokenState(10)
	if st.FileName != "Movie.mp4" {
		t.Fatalf("expected preserved file_name Movie.mp4, got %q", st.FileName)
	}
}

func TestTrustIPv6PrefixAndDeviceCookie(t *testing.T) {
	setupTestDB(t)

	stored, err := TrustIP("2401:4900:1c2a:3b4c:aaaa:bbbb:cccc:dddd", 123456789)
	if err != nil {
		t.Fatalf("TrustIP failed: %v", err)
	}
	if stored != "2401:4900:1c2a:3b4c::/64" {
		t.Fatalf("unexpected normalized IPv6: %q", stored)
	}
	if !IsTrustedIP("2401:4900:1c2a:3b4c:1111:2222:3333:4444") {
		t.Fatalf("expected sibling /64 IPv6 to be trusted")
	}
	if IsTrustedIP("2401:4900:1c2a:9999::1") {
		t.Fatalf("expected different /64 IPv6 NOT trusted")
	}

	tok, err := IssueTrustDevice(123456789, "Mozilla/5.0")
	if err != nil || len(tok) != 64 {
		t.Fatalf("IssueTrustDevice failed: %v", err)
	}
	if !IsTrustedDevice(tok) || IsTrustedDevice("wrong") {
		t.Fatalf("unexpected device cookie check")
	}

	exp := time.Now().Add(time.Hour).Unix()
	sig := SignTrustURL("secret", 123456789, exp)
	if !VerifyTrustURL("secret", 123456789, exp, sig) || VerifyTrustURL("secret", 123456789, exp, "bad") {
		t.Fatalf("trust URL sig verification failed")
	}
}

func TestAuthorizedUsersAndPlaylists(t *testing.T) {
	setupTestDB(t)

	if err := AddAuthorizedUser(42, 123456789, "Friend"); err != nil {
		t.Fatalf("AddAuthorizedUser failed: %v", err)
	}
	if !IsAuthorizedUser(42) {
		t.Fatalf("expected user 42 authorized")
	}
	ok, err := RemoveAuthorizedUser(42)
	if err != nil || !ok || IsAuthorizedUser(42) {
		t.Fatalf("RemoveAuthorizedUser failed")
	}

	_, _ = IssueToken(101, 6, "Ep1.mkv", nil)
	_, _ = IssueToken(102, 6, "Ep2.mkv", nil)
	pl, err := CreatePlaylist(123456789, "My Show")
	if err != nil {
		t.Fatalf("CreatePlaylist failed: %v", err)
	}
	_ = AddPlaylistItem(pl.ID, 101)
	_ = AddPlaylistItem(pl.ID, 102)
	got, items, err := GetPlaylist(pl.ID)
	if err != nil || got == nil || len(items) != 2 {
		t.Fatalf("GetPlaylist failed: %v items=%d", err, len(items))
	}
	if err := RenamePlaylist(pl.ID, "My Show S1"); err != nil {
		t.Fatalf("RenamePlaylist failed: %v", err)
	}
	_ = RemovePlaylistItem(pl.ID, 101)
	_, items, _ = GetPlaylist(pl.ID)
	if len(items) != 1 || items[0].MessageID != 102 {
		t.Fatalf("expected 1 remaining item 102, got %+v", items)
	}
	if err := DeletePlaylist(pl.ID); err != nil {
		t.Fatalf("DeletePlaylist failed: %v", err)
	}
	got, _, _ = GetPlaylist(pl.ID)
	if got != nil {
		t.Fatalf("expected playlist deleted")
	}
}
