package metadata

import "testing"

func TestParseTitle(t *testing.T) {
	cases := []struct {
		in    string
		title string
		year  string
		isTV  bool
	}{
		{"Inception.2010.1080p.BluRay.x264.mkv", "Inception", "2010", false},
		{"Breaking.Bad.S02E05.720p.WEB-DL.mkv", "Breaking Bad", "", true},
		{"The.Dark.Knight.2008.2160p.HDR.mp4", "The Dark Knight", "2008", false},
		{"Dune.Part.Two.2024.WEB-DL.DDP5.1.mkv", "Dune Part Two", "2024", false},
	}
	for _, tc := range cases {
		gotTitle, gotYear, gotTV := ParseTitle(tc.in)
		if gotTitle != tc.title || gotYear != tc.year || gotTV != tc.isTV {
			t.Errorf("ParseTitle(%q) = (%q, %q, %v), want (%q, %q, %v)",
				tc.in, gotTitle, gotYear, gotTV, tc.title, tc.year, tc.isTV)
		}
	}
}
