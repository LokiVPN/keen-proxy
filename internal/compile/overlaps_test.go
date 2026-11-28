package compile

import (
	"slices"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

func TestGroupOverlapsNameTheGroupThatDecides(t *testing.T) {
	cfg := &model.Config{Groups: []model.Group{
		{ID: "video", Name: "Video", Target: "fi", Entries: []string{"youtube.com", "googlevideo.com"}},
		{ID: "google", Name: "Google", Target: model.TargetDirect, Disabled: true, Entries: []string{"google.com", "r1.googlevideo.com"}},
		{ID: "ads", Name: "Ads", Target: model.TargetBlock, Entries: []string{"ads.youtube.com"}},
		{ID: "mail", Name: "Mail", Target: "fi", Entries: []string{"mail.google.com"}},
		{ID: "geo", Name: "Geo", Target: "fi", Countries: []string{"RU"}},
	}}
	rules := &ProviderRules{Rules: []ProviderRule{
		{Key: "proxy:geosite:youtube", Action: "proxy", Kind: "site", Source: "geosite:youtube", Suffix: []string{"youtube.com", "ytimg.com"}},
		{Key: "direct:literals:site", Action: "direct", Kind: "site", Source: "literals", Full: []string{"www.google.com"}},
		{Key: "proxy:geosite:gone", Action: "proxy", Kind: "site", Source: "geosite:gone", Unavailable: "not in the provider's data", Suffix: []string{"mail.google.com"}},
	}}
	got := GroupOverlaps(cfg, rules)
	want := []GroupOverlap{
		// Block groups come first, so ads.youtube.com is blocked.
		{Group: "ads", Other: "video", Count: 1, Example: "ads.youtube.com", Wins: true},
		{Group: "ads", Other: "geosite:youtube", Provider: true, Count: 1, Example: "ads.youtube.com", Wins: true},
		// A switched-off group never decides.
		{Group: "google", Other: "mail", Count: 1, Example: "google.com", Wins: false},
		{Group: "google", Other: "video", Count: 1, Example: "r1.googlevideo.com", Wins: false},
		{Group: "google", Other: "direct:literals:site", Provider: true, Count: 1, Example: "google.com", Wins: false},
		{Group: "mail", Other: "google", Count: 1, Example: "mail.google.com", Wins: true},
		{Group: "video", Other: "ads", Count: 1, Example: "youtube.com", Wins: false},
		{Group: "video", Other: "google", Count: 1, Example: "googlevideo.com", Wins: true},
		// Own groups come before provider rules.
		{Group: "video", Other: "geosite:youtube", Provider: true, Count: 1, Example: "youtube.com", Wins: true},
	}
	slices.SortFunc(want, func(a, b GroupOverlap) int {
		if a.Group != b.Group {
			return map[bool]int{true: -1, false: 1}[a.Group < b.Group]
		}
		if a.Provider != b.Provider {
			return map[bool]int{true: 1, false: -1}[a.Provider]
		}
		return map[bool]int{true: -1, false: 1}[a.Other < b.Other]
	})
	if !slices.Equal(got, want) {
		t.Fatalf("overlaps:\n%+v\nwant:\n%+v", got, want)
	}
}
