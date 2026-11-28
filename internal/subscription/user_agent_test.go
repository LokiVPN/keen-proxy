package subscription

import "testing"

func TestUserAgentUsesLinkedReleaseVersion(t *testing.T) {
	defer func(linked string) { releaseVersion = linked }(releaseVersion)
	for linked, want := range map[string]string{
		"v0.12.0": "KeenProxy/0.12.0",
		"0.12.1":  "KeenProxy/0.12.1",
		"":        "KeenProxy/dev",
	} {
		releaseVersion = linked
		if got := UserAgent(); got != want {
			t.Errorf("UserAgent() with release %q = %q, want %q", linked, got, want)
		}
	}
}
