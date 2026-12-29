package fetcher

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/vulsio/gost/models"
)

func TestParseArticle(t *testing.T) {
	const list = `<p>The following articles contain additional information about this update.</p> <ul>
<li><a href="x">5137290</a> Description of the Cumulative Update for .NET Framework 3.5 and 4.7.2 (KB5137290)</li>
<li><a href="x">5137289</a>&nbsp;Description of the Cumulative Update for .NET Framework 3.5 and 4.8 (KB5137289)</li></ul>`

	for _, tt := range []struct {
		name, kb, page string
		parts          []string
		unavailable    bool
	}{
		{"bundle", "5139772", "<title>KB5139772 .NET Framework</title>" + list, []string{"5137290", "5137289"}, false},
		{"itself is not a part", "5137290", "<title>KB5137290 .NET Framework</title>" + list, []string{"5137289"}, false},
		{"no list", "5126651", "<title>KB5126651 (OS Build)</title> see KB5122876", nil, false},
		{"unavailable", "5139772", "<title>Service unavailable</title>", nil, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, parts, err := parseArticle(tt.kb, tt.page)
			if errors.Is(err, errUnavailable) != tt.unavailable {
				t.Fatalf("unexpected err: %v", err)
			}
			if !slices.Equal(parts, tt.parts) {
				t.Errorf("got %v, want %v", parts, tt.parts)
			}
		})
	}
}

func TestMicrosoftBundles(t *testing.T) {
	var vulns []models.MicrosoftVulnerability
	if err := json.Unmarshal([]byte(`[{"CVEID": "CVE-1", "Products": [
		{"Name": "4.7.2", "KBs": [{"Article": "5137290", "FixedBuild": "4.7"}]},
		{"Name": "4.8", "KBs": [{"Article": "5137289"}, {"Article": "5139772"}]},
		{"Name": "OS", "KBs": [{"Article": "5137000"}]}]}]`), &vulns); err != nil {
		t.Fatal(err)
	}
	var supercedences []models.MicrosoftSupercedence
	if err := json.Unmarshal([]byte(`[{"KBID": "4538156", "Supersededby": {"KBIDs": ["5137000", "5139773", "5200000", "5200001"]}}]`), &supercedences); err != nil {
		t.Fatal(err)
	}
	bundles := MicrosoftBundles{"5139772": {"5137290", "5137289"}, "5139773": {}}

	// too old, named by a CVE and already read KBs are left out
	if got := bundleCandidates(bundles, vulns, supercedences); !slices.Equal(got, []string{"5200001", "5200000"}) {
		t.Errorf("candidates: got %v", got)
	}

	AddMicrosoftBundles(vulns, bundles)
	want := [][]string{{"5137290", "5139772"}, {"5137289", "5139772"}, {"5137000"}}
	for i, p := range vulns[0].Products {
		var got []string
		for _, kb := range p.KBs {
			got = append(got, kb.Article)
		}
		if !slices.Equal(got, want[i]) {
			t.Errorf("%s: got %v, want %v", p.Name, got, want[i])
		}
	}
	if b := vulns[0].Products[0].KBs[1].FixedBuild; b != "4.7" {
		t.Errorf("fixed build: got %q", b)
	}
}

func TestSaveBundles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bundles.json")
	bundles, err := loadBundles(path)
	if err != nil {
		t.Fatal(err)
	}
	known := len(bundles)
	bundles["5200000"] = []string{"5200001"}
	if err := saveBundles(path, bundles); err != nil {
		t.Fatal(err)
	}
	if bundles, err = loadBundles(path); err != nil || len(bundles) != known+1 {
		t.Errorf("got %d bundles, err: %v", len(bundles), err)
	}

	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadBundles(path); err == nil {
		t.Error("a broken file must be an error")
	}
}
