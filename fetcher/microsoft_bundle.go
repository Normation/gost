package fetcher

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/inconshreveable/log15"
	"golang.org/x/xerrors"

	"github.com/vulsio/gost/models"
	"github.com/vulsio/gost/util"
)

// Windows Update offers a .NET Framework update under its own KB (the bundle), but since April 2026 MSRC only
// names the KBs it is made of, one by .NET version. Only the support article of the bundle links them.

const (
	articleURL = "https://support.microsoft.com/help/%s"
	// first KB number to look at: before April 2026, MSRC names the bundles
	firstBundleKB = 5082000
	articleTries  = 3
)

// bundles known when gost was built, so that a first fetch does not depend on the support site
//
//go:embed microsoft_bundles.json
var knownBundles []byte

var (
	titlePattern = regexp.MustCompile(`(?s)<title>(.*?)</title>`)
	tagPattern   = regexp.MustCompile(`(?s)<[^>]*>`)
	partPattern  = regexp.MustCompile(`(\d{7}) Description of the [^()]*\(KB ?(\d{7})\)`)

	errUnavailable = errors.New("support article unavailable")
	errRefused     = errors.New("too many requests")
)

// MicrosoftBundles maps a KB to the KBs it is made of. A KB known not to be a bundle has none.
type MicrosoftBundles map[string][]string

// RetrieveMicrosoftBundles returns the bundles saved at path, completed with the ones of the KBs of the feed that no
// CVE names. An article that can't be read is only a warning: it is read again by the next fetch.
func RetrieveMicrosoftBundles(path string, vulns []models.MicrosoftVulnerability, supercedences []models.MicrosoftSupercedence) (MicrosoftBundles, error) {
	bundles, err := loadBundles(path)
	if err != nil {
		return nil, err
	}

	candidates := bundleCandidates(bundles, vulns, supercedences)
	log15.Info("Fetching Microsoft support articles", "articles", len(candidates))
	for _, kb := range candidates {
		time.Sleep(time.Second)
		title, parts, err := fetchArticle(kb)
		switch {
		case errors.Is(err, errRefused), errors.Is(err, errUnavailable):
			// the site limits the number of requests: insisting would only make it last
			log15.Warn("Microsoft support site is unavailable, remaining articles are left to the next fetch", "kb", kb, "err", err)
			return bundles, saveBundles(path, bundles)
		case err != nil:
			log15.Warn("Failed to read Microsoft support article", "kb", kb, "err", err)
		case len(parts) > 0:
			log15.Info("New Microsoft bundle", "kb", kb, "parts", parts)
			bundles[kb] = parts
		case strings.Contains(title, ".NET Framework"):
			// not saved: the list may be published later
			log15.Info("No individual update in .NET Framework article", "kb", kb, "title", title)
		default:
			bundles[kb] = []string{}
		}
	}
	return bundles, saveBundles(path, bundles)
}

// AddMicrosoftBundles names each bundle next to the KBs it is made of, as MSRC did before April 2026
func AddMicrosoftBundles(vulns []models.MicrosoftVulnerability, bundles MicrosoftBundles) {
	bundlesOf := map[string][]string{}
	for _, bundle := range slices.Sorted(maps.Keys(bundles)) {
		for _, part := range bundles[bundle] {
			bundlesOf[part] = append(bundlesOf[part], bundle)
		}
	}

	for i := range vulns {
		for j := range vulns[i].Products {
			p := &vulns[i].Products[j]
			named := map[string]struct{}{}
			for _, kb := range p.KBs {
				named[kb.Article] = struct{}{}
			}
			for _, kb := range slices.Clone(p.KBs) {
				for _, bundle := range bundlesOf[kb.Article] {
					if _, ok := named[bundle]; ok {
						continue
					}
					named[bundle] = struct{}{}
					kb.Article = bundle
					kb.ArticleURL = fmt.Sprintf(articleURL, bundle)
					kb.DownloadURL = ""
					p.KBs = append(p.KBs, kb)
				}
			}
		}
	}
}

func loadBundles(path string) (MicrosoftBundles, error) {
	bundles := MicrosoftBundles{}
	if err := json.Unmarshal(knownBundles, &bundles); err != nil {
		return nil, xerrors.Errorf("Failed to unmarshal known Microsoft bundles. err: %w", err)
	}
	bs, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return bundles, nil
	}
	if err != nil {
		return nil, xerrors.Errorf("Failed to read Microsoft bundles. err: %w", err)
	}
	// the saved bundles are added to the known ones
	if err := json.Unmarshal(bs, &bundles); err != nil {
		return nil, xerrors.Errorf("Failed to unmarshal Microsoft bundles. path: %s, err: %w", path, err)
	}
	return bundles, nil
}

func saveBundles(path string, bundles MicrosoftBundles) error {
	bs, err := json.MarshalIndent(bundles, "", "  ")
	if err != nil {
		return xerrors.Errorf("Failed to marshal Microsoft bundles. err: %w", err)
	}
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*")
	if err != nil {
		return xerrors.Errorf("Failed to create temporary file for Microsoft bundles. err: %w", err)
	}
	defer os.Remove(f.Name()) //nolint:errcheck
	_, err = f.Write(append(bs, '\n'))
	if err := errors.Join(err, f.Close()); err != nil {
		return xerrors.Errorf("Failed to write Microsoft bundles. err: %w", err)
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return xerrors.Errorf("Failed to save Microsoft bundles. err: %w", err)
	}
	return nil
}

// bundleCandidates returns the recent KBs of the feed that no CVE names and that were never read, latest first as all
// may not be read in one fetch
func bundleCandidates(bundles MicrosoftBundles, vulns []models.MicrosoftVulnerability, supercedences []models.MicrosoftSupercedence) []string {
	named := map[string]struct{}{}
	for _, v := range vulns {
		for _, p := range v.Products {
			for _, kb := range p.KBs {
				named[kb.Article] = struct{}{}
			}
		}
	}

	candidates := map[string]struct{}{}
	for _, s := range supercedences {
		for _, kb := range append([]string{s.KBID}, s.Supersededby.KBIDs...) {
			if n, err := strconv.Atoi(kb); err != nil || n < firstBundleKB {
				continue
			}
			if _, ok := named[kb]; ok {
				continue
			}
			if _, ok := bundles[kb]; ok {
				continue
			}
			candidates[kb] = struct{}{}
		}
	}
	kbs := slices.Sorted(maps.Keys(candidates))
	slices.Reverse(kbs)
	return kbs
}

func fetchArticle(kb string) (title string, parts []string, err error) {
	for try := 1; ; try++ {
		title, parts, err = readArticle(kb)
		if !errors.Is(err, errUnavailable) || try == articleTries {
			return title, parts, err
		}
		time.Sleep(time.Duration(try) * 5 * time.Second)
	}
}

func readArticle(kb string) (string, []string, error) {
	resp, err := util.FetchURL(fmt.Sprintf(articleURL, kb))
	if err != nil {
		return "", nil, errors.Join(errUnavailable, err)
	}
	defer resp.Body.Close()
	// the site answers 403 after some tens of articles
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {
		return "", nil, xerrors.Errorf("status code: %d, err: %w", resp.StatusCode, errRefused)
	}
	if resp.StatusCode >= http.StatusInternalServerError {
		return "", nil, xerrors.Errorf("status code: %d, err: %w", resp.StatusCode, errUnavailable)
	}
	if resp.StatusCode != http.StatusOK {
		return "", nil, xerrors.Errorf("unexpected status code: %d", resp.StatusCode)
	}
	bs, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", nil, errors.Join(errUnavailable, err)
	}
	return parseArticle(kb, string(bs))
}

// parseArticle reads the title of an article and the KBs its update is made of
func parseArticle(kb, page string) (string, []string, error) {
	m := titlePattern.FindStringSubmatch(page)
	if m == nil {
		return "", nil, xerrors.New("no title")
	}
	title := strings.TrimSpace(html.UnescapeString(m[1]))
	// served with a 200
	if title == "Service unavailable" {
		return "", nil, errUnavailable
	}

	text := strings.Join(strings.Fields(html.UnescapeString(tagPattern.ReplaceAllString(page, " "))), " ")
	var parts []string
	for _, m := range partPattern.FindAllStringSubmatch(text, -1) {
		if m[1] == m[2] && m[1] != kb && !slices.Contains(parts, m[1]) {
			parts = append(parts, m[1])
		}
	}
	return title, parts, nil
}
