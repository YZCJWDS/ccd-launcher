package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// Update sources.
//
// The launcher can follow releases on Gitee and GitHub. Gitee is the preferred
// source (it is reachable from the machines that use this launcher); GitHub is
// a fallback that only becomes active once a repository is configured. The two
// platforms publish exactly the same artifacts, signed with the same Ed25519
// key, so a mirror cannot introduce a version the other one does not have.
//
// The two APIs are NOT interchangeable:
//   - GitHub returns a single object from /releases/latest and hides drafts and
//     prereleases there, so the release is validated again after decoding.
//   - Gitee has no reliable "latest non-prerelease" endpoint (its /latest can
//     point at a prerelease), so the list is fetched and filtered by version.
//   - Gitee adds the automatic source archives of the tag as assets; they are
//     not uploaded files and must never be treated as a launcher artifact.
//
// If both sources answer, the newest version wins (so a newer fallback is still
// an upgrade); a source that answers with an older version than the installed
// one never triggers a downgrade.

// defaultGiteeRepo is public information: the repository that publishes this
// launcher's releases. A build or a config can point somewhere else.
const defaultGiteeRepo = "yzcjwds/ccd-launcher"

var giteeAPIBase = "https://gitee.com/api/v5"

type releaseSource struct {
	Kind string // "gitee" | "github"
	Repo string
}

func (s releaseSource) String() string { return s.Kind + ":" + s.Repo }

// describeSources is the human-readable source order used in messages and in
// the diagnostics state file.
func describeSources(cfg *Config) string {
	srcs := releaseSources(cfg)
	if len(srcs) == 0 {
		return "none configured"
	}
	parts := make([]string, 0, len(srcs))
	for _, s := range srcs {
		parts = append(parts, s.String())
	}
	return strings.Join(parts, " then ")
}

func giteeRepo(cfg *Config) string {
	if cfg != nil && strings.TrimSpace(cfg.GiteeRepo) != "" {
		return strings.TrimSpace(cfg.GiteeRepo)
	}
	return defaultGiteeRepo
}

// releaseSources returns the sources to try, preferred first. An unconfigured
// source is skipped instead of failing the whole check.
func releaseSources(cfg *Config) []releaseSource {
	gitee := releaseSource{Kind: "gitee", Repo: giteeRepo(cfg)}
	github := releaseSource{Kind: "github", Repo: launcherRepo(cfg)}
	preferred := "gitee"
	if cfg != nil && strings.EqualFold(strings.TrimSpace(cfg.UpdateSource), "github") {
		preferred = "github"
	}
	first, second := gitee, github
	if preferred == "github" {
		first, second = github, gitee
	}
	var out []releaseSource
	if first.Repo != "" {
		out = append(out, first)
	}
	if second.Repo != "" && second.Repo != first.Repo {
		out = append(out, second)
	}
	return out
}

// checkLatestRelease asks every configured source and returns the newest
// published, non-prerelease release. Warnings describe sources that failed but
// did not prevent a result.
func checkLatestRelease(cfg *Config) (*ghRelease, []string, error) {
	sources := releaseSources(cfg)
	if len(sources) == 0 {
		return nil, nil, errors.New("no update source is configured (set gitee_repo or launcher_repo)")
	}
	var best *ghRelease
	var warnings []string
	for _, src := range sources {
		rel, err := latestFromSourceFunc(src)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s: %v", src.Kind, err))
			continue
		}
		rel.Source = src.Kind
		if best == nil {
			best = rel
			continue
		}
		if cmp, ok := compareVersions(rel.version(), best.version()); ok && cmp > 0 {
			best = rel
		}
	}
	if best == nil {
		return nil, warnings, fmt.Errorf("no update source answered (%s)", strings.Join(warnings, "; "))
	}
	return best, warnings, nil
}

var latestFromSourceFunc = latestFromSource

func latestFromSource(src releaseSource) (*ghRelease, error) {
	switch src.Kind {
	case "gitee":
		return checkLatestGitee(src.Repo)
	case "github":
		return checkLatestGitHub(src.Repo)
	default:
		return nil, fmt.Errorf("unknown update source %q", src.Kind)
	}
}

// checkLatestGitHub is the original GitHub lookup: /releases/latest already
// excludes drafts and prereleases, but the answer is validated again.
func checkLatestGitHub(repo string) (*ghRelease, error) {
	if !launcherRepoRe.MatchString(repo) {
		return nil, fmt.Errorf("launcher_repo %q is not an owner/repo pair", repo)
	}
	url := strings.TrimRight(githubAPIBase, "/") + "/repos/" + repo + "/releases/latest"
	body, err := apiGet(url, "application/vnd.github+json")
	if err != nil {
		return nil, err
	}
	var rel ghRelease
	if err := json.Unmarshal(body, &rel); err != nil {
		return nil, fmt.Errorf("the release description is unreadable: %w", err)
	}
	if rel.Draft || rel.Prerelease {
		return nil, errors.New("the newest release is a draft or a prerelease; it is not an update source")
	}
	if _, ok := compareVersions(rel.version(), "0.0.0"); !ok {
		return nil, fmt.Errorf("release tag %q is not a plain x.y.z version", rel.TagName)
	}
	rel.Source = "github"
	return &rel, nil
}

// listReleases returns every release a source publishes (newest first is not
// assumed; callers filter and compare versions).
func listReleases(src releaseSource) ([]ghRelease, error) {
	if !launcherRepoRe.MatchString(src.Repo) {
		return nil, fmt.Errorf("%s repo %q is not an owner/repo pair", src.Kind, src.Repo)
	}
	var url string
	switch src.Kind {
	case "gitee":
		url = strings.TrimRight(giteeAPIBase, "/") + "/repos/" + src.Repo + "/releases?per_page=100&direction=desc&sort=created"
	case "github":
		url = strings.TrimRight(githubAPIBase, "/") + "/repos/" + src.Repo + "/releases?per_page=100"
	default:
		return nil, fmt.Errorf("unknown update source %q", src.Kind)
	}
	body, err := apiGet(url, "application/json")
	if err != nil {
		return nil, err
	}
	var list []ghRelease
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, fmt.Errorf("the %s release list is unreadable: %w", src.Kind, err)
	}
	return list, nil
}

// latestCompatRelease finds the newest independent compatibility release
// (tag "compat-...") on any configured source. It is published separately from
// launcher releases, so an official client update never needs a new launcher
// build. When no compat release exists yet, the newest launcher release is used
// for backward compatibility.
func latestCompatRelease(cfg *Config) (*ghRelease, []string, error) {
	sources := releaseSources(cfg)
	if len(sources) == 0 {
		return nil, nil, errors.New("no update source is configured")
	}
	var best *ghRelease
	var warnings []string
	for _, src := range sources {
		list, err := listReleases(src)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s: %v", src.Kind, err))
			continue
		}
		for i := range list {
			r := &list[i]
			if r.Draft || r.Prerelease || !strings.HasPrefix(strings.TrimSpace(r.TagName), "compat-") {
				continue
			}
			dropSourceArchives(r)
			r.Source = src.Kind
			if best == nil || r.TagName > best.TagName {
				best = r
			}
		}
	}
	if best != nil {
		return best, warnings, nil
	}
	rel, w2, err := checkLatestRelease(cfg)
	warnings = append(warnings, w2...)
	if err != nil {
		return nil, warnings, err
	}
	return rel, warnings, nil
}

// checkLatestGitee lists the releases and picks the highest published version.
// Gitee's /releases/latest may point at a prerelease, so it is not used.
func checkLatestGitee(repo string) (*ghRelease, error) {
	if !launcherRepoRe.MatchString(repo) {
		return nil, fmt.Errorf("gitee_repo %q is not an owner/repo pair", repo)
	}
	url := strings.TrimRight(giteeAPIBase, "/") + "/repos/" + repo + "/releases?per_page=100&direction=desc&sort=created"
	body, err := apiGet(url, "application/json")
	if err != nil {
		return nil, err
	}
	var list []ghRelease
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, fmt.Errorf("the Gitee release list is unreadable: %w", err)
	}
	var best *ghRelease
	for i := range list {
		r := &list[i]
		if r.Draft || r.Prerelease {
			continue
		}
		if _, ok := compareVersions(r.version(), "0.0.0"); !ok {
			continue
		}
		dropSourceArchives(r)
		if best == nil {
			best = r
			continue
		}
		if cmp, ok := compareVersions(r.version(), best.version()); ok && cmp > 0 {
			best = r
		}
	}
	if best == nil {
		return nil, errors.New("no published, non-prerelease release with a plain version tag")
	}
	best.Source = "gitee"
	return best, nil
}

// dropSourceArchives removes Gitee's automatic tag archives: they are generated
// by the platform, are not uploaded artifacts, and their names look exactly
// like a release file.
func dropSourceArchives(rel *ghRelease) {
	kept := rel.Assets[:0]
	for _, a := range rel.Assets {
		if a.BrowserDownloadURL == "" {
			continue
		}
		if strings.Contains(a.BrowserDownloadURL, "/archive/") {
			continue
		}
		kept = append(kept, a)
	}
	rel.Assets = kept
}

func apiGet(url, accept string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	req.Header.Set("User-Agent", appName+"/"+appVersion)
	resp, err := updateHTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cannot reach the release API: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &httpStatusError{Code: resp.StatusCode, URL: url, Reset: resp.Header.Get("X-RateLimit-Reset")}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("cannot read the release description: %w", err)
	}
	return body, nil
}

// allowedDownloadHost keeps the download on the two release platforms. The
// signed digest list is the real integrity check; this is a second guard
// against an API response pointing somewhere else.
var downloadHostAllowedFunc = allowedDownloadHost

func allowedDownloadHost(host string) bool {
	switch strings.ToLower(host) {
	case "gitee.com", "github.com", "objects.githubusercontent.com":
		return true
	}
	return false
}
