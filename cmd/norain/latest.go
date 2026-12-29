package main

import (
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	latestEndpoint = "https://api.github.com/repos/Umpluviel/norain/releases/latest"
	releasePage    = "https://github.com/Umpluviel/norain/releases/tag/"
	releaseLimit   = 1 << 20
)

type latestReport struct {
	Current string `json:"current"`
	Latest  string `json:"latest,omitempty"`
	Tag     string `json:"tag,omitempty"`
	Status  string `json:"status"`
}

func releaseNumbers(s string) ([3]uint64, bool) {
	var numbers [3]uint64
	parts := strings.SplitN(s, ".", 4)
	if len(parts) != len(numbers) {
		return numbers, false
	}
	for i, part := range parts {
		n, err := strconv.ParseUint(part, 10, 64)
		if err != nil || len(part) > 1 && part[0] == '0' {
			return numbers, false
		}
		numbers[i] = n
	}
	return numbers, true
}

// Only an explicit, unambiguous first line in the official release notes
// can restrict the desktop. Never infer a requirement from a version jump,
// a changelog example, or a previous release.
func requiredUpdate(notes string) bool {
	notes = strings.TrimSpace(strings.TrimPrefix(notes, "\ufeff"))
	header, rest, _ := strings.Cut(notes, "\n")
	return strings.TrimSpace(header) == "<!-- norain-update: required -->" &&
		!strings.Contains(strings.ToLower(rest), "norain-update:")
}

// Only the local build may be a prerelease. A stable release with the
// same three numbers outranks it. Build metadata never affects ordering.
func compareRelease(current, tag, notes string) latestReport {
	result := latestReport{Current: current, Status: "unavailable"}
	local, _, _ := strings.Cut(current, "+")
	local, _, preview := strings.Cut(local, "-")
	latest := strings.TrimPrefix(tag, "v")
	a, validLocal := releaseNumbers(local)
	b, validLatest := releaseNumbers(latest)
	if !validLocal || !validLatest {
		return result
	}
	result.Latest, result.Tag = latest, tag
	result.Status = "current"
	if slices.Compare(b[:], a[:]) > 0 || a == b && preview {
		result.Status = "optional"
		if requiredUpdate(notes) {
			result.Status = "required"
		}
	}
	return result
}

func queryLatest() latestReport {
	unavailable := latestReport{Current: version, Status: "unavailable"}
	client := http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	req, err := http.NewRequest(http.MethodGet, latestEndpoint, nil)
	if err != nil {
		return unavailable
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "Norain/"+version)
	resp, err := client.Do(req)
	if err != nil {
		return unavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.ContentLength > releaseLimit {
		return unavailable
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, releaseLimit+1))
	if err != nil || len(body) > releaseLimit {
		return unavailable
	}
	var release struct {
		Tag        string `json:"tag_name"`
		URL        string `json:"html_url"`
		Body       string `json:"body"`
		Draft      *bool  `json:"draft"`
		Prerelease *bool  `json:"prerelease"`
	}
	if json.Unmarshal(body, &release) != nil || release.Draft == nil || *release.Draft ||
		release.Prerelease == nil || *release.Prerelease || release.URL != releasePage+release.Tag {
		return unavailable
	}
	return compareRelease(version, release.Tag, release.Body)
}

func latestCommand(args []string, out io.Writer) error {
	f := flag.NewFlagSet("upgrade latest", flag.ContinueOnError)
	asJSON := f.Bool("json", false, "输出当前版本、最新正式版和更新状态")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return errors.New(upgradeHelp)
	}
	report := queryLatest()
	if *asJSON {
		return json.MarshalWrite(out, report)
	}
	if report.Status == "unavailable" {
		return nil
	}
	message := "当前无需更新"
	if report.Status == "required" {
		message = "发布者已将此版本标为必要更新"
	} else if report.Status == "optional" {
		message = "有可选更新"
	}
	if report.Status != "current" {
		message += "\n" + releasePage + report.Tag
	}
	_, err := fmt.Fprintf(out, "当前版本 %s，最新正式版 %s，%s\n", report.Current, report.Latest, message)
	return err
}
