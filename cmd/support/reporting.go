package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

type event struct {
	Test   string
	Action string
}

func states(events []byte) map[string]string {
	s := map[string]string{}
	for _, line := range bytes.Split(events, []byte("\n")) {
		var e event
		if json.Unmarshal(line, &e) == nil && e.Test != "" && (e.Action == "pass" || e.Action == "fail" || e.Action == "skip") {
			s[e.Test] = e.Action
		}
	}
	return s
}
func testSources(root string) (map[string]string, error) {
	result := map[string]string{}
	re := regexp.MustCompile(`(?m)^func (Test\w+)\(`)
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		matches := re.FindAllSubmatchIndex(b, -1)
		for i, m := range matches {
			end := len(b)
			if i+1 < len(matches) {
				end = matches[i+1][0]
			}
			result[string(b[m[2]:m[3]])] = string(b[m[0]:end])
		}
		return nil
	})
	return result, err
}
func render(events []byte, coverage string, src map[string]string) string {
	s := states(events)
	counts := map[string]int{}
	names := []string{}
	for n, state := range s {
		counts[state]++
		names = append(names, n)
	}
	rank := map[string]int{"fail": 0, "skip": 1, "pass": 2}
	sort.Slice(names, func(i, j int) bool {
		if s[names[i]] != s[names[j]] {
			return rank[s[names[i]]] < rank[s[names[j]]]
		}
		return names[i] < names[j]
	})
	var b strings.Builder
	fmt.Fprintf(&b, "## Go audit tests\n\n| Tests | Passed | Failed | Skipped |\n| ---: | ---: | ---: | ---: |\n| %d | %d | %d | %d |\n\nCoverage: %s\n\n<details><summary>Per-test results</summary>\n", len(s), counts["pass"], counts["fail"], counts["skip"], html.EscapeString(strings.TrimSpace(coverage)))
	for _, n := range names {
		code := src[n]
		if code == "" {
			code = "Source unavailable."
		}
		fmt.Fprintf(&b, "<p><b>%s</b> %s</p>\n<details><summary>Exact synthetic inputs, steps and assertions</summary>\n<p>Checked-in source only. Actual passing operand values not captured. Skipped means checks were not executed; no alternative run assumed. Failures: consult job log for actual diagnostic.</p>\n<pre>%s</pre>\n</details>\n", strings.ToUpper(s[n]), html.EscapeString(n), html.EscapeString(code))
	}
	return b.String() + "</details>\n"
}
func summary() error {
	events, _ := os.ReadFile("test-events.json")
	coverage, err := os.ReadFile("coverage-total.txt")
	if err != nil {
		coverage = []byte("unavailable")
	}
	src, err := testSources(".")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(os.Getenv("GITHUB_STEP_SUMMARY"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(render(events, string(coverage), src))
	return err
}

// Badge endpoints contain aggregate metrics only, derived from successful CI.
func badgeMetrics(events []byte, coverage string) (map[string]map[string]any, error) {
	s := states(events)
	passed, skipped := 0, 0
	for _, state := range s {
		switch state {
		case "pass":
			passed++
		case "skip":
			skipped++
		}
	}
	re := regexp.MustCompile(`([0-9.]+)%`)
	m := re.FindAllStringSubmatch(coverage, -1)
	if len(s) == 0 || passed+skipped != len(s) || len(m) == 0 {
		return nil, fmt.Errorf("empty/failing tests or missing coverage")
	}
	badge := func(label, msg string) map[string]any {
		return map[string]any{"schemaVersion": 1, "label": label, "message": msg, "color": "blue"}
	}
	return map[string]map[string]any{"tests": badge("Go suite", fmt.Sprintf("%d passed, %d skipped", passed, skipped)), "coverage": badge("test coverage", m[len(m)-1][1]+"%")}, nil
}

var badgeDir = "/tmp/badges"

func badges() error {
	events, err := os.ReadFile("test-events.json")
	if err != nil {
		return err
	}
	coverage, err := os.ReadFile("coverage-total.txt")
	if err != nil {
		return err
	}
	values, err := badgeMetrics(events, string(coverage))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(badgeDir, 0700); err != nil {
		return err
	}
	for name, value := range values {
		b, err := json.Marshal(value)
		if err != nil {
			return err
		}
		if err := os.WriteFile(badgeDir+"/"+name+".json", append(b, '\n'), 0600); err != nil {
			return err
		}
	}
	return nil
}
