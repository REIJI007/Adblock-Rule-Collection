// Command validate_adguard_dns checks generated rules with AdGuard's own parser
// and exercises the DNS hostname matching semantics used by urlfilter.
package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"github.com/AdguardTeam/urlfilter/rules"
)

const filterListID rules.ListID = 1

func validateFile(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open %s: %w", path, err)
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)

	lineNumber := 0
	ruleCount := 0
	for scanner.Scan() {
		lineNumber++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "!") || strings.HasPrefix(line, "#") {
			continue
		}

		parsed, err := rules.NewNetworkRule(line, filterListID)
		if err != nil {
			return fmt.Errorf("%s:%d: AdGuard parser rejected %q: %w", path, lineNumber, line, err)
		}
		if !parsed.IsHostLevelNetworkRule() {
			return fmt.Errorf("%s:%d: rule is not valid at DNS host level: %q", path, lineNumber, line)
		}
		ruleCount++
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if ruleCount == 0 {
		return fmt.Errorf("%s: no DNS rules found", path)
	}

	fmt.Printf("%s: AdGuard parser accepted %d DNS rules\n", path, ruleCount)
	return nil
}

func assertHostnameMatch(ruleText, hostname string, want bool) error {
	rule, err := rules.NewNetworkRule(ruleText, filterListID)
	if err != nil {
		return fmt.Errorf("parse semantic fixture %q: %w", ruleText, err)
	}

	got := rule.Match(rules.NewRequestForHostname(hostname))
	if got != want {
		return fmt.Errorf(
			"semantic fixture failed: rule %q against hostname %q: got %t, want %t",
			ruleText,
			hostname,
			got,
			want,
		)
	}
	return nil
}

func validateHostnameSemantics() error {
	cases := []struct {
		rule string
		host string
		want bool
	}{
		// Double pipe covers the apex and subdomains, but not lookalike suffixes.
		{"||example.com^", "example.com", true},
		{"||example.com^", "www.example.com", true},
		{"||example.com^", "notexample.com", false},
		{"||example.com^", "example.com.evil", false},

		// Single pipe is used here only as the already-projected exact-host form.
		{"|example.com^", "example.com", true},
		{"|example.com^", "www.example.com", false},
		{"|example.com^", "example.com.evil", false},

		// Exceptions retain the same hostname scope as their block counterparts.
		{"@@||example.com^", "www.example.com", true},
		{"@@|example.com^", "www.example.com", false},
	}

	for _, tc := range cases {
		if err := assertHostnameMatch(tc.rule, tc.host, tc.want); err != nil {
			return err
		}
	}

	fmt.Printf("AdGuard DNS hostname semantic fixtures: passed (%d cases)\n", len(cases))
	return nil
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: validate_adguard_dns <dns-filter-file> [<dns-filter-file> ...]")
		os.Exit(2)
	}

	if err := validateHostnameSemantics(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	for _, path := range os.Args[1:] {
		if err := validateFile(path); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
}
