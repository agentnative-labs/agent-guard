package rules

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/agentnative-labs/agent-guard/internal/shell"
)

const (
	curlWriteOutFile = "%output{"
	// curlFilePrefix makes curl read a value from a file, or from stdin with `@-`.
	curlFilePrefix = "@"
	// curlCookieSep marks a literal cookie string; a --cookie value without it is a file name.
	curlCookieSep = "="
	// curlURLGlobChars are expanded by curl itself before the URL is parsed.
	curlURLGlobChars = "{}[]"

	curlOptRequest  = "--request"
	curlOptWriteOut = "--write-out"
	curlOptURL      = "--url"
	curlOptHeader   = "--header"
	curlOptCookie   = "--cookie"

	reasonCurlScope   = "curl is limited to read-only HTTP(S) fetches in this role (no output files, no uploads or request bodies)"
	reasonCurlGlob    = "curl arguments must not contain an unquoted glob; quote the URL or option value"
	reasonCurlNoURL   = "curl needs at least one http or https URL; " + reasonCurlScope
	reasonCurlScheme  = "curl URLs need an explicit http:// or https:// scheme in this role; write the full https:// URL"
	reasonCurlURLGlob = "braces and brackets are not allowed in curl URLs in this role, because curl expands them into other URLs"
	reasonCurlURLChar = "curl URLs must not contain whitespace or control characters in this role"
	reasonCurlHeader  = "curl --header values starting with @ read headers from a file or stdin and send them; write the header literally"
	reasonCurlCookie  = "curl --cookie values without = name a cookie file to read; write the cookie literally as name=value"
	// curl sends header and other option values verbatim, so a line break in one can start a second request.
	reasonCurlControl = "curl arguments must not contain control characters such as line breaks in this role, because curl sends option values verbatim"
)

var (
	curlMethods     = []string{"GET", "HEAD"}
	curlURLPrefixes = []string{"http://", "https://"}

	curlFlags = setOf(
		"-s", "--silent", "-S", "--show-error", "-L", "--location", "-f", "--fail", "--fail-with-body",
		"-i", "--include", "-I", "--head", "-v", "--verbose", "-k", "--insecure", "-4", "--ipv4", "-6", "--ipv6",
		"--compressed", "-N", "--no-buffer", "-g", "--globoff", "-G", "--get", "--http1.1", "--http2",
		"--tlsv1.2", "--tlsv1.3", "-#", "--progress-bar", "--no-progress-meter", "-q", "--disable", "--path-as-is",
	)

	// curlValueOptions maps every spelling of an option that takes a value to its long name.
	curlValueOptions = map[string]string{
		"-H": curlOptHeader, curlOptHeader: curlOptHeader,
		"-A": "--user-agent", "--user-agent": "--user-agent",
		"-e": "--referer", "--referer": "--referer",
		"-b": curlOptCookie, curlOptCookie: curlOptCookie,
		"-u": "--user", "--user": "--user",
		"-m": "--max-time", "--max-time": "--max-time",
		"-x": "--proxy", "--proxy": "--proxy",
		"-r": "--range", "--range": "--range",
		"-w": curlOptWriteOut, curlOptWriteOut: curlOptWriteOut,
		"-X": curlOptRequest, curlOptRequest: curlOptRequest,
		curlOptURL:          curlOptURL,
		"--connect-timeout": "--connect-timeout",
		"--retry":           "--retry",
		"--retry-delay":     "--retry-delay",
		"--retry-max-time":  "--retry-max-time",
		"--max-redirs":      "--max-redirs",
		"--max-filesize":    "--max-filesize",
		"--limit-rate":      "--limit-rate",
		"--resolve":         "--resolve",
		"--connect-to":      "--connect-to",
		"--cacert":          "--cacert",
	}

	// Options that write files; the denial suggests piping instead.
	curlOutputOptions = setOf(
		"-o", "--output", "-O", "--remote-name", "--remote-name-all", "--output-dir", "-J", "-D", "--dump-header",
		"-c", "--cookie-jar", "--trace", "--trace-ascii", "--stderr", "--libcurl", "--etag-save", "--hsts", "--alt-svc",
	)
)

func setOf(items ...string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, i := range items {
		m[i] = true
	}
	return m
}

func curlDeniedOption(opt string) string {
	if curlOutputOptions[opt] {
		return fmt.Sprintf("curl option %s writes a file and is not allowed: %s; pipe the response to an allowlisted command instead of using %s", opt, reasonCurlScope, opt)
	}
	return fmt.Sprintf("curl option %s is not allowed: %s; long options must be written in full without `=`", opt, reasonCurlScope)
}

func curlValueDenied(option, value string) string {
	switch option {
	case curlOptRequest:
		if !containsFold(curlMethods, value) {
			return fmt.Sprintf("curl method %s is not allowed: only read methods (GET, HEAD) are allowed; %s", value, reasonCurlScope)
		}
	case curlOptWriteOut:
		if strings.Contains(value, curlWriteOutFile) || strings.HasPrefix(value, curlFilePrefix) {
			return fmt.Sprintf("curl --write-out may not use %s or a format file; %s", curlWriteOutFile, reasonCurlScope)
		}
	case curlOptHeader:
		if strings.HasPrefix(value, curlFilePrefix) {
			return reasonCurlHeader + "; " + reasonCurlScope
		}
	case curlOptCookie:
		if !strings.Contains(value, curlCookieSep) {
			return reasonCurlCookie + "; " + reasonCurlScope
		}
	case curlOptURL:
		return curlURLDenied(value)
	}
	return ""
}

// curlURLDenied requires an explicit http(s) scheme because curl guesses other protocols from scheme-less host names.
func curlURLDenied(url string) string {
	if strings.ContainsAny(url, curlURLGlobChars) {
		return reasonCurlURLGlob + "; " + reasonCurlScope
	}
	if strings.IndexFunc(url, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return reasonCurlURLChar + "; " + reasonCurlScope
	}
	for _, p := range curlURLPrefixes {
		if len(url) >= len(p) && strings.EqualFold(url[:len(p)], p) {
			return ""
		}
	}
	return reasonCurlScheme + "; " + reasonCurlScope
}

func containsFold(set []string, v string) bool {
	for _, s := range set {
		if strings.EqualFold(s, v) {
			return true
		}
	}
	return false
}

func curlFetchOnly(args []shell.Word, _ Context) (bool, string) {
	if !allLiteral(args) {
		return false, reasonNonLiteral
	}
	for _, a := range args {
		if a.UnquotedGlob {
			return false, reasonCurlGlob
		}
	}
	urls := 0
	// value checks a value word taken by option and returns a denial reason, or "".
	value := func(option, v string) string { return curlValueDenied(curlValueOptions[option], v) }
	for i := 0; i < len(args); i++ {
		arg := args[i].Text
		switch {
		case arg == endOfOptions:
			return false, curlDeniedOption(arg)
		case strings.HasPrefix(arg, longOptionPrefix):
			if curlFlags[arg] {
				continue
			}
			if _, ok := curlValueOptions[arg]; !ok {
				return false, curlDeniedOption(arg)
			}
			if i+1 >= len(args) {
				return false, fmt.Sprintf("curl option %s needs a value; %s", arg, reasonCurlScope)
			}
			i++
			if reason := value(arg, args[i].Text); reason != "" {
				return false, reason
			}
			if curlValueOptions[arg] == curlOptURL {
				urls++
			}
		case strings.HasPrefix(arg, optionPrefix) && arg != stdinArg:
			letters := []rune(arg[len(optionPrefix):])
			for j, l := range letters {
				opt := optionPrefix + string(l)
				if curlFlags[opt] {
					continue
				}
				if _, ok := curlValueOptions[opt]; !ok {
					return false, curlDeniedOption(opt)
				}
				v := string(letters[j+1:])
				if j == len(letters)-1 {
					if i+1 >= len(args) {
						return false, fmt.Sprintf("curl option %s needs a value; %s", opt, reasonCurlScope)
					}
					i++
					v = args[i].Text
				}
				if reason := value(opt, v); reason != "" {
					return false, reason
				}
				break
			}
		default:
			if reason := curlURLDenied(arg); reason != "" {
				return false, reason
			}
			urls++
		}
	}
	// Checked after the options so that a more specific reason wins.
	for _, a := range args {
		if strings.IndexFunc(a.Text, unicode.IsControl) >= 0 {
			return false, reasonCurlControl + "; " + reasonCurlScope
		}
	}
	if urls == 0 {
		return false, reasonCurlNoURL
	}
	return true, ""
}
