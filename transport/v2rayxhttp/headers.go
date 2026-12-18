package v2rayxhttp

import (
	"net/http"
	"strconv"
	"time"
)

// The requests carry what a current Chrome sends with fetch(), as Xray-core's
// client does, so that both look the same to a server or a CDN.

var defaultHeaders = buildDefaultHeaders(time.Now())

// chromeVersion is the Chrome major version that most installations run on the
// given day: 144 came out on 2026-01-13 and a new one follows every five
// weeks; the count stays one release behind the newest.
func chromeVersion(now time.Time) int {
	start := time.Date(2026, 1, 13, 0, 0, 0, 0, time.UTC)
	days := int(now.Sub(start).Hours() / 24)
	if days < 35 {
		return 144
	}
	return 144 + (days-35)/35
}

// clientHint is Chrome's Sec-CH-UA value. The made-up brand, its version and
// the order of the three brands depend on the version, as in Chromium.
func clientHint(version int) string {
	marks := []string{" ", "(", ":", "-", ".", "/", ")", ";", "=", "?", "_"}
	greaseVersions := []string{"8", "99", "24"}
	orders := [][3]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}}
	number := strconv.Itoa(version)
	brands := [3]string{
		`"Not` + marks[version%len(marks)] + "A" + marks[(version+1)%len(marks)] + `Brand";v="` + greaseVersions[version%len(greaseVersions)] + `"`,
		`"Chromium";v="` + number + `"`,
		`"Google Chrome";v="` + number + `"`,
	}
	var placed [3]string
	for index, position := range orders[version%len(orders)] {
		placed[position] = brands[index]
	}
	return placed[0] + ", " + placed[1] + ", " + placed[2]
}

func buildDefaultHeaders(now time.Time) http.Header {
	version := chromeVersion(now)
	header := make(http.Header)
	header["Sec-CH-UA"] = []string{clientHint(version)}
	header["Sec-CH-UA-Mobile"] = []string{"?0"}
	header["Sec-CH-UA-Platform"] = []string{`"Windows"`}
	header["DNT"] = []string{"1"}
	header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/"+strconv.Itoa(version)+".0.0.0 Safari/537.36")
	header.Set("Accept-Language", "en-US,en;q=0.9")
	header.Set("Sec-Fetch-Mode", "cors")
	header.Set("Sec-Fetch-Dest", "empty")
	header.Set("Sec-Fetch-Site", "same-origin")
	header.Set("Priority", "u=1, i")
	header.Set("Cache-Control", "no-cache")
	header.Set("Pragma", "no-cache")
	header.Set("Accept", "*/*")
	return header
}

// requestHeaders puts the configured headers over the defaults. With a
// User-Agent of one's own, the Chrome-only hints are left out.
func requestHeaders(configured http.Header) http.Header {
	header := make(http.Header)
	ownAgent := configured.Get("User-Agent") != ""
	for key, values := range defaultHeaders {
		if len(configured.Values(key)) > 0 {
			continue
		}
		if ownAgent {
			switch key {
			case "Sec-CH-UA", "Sec-CH-UA-Mobile", "Sec-CH-UA-Platform", "DNT", "Priority":
				continue
			}
		}
		header[key] = values
	}
	for key, values := range configured {
		if http.CanonicalHeaderKey(key) == "Host" {
			continue
		}
		header[key] = values
	}
	return header
}
