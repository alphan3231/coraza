// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package transformations

import (
	"strings"

	"golang.org/x/net/html"
)

func htmlEntityDecode(data string) (string, bool, error) {
	transformedData := html.UnescapeString(lowercaseBasicEntityNames(data))
	return transformedData, len(data) != len(transformedData), nil
}

// lowercaseBasicEntityNames rewrites the entity names quot, amp, lt, gt and
// nbsp to lowercase whatever case they are written in, so html.UnescapeString
// decodes &lT;, &Quot; or &NBSP; like ModSecurity, which compares these five
// names case-insensitively. A name is only rewritten when the whole run of
// letters and digits after '&' is one of these names, so longer entity names
// such as &LTrif; keep their case. data is returned as is when nothing needs
// to change.
func lowercaseBasicEntityNames(data string) string {
	var b []byte
	for i := 0; i < len(data); i++ {
		if data[i] != '&' {
			continue
		}
		start := i + 1
		end := start
		for end < len(data) && isASCIIAlnum(data[end]) {
			end++
		}
		name := data[start:end]
		if !isBasicEntityName(name) {
			continue
		}
		lower := strings.ToLower(name)
		if lower == name {
			continue
		}
		if b == nil {
			b = []byte(data)
		}
		copy(b[start:end], lower)
		i = end - 1
	}
	if b == nil {
		return data
	}
	return string(b)
}

func isBasicEntityName(name string) bool {
	switch len(name) {
	case 2:
		return strings.EqualFold(name, "lt") || strings.EqualFold(name, "gt")
	case 3:
		return strings.EqualFold(name, "amp")
	case 4:
		return strings.EqualFold(name, "quot") || strings.EqualFold(name, "nbsp")
	}
	return false
}

func isASCIIAlnum(c byte) bool {
	return ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') || ('0' <= c && c <= '9')
}
