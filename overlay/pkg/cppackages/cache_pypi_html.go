// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"

	xhtml "golang.org/x/net/html"
)

const (
	pypiHTML   = "application/vnd.pypi.simple.v1+html"
	pypiAccept = pypiMedia + ", " + pypiHTML + ";q=0.9, text/html;q=0.01"
)

// A PEP 503 project listing has one link per file, with a filename as its
// text. Extract only the supported fields. Never render upstream markup,
// follow a base element or trust arbitrary metadata download URLs.
func parsePyPIHTML(name string, raw []byte) (pypiProject, error) {
	pkg := pypiProject{Name: name}
	pkg.Meta.APIVersion = "1.0"
	versioned := false
	z := xhtml.NewTokenizer(bytes.NewReader(raw))
	z.SetMaxBuf(64 << 10)
	for {
		switch z.Next() {
		case xhtml.ErrorToken:
			if z.Err() != io.EOF || len(pkg.Files) == 0 {
				return pypiProject{}, errIntegrity
			}
			return pkg, nil
		case xhtml.StartTagToken, xhtml.SelfClosingTagToken:
			tag := z.Token()
			switch tag.Data {
			case "base", "template", "svg", "math":
				return pypiProject{}, errIntegrity
			case "a", "meta":
			default:
				continue
			}
			attrs := make(map[string]string, len(tag.Attr))
			for _, a := range tag.Attr {
				if _, duplicate := attrs[a.Key]; duplicate {
					return pypiProject{}, errIntegrity
				}
				attrs[a.Key] = a.Val
			}
			if tag.Data == "meta" {
				if strings.EqualFold(attrs["name"], "pypi:repository-version") {
					if versioned || !pypiAPIVersion.MatchString(attrs["content"]) {
						return pypiProject{}, errIntegrity
					}
					pkg.Meta.APIVersion, versioned = attrs["content"], true
				}
				continue
			}
			// Require both the digest fragment and an unambiguous text
			// filename. Shared JSON validation checks every path and digest.
			link, digest, ok := strings.Cut(attrs["href"], "#sha256=")
			if !ok || strings.Contains(link, "#") || tag.Type != xhtml.StartTagToken || z.Next() != xhtml.TextToken {
				return pypiProject{}, errIntegrity
			}
			file := pypiFile{}
			file.Filename = string(z.Text())
			if z.Next() != xhtml.EndTagToken || z.Token().Data != "a" {
				return pypiProject{}, errIntegrity
			}
			file.URL = link
			file.Hashes = map[string]string{"sha256": digest}
			file.RequiresPython = attrs["data-requires-python"]
			sidecar := attrs["data-core-metadata"]
			if legacy := attrs["data-dist-info-metadata"]; legacy != "" {
				if sidecar != "" && sidecar != legacy {
					return pypiProject{}, errIntegrity
				}
				sidecar = legacy
			}
			if sum, ok := strings.CutPrefix(sidecar, "sha256="); ok && file.Metadata.set(sum) != nil {
				return pypiProject{}, errIntegrity
			}
			if reason, yanked := attrs["data-yanked"]; yanked {
				file.Yanked = reason
			}
			pkg.Files = append(pkg.Files, file)
		}
	}
}

// Prefer JSON on equal terms. More specific ranges override wildcards,
// including an explicit q=0 exclusion. Reply with concrete versioned types.
func pypiRepresentation(accept string) string {
	if strings.TrimSpace(accept) == "" {
		return pypiMedia
	}
	if len(accept) > 8192 {
		return ""
	}
	qualities := map[string]float64{}
	for item := range strings.SplitSeq(accept, ",") {
		media, params, err := mime.ParseMediaType(item)
		if err != nil {
			continue
		}
		q := 1.0
		if weight, ok := params["q"]; ok {
			q, err = strconv.ParseFloat(weight, 64)
			if err != nil || !(q >= 0 && q <= 1) {
				continue
			}
		}
		media = strings.Replace(media, "application/vnd.pypi.simple.latest+", "application/vnd.pypi.simple.v1+", 1)
		if prev, ok := qualities[media]; !ok || q > prev {
			qualities[media] = q
		}
	}
	var best string
	var quality float64
	rank := 0
	for _, media := range []string{pypiMedia, pypiHTML, "text/html"} {
		family, _, _ := strings.Cut(media, "/")
		for i, pattern := range []string{media, family + "/*", "*/*"} {
			if q, ok := qualities[pattern]; ok {
				if q > quality || q > 0 && q == quality && i < rank {
					best, quality, rank = media, q, i
				}
				break
			}
		}
	}
	return best
}

func pypiIndexMedia(w http.ResponseWriter, r *http.Request) string {
	w.Header().Add("Vary", "Accept")
	media := pypiRepresentation(strings.Join(r.Header.Values("Accept"), ","))
	if media == "" {
		http.Error(w, "unsupported PyPI index representation", http.StatusNotAcceptable)
	}
	return media
}

const pypiPageStart = `<!doctype html><html><head><meta charset="utf-8"><meta name="pypi:repository-version" content="1.0"><title>`
const pypiPageEnd = "</body></html>\n"

func renderPyPIRoot(names []string, baseURL, media string) ([]byte, error) {
	if media == pypiMedia {
		projects := make([]map[string]string, 0, len(names))
		for _, name := range names {
			projects = append(projects, map[string]string{"name": name})
		}
		return json.Marshal(map[string]any{"meta": map[string]string{"api-version": "1.0"}, "projects": projects})
	}
	var out bytes.Buffer
	out.WriteString(pypiPageStart + "Projects</title></head><body>\n")
	for _, name := range names {
		out.WriteString(`<a href="` + html.EscapeString(baseURL+"simple/"+name+"/") + `">` + html.EscapeString(name) + "</a><br>\n")
	}
	out.WriteString(pypiPageEnd)
	return out.Bytes(), nil
}

// Both hosted and cached listings contain only validated data and local URLs.
func (pkg pypiProject) render(media string) ([]byte, error) {
	if media == pypiMedia {
		return json.Marshal(pkg)
	}
	var out bytes.Buffer
	out.WriteString(pypiPageStart + "Links for " + html.EscapeString(pkg.Name) + "</title></head><body>\n")
	for _, f := range pkg.Files {
		out.WriteString(`<a href="` + html.EscapeString(f.URL) + "#sha256=" + f.Hashes["sha256"] + `"`)
		if f.Metadata != "" {
			out.WriteString(` data-core-metadata="sha256=` + string(f.Metadata) + `" data-dist-info-metadata="sha256=` + string(f.Metadata) + `"`)
		}
		if f.RequiresPython != "" {
			out.WriteString(` data-requires-python="` + html.EscapeString(f.RequiresPython) + `"`)
		}
		switch value := f.Yanked.(type) {
		case bool:
			if value {
				out.WriteString(` data-yanked=""`)
			}
		case string:
			out.WriteString(` data-yanked="` + html.EscapeString(value) + `"`)
		}
		out.WriteString(">" + html.EscapeString(f.Filename) + "</a><br>\n")
	}
	out.WriteString(pypiPageEnd)
	return out.Bytes(), nil
}

func (c *packageCache) servePyPIIndex(w http.ResponseWriter, r *http.Request, route cacheRoute) error {
	media := pypiIndexMedia(w, r)
	if media == "" {
		return nil
	}
	// pypiCache canonicalizes the route to simple/<name>/. Always cache
	// the source bytes once, and negotiate a representation only on reads.
	if media != pypiMedia {
		name := strings.TrimSuffix(strings.TrimPrefix(route.path, "simple/"), "/")
		route.index = func(raw []byte) (cacheIndex, error) {
			return c.repo.pypiCacheIndex(name, raw, media)
		}
	}
	idx, status, err := c.index(r.Context(), route)
	if err != nil {
		return err
	}
	serveCachedContent(w, r, status, media, fmt.Sprintf("sha256:%x", sha256.Sum256(idx.data)), bytes.NewReader(idx.data))
	return nil
}
