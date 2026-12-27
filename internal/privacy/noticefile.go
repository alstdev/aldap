package privacy

// This file: the version of the notice in force as a file, for the people
// who cannot sign in to the user page (SPEC §47.4).

import (
	"bytes"
	"fmt"
	"html/template"
	"slices"
)

// noticeTemplate writes the notice as one HTML file without scripts, styles
// or external resources, like the copy of data.
var noticeTemplate = template.Must(template.New("notice").Parse(`<!doctype html>
<html lang="{{.Lang}}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}}</title>
</head>
<body>
<h1>{{.Title}}</h1>
<p>{{.Version}}</p>
{{range .Doc.Intro}}{{template "block" .}}{{end}}{{range .Doc.Sections}}<h2>{{.Heading}}</h2>
{{range .Blocks}}{{template "block" .}}{{end}}{{end}}</body>
</html>
{{define "block"}}{{if .List}}<ul>{{range .List}}<li>{{range .}}{{.Text}}{{end}}</li>{{end}}</ul>
{{else}}<p>{{range .Para}}{{.Text}}{{end}}</p>
{{end}}{{end}}`))

// NoticeFileName names the file of version n in lang.
func NoticeFileName(n int, lang string) string { return fmt.Sprintf("notice-v%d-%s.html", n, lang) }

// NoticeFile returns the version in force as an HTML file in lang with its
// number; ErrNoNotice before the first one.
func (s *Service) NoticeFile(lang string) ([]byte, int, error) {
	if !slices.Contains(Langs, lang) {
		return nil, 0, fmt.Errorf("%w: language %q", ErrInvalid, lang)
	}
	v, err := s.Current()
	if err != nil {
		return nil, 0, err
	}
	c, err := textsOf(lang)
	if err != nil {
		return nil, 0, err
	}
	var buf bytes.Buffer
	err = noticeTemplate.Execute(&buf, struct {
		Lang, Title, Version string
		Doc                  Doc
	}{c.lang, c.t("notice.title"), c.t("notice.version", "n", fmt.Sprint(v.N), "date", c.date(v.Published)), v.Doc(lang)})
	if err != nil {
		return nil, 0, fmt.Errorf("privacy: notice file: %w", err)
	}
	return buf.Bytes(), v.N, nil
}
