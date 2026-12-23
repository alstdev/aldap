# Third-party licenses

Insigno is licensed under MIT. The following dependencies are distributed with their own licenses.

| Module | License | Source |
|---|---|---|
{{ range . }}{{ if ne .Name "aldap" }}| {{ .Name }} | {{ .LicenseName }} | {{ .LicenseURL }} |
{{ end }}{{ end }}
