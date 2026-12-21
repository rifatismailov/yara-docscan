module docscan/cirun

go 1.26.0

require (
	docscan/services v0.0.0
	golang.org/x/term v0.48.0
	gopkg.in/yaml.v3 v3.0.1
)

require (
	github.com/kr/pretty v0.1.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	gopkg.in/check.v1 v1.0.0-20180628173108-788fd7840127 // indirect
)

// спільний з docscan-updater формат підписаного маніфесту релізу (services/pkg/manifest)
replace docscan/services => ../../services
