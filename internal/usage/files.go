package usage

import (
	"path"
	"regexp"
	"strings"

	"github.com/Aycan214/packgo/internal/jsimports"
)

type fileKind uint8

const (
	kindSkip   fileKind = iota
	kindCode            // the project's own code
	kindTest            // tests, stories, mocks, benchmarks
	kindConfig          // settings of tools, build scripts
	kindShell           // shell scripts, CI files, Dockerfiles
	kindDocs            // documentation: naming a package there is not a use
	kindData            // everything else that is text
)

var (
	testFile = regexp.MustCompile(`(?i)[._-](test|tests|spec|specs|stories|story|bench|cy|e2e|e2e-spec|test-d|mock)\.[a-z]+$|(?i)(^|/)(setupTests|jest\.setup|vitest\.setup|test-setup|test-utils)\b[^/]*$`)
	testDir  = regexp.MustCompile(`(?i)(^|/)(tests?|__tests__|specs?|e2e|cypress|playwright|__mocks__|mocks|stories|benchmarks?|bench|fixtures?|__fixtures__|testdata|test-utils|testing|integration|perf|__[a-z-]+__)/`)
	// notShipped are folders whose code is copied or run somewhere else, so
	// its imports say nothing about this project's dependencies.
	notShipped = regexp.MustCompile(`(?i)(^|/)(templates?|boilerplates?|examples?|samples?|demos?|scaffolds?|skeletons?|blueprints|generators|playgrounds?|docs|public|static|assets|\.[a-z][^/]*)/`)
	configFile = regexp.MustCompile(`(?i)(^|/)\.[a-z0-9_-]+rc(\.[a-z0-9]+)?$|\.(config|conf|workspace|setup)\.[a-z0-9.]+$|(^|/)(webpack|rollup|vite|vitest|jest|babel|karma|gulpfile|gruntfile|esbuild|tsup|postcss|tailwind|metro|craco|protractor|wdio|ecosystem|knexfile|commitlint|dangerfile|gatsby-[a-z]+|plopfile|sidebars|ember-cli-build|testem|stylelint|eslint|prettier)([._-][a-z0-9._-]+)?\.(js|cjs|mjs|ts|cts|mts|json|json5|jsonc|ya?ml|toml)$|(^|/)(next|nuxt|svelte|astro|angular|nx|turbo|lerna|project|nest-cli|tsconfig|jsconfig|app|vercel|netlify|firebase|capacitor|cypress|playwright|deno|biome|oxlint|serverless|template|cspell|typedoc|knip|release|mocha|ava|nyc|c8|wallaby|docusaurus|electron-builder|forge|expo|eas|components|api-extractor|codegen|sanity|server|quasar|nodemon|verdaccio|buf\.gen)([._-][a-z0-9._-]+)?\.(json|json5|jsonc|ya?ml|toml)$|\.(prisma|gypi?)$`)
	configDir  = regexp.MustCompile(`(?i)(^|/)(scripts?|tools?|tasks|build|gulp|grunt|webpack|\.storybook|\.config|config|configs|\.changeset|\.vscode|\.devcontainer)/`)
	// vagueDir are folders that hold helpers in one project and code that runs
	// in production in the next: config/passport.js of an Express server.
	// Their imports count as a use, but not as one of either kind.
	vagueDir  = regexp.MustCompile(`(?i)(^|/)(scripts?|tools?|tasks|build|config|configs)/|(^|/)(src|lib|app|server|backend|api)/(.*/)?(testing|integration|perf|mocks|stories|fixtures?|bench|benchmarks?|specs?|test-utils)/|(^|/)(examples?|samples?|demos?|docs|playgrounds?|website|performance)/`)
	sourceDir = regexp.MustCompile(`(^|/)(src|lib)/`)
	shellFile = regexp.MustCompile(`(?i)\.(sh|bash|zsh|fish|ps1|cmd|bat|mk)$|(^|/)(Makefile|GNUmakefile|Dockerfile|Containerfile|Justfile|Procfile|Jenkinsfile|Vagrantfile|Rakefile|Taskfile)([._-][^/]*)?$|(^|/)\.(husky|github|circleci|gitlab|buildkite)/|(^|/)(\.gitlab-ci|\.travis|azure-pipelines|bitbucket-pipelines|cloudbuild|appveyor|\.pre-commit-config|lefthook|docker-compose|compose)[^/]*\.ya?ml$`)
	// Files that list package names without using them.
	listFile = regexp.MustCompile(`(?i)(^|/)(renovate|\.renovaterc|dependabot|\.ncurc|\.syncpackrc|cgmanifest|third[-_]party[^/]*|licen[cs]es?|notice|authors|contributors|changelog|history|allstar|\.packgo)[^/]*$`)
	lockFile = regexp.MustCompile(`(^|/)(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|go\.sum|go\.mod|go\.work(\.sum)?|composer\.(json|lock)|Gemfile(\.lock)?|poetry\.lock|Cargo\.(toml|lock)|deno\.lock|package\.json)$`)
	textFile = regexp.MustCompile(`(?i)\.(json|json5|jsonc|webmanifest|ya?ml|toml|ini|cfg|env|xml|go|py|rb|php|java|kt|kts|cs|ex|exs|eex|heex|erb|twig|blade\.php|hbs|handlebars|ejs|pug|jade|njk|liquid|gradle|graphql|gql|prisma|coffee|ls|re|elm|swift|podspec|tf|bazel|bzl|nix|editorconfig|browserslistrc|properties)$|(^|/)\.env[\w.-]*$|(^|/)\.?[A-Za-z0-9_-]+$`)
	// bundle is what a build made, with a checksum in its name.
	bundle  = regexp.MustCompile(`[.-](?:[0-9a-f]{8}|[0-9a-f]{16}|[0-9a-f]{20}|[0-9a-f]{32})(\.chunk)?\.(js|mjs|css)$`)
	docFile = regexp.MustCompile(`(?i)\.(md|markdown|txt|rst|adoc|org)$`)
)

// classify decides how a file is read, by its path alone.
func classify(p string) fileKind {
	ext := strings.ToLower(path.Ext(p))
	switch {
	case lockFile.MatchString(p), strings.HasSuffix(p, ".min.js"), strings.HasSuffix(p, ".min.css"), strings.HasSuffix(p, ".map"), bundle.MatchString(p), ext == ".snap", ext == ".svg", ext == ".lock":
		return kindSkip
	case docFile.MatchString(p), listFile.MatchString(p) && !jsimports.Handles(p):
		return kindDocs
	case strings.HasPrefix(p, "docs/") && (ext == ".html" || ext == ".htm"):
		return kindDocs
	case shellFile.MatchString(p):
		return kindShell
	case testFile.MatchString(p):
		if jsimports.Handles(p) {
			return kindTest
		}
		return kindData
	case configFile.MatchString(p) && !(jsimports.Handles(p) && sourceDir.MatchString(p) && !strings.Contains(path.Base(p), ".conf")):
		return kindConfig
	case jsimports.Handles(p):
		if testDir.MatchString(p) {
			return kindTest
		}
		if configDir.MatchString(p) && !strings.Contains(p, "src/") {
			return kindConfig
		}
		return kindCode
	case textFile.MatchString(p):
		return kindData
	}
	return kindSkip
}

// settings reports whether a file holds the settings of a tool, and isn't
// just some code in a folder for that.
func settings(file string, kind fileKind) bool {
	return kind == kindConfig && (configFile.MatchString(file) || !jsimports.Handles(file))
}

type word struct {
	text   string
	line   int
	quoted bool
	// comment: its line starts with "#".
	comment bool
}

func isWordByte(c byte) bool {
	return c == '@' || c == '/' || c == '_' || c == '.' || c == '-' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// findWords splits text into words that can be package names and keeps those
// whose package is in names (nil keeps all).
func findWords(text string, names map[string]bool) []word {
	var out []word
	line := 1
	start, comment := true, false // of the line
	for i := 0; i < len(text); {
		c := text[i]
		switch {
		case c == '\n':
			line++
			start, comment = true, false
		case start && c != ' ' && c != '\t' && c != '\r':
			start, comment = false, c == '#'
		}
		if !isWordByte(c) {
			i++
			continue
		}
		j := i
		for j < len(text) && isWordByte(text[j]) {
			j++
		}
		w := strings.TrimRight(text[i:j], ".-/@")
		quoted := i > 0 && (text[i-1] == '"' || text[i-1] == '\'') && j < len(text) && text[j] == text[i-1]
		i = j
		if len(w) < 2 || len(w) > 200 || len(out) > 20000 {
			continue
		}
		if names != nil && !known(w, names) {
			continue
		}
		out = append(out, word{w, line, quoted, comment})
	}
	return out
}

func known(w string, names map[string]bool) bool {
	if names[w] || names[jsimports.PackageOf(w)] {
		return true
	}
	if i := strings.LastIndex(w, "node_modules/"); i >= 0 {
		rest := strings.TrimPrefix(w[i+len("node_modules/"):], ".bin/")
		return names[rest] || names[jsimports.PackageOf(rest)]
	}
	if i := strings.LastIndexByte(w, '@'); i > 0 && names[w[:i]] {
		return true
	}
	// "react/recommended" names eslint-plugin-react, "@scope/x" @scope/….
	first, _, ok := strings.Cut(w, "/")
	return ok && names[first]
}

// plainWord reports whether a name is also an ordinary word, so that finding
// it in a sentence means nothing.
func plainWord(name string) bool { return !strings.ContainsAny(name, "-/@._0123456789") }
