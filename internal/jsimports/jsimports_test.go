package jsimports

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func specs(f File) string {
	var out []string
	for _, i := range f.Imports {
		s := i.Spec
		if i.Type {
			s += ":type"
		}
		out = append(out, s)
	}
	return strings.Join(out, " ")
}

func TestScan(t *testing.T) {
	for _, c := range []struct{ name, src, want string }{
		{"a.js", `import a from 'a'; import "b"; import * as c from "c"; import d, {e as f} from "d/e"`, "a b c d/e"},
		{"a.js", "import {\n a,\n b\n} from 'x'\nexport * from 'y'; export {z} from \"z\"; export const q = 'not'", "x y z"},
		{"a.ts", `import type {A} from 'a'; import {type B, type C} from 'b'; import {type D, e} from 'd'; import type from 'f'; export type {G} from 'g'`, "a:type b:type d f g:type"},
		{"a.ts", `import x = require("x"); type T = import('t').Foo; let y: typeof import("y")`, "x t y"},
		{"a.ts", "import data from './x.json' with { type: 'json' }", "./x.json"},
		{"a.js", "const a = require('a'), b = require(`b`); require('c').d(); module.require('e'); x.require('no')", "a b c e"},
		{"a.js", "await import('a'); import(/* webpackChunkName: 'x' */ 'b'); const {c} = await import(`c`)", "a b c"},
		{"a.js", "require.resolve('a/package.json'); import.meta.resolve('b')", "a/package.json b"},
		{"a.js", "jest.mock('a', () => ({})); vi.importActual<typeof import('b')>('b')\njest.mock('c').mock('d')", "a b b c d"},
		{"a.js", "// import 'no'\n/* require('no') */ const s = \"require('no')\"; const t = `import 'no' ${require('yes')} require('no')`", "yes"},
		{"a.js", "const re = /require('no')/g; const d = 4 / 2; require('a')", "a"},
		{"a.jsx", "const a = <p>Don't</p>\nconst b = <a href=\"x\">it's {require('a')}</a>\nimport('b')", "a b"},
		{"a.jsx", "const a = <><b/>`</>\nimport('b')", "b"},
		{"a.js", "define(['a', './b'], function () {}); require(['c'], f); define('name', ['d'], f)", "a ./b c d"},
		{"a.js", "const m = require(dev ? 'a' : 'b')", "a b"},
		{"a.ts", "/// <reference types=\"vite/client\" />\nlet a", "vite/client:type"},
		{"a.js", "/** @type {import('webpack').Configuration} */\nmodule.exports = {}", "webpack:type"},
		{"a.jsx", "/** @jsxImportSource @emotion/react */", "@emotion/react"},
		{"a.js", "foo.import('no'); const x = {import: 'no', require: 1}; function require() {}", ""},
		{"a.vue", "<template><p>it's</p></template>\n<script setup lang=\"ts\">\nimport a from 'a'\n</script>\n<style lang=\"scss\">@use 'b';</style>", "a b"},
		{"a.svelte", "<script>import a from 'a'</script>\n{#await import('b')}{/await}", "a b"},
		{"a.astro", "---\nimport a from 'a'\nconst x = 1\n---\n<div>import 'no'</div><script>import 'b'</script>", "a b"},
		{"a.mdx", "import A from 'a'\n\n# Title\n\n```js\nimport 'no'\n```\n\nThey import 'no' things\n", "a"},
		{"a.css", "@import 'a'; @import url(\"b/c.css\"); /* @import 'no' */ .x { background: url(~d/e.png); composes: y from 'f' }\n@plugin \"g\";", "a b/c.css g d/e.png f"},
		{"a.scss", "@use 'a/b' as c;\n@forward \"d\";", "a/b d"},
		{"a.html", "<script type=\"module\">import 'a'</script><script type=\"application/json\">{\"x\": \"import 'no'\"}</script>", "a"},
		{"a.js", "#!/usr/bin/env node\nrequire('a')", "a"},
		{"a.js", "export * as \"n\" from 'a'; import {\"s t\" as x} from 'b'", "a b"},
	} {
		if got := specs(Scan(c.name, []byte(c.src))); got != c.want {
			t.Errorf("%s\n%s\n got %q\nwant %q", c.name, c.src, got, c.want)
		}
	}
}

func TestLinesAndRest(t *testing.T) {
	f := Scan("a.js", []byte("'use strict'\n\nconst x = `a\nb`\nrequire('late')\nrequire(name)\nrequire(`./locale/${x}`)\nrequire('eslint-plugin-' + y)\nconst s = 'karma-chrome'\n"))
	if f.Imports[0].Line != 5 {
		t.Errorf("line %d", f.Imports[0].Line)
	}
	if got := fmt.Sprint(f.Unresolved); got != "[{6 } {7 ./locale/} {8 eslint-plugin-}]" {
		t.Errorf("unresolved %s", got)
	}
	if !slices.Contains(f.Strings, Literal{"karma-chrome", 9}) {
		t.Errorf("strings %v", f.Strings)
	}
	f = Scan("a.vue", []byte("<template/>\n<script>\nimport 'a'\n</script>"))
	if f.Imports[0].Line != 3 {
		t.Errorf("vue line %d", f.Imports[0].Line)
	}
}

func TestPackageOf(t *testing.T) {
	for spec, want := range map[string]string{
		"lodash": "lodash", "lodash/merge": "lodash", "@babel/core/lib/x": "@babel/core", "@scope": "", "./a": "", "../a": "", "/a": "", "#internal": "", "@/components/x": "", "~/x": "", "~bootstrap/scss": "bootstrap",
		"node:fs": "", "https://x.y/z.js": "", "virtual:pwa": "", "style-loader!css-loader!./a.css": "", "raw-loader!pkg/x": "pkg", "x.svg?raw": "x.svg", "JSONStream": "JSONStream", "a b": "", "": "", "$lib/x": "", "@nestjs/common": "@nestjs/common", "\x00virtual": "",
	} {
		if got := PackageOf(spec); got != want {
			t.Errorf("PackageOf(%q) = %q, want %q", spec, got, want)
		}
	}
	if got := Loaders("style-loader!css-loader?x=1!./a.css"); !slices.Equal(got, []string{"style-loader", "css-loader"}) {
		t.Errorf("loaders %v", got)
	}
}

func FuzzScan(f *testing.F) {
	f.Add("import a from 'a'; `${`${1}`}` /x/ <p>")
	f.Fuzz(func(t *testing.T, s string) {
		for _, name := range []string{"a.js", "a.vue", "a.astro", "a.mdx", "a.css"} {
			Scan(name, []byte(s))
		}
	})
}
