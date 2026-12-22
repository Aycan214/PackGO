package registry

import "testing"

func TestFirstTag(t *testing.T) {
	for in, want := range map[string]string{
		`{"name":"a","dist-tags":{"next":"2.0.0-1","latest":"1.2.3"},"versions":{"1.2.3":{"na`: "1.2.3",
		`{"dist-tags":{"latest":"1.2.3"`: "1.2.3",
		`{"_id":"a","maintainers":[{"name":"latest"}],"x":{"dist-tags":{"latest":"6.6.6"}},"dist-tags":{"latest":"1.0.0"}}`: "1.0.0",
		`{"name":"latest","dist-tags":{"beta":"1.0.0-1"},"versions":{}}`:                                                    "",
		`{"name":"a","versions":{"1.0.0":{"dist-tags":{"latest":"6.6.6"}}},"dist-tags":{"latest":"1.0.0"}}`:                 "",
		`{"name":"a","dist-tags":{"beta":"1.0.0-1","lat`:                                                                    "",
		`{"name":"a","dist-tags":{"latest":7}}`:                                                                             "",
		`<html>`:                                                                                                            "",
		``:                                                                                                                  "",
	} {
		if got := firstTag([]byte(in)); got != want {
			t.Errorf("%s: got %q, want %q", in, got, want)
		}
	}
}
