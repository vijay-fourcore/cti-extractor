package llm

import "testing"

func TestStripCodeFence(t *testing.T) {
	cases := map[string]string{
		"```json\n[\"a\", \"b\"]\n```": `["a", "b"]`,
		"```\n{\"x\":1}\n```":          `{"x":1}`,
		"  ```json\n[]\n```  ":         `[]`,
		`["raw","no","fence"]`:         `["raw","no","fence"]`,
		"```[\"x\"]```":                `["x"]`, // single-line fence, no language tag
	}
	for in, want := range cases {
		if got := stripCodeFence(in); got != want {
			t.Errorf("stripCodeFence(%q) = %q, want %q", in, got, want)
		}
	}
}
