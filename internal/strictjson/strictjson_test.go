package strictjson

import "testing"

func TestValidateAccepts(t *testing.T) {
	for _, in := range []string{`"😀"`, `"\\u"`, `"\\ud800"`, `{"a":[{"a":1},{"a":2}]}`} {
		if err := Validate([]byte(in)); err != nil {
			t.Errorf("Validate(%s) = %v, want nil", in, err)
		}
	}
}
