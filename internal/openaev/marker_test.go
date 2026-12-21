package openaev

import "testing"

func TestImplantMarker(t *testing.T) {
	id := "6027c0a6-b6aa-5b8c-8d3d-acbb26a13b95"
	if m, ok := ImplantMarker(id); !ok || m != "oaev-implant-"+id+"-agent-" {
		t.Errorf("marker = %q %v", m, ok)
	}
	for _, bad := range []string{"", "short", "a b c d e f g h", `x" OR 1=1 --`, "id;rm -rf /", "../../etc/passwd1234", "-leadingdash-12345"} {
		if m, ok := ImplantMarker(bad); ok || m != "" {
			t.Errorf("accepted %q -> %q", bad, m)
		}
	}
}
