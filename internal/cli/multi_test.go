package cli

import (
	"slices"
	"testing"
)

func TestExpandTargets(t *testing.T) {
	nodes := func() ([]string, error) { return []string{"db1", "web1", "web2"}, nil }
	for _, c := range []struct {
		spec, user string
		want       []string
	}{
		{"web1,db1", "", []string{"web1", "db1"}},
		{"web*", "root", []string{"root@web1", "root@web2"}},
		{"all", "", []string{"db1", "web1", "web2"}},
		{"deploy@web1,web1,web1", "root", []string{"deploy@web1", "root@web1"}},
	} {
		got, err := expandTargets(c.spec, c.user, nodes)
		if err != nil || !slices.Equal(got, c.want) {
			t.Fatalf("%q: %v %v, ingin %v", c.spec, got, err, c.want)
		}
	}
	for _, bad := range []string{"tidakada*", "", ","} {
		if got, err := expandTargets(bad, "", nodes); err == nil {
			t.Fatalf("%q seharusnya ditolak: %v", bad, got)
		}
	}
}
