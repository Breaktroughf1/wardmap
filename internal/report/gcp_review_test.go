package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Breaktroughf1/wardmap/internal/analysis"
	"github.com/Breaktroughf1/wardmap/internal/model"
)

func TestGCPExternalDiagnostics(t *testing.T) {
	for _, tc := range []struct{ condition, rule string }{
		{"!(assertion.repository.contains('-'))", "WM014"},
		{"assertion.repository.contains('private-policy-marker*')", "WM014"},
		{"assertion.repository.contains('api')", "WM006"},
		{"assertion.ref.contains('release') && !(assertion.ref.contains('release'))", "WM014"},
	} {
		t.Run(tc.condition, func(t *testing.T) {
			s := &model.Snapshot{Repos: []model.Repo{{FullName: "internal-team/service"}}, GCPProviders: []model.GCPProvider{{Name: "provider", IssuerURI: "https://" + model.GitHubIssuer, AttributeCondition: tc.condition}}}
			res := analysis.Analyze(s, analysis.Options{})
			found := false
			for _, f := range res.Findings {
				if f.Repo == "" && f.RuleID == tc.rule {
					found = true
				}
			}
			if !found {
				t.Fatalf("missing external %s: %+v", tc.rule, res.Findings)
			}
			var b bytes.Buffer
			if err := SARIF(&b, res, "test", "other/repo"); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(b.String(), "private-policy-marker") || strings.Contains(b.String(), "ANY GitHub") {
				t.Fatalf("unsafe or overstated SARIF: %s", b.String())
			}
			if tc.rule == "WM006" {
				for _, step := range analysis.RotatePlan(res, nil) {
					if strings.Contains(step.Action, "internet-wide") {
						t.Fatalf("overstated scope: %+v", step)
					}
				}
			}
			if strings.Contains(tc.condition, "private-policy-marker") {
				found = false
				for _, edge := range res.Edges {
					found = found || strings.Contains(edge.Reason, "private-policy-marker")
				}
				if !found {
					t.Fatal("local investigation details lost")
				}
			}
		})
	}
}
