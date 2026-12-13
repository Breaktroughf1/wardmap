package analysis

import (
	"testing"
	"time"

	"github.com/Breaktroughf1/wardmap/internal/model"
)

func snap() *model.Snapshot {
	return &model.Snapshot{
		SchemaVersion: 1,
		OrgSecrets: []model.OrgSecret{
			{Name: "NPM_TOKEN", Visibility: "all", UpdatedAt: time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)},
			{Name: "SELECTED", Visibility: "selected", SelectedRepos: []string{"web"}},
		},
		Repos: []model.Repo{{
			FullName: "acme/api", DefaultBranch: "main", Private: true,
			ProtectedBranches: []string{"main"},
			Secrets:           []model.Secret{{Name: "AWS_SECRET_ACCESS_KEY"}},
			Environments: []model.Environment{
				{Name: "prod", RequiredReviewers: true, BranchPolicy: "protected", Secrets: []model.Secret{{Name: "DB_URL"}}},
				{Name: "dev", BranchPolicy: "all", Secrets: []model.Secret{{Name: "DEV_KEY"}}},
			},
		}},
		AWSRoles: []model.AWSRole{
			{ARN: "arn:aws:iam::1:role/prod", TrustPolicy: map[string]any{"Statement": []any{map[string]any{
				"Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity",
				"Principal": map[string]any{"Federated": "arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com"},
				"Condition": map[string]any{"StringEquals": map[string]any{
					"token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
					"token.actions.githubusercontent.com:sub": "repo:acme/api:environment:prod"}}}}}},
			{ARN: "arn:aws:iam::1:role/broad", TrustPolicy: map[string]any{"Statement": []any{map[string]any{
				"Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity",
				"Principal": map[string]any{"Federated": "arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com"},
				"Condition": map[string]any{"StringLike": map[string]any{
					"token.actions.githubusercontent.com:sub": "repo:acme/*"}}}}}},
			{ARN: "arn:aws:iam::1:role/backdoor", TrustPolicy: map[string]any{"Statement": []any{map[string]any{
				"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": map[string]any{"AWS": "*"}}}}},
		},
		AzureFICs: []model.AzureFIC{{AppID: "app1", Name: "wfx-ci-1a2b", Issuer: "https://token.actions.githubusercontent.com", Subject: "repo:acme/api:ref:refs/heads/x"}},
	}
}

func rules(r Result) map[string]int {
	m := map[string]int{}
	for _, f := range r.Findings {
		m[f.RuleID]++
	}
	return m
}

func TestAnalyze(t *testing.T) {
	r := Analyze(snap(), Options{Now: time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC)})
	got := rules(r)
	for _, want := range []string{"WM001", "WM002", "WM003", "WM004", "WM005", "WM007", "WM010", "WM011", "WM012"} {
		if got[want] == 0 {
			t.Errorf("expected rule %s to fire; got %v", want, got)
		}
	}
	if got["WM006"] != 0 {
		t.Errorf("no role trusts external repos; got WM006")
	}
	reach := map[string]string{}
	for _, e := range r.Edges {
		reach[e.To] = e.Verdict
	}
	if reach["aws-role:arn:aws:iam::1:role/prod"] != "" {
		t.Error("gated prod role must not be reachable")
	}
	if reach["aws-role:arn:aws:iam::1:role/broad"] != "reachable" {
		t.Error("org-wide role must be reachable")
	}
	if reach["secret:acme/api/env/prod/DB_URL"] != "gated" || reach["secret:acme/api/env/dev/DEV_KEY"] != "reachable" {
		t.Errorf("environment gating wrong: %v", reach)
	}
	if reach["secret:org/SELECTED"] != "" {
		t.Error("selected org secret should not reach acme/api")
	}
	plan := RotatePlan(r, []string{"acme/api"})
	if len(plan) == 0 || plan[0].Phase != "persistence" {
		t.Fatalf("rotation plan should start with cloud trust: %+v", plan)
	}
}

func TestNegatedContainsExternalReach(t *testing.T) {
	for _, repos := range [][]model.Repo{nil, {{FullName: "acme/staging"}}} {
		s := &model.Snapshot{
			SchemaVersion: 1, Repos: repos,
			GCPProviders: []model.GCPProvider{{
				Name: "github", IssuerURI: model.GitHubIssuer,
				AttributeCondition: "!(assertion.repository.contains('staging'))",
			}},
		}
		r := Analyze(s, Options{})
		if rules(r)["WM006"] != 1 {
			t.Fatalf("repos=%v: external repositories can avoid 'staging'; findings=%v", repos, r.Findings)
		}
		found := false
		for _, e := range r.Edges {
			if e.From == ExternalActor && e.To == "gcp-provider:github" && e.Verdict == "reachable" {
				found = true
			}
		}
		if !found {
			t.Fatalf("repos=%v: missing external reach edge", repos)
		}
	}
}

func TestUnknownContainsExternalReach(t *testing.T) {
	for _, repos := range [][]model.Repo{nil, {{FullName: "acme/api"}}} {
		s := &model.Snapshot{SchemaVersion: 1, Repos: repos,
			GCPProviders: []model.GCPProvider{{Name: "github", IssuerURI: model.GitHubIssuer,
				AttributeCondition: "assertion.repository.contains('*')"}}}
		r := Analyze(s, Options{})
		if rules(r)["WM014"] != 1 || rules(r)["WM006"] != 0 {
			t.Fatalf("repos=%v: uncertainty must be reported without claiming reachability: %v", repos, r.Findings)
		}
		found := false
		for _, e := range r.Edges {
			if e.From == ExternalActor && e.To == "gcp-provider:github" && e.Verdict == "needs-review" {
				found = true
			}
		}
		if !found {
			t.Fatalf("repos=%v: missing external uncertainty edge", repos)
		}
	}
}

func TestTokenAndKeySecrets(t *testing.T) {
	s := &model.Snapshot{Repos: []model.Repo{
		{FullName: "o/app", Branches: []string{"main"}, Secrets: []model.Secret{
			{Name: "LYNX_SYNC_PAT"}, {Name: "GHCR_PAT"}, {Name: "GH_TOKEN"}, {Name: "EC2_SSH_KEY"},
			{Name: "DEPLOY_SSH_PRIVATE_KEY"}, {Name: "SLACK_WEBHOOK"}, {Name: "PATH_PREFIX"}, {Name: "NPM_TOKEN"},
		}},
		{FullName: "o/empty"},
	}}
	got := map[string][]string{}
	for _, f := range Analyze(s, Options{}).Findings {
		got[f.RuleID] = append(got[f.RuleID], f.Key)
	}
	if len(got["WM019"]) != 3 {
		t.Errorf("want LYNX_SYNC_PAT, GHCR_PAT and GH_TOKEN flagged as PATs, got %v", got["WM019"])
	}
	if len(got["WM011"]) != 2 {
		t.Errorf("want two SSH keys flagged, got %v", got["WM011"])
	}
	for _, k := range got["WM016"] {
		if k == "o/empty/branches" {
			t.Error("empty repository should not get a branch-protection notice")
		}
	}
}

func TestFingerprintStable(t *testing.T) {
	a := Analyze(snap(), Options{})
	b := Analyze(snap(), Options{})
	if len(a.Findings) != len(b.Findings) {
		t.Fatal("non-deterministic")
	}
	for i := range a.Findings {
		if a.Findings[i].Fingerprint != b.Findings[i].Fingerprint {
			t.Fatal("fingerprints unstable")
		}
	}
}

func TestUnknownTemplateFailsClosed(t *testing.T) {
	s := snap()
	s.Repos[0].OIDCSubTemplateUnknown = true
	s.AWSRoles = append(s.AWSRoles, model.AWSRole{ARN: "arn:aws:iam::1:role/custom", TrustPolicy: map[string]any{"Statement": []any{map[string]any{
		"Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity",
		"Principal": map[string]any{"Federated": "arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com"},
		"Condition": map[string]any{"StringEquals": map[string]any{
			"token.actions.githubusercontent.com:sub": "repository_owner_id:9:repo:acme/api:context:ref:refs/heads/x"}}}}}})
	var hit *Finding
	res := Analyze(s, Options{})
	for i, f := range res.Findings {
		if f.RuleID == "WM014" && f.Key == "acme/api|aws-role:arn:aws:iam::1:role/custom" {
			hit = &res.Findings[i]
		}
	}
	if hit == nil || hit.Severity != High {
		t.Fatalf("trust for an unreadable custom template must be a HIGH needs-review finding, got %+v", hit)
	}
}

func TestWorkflowRunTrust(t *testing.T) {
	job := []model.Job{{ID: "publish", IDTokenWrite: true}}
	mk := func(sources []string, srcTriggers []string) *model.Snapshot {
		return &model.Snapshot{Repos: []model.Repo{{FullName: "o/r", Branches: []string{"main"}, Workflows: []model.Workflow{
			{Path: ".github/workflows/release.yml", Name: "release", Triggers: srcTriggers},
			{Path: ".github/workflows/packages.yml", Name: "packages", Triggers: []string{"workflow_run"}, RunSources: sources, Jobs: job},
		}}}}
	}
	count := func(s *model.Snapshot) int {
		n := 0
		for _, f := range Analyze(s, Options{}).Findings {
			if f.RuleID == "WM008" {
				n++
			}
		}
		return n
	}
	if n := count(mk([]string{"release"}, []string{"push"})); n != 0 {
		t.Errorf("workflow_run from a tag-push-only workflow is trusted, got %d WM008", n)
	}
	if n := count(mk([]string{"release"}, []string{"push", "pull_request"})); n != 1 {
		t.Errorf("workflow_run from a pull_request workflow is untrusted, got %d", n)
	}
	if n := count(mk([]string{"missing"}, []string{"push"})); n != 1 {
		t.Errorf("an unresolvable source must fail safe, got %d", n)
	}
	if n := count(mk(nil, []string{"push"})); n != 1 {
		t.Errorf("workflow_run without sources must fail safe, got %d", n)
	}
}

func TestWeakBranchProtection(t *testing.T) {
	base := func() *model.Snapshot {
		return &model.Snapshot{Repos: []model.Repo{{FullName: "acme/api", DefaultBranch: "main", Branches: []string{"main"},
			Secrets:      []model.Secret{{Name: "X"}},
			Environments: []model.Environment{{Name: "prod", BranchPolicy: "protected", Secrets: []model.Secret{{Name: "DB"}}}}}},
			AWSRoles: []model.AWSRole{{ARN: "arn:aws:iam::1:role/main", TrustPolicy: map[string]any{"Statement": []any{map[string]any{
				"Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity",
				"Principal": map[string]any{"Federated": "arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com"},
				"Condition": map[string]any{"StringEquals": map[string]any{"token.actions.githubusercontent.com:sub": "repo:acme/api:ref:refs/heads/main"}}}}}}}}
	}
	reach := func(s *model.Snapshot) (map[string]string, map[string]int) {
		r := Analyze(s, Options{})
		m := map[string]string{}
		for _, e := range r.Edges {
			m[e.To] = e.Verdict
		}
		return m, rules(r)
	}
	strong := base()
	strong.Repos[0].ProtectedBranches = []string{"main"}
	m, got := reach(strong)
	if m["aws-role:arn:aws:iam::1:role/main"] != "" || m["secret:acme/api/env/prod/DB"] != "gated" || got["WM020"] != 0 {
		t.Errorf("review-protected main: role unreachable, env gated, no WM020: %v %v", m, got)
	}
	weak := base()
	weak.Repos[0].WeakProtected = []string{"main"}
	m, got = reach(weak)
	if m["aws-role:arn:aws:iam::1:role/main"] != "reachable" || m["secret:acme/api/env/prod/DB"] != "reachable" || got["WM020"] != 1 {
		t.Errorf("weakly protected main: role and env must be reachable, WM020 raised: %v %v", m, got)
	}
	none := base()
	if _, got = reach(none); got["WM020"] != 1 {
		t.Errorf("unprotected main must raise WM020: %v", got)
	}
}
