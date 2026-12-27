package main

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	organization = "did:sov:rZs7hCpxcm3x6hhwfJjLm"
	repository   = "did:sov:9PutPmCrHtdcqkmKTc5cWd"
)

func load(t *testing.T, pattern string) []*credential {
	t.Helper()
	files, _ := filepath.Glob(pattern)
	slices.Sort(files)
	var credentials []*credential
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		vc, err := parseCredential(data)
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		credentials = append(credentials, vc)
	}
	if len(credentials) == 0 {
		t.Fatalf("no files for %s", pattern)
	}
	return credentials
}

func exampleRoles(t *testing.T) []role {
	var roles []role
	for _, vc := range load(t, "testdata/role/*/*.json") {
		roles = append(roles, roleOf(vc))
	}
	return roles
}

func exampleWallet(t *testing.T, provenance ...*credential) *wallet {
	return &wallet{organization: organization, self: repository, roles: exampleRoles(t), provenance: provenance}
}

func roleCredential(t *testing.T, issuer, name string) *credential {
	t.Helper()
	for _, r := range exampleRoles(t) {
		if r.issuer == issuer && r.role == name {
			return r.credential
		}
	}
	t.Fatalf("no example role credential from %s for %s", issuer, name)
	return nil
}

func withoutRole(roles []role, drop func(role) bool) []role {
	var kept []role
	for _, r := range roles {
		if !drop(r) {
			kept = append(kept, r)
		}
	}
	return kept
}

func testController(t *testing.T) *controller {
	data, err := os.ReadFile("testdata/provenance-v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	schema, err := compileSchema(defaultSchemaURL, data)
	if err != nil {
		t.Fatal(err)
	}
	return &controller{schema: schema, trustAnchor: organization, self: repository, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

func offer(t *testing.T, vc *credential, change func(document map[string]any)) *credential {
	t.Helper()
	var document map[string]any
	if err := json.Unmarshal(vc.raw, &document); err != nil {
		t.Fatal(err)
	}
	delete(document, "proof")
	if change != nil {
		change(document)
	}
	raw, _ := json.Marshal(document)
	offered, err := parseCredential(raw)
	if err != nil {
		t.Fatal(err)
	}
	return offered
}

func subject(document map[string]any) map[string]any {
	return document["credentialSubject"].(map[string]any)
}

func artifactOf(document map[string]any) map[string]any {
	return subject(document)["artifact"].(map[string]any)
}

func TestCredentialDigestsLinkTheExampleChain(t *testing.T) {
	chain := load(t, "testdata/provenance/*.json")
	for i := 1; i < len(chain); i++ {
		digest, err := credentialDigest(chain[i-1].raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := chain[i].Subject.PreviousCredential.CredentialDigest; got != digest {
			t.Errorf("%s: previousCredential %s, computed %s", chain[i].stepType(), got, digest)
		}
	}
}

func TestCanonicalJSON(t *testing.T) {
	cases := map[string]string{
		`{"b": 1, "a": [true, null, "x"]}`:  `{"a":[true,null,"x"],"b":1}`,
		`{"€": 1, "é": 2, "z": 3}`:          `{"z":3,"é":2,"€":1}`,
		`"<tab>\t</tab> \u001f \"q\" \\ /"`: `"<tab>\t</tab> \u001f \"q\" \\ /"`,
	}
	for in, want := range cases {
		got, err := canonicalJSON([]byte(in))
		if err != nil || string(got) != want {
			t.Errorf("%s: got %s (%v), want %s", in, got, err, want)
		}
	}
	if _, err := canonicalJSON([]byte(`{"a": 1.5}`)); err == nil {
		t.Error("a fractional number must be refused")
	}
}

func TestTheExampleRunIsAccepted(t *testing.T) {
	c := testController(t)
	chain := load(t, "testdata/provenance/*.json")
	w := exampleWallet(t)
	for _, vc := range chain {
		if err := c.checkOffer(w, offer(t, vc, nil), vc.Issuer); err != nil {
			t.Fatalf("%s rejected: %v", vc.stepType(), err)
		}
		w.provenance = append(w.provenance, vc)
	}
}

const peerRepository = "https://github.com/chain-of-trust-lab/app-peer"

func TestOffersThatAreRejected(t *testing.T) {
	c := testController(t)
	chain := load(t, "testdata/provenance/*.json")
	build, tester := chain[1].Issuer, chain[2].Issuer
	cases := []struct {
		name         string
		storedCount  int
		offeredIndex int
		sender       string
		change       func(map[string]any)
		reason       string
	}{
		{"sent by another agent", 1, 1, tester, nil, "not the agent that sent it"},
		{"issuer without the role", 1, 1, tester, func(d map[string]any) { d["issuer"] = tester }, "no registered Builder role"},
		{"skips a step", 1, 2, tester, nil, "must follow a PackageBuilt"},
		{"second first credential", 1, 0, chain[0].Issuer, nil, "already has credentials"},
		{"fork after a stored next", 2, 1, build, nil, "must follow a SourceCommitted"},
		{"wrong digest", 1, 1, build, func(d map[string]any) {
			subject(d)["previousCredential"].(map[string]any)["credentialDigest"] = "sha256:" + strings.Repeat("0", 64)
		}, "credentialDigest does not match"},
		{"other package tested", 2, 2, tester, func(d map[string]any) {
			artifactOf(d)["digest"] = "sha256:" + strings.Repeat("a", 64)
			artifactOf(d)["id"] = "pkg:maven/com.github.chain-of-trust-lab/app-verified@9.9.9"
		}, "same Package"},
		{"built from another commit", 1, 1, build, func(d map[string]any) {
			subject(d)["inputs"].([]any)[0].(map[string]any)["id"] = "urn:git:sha1:" + strings.Repeat("b", 40)
		}, "inputs must be exactly"},
		{"run of another target app", 0, 0, chain[0].Issuer, func(d map[string]any) {
			subject(d)["pipeline"].(map[string]any)["repository"] = peerRepository
		}, "role for " + peerRepository},
		{"other run", 1, 1, build, func(d map[string]any) {
			subject(d)["pipeline"].(map[string]any)["attempt"] = "2"
		}, "pipeline differs"},
		{"no test report", 2, 2, tester, func(d map[string]any) { delete(artifactOf(d), "test") }, "JSON Schema"},
		{"published image moved", 7, 7, chain[7].Issuer, func(d map[string]any) {
			artifactOf(d)["location"] = "ghcr.io/chain-of-trust-lab/app-verified@sha256:" + strings.Repeat("c", 64)
		}, "location of the ImagePublished must be carried forward"},
		{"deployed to another environment", 8, 8, chain[8].Issuer, func(d map[string]any) {
			artifactOf(d)["environment"] = "Staging"
		}, "environment of the DeploymentAuthorized must be carried forward"},
		{"deployed another image", 8, 8, chain[8].Issuer, func(d map[string]any) {
			artifactOf(d)["containerImage"] = "ghcr.io/chain-of-trust-lab/app-verified:other"
		}, "that was authorized"},
		{"undefined field", 1, 1, build, func(d map[string]any) { subject(d)["buildHost"] = "x" }, "JSON Schema"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := exampleWallet(t, chain[:tc.storedCount]...)
			err := c.checkOffer(w, offer(t, chain[tc.offeredIndex], tc.change), tc.sender)
			if err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("got %v, want an error with %q", err, tc.reason)
			}
		})
	}
}

func TestAnOfferNeedsTheWholeChainOfAuthority(t *testing.T) {
	c := testController(t)
	chain := load(t, "testdata/provenance/*.json")
	build := chain[1].Issuer
	cases := map[string]func(role) bool{
		"builder without the repository's role credential":   func(r role) bool { return r.holder == build && r.issuer == repository },
		"builder without the organization's role credential": func(r role) bool { return r.holder == build && r.issuer == organization },
		"repository without its own role credential":         func(r role) bool { return r.holder == repository },
	}
	for name, drop := range cases {
		t.Run(name, func(t *testing.T) {
			w := exampleWallet(t, chain[0])
			w.roles = withoutRole(w.roles, drop)
			err := c.checkOffer(w, offer(t, chain[1], nil), build)
			if err == nil || !strings.Contains(err.Error(), "no registered Builder role") {
				t.Fatalf("got %v, want an error about the Builder role", err)
			}
		})
	}
}

func TestOrderChainRefusesAFork(t *testing.T) {
	chain := load(t, "testdata/provenance/*.json")
	fork := offer(t, chain[1], func(d map[string]any) { d["id"] = "urn:uuid:00000000-0000-4000-8000-000000000000" })
	if _, err := orderChain([]*credential{chain[0], chain[1], fork}); err == nil {
		t.Fatal("a fork must be refused")
	}
	ordered, err := orderChain([]*credential{chain[2], chain[0], chain[1]})
	if err != nil || ordered[0] != chain[0] || ordered[2] != chain[2] {
		t.Fatalf("got %v", err)
	}
}

func TestDisclose(t *testing.T) {
	chain := load(t, "testdata/provenance/*.json")
	cases := []struct {
		name        string
		storedCount int
		requested   string
		roles       []string
		refused     bool
		want        int
	}{
		{"tester gets the package build", 2, "PackageBuilt", []string{"Tester"}, false, 1},
		{"builder gets the commit", 1, "SourceCommitted", []string{"Builder"}, false, 1},
		{"builder gets the published package", 4, "PackagePublished", []string{"Builder"}, false, 1},
		{"gatekeeper gets the published image", 7, "ImagePublished", []string{"Gatekeeper"}, false, 1},
		{"deployer gets the approved chain", 8, provenanceType, []string{"Deployer"}, false, 8},
		{"tester may not read the commit", 1, "SourceCommitted", []string{"Tester"}, true, 0},
		{"publisher may not read the package build", 2, "PackageBuilt", []string{"Publisher"}, true, 0},
		{"a stage may not read the whole chain", 8, provenanceType, []string{"Builder"}, true, 0},
		{"deployer before approval", 7, provenanceType, []string{"Deployer"}, true, 0},
		{"no role", 2, "PackageBuilt", nil, true, 0},
		{"predecessor no longer last", 3, "PackageBuilt", []string{"Tester"}, true, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := disclose(chain[:tc.storedCount], tc.requested, tc.roles)
			if tc.refused {
				if err == nil {
					t.Fatalf("disclosed %d credentials, want a refusal", len(got))
				}
				return
			}
			if err != nil || len(got) != tc.want {
				t.Fatalf("got %d (%v), want %d", len(got), err, tc.want)
			}
			if tc.want == 1 && got[0] != chain[tc.storedCount-1] {
				t.Fatal("disclosed the wrong credential")
			}
		})
	}
}

func TestStepPositionFollowsTheRunOrder(t *testing.T) {
	position := func(t string) int { return stepPosition(&credential{Types: []string{"VerifiableCredential", t}}) }
	if got := position("SourceCommitted"); got != 0 {
		t.Errorf("SourceCommitted at %d, want 0", got)
	}
	if got := position("DeploymentReleased"); got != 8 {
		t.Errorf("DeploymentReleased at %d, want 8", got)
	}
	if got := position("SomethingElse"); got != len(steps) {
		t.Errorf("an unknown type at %d, want %d", got, len(steps))
	}
	if got := stepPosition(nil); got != len(steps) {
		t.Errorf("no credential at %d, want %d", got, len(steps))
	}
}

func TestARejectionIsOnePermanentVerdictPerCommit(t *testing.T) {
	c := testController(t)
	committed := load(t, "testdata/provenance/*.json")[0]
	rejected := load(t, "testdata/rejected/*.json")[0]
	nextRun := func(d map[string]any) {
		p := subject(d)["pipeline"].(map[string]any)
		p["attempt"] = "2"
		p["location"] = strings.Replace(p["location"].(string), "/attempts/1", "/attempts/2", 1)
	}
	cases := []struct {
		name    string
		stored  *credential
		offered *credential
		reason  string
	}{
		{"a new commit is rejected", nil, rejected, ""},
		{"a rejected commit is rejected again in another run", rejected, offer(t, rejected, nextRun), ""},
		{"a rejected commit is attested", rejected, offer(t, committed, nextRun), "already has a SourceRejected"},
		{"an attested commit is rejected", committed, offer(t, rejected, nextRun), "already has a SourceCommitted"},
		{"an attested run is rejected", committed, rejected, "already has credentials"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := exampleWallet(t)
			if tc.stored != nil {
				w.provenance = []*credential{tc.stored}
			}
			err := c.checkOffer(w, offer(t, tc.offered, nil), tc.offered.Issuer)
			if tc.reason == "" && err != nil || tc.reason != "" && (err == nil || !strings.Contains(err.Error(), tc.reason)) {
				t.Fatalf("got %v, want %q", err, tc.reason)
			}
		})
	}
}

func TestNothingFollowsARejection(t *testing.T) {
	c := testController(t)
	chain := load(t, "testdata/provenance/*.json")
	rejected := load(t, "testdata/rejected/*.json")[0]
	err := c.checkOffer(exampleWallet(t, rejected), offer(t, chain[1], nil), chain[1].Issuer)
	if err == nil || !strings.Contains(err.Error(), "must follow a SourceCommitted") {
		t.Fatalf("got %v", err)
	}
}

func TestARejectionIsFoundByItsCommit(t *testing.T) {
	rejected := load(t, "testdata/rejected/*.json")[0]
	w := exampleWallet(t, rejected)
	got, err := w.requestedChain(sourceRejected, "", rejected.commit())
	if err != nil || len(got) != 1 || got[0] != rejected {
		t.Fatalf("got %d (%v)", len(got), err)
	}
	if _, err := w.requestedChain(sourceRejected, "", "urn:git:sha1:"+strings.Repeat("0", 40)); !errors.Is(err, errNotRejected) {
		t.Fatalf("got %v, want errNotRejected", err)
	}
	if _, err := disclose(got, sourceRejected, []string{"Builder"}); err != nil {
		t.Fatal(err)
	}
}
