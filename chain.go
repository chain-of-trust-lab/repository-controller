package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
)

const (
	contextBase    = "https://chain-of-trust-lab.github.io/contexts"
	provenanceType = "ProvenanceCredential"
	roleType       = "RoleCredential"
)

type step struct {
	role       string
	follows    string
	artifact   string
	namesInput bool
}

var steps = map[string]step{
	"SourceCommitted":      {role: "AuthorizedMaintainer", artifact: "SourceRevision"},
	"SourceRejected":       {role: "AuthorizedMaintainer", artifact: "SourceRevision"},
	"PackageBuilt":         {role: "Builder", follows: "SourceCommitted", artifact: "Package", namesInput: true},
	"PackageTested":        {role: "Tester", follows: "PackageBuilt", artifact: "Package"},
	"PackagePublished":     {role: "Publisher", follows: "PackageTested", artifact: "Package"},
	"ImageBuilt":           {role: "Builder", follows: "PackagePublished", artifact: "Image", namesInput: true},
	"ImageTested":          {role: "Tester", follows: "ImageBuilt", artifact: "Image"},
	"ImagePublished":       {role: "Publisher", follows: "ImageTested", artifact: "Image"},
	"DeploymentAuthorized": {role: "Gatekeeper", follows: "ImagePublished", artifact: "Image"},
	"DeploymentReleased":   {role: "Deployer", follows: "DeploymentAuthorized", artifact: "Image"},
}

type testReport struct {
	Name   string `json:"name"`
	Result string `json:"result"`
	Digest string `json:"digest"`
}

type artifact struct {
	ID             string      `json:"id"`
	Type           string      `json:"type"`
	Digest         string      `json:"digest"`
	Registry       string      `json:"registry"`
	Location       string      `json:"location"`
	Reason         string      `json:"reason"`
	Test           *testReport `json:"test"`
	Decision       string      `json:"decision"`
	Environment    string      `json:"environment"`
	Resource       string      `json:"resource"`
	DeployedAt     string      `json:"deployedAt"`
	ContainerImage string      `json:"containerImage"`
}

func (a artifact) sameAs(b artifact) bool {
	if (a.Test == nil) != (b.Test == nil) || (a.Test != nil && *a.Test != *b.Test) {
		return false
	}
	a.Test, b.Test = nil, nil
	return a == b
}

func (a artifact) sameIdentity(b artifact) bool {
	return a.ID == b.ID && a.Type == b.Type && a.Digest == b.Digest
}

func (a artifact) carriedBy(next artifact) string {
	for _, f := range []struct{ name, last, next string }{
		{"registry", a.Registry, next.Registry},
		{"location", a.Location, next.Location},
		{"decision", a.Decision, next.Decision},
		{"environment", a.Environment, next.Environment},
	} {
		if f.last != "" && f.last != f.next {
			return f.name
		}
	}
	return ""
}

type pipeline struct {
	ID         string `json:"id"`
	Repository string `json:"repository"`
	Location   string `json:"location"`
	Attempt    string `json:"attempt"`
	Job        struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"job"`
	Workflow struct {
		Filename string `json:"filename"`
		Digest   string `json:"digest"`
	} `json:"workflow"`
}

func (p pipeline) sameRun(o pipeline) bool {
	return p.ID == o.ID && p.Repository == o.Repository && p.Location == o.Location && p.Attempt == o.Attempt &&
		p.Workflow == o.Workflow
}

type link struct {
	ID               string `json:"id"`
	CredentialDigest string `json:"credentialDigest"`
}

type credential struct {
	raw          json.RawMessage
	ID           string
	Types        []string
	Issuer       string
	IssuanceDate string
	Subject      struct {
		ID                 string     `json:"id"`
		Role               string     `json:"role"`
		Scope              string     `json:"scope"`
		Name               string     `json:"name"`
		Artifact           *artifact  `json:"artifact"`
		Inputs             []artifact `json:"inputs"`
		PreviousCredential *link      `json:"previousCredential"`
		Pipeline           *pipeline  `json:"pipeline"`
	}
	Proof struct {
		VerificationMethod string `json:"verificationMethod"`
	}
}

func parseCredential(raw json.RawMessage) (*credential, error) {
	var doc struct {
		ID           string          `json:"id"`
		Type         json.RawMessage `json:"type"`
		Issuer       json.RawMessage `json:"issuer"`
		IssuanceDate string          `json:"issuanceDate"`
		Subject      json.RawMessage `json:"credentialSubject"`
		Proof        json.RawMessage `json:"proof"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("not a credential: %w", err)
	}
	c := &credential{raw: raw, ID: doc.ID, IssuanceDate: doc.IssuanceDate}
	var err error
	if c.Types, err = oneOrMany(doc.Type); err != nil {
		return nil, fmt.Errorf("type: %w", err)
	}
	if c.Issuer, err = idOf(doc.Issuer); err != nil {
		return nil, fmt.Errorf("issuer: %w", err)
	}
	if err := json.Unmarshal(doc.Subject, &c.Subject); err != nil {
		return nil, fmt.Errorf("credentialSubject: %w", err)
	}
	if len(doc.Proof) > 0 {
		_ = json.Unmarshal(doc.Proof, &c.Proof)
	}
	return c, nil
}

func oneOrMany(raw json.RawMessage) ([]string, error) {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return []string{one}, nil
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err != nil {
		return nil, errors.New("expected a string or a list of strings")
	}
	return many, nil
}

func idOf(raw json.RawMessage) (string, error) {
	var id string
	if json.Unmarshal(raw, &id) == nil {
		return id, nil
	}
	var object struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(raw, &object); err != nil || object.ID == "" {
		return "", errors.New("expected a DID or an object with an id")
	}
	return object.ID, nil
}

func (c *credential) is(t string) bool { return slices.Contains(c.Types, t) }

func (c *credential) stepType() string {
	found := ""
	for _, t := range c.Types {
		if _, ok := steps[t]; ok {
			if found != "" {
				return ""
			}
			found = t
		}
	}
	return found
}

func (c *credential) run() string {
	if c.Subject.Pipeline == nil {
		return ""
	}
	return c.Subject.Pipeline.Location
}

func orderChain(run []*credential) ([]*credential, error) {
	next := map[string]*credential{}
	var first *credential
	for _, c := range run {
		if c.Subject.PreviousCredential == nil {
			if first != nil {
				return nil, errors.New("the run has two first credentials")
			}
			first = c
			continue
		}
		if next[c.Subject.PreviousCredential.ID] != nil {
			return nil, fmt.Errorf("two credentials follow %s", c.Subject.PreviousCredential.ID)
		}
		next[c.Subject.PreviousCredential.ID] = c
	}
	if first == nil {
		if len(run) == 0 {
			return nil, nil
		}
		return nil, errors.New("the run has no first credential")
	}
	ordered := []*credential{first}
	for c := next[first.ID]; c != nil; c = next[c.ID] {
		ordered = append(ordered, c)
	}
	if len(ordered) != len(run) {
		return nil, errors.New("the run's credentials are not one linked chain")
	}
	return ordered, nil
}

func checkNext(chain []*credential, offered *credential) error {
	t := offered.stepType()
	rule, ok := steps[t]
	if !ok {
		return errors.New("not a provenance step credential")
	}
	if offered.Subject.Pipeline == nil {
		return errors.New("no pipeline")
	}
	if offered.Subject.Artifact == nil {
		return errors.New("no artifact")
	}
	if offered.Subject.Artifact.Type != rule.artifact {
		return fmt.Errorf("a %s must be about a %s, not a %s", t, rule.artifact, offered.Subject.Artifact.Type)
	}
	if rule.follows == "" {
		if len(chain) > 0 {
			return fmt.Errorf("the run %s already has credentials: a %s must be the first", offered.run(), t)
		}
		return nil
	}
	if len(chain) == 0 {
		return fmt.Errorf("the run %s has no credentials yet: a %s must follow a %s", offered.run(), t, rule.follows)
	}
	last := chain[len(chain)-1]
	if last.stepType() != rule.follows {
		return fmt.Errorf("a %s must follow a %s, but the run's last credential is a %s", t, rule.follows, last.stepType())
	}
	previous := offered.Subject.PreviousCredential
	if previous == nil || previous.ID != last.ID {
		return fmt.Errorf("previousCredential must be the run's last credential %s", last.ID)
	}
	digest, err := credentialDigest(last.raw)
	if err != nil {
		return err
	}
	if previous.CredentialDigest != digest {
		return fmt.Errorf("previousCredential.credentialDigest does not match %s", last.ID)
	}
	if !offered.Subject.Pipeline.sameRun(*chain[0].Subject.Pipeline) {
		return errors.New("pipeline differs from the run's first credential")
	}
	if offered.IssuanceDate < last.IssuanceDate {
		return errors.New("issued before the run's last credential")
	}
	offeredArtifact, lastArtifact := *offered.Subject.Artifact, *last.Subject.Artifact
	if rule.namesInput {
		if len(offered.Subject.Inputs) != 1 || !offered.Subject.Inputs[0].sameAs(lastArtifact) {
			return fmt.Errorf("inputs must be exactly the %s's %s", last.stepType(), lastArtifact.Type)
		}
		if offeredArtifact.ID == lastArtifact.ID || offeredArtifact.Digest == lastArtifact.Digest {
			return errors.New("a build must produce a new artifact")
		}
		return nil
	}
	if !offeredArtifact.sameIdentity(lastArtifact) {
		return fmt.Errorf("the artifact must be the same %s as in the %s", rule.artifact, last.stepType())
	}
	if field := lastArtifact.carriedBy(offeredArtifact); field != "" {
		return fmt.Errorf("the %s of the %s must be carried forward unchanged", field, last.stepType())
	}
	if t == "DeploymentReleased" && offeredArtifact.ContainerImage != lastArtifact.ID {
		return fmt.Errorf("the container image %q is not the image %q that was authorized", offeredArtifact.ContainerImage, lastArtifact.ID)
	}
	return nil
}

type role struct {
	issuer     string
	holder     string
	role       string
	scope      string
	credential *credential
}

func roleOf(vc *credential) role {
	return role{issuer: vc.Issuer, holder: vc.Subject.ID, role: vc.Subject.Role, scope: vc.Subject.Scope, credential: vc}
}
