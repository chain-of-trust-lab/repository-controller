package main

import (
	"fmt"
	"slices"
)

var disclosableTo = map[string][]string{
	"Builder":    {"SourceCommitted", "SourceRejected", "PackagePublished"},
	"Tester":     {"PackageBuilt", "ImageBuilt"},
	"Publisher":  {"PackageTested", "ImageTested"},
	"Gatekeeper": {"ImagePublished"},
}

const deployer = "Deployer"

func disclose(chain []*credential, requested string, verifierRoles []string) ([]*credential, error) {
	if len(chain) == 0 {
		return nil, fmt.Errorf("the run has no credentials")
	}
	last := chain[len(chain)-1]
	if requested == provenanceType {
		if !slices.Contains(verifierRoles, deployer) {
			return nil, fmt.Errorf("only a %s may receive the whole Chain of Provenance", deployer)
		}
		if last.stepType() != "DeploymentAuthorized" {
			return nil, fmt.Errorf("the run is at %s, not approved yet", last.stepType())
		}
		return chain, nil
	}
	allowed := false
	for _, r := range verifierRoles {
		allowed = allowed || slices.Contains(disclosableTo[r], requested)
	}
	if !allowed {
		return nil, fmt.Errorf("the verifier's roles %v may not receive a %s", verifierRoles, requested)
	}
	if last.stepType() != requested {
		return nil, fmt.Errorf("the run is at %s, not at %s", last.stepType(), requested)
	}
	return []*credential{last}, nil
}
