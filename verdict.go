package main

import (
	"errors"
	"fmt"
)

const (
	sourceCommitted = "SourceCommitted"
	sourceRejected  = "SourceRejected"
)

var errNotRejected = errors.New("the commit is not rejected")

var oppositeVerdict = map[string]string{sourceCommitted: sourceRejected, sourceRejected: sourceCommitted}

func (w *wallet) verdict(verdict, commit, repository string) *credential {
	var first *credential
	for _, vc := range w.provenance {
		if vc.stepType() == verdict && vc.commit() == commit && vc.Subject.Pipeline != nil && vc.Subject.Pipeline.Repository == repository &&
			(first == nil || vc.IssuanceDate < first.IssuanceDate) {
			first = vc
		}
	}
	return first
}

func (c *credential) commit() string {
	if c.Subject.Artifact == nil {
		return ""
	}
	return c.Subject.Artifact.ID
}

func (c *credential) verdictKey() string {
	if oppositeVerdict[c.stepType()] == "" || c.Subject.Pipeline == nil || c.commit() == "" {
		return ""
	}
	return c.Subject.Pipeline.Repository + " " + c.commit()
}

func checkVerdict(w *wallet, offered *credential) error {
	opposite := oppositeVerdict[offered.stepType()]
	if opposite == "" {
		return nil
	}
	if earlier := w.verdict(opposite, offered.commit(), offered.Subject.Pipeline.Repository); earlier != nil {
		return fmt.Errorf("the commit %s already has a %s, %s: a %s is refused", offered.commit(), opposite, earlier.ID, offered.stepType())
	}
	return nil
}
