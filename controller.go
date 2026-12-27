package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

const (
	provenancePrefix       = contextBase + "/provenance/v1#"
	roleURI                = contextBase + "/role/v1#" + roleType
	runPath                = "$.credentialSubject.pipeline.location"
	commitPath             = "$.credentialSubject.artifact.id"
	custodianRole          = "ReleaseCustodian"
	organizationDescriptor = "organization"
	repositoryDescriptor   = "repository"
	roleProofType          = "Ed25519Signature2018"
)

var errChanged = errors.New("the wallet changed")

type controller struct {
	agent       *acapy
	schema      *jsonschema.Schema
	trustAnchor string
	self        string
	log         *slog.Logger
}

type wallet struct {
	organization string
	self         string
	roles        []role
	provenance   []*credential
	recordIDs    map[*credential]string
}

func (c *controller) readWallet(ctx context.Context) (*wallet, error) {
	stored, err := c.agent.w3cCredentials(ctx)
	if err != nil {
		return nil, err
	}
	w := &wallet{organization: c.trustAnchor, self: c.self, recordIDs: map[*credential]string{}}
	for _, s := range stored {
		vc, err := parseCredential(s.Value)
		if err != nil {
			c.log.Warn("skipping an unreadable credential in the wallet", "record", s.RecordID, "error", err)
			continue
		}
		w.recordIDs[vc] = s.RecordID
		switch {
		case vc.is(roleType) && (vc.Issuer == c.trustAnchor || vc.Issuer == c.self):
			w.roles = append(w.roles, roleOf(vc))
		case vc.is(provenanceType):
			w.provenance = append(w.provenance, vc)
		}
	}
	return w, nil
}

func (w *wallet) run(id string) []*credential {
	var run []*credential
	for _, vc := range w.provenance {
		if vc.run() == id {
			run = append(run, vc)
		}
	}
	return run
}

func (w *wallet) custodian() (role, bool) {
	for _, r := range w.roles {
		if r.issuer == w.organization && r.holder == w.self && r.role == custodianRole && r.scope != "" {
			return r, true
		}
	}
	return role{}, false
}

type authority struct {
	organization role
	repository   role
}

func (w *wallet) authority(holder, name, repository string) (authority, bool) {
	if custodian, ok := w.custodian(); !ok || custodian.scope != repository {
		return authority{}, false
	}
	var a authority
	var fromOrganization, fromRepository bool
	for _, r := range w.roles {
		if r.holder != holder || r.role != name {
			continue
		}
		switch {
		case r.issuer == w.organization && r.scope == "":
			a.organization, fromOrganization = r, true
		case r.issuer == w.self && r.scope == repository:
			a.repository, fromRepository = r, true
		}
	}
	return a, fromOrganization && fromRepository
}

func (w *wallet) rolesOf(holder, repository string) []string {
	var names []string
	for _, r := range w.roles {
		if _, ok := w.authority(holder, r.role, repository); ok && r.holder == holder && !slices.Contains(names, r.role) {
			names = append(names, r.role)
		}
	}
	return names
}

func (w *wallet) registered(holder string) bool {
	custodian, ok := w.custodian()
	return ok && len(w.rolesOf(holder, custodian.scope)) > 0
}

func (c *controller) pass(ctx context.Context) error {
	if c.self == "" {
		self, err := c.agent.publicDID(ctx)
		if err != nil {
			return err
		}
		c.self = self
	}
	w, err := c.readWallet(ctx)
	if err != nil {
		return err
	}
	connections, err := c.agent.connections(ctx)
	if err != nil {
		return err
	}
	senders := map[string]string{}
	for _, conn := range connections {
		senders[conn.ID] = conn.sender()
	}

	if _, ok := w.custodian(); !ok {
		c.log.Info("waiting for the repository's own role credential from the organization", "organization", c.trustAnchor)
		return nil
	}
	if err := c.registerRoles(ctx, w, connections); err != nil {
		return wrap("role registration", err)
	}
	if err := c.decideOffers(ctx, w, senders); err != nil {
		return wrap("credential offers", err)
	}
	if err := c.answerRequests(ctx, w, senders); err != nil {
		return wrap("presentation requests", err)
	}
	return nil
}

func wrap(what string, err error) error {
	if errors.Is(err, errChanged) {
		return err
	}
	return fmt.Errorf("%s: %w", what, err)
}

func (c *controller) registerRoles(ctx context.Context, w *wallet, connections []connection) error {
	received, err := c.agent.presentationExchanges(ctx, "verifier", "presentation-received")
	if err != nil {
		return err
	}
	for _, exchange := range received {
		conn, err := c.agent.connection(ctx, exchange.ConnectionID)
		if err != nil {
			return err
		}
		if err := c.registerRole(ctx, w, exchange, conn.sender()); err != nil {
			c.log.Warn("role not registered", "agent", conn.sender(), "reason", err)
			_ = c.agent.presentationAction(ctx, exchange.ID, "problem-report", map[string]string{"description": err.Error()}, nil)
			continue
		}
		return errChanged
	}

	pending := map[string]bool{}
	waiting, err := c.agent.presentationExchanges(ctx, "verifier", "request-sent")
	if err != nil {
		return err
	}
	for _, exchange := range waiting {
		pending[exchange.ConnectionID] = true
	}
	for _, conn := range connections {
		sender := conn.sender()
		if !conn.active() || sender == "" || sender == c.trustAnchor || sender == c.self || pending[conn.ID] {
			continue
		}
		if w.registered(sender) {
			continue
		}
		if err := c.agent.requestPresentation(ctx, conn.ID, c.roleRequest()); err != nil {
			return err
		}
		c.log.Info("asked for a role credential", "agent", sender)
	}
	return nil
}

// ACA-Py 1.6.2 fails with a 500 on an input descriptor without constraints.fields, so the issuer field is also what
// makes the request answerable.
func (c *controller) roleRequest() map[string]any {
	descriptor := func(id, issuer string) map[string]any {
		return map[string]any{
			"id":     id,
			"schema": []any{map[string]any{"uri": roleURI}},
			"constraints": map[string]any{
				"fields": []any{map[string]any{
					"path":   []any{"$.issuer"},
					"filter": map[string]any{"type": "string", "const": issuer},
				}},
			},
		}
	}
	return map[string]any{
		"options": map[string]any{"challenge": newID(), "domain": "repository-controller"},
		"presentation_definition": map[string]any{
			"id":     newID(),
			"format": map[string]any{"ldp_vp": map[string]any{"proof_type": []any{roleProofType}}},
			"input_descriptors": []any{
				descriptor(organizationDescriptor, c.trustAnchor),
				descriptor(repositoryDescriptor, c.self),
			},
		},
	}
}

type signedPresentation struct {
	Credentials []json.RawMessage `json:"verifiableCredential"`
	Proof       struct {
		VerificationMethod string `json:"verificationMethod"`
	} `json:"proof"`
}

func (p signedPresentation) signedBy(did string) bool {
	return strings.HasPrefix(p.Proof.VerificationMethod, did+"#")
}

func (c *controller) registerRole(ctx context.Context, w *wallet, exchange presentationExchange, sender string) error {
	if sender == "" {
		return errors.New("the agent did not connect with a public DID")
	}
	var verified presentationExchange
	if err := c.agent.presentationAction(ctx, exchange.ID, "verify-presentation", nil, &verified); err != nil {
		return err
	}
	if verified.Verified != "true" {
		return errors.New("the presentation does not verify")
	}
	var presentation signedPresentation
	if err := json.Unmarshal(verified.ByFormat.Presentation.DIF, &presentation); err != nil {
		return fmt.Errorf("unreadable presentation: %w", err)
	}
	if !presentation.signedBy(sender) {
		return fmt.Errorf("the presentation is not signed by %s", sender)
	}
	custodian, _ := w.custodian()
	pair := map[string]*credential{}
	for _, raw := range presentation.Credentials {
		vc, err := parseCredential(raw)
		if err != nil {
			return err
		}
		if !vc.is(roleType) || vc.Subject.ID != sender || vc.Subject.Role == "" {
			return fmt.Errorf("not a role credential for %s", sender)
		}
		switch vc.Issuer {
		case c.trustAnchor:
			if vc.Subject.Scope != "" {
				return fmt.Errorf("the organization's role credential names the repository %s, but it must name none", vc.Subject.Scope)
			}
		case c.self:
			if vc.Subject.Scope != custodian.scope {
				return fmt.Errorf("the repository's role credential has the scope %q, not %s", vc.Subject.Scope, custodian.scope)
			}
		default:
			return fmt.Errorf("not a role credential from the organization %s or this repository %s for %s", c.trustAnchor, c.self, sender)
		}
		if pair[vc.Issuer] != nil {
			return fmt.Errorf("two role credentials from %s", vc.Issuer)
		}
		pair[vc.Issuer] = vc
	}
	organization, repository := pair[c.trustAnchor], pair[c.self]
	if organization == nil || repository == nil {
		return fmt.Errorf("the presentation must hold one role credential from %s and one from %s", c.trustAnchor, c.self)
	}
	if organization.Subject.Role != repository.Subject.Role {
		return fmt.Errorf("the organization grants %s, but the repository grants %s", organization.Subject.Role, repository.Subject.Role)
	}
	for _, vc := range []*credential{organization, repository} {
		if err := c.agent.storeCredential(ctx, vc.raw); err != nil {
			return err
		}
	}
	c.log.Info("role registered", "agent", sender, "role", repository.Subject.Role, "scope", repository.Subject.Scope)
	return nil
}

func (c *controller) decideOffers(ctx context.Context, w *wallet, senders map[string]string) error {
	awaitingSigned := map[string]bool{}
	undecidedCommits := map[string]bool{}
	for _, state := range []string{"request-sent", "credential-received"} {
		exchanges, err := c.agent.credentialExchanges(ctx, state)
		if err != nil {
			return err
		}
		for _, exchange := range exchanges {
			offered := provenanceOffer(exchange)
			if offered == nil {
				continue
			}
			awaitingSigned[offered.run()] = true
			undecidedCommits[offered.verdictKey()] = true
			if state == "credential-received" {
				if err := c.agent.credentialAction(ctx, exchange.ID, "store", nil); err != nil {
					return err
				}
				c.log.Info("stored", "type", offered.stepType(), "id", offered.ID, "run", offered.run())
				return errChanged
			}
		}
	}

	offers, err := c.agent.credentialExchanges(ctx, "offer-received")
	if err != nil {
		return err
	}
	sortByRunOrder(offers)
	for _, exchange := range offers {
		offered := provenanceOffer(exchange)
		if offered == nil {
			continue
		}
		if awaitingSigned[offered.run()] || (offered.verdictKey() != "" && undecidedCommits[offered.verdictKey()]) {
			continue
		}
		if err := c.checkOffer(w, offered, senders[exchange.ConnectionID]); err != nil {
			c.log.Warn("rejected", "type", offered.stepType(), "id", offered.ID, "issuer", offered.Issuer, "reason", err)
			if err := c.agent.credentialAction(ctx, exchange.ID, "problem-report", map[string]string{"description": err.Error()}); err != nil {
				return err
			}
			continue
		}
		if err := c.agent.credentialAction(ctx, exchange.ID, "send-request", nil); err != nil {
			return err
		}
		awaitingSigned[offered.run()] = true
		undecidedCommits[offered.verdictKey()] = true
		c.log.Info("accepted", "type", offered.stepType(), "id", offered.ID, "issuer", offered.Issuer, "run", offered.run())
	}
	return nil
}

func sortByRunOrder(offers []credentialExchange) {
	slices.SortStableFunc(offers, func(a, b credentialExchange) int {
		return stepPosition(provenanceOffer(a)) - stepPosition(provenanceOffer(b))
	})
}

func stepPosition(vc *credential) int {
	if vc == nil {
		return len(steps)
	}
	position := 0
	for t := vc.stepType(); ; position++ {
		s, ok := steps[t]
		if !ok || position >= len(steps) {
			return len(steps)
		}
		if s.follows == "" {
			return position
		}
		t = s.follows
	}
}

func provenanceOffer(exchange credentialExchange) *credential {
	if exchange.ByFormat.Offer.LDProof == nil {
		return nil
	}
	vc, err := parseCredential(exchange.ByFormat.Offer.LDProof.Credential)
	if err != nil || !vc.is(provenanceType) {
		return nil
	}
	return vc
}

func (c *controller) checkOffer(w *wallet, offered *credential, sender string) error {
	var document any
	if err := json.Unmarshal(offered.raw, &document); err != nil {
		return err
	}
	if err := c.schema.Validate(document); err != nil {
		return fmt.Errorf("does not match the provenance JSON Schema: %v", err)
	}
	if sender == "" || offered.Issuer != sender {
		return fmt.Errorf("the issuer %s is not the agent that sent it (%s)", offered.Issuer, sender)
	}
	rule := steps[offered.stepType()]
	repository := offered.Subject.Pipeline.Repository
	if _, ok := w.authority(offered.Issuer, rule.role, repository); !ok {
		return fmt.Errorf("%s holds no registered %s role for %s from both the organization and the repository", offered.Issuer, rule.role, repository)
	}
	chain, err := orderChain(w.run(offered.run()))
	if err != nil {
		return err
	}
	if err := checkNext(chain, offered); err != nil {
		return err
	}
	return checkVerdict(w, offered)
}

func (c *controller) answerRequests(ctx context.Context, w *wallet, senders map[string]string) error {
	requests, err := c.agent.presentationExchanges(ctx, "prover", "request-received")
	if err != nil {
		return err
	}
	for _, exchange := range requests {
		verifier := senders[exchange.ConnectionID]
		body, err := c.presentation(w, exchange, verifier)
		if err != nil {
			level := slog.LevelWarn
			if errors.Is(err, errNotRejected) {
				level = slog.LevelInfo
			}
			c.log.Log(ctx, level, "presentation refused", "verifier", verifier, "reason", err)
			if err := c.agent.presentationAction(ctx, exchange.ID, "problem-report", map[string]string{"description": err.Error()}, nil); err != nil {
				return err
			}
			continue
		}
		if err := c.agent.presentationAction(ctx, exchange.ID, "send-presentation", body, nil); err != nil {
			return err
		}
		c.log.Info("presented", "verifier", verifier, "record_ids", body["dif"].(map[string]any)["record_ids"])
	}
	return nil
}

func (c *controller) presentation(w *wallet, exchange presentationExchange, verifier string) (map[string]any, error) {
	request := exchange.ByFormat.Request.DIF
	if request == nil {
		return nil, errors.New("only DIF presentation requests are answered")
	}
	if verifier == "" {
		return nil, errors.New("the verifier did not connect with a public DID")
	}
	requested, run, commit, wantsRoles, err := parseRequest(request.Definition)
	if err != nil {
		return nil, err
	}
	chain, err := w.requestedChain(requested, run, commit)
	if err != nil {
		return nil, err
	}
	disclosed, err := disclose(chain, requested, w.rolesOf(verifier, chain[0].Subject.Pipeline.Repository))
	if err != nil {
		return nil, err
	}
	recordIDs := map[string][]string{}
	addRole := func(r role) {
		if id := w.recordIDs[r.credential]; !slices.Contains(recordIDs["roles"], id) {
			recordIDs["roles"] = append(recordIDs["roles"], id)
		}
	}
	if wantsRoles {
		custodian, _ := w.custodian()
		addRole(custodian)
	}
	for _, vc := range disclosed {
		recordIDs["provenance"] = append(recordIDs["provenance"], w.recordIDs[vc])
		if !wantsRoles {
			continue
		}
		issuer, ok := w.authority(vc.Issuer, steps[vc.stepType()].role, vc.Subject.Pipeline.Repository)
		if !ok {
			return nil, fmt.Errorf("the role credentials of %s are missing", vc.Issuer)
		}
		addRole(issuer.organization)
		addRole(issuer.repository)
	}
	return map[string]any{"dif": map[string]any{"issuer_id": c.self, "record_ids": recordIDs}}, nil
}

func (w *wallet) requestedChain(requested, run, commit string) ([]*credential, error) {
	if requested == sourceRejected {
		custodian, _ := w.custodian()
		rejection := w.verdict(sourceRejected, commit, custodian.scope)
		if rejection == nil {
			return nil, fmt.Errorf("%w: %s", errNotRejected, commit)
		}
		return []*credential{rejection}, nil
	}
	chain, err := orderChain(w.run(run))
	if err == nil && len(chain) == 0 {
		err = fmt.Errorf("no credentials for the run %s", run)
	}
	return chain, err
}

func parseRequest(definition presentationDefinition) (requested, run, commit string, wantsRoles bool, err error) {
	for _, descriptor := range definition.Descriptors {
		if len(descriptor.Constraints.Fields) == 0 {
			return "", "", "", false, fmt.Errorf("the input descriptor %q has no constraints.fields", descriptor.ID)
		}
		switch descriptor.ID {
		case "provenance":
			if len(descriptor.Schema) != 1 || !strings.HasPrefix(descriptor.Schema[0].URI, provenancePrefix) {
				return "", "", "", false, errors.New("the provenance descriptor must name one provenance/v1 type")
			}
			requested = strings.TrimPrefix(descriptor.Schema[0].URI, provenancePrefix)
			for _, field := range descriptor.Constraints.Fields {
				if field.Filter == nil {
					continue
				}
				if slices.Contains(field.Path, runPath) {
					run, _ = field.Filter.Const.(string)
				}
				if slices.Contains(field.Path, commitPath) {
					commit, _ = field.Filter.Const.(string)
				}
			}
		case "roles":
			if len(descriptor.Schema) != 1 || descriptor.Schema[0].URI != roleURI {
				return "", "", "", false, errors.New("the roles descriptor must name RoleCredential")
			}
			wantsRoles = true
		default:
			return "", "", "", false, fmt.Errorf("unknown input descriptor %q", descriptor.ID)
		}
	}
	if requested == sourceRejected && commit == "" {
		return "", "", "", false, fmt.Errorf("a request for a %s must name the commit (%s)", sourceRejected, commitPath)
	}
	if requested == "" || (requested != sourceRejected && run == "") {
		return "", "", "", false, fmt.Errorf("the request must name a type and a run (%s)", runPath)
	}
	if _, ok := steps[requested]; !ok && requested != provenanceType {
		return "", "", "", false, fmt.Errorf("unknown type %s", requested)
	}
	return requested, run, commit, wantsRoles, nil
}

func newID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}
