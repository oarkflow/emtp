// Package hardenedapp shows how an application should compose EMTP with its
// own account policy, transactional operation store, and audit service.
// It deliberately does not provide a fake login or MFA implementation.
package hardenedapp

import (
	"context"
	"errors"

	emtp "emtp"
)

type Policy interface {
	// Authorize must load current account/device status and apply route policy.
	// For sensitive routes it must require a recent, independently verified
	// account authentication/MFA state. Never trust a browser-supplied principal.
	Authorize(context.Context, emtp.SessionInfo, string, []byte) (bool, error)
	// AuthorizeOperation is a separate policy decision for durable mutations.
	AuthorizeOperation(context.Context, emtp.SessionInfo, string, []byte) (bool, error)
}

type Audit interface {
	// Record must durably append to an independently protected audit system.
	Record(context.Context, AuditEvent) error
}

type AuditEvent struct {
	Principal, CredentialID, Route, OperationRef, Decision string
	CredentialGeneration                                   uint64
}

type Application interface {
	Handle(context.Context, string, []byte) (int, []byte)
}

// ApplicationFunc adapts a Handler, including a stack of route gateways, to
// the Application interface.
type ApplicationFunc func(context.Context, string, []byte) (int, []byte)

func (f ApplicationFunc) Handle(ctx context.Context, route string, body []byte) (int, []byte) {
	return f(ctx, route, body)
}

// NewServer composes the hardened protocol server with app-owned decisions.
// Credentials and operations must already be opened against distinct streams
// at a separately administered checkpoint authority. Operation routes must
// map to target-application transactions that persist their idempotency key
// atomically with business effects.
func NewServer(origin string, credentials *emtp.CredentialStore, operations *emtp.OperationLedger, policy Policy, audit Audit, app Application, operationRoutes map[string]bool) (*emtp.Server, error) {
	if credentials == nil || policy == nil || audit == nil || app == nil {
		return nil, errors.New("hardened example requires credentials, policy, audit and application")
	}
	if operations != nil && len(operationRoutes) == 0 {
		return nil, errors.New("durable operation routes must be explicit")
	}
	decision := func(ctx context.Context, info emtp.SessionInfo, route string, body []byte) bool {
		allowed, err := policy.Authorize(ctx, info, route, body)
		outcome := "deny"
		if err == nil && allowed {
			outcome = "allow"
		}
		if audit.Record(ctx, AuditEvent{Principal: info.Principal, CredentialID: info.CredentialID, CredentialGeneration: info.CredentialGeneration, Route: route, Decision: outcome}) != nil {
			return false // audit outage fails closed
		}
		return err == nil && allowed
	}
	operationDecision := func(ctx context.Context, info emtp.SessionInfo, route string, body []byte) bool {
		allowed, err := policy.AuthorizeOperation(ctx, info, route, body)
		outcome := "operation_deny"
		if err == nil && allowed {
			outcome = "operation_allow"
		}
		if audit.Record(ctx, AuditEvent{Principal: info.Principal, CredentialID: info.CredentialID, CredentialGeneration: info.CredentialGeneration, Route: route, OperationRef: info.OperationRef, Decision: outcome}) != nil {
			return false
		}
		return err == nil && allowed
	}
	handler := func(ctx context.Context, route string, body []byte) (int, []byte) {
		info, ok := emtp.SessionFromContext(ctx)
		if !ok || info.Principal == "" {
			return 401, nil
		}
		status, result := app.Handle(ctx, route, body)
		if audit.Record(ctx, AuditEvent{Principal: info.Principal, CredentialID: info.CredentialID, CredentialGeneration: info.CredentialGeneration, Route: route, OperationRef: info.OperationRef, Decision: "dispatched"}) != nil {
			// The business operation may already have committed. The caller must
			// reconcile using OperationRef; never convert this into a retry.
			return 503, nil
		}
		return status, result
	}
	return emtp.NewHardened(emtp.Config{
		Origin: origin, Credentials: credentials, Operations: operations,
		OperationRoutes: operationRoutes, AuthorizeRequest: decision,
		AuthorizeOperation: operationDecision, Handler: handler,
	})
}
