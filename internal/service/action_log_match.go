package service

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/actionlogmatch"
	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The action log's second record on this node (internal/actionlogmatch;
// managed plane Phase 4g, O2, gap row R2b). On a remote cell's worker or
// gateway, every command the cell sends is recorded, and a checker asks a
// gateway whether the action log holds its call. A gateway that runs the
// exporter answers from its index of the calls it exported. A no-op on a
// server, in a flat cluster and outside a cluster: nothing is recorded,
// asked or answered there.
//
// None of it is on the boot path or a sandbox call's path: the record is
// one small insert on a cell's command, and the checker is a goroutine.

// ErrActionLogMatchOff is a match asked of a node that holds no index: not
// a remote cell's gateway, or one that has not exported anything yet.
var ErrActionLogMatchOff = errors.New("this node holds no index of the action log")

// RecordCellCommand records one command the cell sent this node: a call
// of an orchestrator node on a route its row lets through (the wall,
// pkg/api route_gate.go). A read is not recorded. fromServer is the wall's
// word that the caller's certificate is a cell server's: only then is the
// command's call taken (actionlogmatch Recorder.Record).
func (s *Service) RecordCellCommand(r *http.Request, route string, fromServer bool) {
	if !s.remoteDataNode() || s.store == nil {
		return
	}
	actionlogmatch.NewRecorder(s.store, s.commandCallsStamped, s.commandCallsTimed, s.warnActionLogMatch).Record(r, route, fromServer)
}

// commandCallsStamped reports whether every server of the cell sends the
// admin call on its commands, or did once for this node's cell (the
// latch, #2691).
func (s *Service) commandCallsStamped() bool {
	a, ok := s.Cluster().(interface{ CommandCallsStamped() bool })
	return s.latchedGate(actionlogmatch.GateStamped, ok && a.CommandCallsStamped())
}

// commandCallsTimed reports whether every server of the cell makes call
// ids that carry their start time, or did once for this node's cell.
func (s *Service) commandCallsTimed() bool {
	a, ok := s.Cluster().(interface{ CommandCallsTimed() bool })
	return s.latchedGate(actionlogmatch.GateTimed, ok && a.CommandCallsTimed())
}

// latchedGate is gate as the latch keeps it, given on, the gate as the
// cell's reported versions read it now. A gate this node has seen on for
// its cell stays on when the cell reports an older version: a changed
// cell cannot turn a page into a warning that way. Only the node's
// operator lowers it (LowerActionLogCommandGate).
func (s *Service) latchedGate(gate string, on bool) bool {
	version, _ := cluster.AgentGateVersion(gate)
	return s.commandGateLatch().Check(gate, version, on)
}

// commandGateLatch is this node's latch, over its store and its own CA
// pin's cell ids.
func (s *Service) commandGateLatch() *actionlogmatch.GateLatch {
	s.actionLogGates.once.Do(func() {
		floor := func() int {
			a, ok := s.Cluster().(interface{ CellServerFloor() int })
			if !ok {
				return 0
			}
			return a.CellServerFloor()
		}
		var st actionlogmatch.GateStore
		if s.store != nil {
			st = s.store
		}
		s.actionLogGates.latch = actionlogmatch.NewGateLatch(st, s.ownCellIDs, floor, s.warnActionLogMatch)
	})
	return s.actionLogGates.latch
}

var (
	// ErrActionLogGateOperatorOnly is any caller but the node's own
	// operator (403).
	ErrActionLogGateOperatorOnly = errors.New("only this node's operator reads or lowers its command-call gates: run `sandboxd action-log-gate` in the node's pod")
	// ErrActionLogGateNotHere is a node that keeps no gates: only a remote
	// cell's gateways and workers do (409).
	ErrActionLogGateNotHere = errors.New("this node keeps no command-call gates: only a remote cell's gateways and workers do")
	// ErrActionLogGateInvalid is a malformed lowering (400).
	ErrActionLogGateInvalid = errors.New("invalid command-call gate lowering")
)

// actionLogGateNames are the gates the latch keeps, in the order shown.
var actionLogGateNames = []string{actionlogmatch.GateStamped, actionlogmatch.GateTimed}

// ActionLogCommandGates is the node's command-call gates for its operator:
// as the cell reports them, and as the node keeps them.
func (s *Service) ActionLogCommandGates(ctx context.Context) (models.ActionLogCommandGatesView, error) {
	if !floorResetOperator(ctx) {
		return models.ActionLogCommandGatesView{}, ErrActionLogGateOperatorOnly
	}
	if !s.remoteDataNode() || s.store == nil {
		return models.ActionLogCommandGatesView{}, ErrActionLogGateNotHere
	}
	latch := s.commandGateLatch()
	cells, state, err := latch.State(ctx)
	if err != nil {
		return models.ActionLogCommandGatesView{}, err
	}
	out := models.ActionLogCommandGatesView{NodeID: s.auditActor(), Cells: cells, Gates: []models.ActionLogCommandGate{}}
	if a, ok := s.Cluster().(interface{ CellServerFloor() int }); ok {
		out.CellVersionsFrom = a.CellServerFloor()
	}
	reported := map[string]bool{}
	if a, ok := s.Cluster().(interface {
		CommandCallsStamped() bool
		CommandCallsTimed() bool
	}); ok {
		reported[actionlogmatch.GateStamped], reported[actionlogmatch.GateTimed] = a.CommandCallsStamped(), a.CommandCallsTimed()
	}
	for _, name := range actionLogGateNames {
		version, _ := cluster.AgentGateVersion(name)
		g := models.ActionLogCommandGate{Name: name, Version: version, Reported: reported[name], Latched: state[name].Latched, Held: state[name].Held}
		if g.Latched {
			at := state[name].LatchedAt.UTC()
			g.LatchedAt = &at
		}
		out.Gates = append(out.Gates, g)
	}
	return out, nil
}

// LowerActionLogCommandGate deletes one gate's latch for the node's cell,
// for a rollback of the cell below the gate's version on purpose. Until
// then every command from the rolled-back servers is checked as strictly
// as before, and pages. Only the node's own operator lowers a gate, with
// a ticket; every lowering is audited (action_log_command_gate) and
// logged at WARN. A gate the cell still reports on latches again on the
// next command.
func (s *Service) LowerActionLogCommandGate(ctx context.Context, req models.ActionLogCommandGateLowerRequest) (models.ActionLogCommandGateLowerResult, error) {
	gate, ticket := strings.TrimSpace(req.Gate), strings.TrimSpace(req.Ticket)
	if !floorResetOperator(ctx) {
		s.auditGateLower(ctx, secretAuditResultFailure, "refused:gate lower (caller)", gate, ticket, nil)
		return models.ActionLogCommandGateLowerResult{}, ErrActionLogGateOperatorOnly
	}
	if !s.remoteDataNode() || s.store == nil {
		return models.ActionLogCommandGateLowerResult{}, ErrActionLogGateNotHere
	}
	if !slices.Contains(actionLogGateNames, gate) {
		return models.ActionLogCommandGateLowerResult{}, fmt.Errorf("%w: gate must be one of %s", ErrActionLogGateInvalid, strings.Join(actionLogGateNames, ", "))
	}
	if ticket == "" || len(ticket) > 128 {
		return models.ActionLogCommandGateLowerResult{}, fmt.Errorf("%w: a ticket (1 to 128 characters) is required", ErrActionLogGateInvalid)
	}
	cells, n, err := s.commandGateLatch().Lower(ctx, gate)
	if err != nil {
		s.auditGateLower(ctx, secretAuditResultFailure, "failed:gate lower", gate, ticket, cells)
		return models.ActionLogCommandGateLowerResult{}, err
	}
	out := models.ActionLogCommandGateLowerResult{Gate: gate, Lowered: n > 0}
	if n == 0 {
		out.Message = "no latch was stored for this node's cell; the gate is as the cell reports it"
	} else {
		out.Message = "the latch is gone; the gate is as the cell reports it, and latches again the next time the cell reports it on"
	}
	s.auditGateLower(ctx, secretAuditResultSuccess, "gate:lower", gate, ticket, cells)
	if s.logger != nil {
		s.logger.Warn("action-log match: the node's operator lowered a command-call gate", "gate", gate, "ticket", ticket, "lowered", out.Lowered, "cells", cells)
	}
	return out, nil
}

// auditGateLower writes one action_log_command_gate record of a lowering
// or a refused one: the gate, the node's cells, the ticket and the
// caller.
func (s *Service) auditGateLower(ctx context.Context, result, reason, gate, ticket string, cells []string) {
	sink := s.secretAuditSink()
	if sink == nil {
		return
	}
	actor := s.auditActor()
	if gate == "" {
		gate = "-"
	}
	if ticket == "" {
		ticket = "-"
	}
	ref := fmt.Sprintf("action-log-gate node=%s gate=%s cells=%s ticket=%q", actor, gate, strings.Join(cells, ","), ticket)
	by := AuditCallerFromContext(ctx)
	if by != nil {
		ref += " by_kind=" + by.Kind
		if by.Name != "" {
			ref += fmt.Sprintf(" by_name=%q", by.Name)
		}
	}
	ev := SecretAuditEvent{Time: time.Now().UTC(), Actor: actor, NodeID: actor, Result: result, Reason: reason,
		Kind: auditlog.KindActionLogCommandGate, Ref: ref}
	if s.auditCallerWritesAllowed() {
		ev.Caller = by
	}
	ensureSecretAuditEventID(&ev)
	if durable, ok := sink.(DurableSecretAuditSink); ok {
		if err := durable.EmitDurable(ev); err != nil && s.logger != nil {
			s.logger.Warn("action_log_command_gate: record not written", "ref", ref, "error", err)
		}
		return
	}
	sink.Emit(ev)
}

func (s *Service) warnActionLogMatch(msg string, args ...any) {
	if s.logger != nil {
		s.logger.Warn(msg, args...)
	}
}

// StartActionLogCommandCheck runs this node's checker while ctx lives.
func (s *Service) StartActionLogCommandCheck(ctx context.Context) {
	if !s.remoteDataNode() || s.store == nil {
		return
	}
	go actionlogmatch.NewChecker(s.store, s.askActionLogMatch, s.logger).Run(ctx)
}

// askActionLogMatch asks about calls: a gateway with an index answers
// itself first, and asks the other gateways about what it cannot decide;
// any other node asks the gateways.
func (s *Service) askActionLogMatch(ctx context.Context, calls []cluster.ActionLogMatchQuery) ([]cluster.ActionLogMatchAnswer, error) {
	var own []cluster.ActionLogMatchAnswer
	if s.cfg.IsIngress() {
		out, err := actionlogmatch.Answer(ctx, s.store, calls)
		if err != nil && !errors.Is(err, actionlogmatch.ErrNoIndex) {
			return nil, err
		}
		own = out
	}
	m, ok := s.Cluster().(interface {
		MatchActionLogCallsAfter(context.Context, []cluster.ActionLogMatchQuery, []cluster.ActionLogMatchAnswer) ([]cluster.ActionLogMatchAnswer, error)
	})
	if !ok {
		if own != nil {
			return own, nil
		}
		return nil, ErrActionLogMatchOff
	}
	return m.MatchActionLogCallsAfter(ctx, calls, own)
}

// AnswerActionLogMatch is this gateway's answer to a node about calls
// (the match route).
func (s *Service) AnswerActionLogMatch(ctx context.Context, calls []cluster.ActionLogMatchQuery) ([]cluster.ActionLogMatchAnswer, error) {
	if !s.remoteDataNode() || !s.cfg.IsIngress() || s.store == nil {
		return nil, ErrActionLogMatchOff
	}
	out, err := actionlogmatch.Answer(ctx, s.store, calls)
	if errors.Is(err, actionlogmatch.ErrNoIndex) {
		return nil, ErrActionLogMatchOff
	}
	return out, err
}
