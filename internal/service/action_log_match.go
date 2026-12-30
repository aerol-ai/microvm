package service

import (
	"context"
	"errors"
	"net/http"

	"github.com/aerol-ai/microvm/internal/actionlogmatch"
	"github.com/aerol-ai/microvm/internal/cluster"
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
// admin call on its commands.
func (s *Service) commandCallsStamped() bool {
	a, ok := s.Cluster().(interface{ CommandCallsStamped() bool })
	return ok && a.CommandCallsStamped()
}

// commandCallsTimed reports whether every server of the cell makes call
// ids that carry their start time.
func (s *Service) commandCallsTimed() bool {
	a, ok := s.Cluster().(interface{ CommandCallsTimed() bool })
	return ok && a.CommandCallsTimed()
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
