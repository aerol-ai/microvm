package apihttp

import "github.com/aerol-ai/microvm/internal/loglimit"

// LogLimiter spaces out the log lines that carry what a tenant's answer
// leaves out (a node, an internal address, a cluster error): one line per
// LogLimitEvery, and the next line counts the ones held back and names
// their keys. It is loglimit.Limiter, which internal/cluster uses too; see
// there for the rules.
type LogLimiter = loglimit.Limiter

// LogLimitEvery spaces out the lines of one LogLimiter.
const LogLimitEvery = loglimit.Every

// MaxHeldKeys bounds how many held-back keys the next line names.
const MaxHeldKeys = loglimit.MaxHeldKeys
