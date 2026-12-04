package main

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"syscall"
)

// mainUserEnv is the user a confidential guest's init asks the agent to
// run the sandbox's program as (cmd/aerolvm-guest-init user.go): the
// image's User as ids, "uid:gid" or "uid:gid:g1,g2,...". The agent stays
// root, as it needs to be for /dev/nsm and its other work, and starts the
// program as that user, as Docker starts a container's program. Only the
// program: exec, sessions and terminals keep the agent's user. No other
// runtime sets it: there the agent itself already runs as the image's
// user.
const mainUserEnv = "SB_TOOLBOX_MAIN_USER"

// maxMainUserGroups matches the init's bound (maxUserGroups).
const maxMainUserGroups = 1024

// mainUserSetting is mainUserEnv as read at start: cred nil runs the
// program as the agent's own user; err set keeps the program from
// starting at all, so it never runs as root in place of the user named.
type mainUserSetting struct {
	cred *syscall.Credential
	err  error
}

// mainUser is read once in main, before any program starts.
var mainUser mainUserSetting

// takeMainUser reads mainUserEnv and drops it from the agent's
// environment, so no child sees it. Only a confidential guest's measured
// init sets it (agentSettingsFromInit). Anywhere else the name could come
// from an image's or a create's env, so it is left alone, unread, as it
// was before this setting existed.
func takeMainUser(getenv func(string) string, unsetenv func(string) error) mainUserSetting {
	if !agentSettingsFromInit(getenv) {
		return mainUserSetting{}
	}
	raw := getenv(mainUserEnv)
	_ = unsetenv(mainUserEnv)
	if raw == "" {
		return mainUserSetting{}
	}
	cred, err := parseMainUser(raw)
	if err != nil {
		return mainUserSetting{err: fmt.Errorf("%s: %w", mainUserEnv, err)}
	}
	return mainUserSetting{cred: cred}
}

// parseMainUser reads "uid:gid" or "uid:gid:g1,g2,...". The extra groups
// are set as given, and none are kept from the agent: with no third part
// the program has none.
func parseMainUser(s string) (*syscall.Credential, error) {
	parts := strings.Split(s, ":")
	if len(parts) < 2 || len(parts) > 3 {
		return nil, errors.New("not uid:gid or uid:gid:groups")
	}
	uid, err := parseUserID(parts[0])
	if err != nil {
		return nil, err
	}
	gid, err := parseUserID(parts[1])
	if err != nil {
		return nil, err
	}
	cred := &syscall.Credential{Uid: uid, Gid: gid}
	if len(parts) == 3 {
		ids := strings.Split(parts[2], ",")
		if len(ids) > maxMainUserGroups {
			return nil, fmt.Errorf("%d groups, at most %d", len(ids), maxMainUserGroups)
		}
		for _, id := range ids {
			g, err := parseUserID(id)
			if err != nil {
				return nil, err
			}
			cred.Groups = append(cred.Groups, g)
		}
	}
	return cred, nil
}

// parseUserID reads a decimal id up to runc's highest, 2^31-1.
func parseUserID(s string) (uint32, error) {
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil || n > 1<<31-1 {
		return 0, fmt.Errorf("%q is not a user or group id", s)
	}
	return uint32(n), nil
}

// apply sets cmd's user, or makes cmd fail to start when the setting was
// bad.
func (m mainUserSetting) apply(attr *syscall.SysProcAttr) error {
	if m.err != nil {
		return m.err
	}
	attr.Credential = m.cred
	return nil
}
