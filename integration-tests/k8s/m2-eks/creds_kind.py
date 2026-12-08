#!/usr/bin/env python3
"""creds_kind.py: what kind of AWS credentials the CLI uses here, for
m2-eks.sh's preflight (pf_credentials): whether they renew themselves when
they expire, and when an SSO session ends. It reads only the environment,
the AWS config and credentials files and the SSO token cache; it calls
nothing, and it prints no secret.

    python3 -I creds_kind.py

Prints one line, "<kind> [<end>]", in the order the CLI looks:

    env-session      keys and a session token in the environment: they
                     cannot renew
    env              keys in the environment, no token: they do not expire
    web-identity     a web identity token file: the CLI assumes the role
                     again with it
    assume-role      role_arn with a source, no mfa_serial: the CLI assumes
                     the role again
    assume-role-mfa  role_arn with mfa_serial: renewing asks for a code, which
                     a run cannot give
    sso              an SSO profile; <end> is its cached token's expiresAt
                     when the token has no refresh token (the session ends
                     then), none when the cache has no token for it
    sso-refresh      an SSO profile whose cached token has a refresh token:
                     the CLI renews the access token
    file-session     keys and a session token in the credentials or config
                     file: they cannot renew
    file             keys in the credentials or config file, no token: they
                     do not expire
    process          credential_process: the CLI runs it again
    unknown          none of these
"""

import configparser
import hashlib
import json
import os
import sys


def read(path):
    cp = configparser.RawConfigParser()
    try:
        cp.read(os.path.expanduser(path))
    except (configparser.Error, OSError, UnicodeDecodeError):
        pass
    return cp


def section(cp, name):
    return dict(cp.items(name)) if cp.has_section(name) else {}


def sso_cache(key):
    """The cached SSO token for a session name or start URL, or {}."""
    name = hashlib.sha1(key.encode()).hexdigest() + ".json"
    path = os.path.join(os.path.expanduser("~"), ".aws", "sso", "cache", name)
    try:
        with open(path) as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def kind():
    env = os.environ
    if env.get("AWS_ACCESS_KEY_ID") and env.get("AWS_SECRET_ACCESS_KEY"):
        return "env-session" if env.get("AWS_SESSION_TOKEN") else "env"
    profile = env.get("AWS_PROFILE") or env.get("AWS_DEFAULT_PROFILE") or "default"
    config = read(env.get("AWS_CONFIG_FILE") or "~/.aws/config")
    conf = section(config, "default" if profile == "default" else "profile " + profile)
    if profile == "default" and not conf:
        conf = section(config, "profile default")
    if env.get("AWS_WEB_IDENTITY_TOKEN_FILE") and env.get("AWS_ROLE_ARN"):
        return "web-identity"
    if conf.get("role_arn"):
        if conf.get("web_identity_token_file"):
            return "web-identity"
        return "assume-role-mfa" if conf.get("mfa_serial") else "assume-role"
    if conf.get("sso_session") or conf.get("sso_start_url"):
        if conf.get("sso_session"):
            key = conf["sso_session"]
        else:
            key = conf["sso_start_url"]
        token = sso_cache(key)
        if token.get("refreshToken"):
            return "sso-refresh"
        return ("sso " + token["expiresAt"]) if token.get("expiresAt") else "sso"
    creds = section(read(env.get("AWS_SHARED_CREDENTIALS_FILE") or "~/.aws/credentials"), profile)
    for keys in (creds, conf):
        if keys.get("aws_access_key_id") and keys.get("aws_secret_access_key"):
            return "file-session" if keys.get("aws_session_token") else "file"
    if conf.get("credential_process"):
        return "process"
    return "unknown"


if __name__ == "__main__":
    print(kind())
    sys.exit(0)
