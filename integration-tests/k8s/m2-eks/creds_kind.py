#!/usr/bin/env python3
"""creds_kind.py: what kind of AWS credentials the CLI uses here, for
m2-eks.sh's preflight (pf_credentials): whether they renew themselves when
they expire, and when an SSO session ends. It reads only the environment,
the AWS config and credentials files and the SSO and login token caches;
it calls nothing (no network call, the instance metadata service
included), and it prints no secret.

    python3 -I creds_kind.py

Prints one line, "<kind> [<end>]". It looks where botocore's credential
chain looks, in its order (botocore/credentials.py,
create_credential_resolver and ProfileProviderBuilder): the environment,
then a role in the profile, then web identity, SSO, the credentials file,
an `aws login` session, credential_process, the config file; then, when
the profile gives none of these, a container's credentials and last the
instance's metadata (IMDS).

    env-session      keys and a session token in the environment: they
                     cannot renew
    env              keys in the environment, no token: they do not expire
    web-identity     a web identity token file: the CLI assumes the role
                     again with it
    assume-role-mfa  role_arn with mfa_serial: renewing asks for a code, which
                     a run cannot give
    assume-role/<source kind>
                     role_arn: the CLI assumes the role again with the
                     source's credentials, so it renews only while they do.
                     The source is judged as the CLI resolves it
                     (AssumeRoleProvider): a source_profile by the profile's
                     own kind, its static keys first (another role, an
                     assume-role/... again); a credential_source as
                     Ec2InstanceMetadata (imds) or EcsContainer (container),
                     which renew, or Environment, the environment's kind
                     (env, env-session; unknown with no keys). A
                     source_profile seen before is a loop (the CLI refuses
                     it); a chain of more than ten profiles is too-deep
                     (the CLI has no limit); neither or
                     both of source_profile and credential_source, a source
                     profile that does not exist or that gives no
                     credentials, or a credential_source the CLI does not
                     know, unknown.
    sso              an SSO profile; <end> is its cached token's expiresAt
                     when the token has no refresh token (the session ends
                     then), none when the cache has no token for it
    sso-refresh      an SSO profile whose cached token has a refresh token:
                     the CLI renews the access token until the SSO session
                     ends, and the cache does not say when that is
    file-session     keys and a session token in the credentials or config
                     file: they cannot renew
    file             keys in the credentials or config file, no token: they
                     do not expire
    login            a profile set up by `aws login` (login_session) whose
                     cached token has what a renewal needs: the CLI trades
                     its refresh token for new credentials, as it does an
                     SSO refresh token, until the login session ends, which
                     the cache does not say
    login-no-refresh a login_session profile whose cached token lacks a
                     refresh token (or is not there): the CLI cannot renew it
    process          credential_process: the CLI runs it again
    container        a container's credentials (AWS_CONTAINER_CREDENTIALS_*
                     set): the CLI fetches them again
    imds             the instance's own credentials (EC2 instance metadata),
                     which the CLI fetches again: only when M2E_CREDS_SOURCE
                     is imds, as only a network call would show that the
                     metadata service gave them, and the profile and the
                     environment give nothing first
    maybe-imds       the profile and the environment give nothing, and the
                     metadata service is not turned off: the CLI's last
                     source is the instance's metadata, which this file does
                     not ask (M2E_CREDS_SOURCE=imds says it gave them)
    unknown          none of these (the metadata service turned off with
                     AWS_EC2_METADATA_DISABLED, a profile that is not there)
"""

import configparser
import hashlib
import json
import os
import sys

# The most profiles a role chain is followed through: the CLI has no limit
# (it refuses only a loop), but no real chain is this long.
MAX_CHAIN = 10
# botocore's CanonicalNameCredentialSourcer names, other than Environment.
SOURCES = {"Ec2InstanceMetadata": "imds", "EcsContainer": "container"}
# What botocore's LoginCredentialFetcher needs in the cached token to load
# and renew a login session (load_cached_credentials, refresh_credentials).
LOGIN_FIELDS = ("accessToken", "refreshToken", "dpopKey", "clientId")


def read(path):
    cp = configparser.RawConfigParser()
    try:
        cp.read(os.path.expanduser(path))
    except (configparser.Error, OSError, UnicodeDecodeError):
        pass
    return cp


def section(cp, name):
    return dict(cp.items(name)) if cp.has_section(name) else {}


class Config:
    """The config and credentials files, as botocore's full_config: each
    profile's config-file keys with its credentials-file keys over them."""

    def __init__(self, env):
        config = read(env.get("AWS_CONFIG_FILE") or "~/.aws/config")
        creds = read(env.get("AWS_SHARED_CREDENTIALS_FILE") or "~/.aws/credentials")
        self.conf = {}
        for s in config.sections():
            if s == "default":
                self.conf.setdefault("default", {}).update(section(config, s))
            elif s.startswith("profile "):
                self.conf.setdefault(s[len("profile "):].strip(), {}).update(section(config, s))
        self.cred = {s: section(creds, s) for s in creds.sections()}
        self.prof = {n: dict(self.conf.get(n, {}), **self.cred.get(n, {})) for n in set(self.conf) | set(self.cred)}


def cached(path):
    """A token cache file's JSON object, or {}."""
    try:
        with open(path) as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def sso_cache(key):
    """The cached SSO token for a session name or start URL, or {}."""
    name = hashlib.sha1(key.encode()).hexdigest() + ".json"
    return cached(os.path.join(os.path.expanduser("~"), ".aws", "sso", "cache", name))


def login_cache(session):
    """The cached `aws login` token for a login_session, or {}: botocore's
    get_login_token_cache_directory and generate_login_cache_key."""
    d = os.environ.get("AWS_LOGIN_CACHE_DIRECTORY")
    d = os.path.expanduser(os.path.expandvars(d)) if d is not None else os.path.join(os.path.expanduser("~"), ".aws", "login", "cache")
    return cached(os.path.join(d, hashlib.sha256(session.encode()).hexdigest() + ".json"))


def env_kind(env):
    if env.get("AWS_ACCESS_KEY_ID") and env.get("AWS_SECRET_ACCESS_KEY"):
        return "env-session" if env.get("AWS_SESSION_TOKEN") else "env"
    return ""


def static(p):
    # botocore's _has_static_credentials: either key makes it static.
    return bool(p.get("aws_access_key_id") or p.get("aws_secret_access_key"))


def keys_kind(p):
    return "file-session" if p.get("aws_session_token") else "file"


def is_role(p):
    # botocore's _has_assume_role_config_vars: web identity is not this.
    return bool(p.get("role_arn")) and not p.get("web_identity_token_file")


def sso_kind(p):
    # botocore's SSOTokenLoader keys the cache by the sso-session's name when
    # the profile names one, and by the start URL only when it does not.
    if p.get("sso_session"):
        key = p["sso_session"]
    else:
        key = p["sso_start_url"]
    token = sso_cache(key)
    if token.get("refreshToken"):
        return "sso-refresh"
    return ("sso " + token["expiresAt"]) if token.get("expiresAt") else "sso"


def login_kind(session):
    # botocore's LoginProvider loads the cached token whatever its expiry,
    # and its refresh trades the refresh token for new credentials (signin
    # CreateOAuth2Token, grant refresh_token), as SSOTokenProvider trades an
    # SSO one, until the refresh token is refused (LoginRefreshTokenExpired).
    token = login_cache(session)
    return "login" if all(token.get(k) for k in LOGIN_FIELDS) else "login-no-refresh"


def provider_kind(c, name, env_ok):
    """ProfileProviderBuilder's order: web identity, SSO, the credentials
    file, a login session, credential_process, the config file; "" when
    none of them is set. A source profile is read with the environment off
    (disable_env_vars)."""
    env = os.environ
    p = c.prof.get(name, {})
    token = (env_ok and env.get("AWS_WEB_IDENTITY_TOKEN_FILE")) or p.get("web_identity_token_file")
    arn = (env_ok and env.get("AWS_ROLE_ARN")) or p.get("role_arn")
    if token and arn:
        return "web-identity"
    if p.get("sso_session") or p.get("sso_start_url"):
        return sso_kind(p)
    if static(c.cred.get(name, {})):
        return keys_kind(c.cred[name])
    if p.get("login_session"):
        return login_kind(p["login_session"])
    if p.get("credential_process"):
        return "process"
    if static(c.conf.get(name, {})):
        return keys_kind(c.conf[name])
    return ""


def machine_kind(env):
    """create_credential_resolver's sources after the profile's, for a
    profile that gives none: a container's credentials, then the instance's
    metadata. The two before them (AWS_CREDENTIAL_FILE and a boto config)
    give only keys that do not expire, which the preflight passes before it
    asks for a kind, so they are not read. Whether the metadata service
    gave the credentials only a network call would show, which this file
    does not make: M2E_CREDS_SOURCE=imds says so."""
    # ContainerProvider takes the variables when they are set at all.
    if "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI" in env or "AWS_CONTAINER_CREDENTIALS_FULL_URI" in env:
        return "container"
    # InstanceMetadataFetcher's switch.
    if env.get("AWS_EC2_METADATA_DISABLED", "false").lower() == "true":
        return "unknown"
    return "imds" if env.get("M2E_CREDS_SOURCE") == "imds" else "maybe-imds"


def role_kind(c, name, visited):
    """A role's kind: assume-role/<its source's kind>, as AssumeRoleProvider
    resolves the source (_get_role_config, _validate_source_profile,
    _resolve_credentials_from_profile). A source profile is read through
    the profile's own sources only, never a container's or the instance's."""
    p = c.prof[name]
    if p.get("mfa_serial"):
        return "assume-role-mfa"
    src, cs = p.get("source_profile"), p.get("credential_source")
    if (src is None) == (cs is None):
        return "assume-role/unknown"
    if cs is not None:
        if cs == "Environment":
            return "assume-role/" + (env_kind(os.environ) or "unknown")
        return "assume-role/" + SOURCES.get(cs, "unknown")
    if src not in c.prof:
        return "assume-role/unknown"
    # A profile may name itself, for its own static keys; any other repeat
    # is a loop.
    if src in visited and (src != name or not static(c.prof[src])):
        return "assume-role/loop"
    if len(visited) >= MAX_CHAIN:
        return "assume-role/too-deep"
    s = c.prof[src]
    if static(s) or not is_role(s):
        return "assume-role/" + (provider_kind(c, src, False) or "unknown")
    return "assume-role/" + role_kind(c, src, visited + [src])


def kind():
    env = os.environ
    e = env_kind(env)
    if e:
        return e
    c = Config(env)
    # The AWS CLI v2 (whose export-credentials the preflight reads) takes
    # AWS_PROFILE before AWS_DEFAULT_PROFILE: its own botocore's
    # configprovider. boto3's botocore has the other order.
    named = env.get("AWS_PROFILE") or env.get("AWS_DEFAULT_PROFILE")
    name = named or "default"
    # A profile named that is not there stops the CLI (ProfileNotFound).
    if named and name not in c.prof:
        return "unknown"
    if is_role(c.prof.get(name, {})):
        return role_kind(c, name, [name])
    return provider_kind(c, name, True) or machine_kind(env)


if __name__ == "__main__":
    print(kind())
    sys.exit(0)
