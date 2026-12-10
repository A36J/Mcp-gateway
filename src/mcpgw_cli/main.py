"""mcpgw-cli: reference client for the client-held credential flow.

  mcpgw-cli servers
  mcpgw-cli info SERVER
  mcpgw-cli login SERVER [--field token=...] [--headless]
  mcpgw-cli tools SERVER
  mcpgw-cli call SERVER TOOL ['{"json": "args"}']
  mcpgw-cli refresh SERVER

The gateway JWT comes from --jwt / MCPGW_JWT, or, against the dev stack,
from the mock IdP with --dev-login alice:eng,mcp-admins.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import anyio
import httpx2 as httpx

from .flows import FlowError, Gateway, Store, UpstreamAuthRequired, login, refresh, with_session


def _jwt(args) -> str:
    if args.jwt:
        return args.jwt
    if args.dev_login:
        sub, _, groups = args.dev_login.partition(":")
        r = httpx.get(args.idp.rstrip("/") + "/dev-token", params={"sub": sub, "groups": groups})
        r.raise_for_status()
        return r.json()["access_token"]
    raise FlowError("no gateway JWT: pass --jwt, set MCPGW_JWT, or use --dev-login")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="mcpgw-cli")
    ap.add_argument("--gateway", default=os.environ.get("MCPGW_URL", "http://localhost:8080"))
    ap.add_argument("--jwt", default=os.environ.get("MCPGW_JWT"))
    ap.add_argument("--dev-login", metavar="USER:GROUPS", help="get a JWT from the dev IdP")
    ap.add_argument("--idp", default=os.environ.get("MCPGW_DEV_IDP", "http://localhost:9000/idp"))
    ap.add_argument("--store", default=os.environ.get("MCPGW_CLI_STORE", str(Path.home() / ".config/mcpgw-cli/credentials.json")))
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("servers")
    for name in ("info", "tools", "refresh"):
        sub.add_parser(name).add_argument("server")
    p = sub.add_parser("login")
    p.add_argument("server")
    p.add_argument("--field", action="append", default=[], help="api key field, e.g. token=abc")
    p.add_argument("--headless", action="store_true", help="follow the authorize redirect without a browser (mock IdPs)")
    p.add_argument("--login-hint")
    p.add_argument("--redirect-uri")
    p = sub.add_parser("call")
    p.add_argument("server")
    p.add_argument("tool")
    p.add_argument("arguments", nargs="?", default="{}")
    p.add_argument("--elicit-answer", help="JSON answer for elicitation requests (non-interactive)")
    args = ap.parse_args(argv)

    try:
        gw = Gateway(args.gateway.rstrip("/"), _jwt(args))
        store = Store(Path(args.store))
        creds = store.load()
        if args.cmd == "servers":
            for s in gw.servers():
                m = s["_meta"]["ai.greenlight/gateway"]
                print(f"{s['name']:40} {m['auth_method']:14} {s['remotes'][0]['url']}")
            return 0
        sid = gw.resolve(args.server)
        key = gw.store_key(sid)
        if args.cmd == "info":
            print(json.dumps(gw.connection_info(sid), indent=2))
        elif args.cmd == "login":
            fields = dict(f.split("=", 1) for f in args.field)
            creds[key] = login(gw, sid, api_key_fields=fields, headless=args.headless, login_hint=args.login_hint,
                               redirect_uri=args.redirect_uri)
            store.save(creds)
            print(f"signed in to {args.server} ({creds[key].method})")
        elif args.cmd == "refresh":
            creds[key] = refresh(gw, creds[key])
            store.save(creds)
            print("refreshed")
        elif args.cmd in ("tools", "call"):
            cred = creds.get(key)
            if cred and cred.expired and cred.refresh_token:
                creds[key] = cred = refresh(gw, cred)
                store.save(creds)
            elicit = (lambda msg, schema: json.loads(args.elicit_answer)) if getattr(args, "elicit_answer", None) else None

            async def run(session):
                if args.cmd == "tools":
                    return [t.name for t in (await session.list_tools()).tools]
                res = await session.call_tool(args.tool, json.loads(args.arguments))
                return res.model_dump(mode="json", exclude_none=True)
            try:
                out = anyio.run(with_session, gw, sid, cred, run, elicit)
            except UpstreamAuthRequired as e:
                # A rejected token gets one refresh and one retry; otherwise sign in again.
                if not (e.reason == "rejected" and cred and cred.refresh_token):
                    raise FlowError(f"{e} Run: mcpgw-cli login {args.server}") from None
                try:
                    creds[key] = cred = refresh(gw, cred)
                except FlowError as r:
                    raise FlowError(f"{e} Refresh failed ({r}). Run: mcpgw-cli login {args.server}") from None
                store.save(creds)
                out = anyio.run(with_session, gw, sid, cred, run, elicit)
            print(json.dumps(out, indent=2))
        return 0
    except FlowError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
