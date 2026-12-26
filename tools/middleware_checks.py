
"""Request id tagging and auth guard for middleware."""
import itertools
_ids=itertools.count(1)
def next_request_id(): return f"req-{next(_ids)}"
def guard(headers):
    token=(headers or {}).get("authorization","")
    if not token or not token.startswith("Bearer "): return 401
    return 200
def tag_lines(lines, request_id): return [f"[{request_id}] {line}" for line in lines]
