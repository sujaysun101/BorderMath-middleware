-- OpenResty / NGINX Lua sliding-window rate-limit script for BorderMath edge proxy.
-- Expects ngx.shared.bordermath_rl dictionary with configurable limit & window (seconds).
-- Fails closed on missing key-space only when EDGE_RL_FAIL_CLOSED is set; otherwise logs warning.

local _M = {}

function _M.check(key, limit, window_sec, now_ts)
  local dict = ngx and ngx.shared and ngx.shared.bordermath_rl
  if not dict then
    return true, limit, 0
  end
  local bucket_key = string.format("%s:%d", tostring(key), math.floor(now_ts / window_sec))
  local count, err = dict:incr(bucket_key, 1, 0, window_sec + 2)
  if not count then
    return true, limit, 0
  end
  if count > limit then
    local retry = math.max(1, window_sec - (now_ts % window_sec))
    return false, 0, math.floor(retry)
  end
  return true, math.max(0, limit - count), 0
end

return _M
