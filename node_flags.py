"""Nodes with conditions or uptime far outside the norm.

Every number is recomputed from live data, so a node leaves the list as soon as it is fixed.

  cost    operating cost in USD (30-day average price) above the ceiling for the node's own hardware
  margin  profit margin of 40% or more (the contract allows 20-50%)
  uptime  average routing score over 30 days below 75%; cleared after three days in a row at 90%

Level: "red" = uptime, or cost and margin together; "yellow" = cost or margin alone.
"""
import bisect, json, os, sqlite3, statistics, time
from pathlib import Path

DAY = 86400
WINDOW_DAYS = 30
MIN_AGE_DAYS = 7
UPTIME_MIN = 0.75
RECOVERED = 0.90
RECOVERED_DAYS = 3
MARGIN_MAX = 0.40
COST_SMALL, COST_STANDARD, COST_STRONG = 50, 100, 200   # USD a month
SMALL_CORES = 2
STRONG_CORES, STRONG_RAM_MB = 8, 15000   # 16 GB machines report a little under 16 GB
HW_KEEP_SEC = 14 * DAY   # an unreachable node keeps its last known hardware this long


def load_state(path):
    try:
        d = json.loads(Path(path).read_text())
        return {"hw": d.get("hw") or {}, "price": d.get("price")}
    except Exception:
        return {"hw": {}, "price": None}


def save_state(path, state):
    tmp = str(path) + ".tmp"
    Path(tmp).write_text(json.dumps(state))
    os.replace(tmp, path)


def merge_hw(old, fresh, now):
    """fresh: node_id -> {"cores","ram_mb"} | "hidden" | None (no answer)."""
    out = {}
    for nid, v in fresh.items():
        k = str(nid)
        if isinstance(v, dict):
            out[k] = {**v, "ts": now}
        elif v is None and k in old and now - old[k]["ts"] < HW_KEEP_SEC:
            out[k] = old[k]
    return out


def cost_ceiling(hw):
    if not hw:
        return COST_STANDARD
    if hw["cores"] <= SMALL_CORES:
        return COST_SMALL
    if hw["cores"] >= STRONG_CORES and hw["ram_mb"] >= STRONG_RAM_MB:
        return COST_STRONG
    return COST_STANDARD


def uptime_table(db_path, now):
    """(hour timestamps, node_id -> (sum, nulls, [sum of each recent day], last seen)).
    Hours when the network list came back incomplete are left out for everybody."""
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        since = now - WINDOW_DAYS * DAY
        per_hour = conn.execute("SELECT hour, MIN(ts), COUNT(*) FROM stress_hist WHERE ts>=? GROUP BY hour", (since,)).fetchall()
        if not per_hour:
            return [], {}
        typical = statistics.median(r[2] for r in per_hour)
        good = [(h, ts) for h, ts, n in per_hour if n >= 0.9 * typical]
        conn.execute("CREATE TEMP TABLE good(hour TEXT PRIMARY KEY)")
        conn.executemany("INSERT INTO good VALUES(?)", [(h,) for h, _ in good])
        days = ",".join(f"SUM(CASE WHEN ts>={now - (d + 1) * DAY} AND ts<{now - d * DAY} THEN COALESCE(routing,0) ELSE 0 END)"
                        for d in range(RECOVERED_DAYS))
        rows = conn.execute(f"""SELECT node_id, SUM(COALESCE(routing,0)), SUM(routing IS NULL), MAX(ts), {days}
                                FROM stress_hist WHERE ts>=? AND hour IN (SELECT hour FROM good) GROUP BY node_id""", (since,))
        return sorted(ts for _, ts in good), {r[0]: (r[1], r[2], r[4:], r[3]) for r in rows}
    finally:
        conn.close()


def _hours_between(hours, a, b):
    return bisect.bisect_left(hours, b) - bisect.bisect_left(hours, a)


def uptime_flag(stats, hours, bonded_ts, now):
    """None, or {"v": average, "last_seen": ts|None}. An hour without the node in the network list is zero."""
    if now - bonded_ts < MIN_AGE_DAYS * DAY:
        return None
    total, nulls, days, last = stats or (0, 0, (0,) * RECOVERED_DAYS, None)
    n = _hours_between(hours, max(bonded_ts, now - WINDOW_DAYS * DAY), now) - nulls
    if n < MIN_AGE_DAYS * 24 * 0.5:
        return None
    avg = min(1.0, total / n)
    if avg >= UPTIME_MIN:
        return None
    counts = [_hours_between(hours, now - (d + 1) * DAY, now - d * DAY) for d in range(RECOVERED_DAYS)]
    if all(c >= 12 and s / c >= RECOVERED for s, c in zip(days, counts)):
        return None
    return {"v": round(avg, 4), "last_seen": last}


def bond_time(tx_db, now):
    """Function: bonding height -> unix time, from the indexed contract transactions.
    Anything bonded before the window counts as old."""
    conn = sqlite3.connect(f"file:{tx_db}?mode=ro", uri=True)
    try:
        rows = conn.execute("SELECT height, MIN(ts) FROM ctx2 WHERE ts>=? GROUP BY height ORDER BY height",
                            (now - (WINDOW_DAYS + 2) * DAY,)).fetchall()
    finally:
        conn.close()
    hs = [r[0] for r in rows]

    def f(height):
        i = bisect.bisect_left(hs, height)
        if not hs or i == len(hs):
            return now   # newer than the index: too young to judge
        return 0 if i == 0 else rows[i][1]
    return f


def build(econ, listed, hw, price, hours, stats, bonded_at, now):
    """Rows for every bonded node that has at least one reason."""
    rows = []
    for nid, e in econ.items():
        if e.get("unbonding"):
            continue
        r = {}
        h = hw.get(str(nid))
        if price and e.get("opcost") is not None:
            usd, cap = e["opcost"] * price, cost_ceiling(h)
            if usd > cap:
                r["cost"] = {"usd": round(usd), "cap": cap}
        if e.get("margin") is not None and e["margin"] >= MARGIN_MAX:
            r["margin"] = {"v": e["margin"]}
        if hours and e.get("bond_height"):
            u = uptime_flag(stats.get(nid), hours, bonded_at(e["bond_height"]), now)
            if u:
                r["uptime"] = u
        if not r:
            continue
        n = listed.get(nid) or {}
        rows.append({
            "node_id": nid, "level": "red" if "uptime" in r or ("cost" in r and "margin" in r) else "yellow",
            "reasons": r, "listed": bool(n), "moniker": n.get("moniker") or None, "ip": n.get("ip") or None,
            "mode": n.get("mode") or None, "country": n.get("location") or None,
            "opcost": e.get("opcost"), "margin": e.get("margin"),
            "cores": h["cores"] if h else None, "ram_gb": round(h["ram_mb"] / 1024) if h else None,
            "delegated": e.get("delegated"), "delegations": e.get("delegations"),
        })
    rows.sort(key=lambda x: (x["level"] != "red", -(x["delegated"] or 0)))
    return rows
