"""Hold the security settings record against what tools/collect_aws.py read from AWS.

Used by tools/checks/security_settings.py and tools/collect_aws.py. It can only find a contradiction: a reading never
proves a setting, because AWS holds one part of a system and a person answers for the whole. A reading that is hidden, or
that covers only some regions, never counts as "none found". Standard library only.
"""
from __future__ import annotations

READINGS = "evidence/aws-readings.json"
EXPORT = "baseline-aws-readings"
HIDDEN = "not visible to these credentials"
FAILED = "could not be read"
WORDS = (HIDDEN, FAILED, "no log groups")


def _n(readings: dict, key: str):
    """The count for a reading, or None where it was not read or is not a count."""
    r = readings.get(key)
    v = r.get("value") if isinstance(r, dict) else None
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else None


def _all(readings: dict, *keys: str) -> bool:
    """Whether these readings covered every place there was to look."""
    return all(readings[k].get("covers_everything") is True for k in keys)


def _whole(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


# setting: (the reading, what a count above zero means). The record says true; AWS shows at least one that is not.
COUNTS = {
    "network.admin_not_public": ("network.admin_ports_open_to_internet",
                                 "{n} security group(s) let the whole internet reach an administrative port of something "
                                 "with a public address"),
    "network.deny_by_default": ("network.all_ports_open_to_internet",
                                "{n} security group(s) let the whole internet reach every port of something with a "
                                "public address"),
    "auth.replay_resistant": ("identity.console_users_without_mfa",
                              "{n} IAM user(s) can sign in to the console with a password alone"),
}


def compare(record: dict, readings: dict) -> tuple[list, set]:
    """([(setting id, what AWS shows that the record does not)], the settings that could be compared at all)."""
    settings = record.get("settings") if isinstance(record, dict) else None
    settings = settings if isinstance(settings, dict) else {}
    out, compared = [], set()

    def value(sid):
        e = settings.get(sid)
        return e.get("value") if isinstance(e, dict) else None

    def judge(sid, clash, words, *keys):
        if clash:
            out.append((sid, words))
        if clash or _all(readings, *keys):      # a part that was read can contradict; only the whole can agree
            compared.add(sid)
    for sid, (key, words) in COUNTS.items():
        n = _n(readings, key)
        if value(sid) is True and n is not None:
            judge(sid, n > 0, words.format(n=n), key)
    want, got = value("logs.retention_days"), _n(readings, "logs.shortest_retention_days")
    if _whole(want) and got is not None:        # 0 means kept indefinitely, on both sides
        judge("logs.retention_days", got and (want == 0 or got < want), f"the shortest-kept log group is kept {got} day(s); the "
              "record says " + ("logs are kept indefinitely" if want == 0 else f"{want}"), "logs.shortest_retention_days")
    want, got = value("ids.inactive_disabled_days"), _n(readings, "identity.longest_unused_active_user_days")
    if _whole(want) and want > 0 and got is not None:
        judge("ids.inactive_disabled_days", got > want, f"an IAM user who can still get in has not done so for {got} days; the "
              f"record says accounts are disabled after {want}", "identity.longest_unused_active_user_days")
    got, users, bare = (_n(readings, "identity." + k) for k in ("password_min_length", "console_users", "console_users_without_mfa"))
    known = users is not None and bare is not None
    # One minimum is for passwords used with a second factor and the other for passwords alone; each meets AWS only where
    # such a user exists.
    for sid, there in (("ids.password_min_length", users - bare if known else None), ("ids.single_factor_password_min_length", bare)):
        want = value(sid)
        if _whole(want) and there is not None and got is not None:
            judge(sid, there and (want == 0 or got < want), f"AWS accepts passwords of {got} characters for {there} IAM user(s); "
                  "the record says " + ("no such passwords are used" if want == 0 else f"at least {want}"),
                  "identity.password_min_length", "identity.console_users", "identity.console_users_without_mfa")
    return out, compared


def problem_with(doc) -> str | None:
    """Why a readings file cannot be used, or None."""
    if not isinstance(doc, dict) or doc.get("export") != EXPORT:
        return "is not an AWS readings file made by tools/collect_aws.py"
    if not isinstance(doc.get("readings"), dict) or not doc["readings"]:
        return "holds no readings"
    if not isinstance(doc.get("collected_at"), str):
        return "does not say when it was read"
    for k, r in doc["readings"].items():
        v = r.get("value") if isinstance(r, dict) else None
        if not (isinstance(v, bool) or (isinstance(v, int) and v >= 0) or (isinstance(v, str) and v in WORDS)):
            return f"holds a reading it could not have written ({str(k)[:60]})"
    return None
