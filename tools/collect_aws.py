#!/usr/bin/env python3
"""Read an AWS account's security settings and set them beside what the system's record says.

    python3 tools/collect_aws.py --out evidence/aws-readings.json --expect-account ID [--profile NAME]
        [--region REGION ...] [--not-security-log PREFIX ...] [--details FILE] [--compare evidence/security-settings.json]
    python3 tools/collect_aws.py --from evidence/aws-readings.json --compare evidence/security-settings.json

It only reads. Every AWS request it can make is in the list CALLS below, each one a describe, get or list, and
anything else is refused before it is sent. It uses the AWS command-line tool, and whatever sign-in that tool already has;
it never asks for, prints or stores a credential. Give it a role that can read settings and nothing else (AWS's
SecurityAudit policy is made for this).

--out gets counts and yes-or-no answers only: no account number, address, name of a person, server, bucket or
security group. What the counts refer to goes to --details, for the person who will fix it. That file is a list
of weak points, so it is refused inside a git repository, and only its owner can read it.

A setting it may not see is written as "not visible", never guessed, and a count that could not cover every
region says so. --expect-account stops it reading the wrong account.

In AWS GovCloud, name its regions with --region (us-gov-west-1 first). It reads IAM users, not the people who sign in
through IAM Identity Center or another identity provider, and it does not read network ACLs, so a port it counts as open may
be closed by one.

--compare holds the readings against the settings record and exits 1 where AWS contradicts it. It never says a
setting is met: AWS is one part of a system, and a person answers for the whole. When evidence/aws-readings.json is
committed, the settings checks make the same comparison (tools/checks/security_settings.py).
Python 3.9 or newer, standard library only.
"""
from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import json
import os
import re
import subprocess  # nosec B404 - runs the AWS command-line tool with a fixed list of read requests
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "checks"))
import _aws_readings as compare  # noqa: E402

VERSION = "1.0.0"
HIDDEN, FAILED = compare.HIDDEN, compare.FAILED
# Every request this tool can make.
CALLS = {
    ("sts", "get-caller-identity"), ("ec2", "describe-regions"), ("ec2", "describe-security-groups"),
    ("ec2", "describe-network-interfaces"), ("ec2", "describe-volumes"), ("ec2", "describe-instances"),
    ("ec2", "describe-vpcs"), ("ec2", "describe-flow-logs"), ("ec2", "get-ebs-encryption-by-default"),
    ("rds", "describe-db-instances"), ("logs", "describe-log-groups"), ("cloudtrail", "describe-trails"),
    ("cloudtrail", "get-trail-status"), ("cloudtrail", "get-event-selectors"), ("ec2", "get-managed-prefix-list-entries"),
    ("guardduty", "list-detectors"), ("guardduty", "get-detector"),
    ("iam", "get-account-summary"), ("iam", "get-account-password-policy"), ("iam", "list-users"),
    ("iam", "get-login-profile"), ("iam", "list-mfa-devices"), ("iam", "list-access-keys"),
    ("iam", "get-access-key-last-used"), ("iam", "list-entities-for-policy"),
    ("s3api", "list-buckets"), ("s3api", "get-public-access-block"), ("s3control", "get-public-access-block"),
}
ADMIN_TCP = {21, 22, 23, 111, 135, 139, 445, 990, 1433, 1521, 2049, 2077, 2078, 2082, 2083, 2086, 2087, 2181, 2222, 2375,
             2376, 2379, 3306, 3389, 4848, 5432, 5601, 5900, 5984, 5985, 5986, 6379, 6443, 7001, 8006, 9042, 9090, 9200,
             9300, 10000, 10250, 11211, 15672, 27017}
ADMIN_UDP = {69, 161, 623, 3389, 11211}
DENIED = re.compile(r"\((AccessDenied\w*|UnauthorizedOperation|AuthorizationError\w*|NotAuthorized\w*)\)")
ABSENT = re.compile(r"\((NoSuchEntity|NoSuchPublicAccessBlockConfiguration)\w*\)")


class Hidden(Exception):
    """A request AWS refused, or that failed; str() is what to write down."""


class Absent(Exception):
    """AWS says the thing asked for does not exist."""


def cli(profile: str | None):
    """A function that runs one allowed read request and returns AWS's answer."""
    def call(service: str, op: str, *args: str, region: str | None = None):
        if (service, op) not in CALLS:
            raise ValueError(f"{service} {op} is not a request this tool makes")
        cmd = ["aws", service, op, *args, "--output", "json"]
        cmd += ["--profile", profile] if profile else []
        cmd += ["--region", region] if region else []
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=180,  # nosec B603 - no shell; CALLS is fixed
                               env={**os.environ, "AWS_PAGER": ""})
        except subprocess.TimeoutExpired:
            raise Hidden(FAILED)
        if r.returncode:
            if ABSENT.search(r.stderr):
                raise Absent
            raise Hidden(HIDDEN if DENIED.search(r.stderr) else FAILED)
        return json.loads(r.stdout) if r.stdout.strip() else {}
    return call


def is_world(cidrs) -> bool:
    """At least a /8 of public IPv4 or a /32 of public IPv6 in all, however it is split up."""
    nets = {4: [], 6: []}
    for c in cidrs:
        n = ipaddress.ip_network(c, strict=False)
        if n.prefixlen == 0 or not n.is_private:
            nets[n.version].append(n)
    return any(sum(x.num_addresses for x in ipaddress.collapse_addresses(v)) >= size
               for v, size in ((nets[4], 2 ** 24), (nets[6], 2 ** 96)) if v)


def exposure(rules: list, lists: dict) -> dict:
    """{4 or 6: (whether that internet reaches every port of a protocol, the administrative ports it reaches)}, for a security
    group's rules. lists holds the addresses in each prefix list. Ranges and rules are added together, not judged one by one."""
    out = {}
    for version in (4, 6):
        spans = {"tcp": [], "udp": []}
        for p in rules:
            cidrs = ([r["CidrIp"] for r in p.get("IpRanges") or []] + [r["CidrIpv6"] for r in p.get("Ipv6Ranges") or []]
                     + [x for r in p.get("PrefixListIds") or [] for x in lists.get(r["PrefixListId"], [])])
            cidrs = [x for x in cidrs if ipaddress.ip_network(x, strict=False).version == version]
            proto = str(p.get("IpProtocol"))
            for name, num in (("tcp", "6"), ("udp", "17")):
                if cidrs and proto in (name, num, "-1"):
                    lo, hi = (0, 65535) if proto == "-1" else (p.get("FromPort", 0), p.get("ToPort", 65535))
                    spans[name].append((max(lo, 0), hi, cidrs))
        wide, ports = False, set()
        for name, rows in spans.items():
            edges = sorted({x for lo, hi, _ in rows for x in (lo, hi + 1)} | {1, 65536})
            closed = [lo for lo in edges[:-1] if lo >= 1 and not is_world([c for a, b, cs in rows if a <= lo <= b for c in cs])]
            wide = wide or not closed
            ports |= {(name, x) for x in (ADMIN_TCP if name == "tcp" else ADMIN_UDP)
                      if is_world([c for a, b, cs in rows if a <= x <= b for c in cs])}
        out[version] = (wide, ports)
    return out


def days_since(stamp, now: dt.datetime) -> int:
    t = dt.datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
    return max(0, (now - (t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc))).days)


def records_activity(sel: dict) -> bool:
    """Whether a trail's settings record both reads and changes in the account (AWS calls these management events)."""
    seen = set()
    for x in sel.get("EventSelectors") or []:
        if x.get("IncludeManagementEvents"):
            seen |= {"All": {"read", "change"}, "ReadOnly": {"read"}, "WriteOnly": {"change"}}.get(x.get("ReadWriteType", "All"), set())
    for x in sel.get("AdvancedEventSelectors") or []:
        fields = {f.get("Field"): f for f in x.get("FieldSelectors") or []}
        if (fields.get("eventCategory") or {}).get("Equals") == ["Management"]:
            only = (fields.get("readOnly") or {"Equals": ["true", "false"]}).get("Equals") or []
            seen |= {{"true": "read", "false": "change"}.get(str(v).lower()) for v in only}
    return {"read", "change"} <= seen


class Reader:
    def __init__(self, call, now: dt.datetime, regions: list[str] | None, not_security_logs: list[str], partition: str):
        self.call, self.now, self.skip, self.partition = call, now, tuple(not_security_logs), partition
        self.home = (regions or ["us-east-1"])[0]      # where account-wide questions are asked
        self.readings: dict = {}
        self.details: dict = {}
        try:
            self.enabled = sorted(r["RegionName"] for r in call("ec2", "describe-regions", region=self.home)["Regions"])
        except (Hidden, Absent):
            self.enabled = []
        self.regions = sorted(set(regions or self.enabled))
        if not self.regions:
            raise Hidden("the account's regions could not be listed; name them with --region")
        self.every = bool(self.enabled) and set(self.enabled) <= set(self.regions)

    def note(self, key, what, value, unread=(), names=(), regional=False):
        """Write one reading. A count that is short of some places is kept only where it already shows something."""
        unread = sorted(set(unread))
        whole = not unread and (self.every or not regional)
        r = {"what": what}
        if unread and not value:
            r["value"] = HIDDEN if HIDDEN in unread else FAILED
        else:
            r["value"] = value
            r["covers_everything"] = whole
        self.readings[key] = r
        if names:
            self.details[key] = sorted(names)

    def each_region(self, *request):
        """[(region, answer)] and what stopped the regions that gave none."""
        got, unread = [], []
        for region in self.regions:
            try:
                got.append((region, self.call(*request, region=region)))
            except (Hidden, Absent) as exc:
                unread.append(str(exc) or FAILED)
        return got, unread

    def run(self, account: str) -> None:
        self.network()
        self.storage()
        self.logging()
        self.identity()
        self.buckets(account)

    def network(self):
        used, un_used = self.each_region("ec2", "describe-network-interfaces")
        seen = {reg for reg, _ in used}
        # A public IPv4 address is certain. An IPv6 address may or may not have a way in, so it is not called one.
        attached, public = set(), set()
        for reg, a in used:
            for n in a["NetworkInterfaces"]:
                on = {(reg, g["GroupId"]) for g in n.get("Groups") or []}
                attached |= on
                addresses = [n.get("Association")] + [x.get("Association") for x in n.get("PrivateIpAddresses") or []]
                if any((x or {}).get("PublicIp") for x in addresses):
                    public |= on
        groups, unread = self.each_region("ec2", "describe-security-groups")
        admin, every, inner, idle = [], [], [], []
        for reg, a in groups:
            for g in a["SecurityGroups"]:
                rules, lists = g.get("IpPermissions") or [], {}
                for pid in {r["PrefixListId"] for p in rules for r in p.get("PrefixListIds") or []}:
                    try:
                        lists[pid] = [e["Cidr"] for e in self.call("ec2", "get-managed-prefix-list-entries", "--prefix-list-id",
                                                                   pid, region=reg)["Entries"]]
                    except (Hidden, Absent) as exc:
                        unread.append(str(exc) or FAILED)
                open4, open6 = exposure(rules, lists)[4], exposure(rules, lists)[6]
                if not any(open4 + open6) or reg not in seen:
                    continue
                name, key = f"{reg} {g['GroupId']} ({g.get('GroupName', '')})", (reg, g["GroupId"])
                if key not in attached:
                    idle.append(name)
                    continue
                if key in public and open4[1]:
                    admin.append(name + ": " + ", ".join(f"{p}/{n}" for n, p in sorted(open4[1])[:12]))
                if key in public and open4[0]:
                    every.append(name)
                if not (key in public and any(open4)):
                    inner.append(name)
        unread += un_used
        self.note("network.admin_ports_open_to_internet", "security groups that let the whole internet reach an "
                  "administrative port (SSH, remote desktop, databases and the like) of something with a public address",
                  len(admin), unread, admin, True)
        self.note("network.all_ports_open_to_internet", "security groups that let the whole internet reach every port of "
                  "something with a public address", len(every), unread, every, True)
        self.note("network.open_groups_to_look_at", "security groups as open as that where a way in is not certain: "
                  "open only over IPv6, or on something with no public IPv4 address. A load balancer or an IPv6 route may still "
                  "let traffic in", len(inner), unread, inner, True)
        self.note("network.unused_open_groups", "security groups as open as that, attached to nothing", len(idle), unread,
                  idle, True)
        vpcs, un_v = self.each_region("ec2", "describe-vpcs")
        flows, un_f = self.each_region("ec2", "describe-flow-logs")
        # Flow logs can be set on a network, its subnets or its interfaces. Only the first is read, so the words say so.
        logged = {(reg, f["ResourceId"]) for reg, a in flows for f in a["FlowLogs"] if f.get("FlowLogStatus") == "ACTIVE"}
        flow_seen = {reg for reg, _ in flows}
        dark = [f"{reg} {v['VpcId']}" for reg, a in vpcs if reg in flow_seen for v in a["Vpcs"]
                if (reg, v["VpcId"]) not in logged and any(r2 == reg and n.get("VpcId") == v["VpcId"]
                                                          for r2, b in used for n in b["NetworkInterfaces"])]
        self.note("network.used_networks_without_flow_logs", "networks in use with no flow log on the network itself",
                  len(dark), un_v + un_f + un_used, dark, True)
        inst, un_i = self.each_region("ec2", "describe-instances")
        old = [f"{reg} {i['InstanceId']}" for reg, a in inst for r in a["Reservations"] for i in r["Instances"]
               if i.get("State", {}).get("Name") != "terminated"
               and (i.get("MetadataOptions") or {}).get("HttpEndpoint", "enabled") == "enabled"
               and (i.get("MetadataOptions") or {}).get("HttpTokens") != "required"]
        self.note("compute.servers_with_old_metadata_service", "servers that still answer the older, unprotected request "
                  "for their own credentials (IMDSv1)", len(old), un_i, old, True)

    def storage(self):
        vols, unread = self.each_region("ec2", "describe-volumes")
        plain = [f"{reg} {v['VolumeId']}" for reg, a in vols for v in a["Volumes"] if not v.get("Encrypted")]
        self.note("storage.unencrypted_disks", "server disks that are not encrypted", len(plain), unread, plain, True)
        deft, unread = self.each_region("ec2", "get-ebs-encryption-by-default")
        off = [reg for reg, a in deft if not a.get("EbsEncryptionByDefault")]
        self.note("storage.regions_not_encrypting_new_disks", "regions where a new disk is not encrypted unless someone "
                  "asks", len(off), unread, off, True)
        dbs, unread = self.each_region("rds", "describe-db-instances")
        rows = [(reg, d) for reg, a in dbs for d in a["DBInstances"]]
        for key, what, test in (
                ("database.unencrypted", "databases that are not encrypted", lambda d: not d.get("StorageEncrypted")),
                ("database.public_address", "databases given a public address", lambda d: d.get("PubliclyAccessible")),
                ("database.without_automatic_backups", "databases with automatic backups turned off",
                 lambda d: not d.get("BackupRetentionPeriod") and not d.get("ReadReplicaSourceDBInstanceIdentifier")
                 and not d.get("DBClusterIdentifier"))):
            hit = [f"{reg} {d['DBInstanceIdentifier']}" for reg, d in rows if test(d)]
            self.note(key, what, len(hit), unread, hit, True)

    def logging(self):
        got, unread = self.each_region("logs", "describe-log-groups")
        rows = [(reg, g["logGroupName"], g.get("retentionInDays")) for reg, a in got for g in a["logGroups"]
                if not (self.skip and g["logGroupName"].startswith(self.skip))]
        limited = [(d, f"{reg} {n}: {d} days") for reg, n, d in rows if d]
        what = "days the shortest-kept log group is kept (0: none is ever deleted)"
        if rows:
            low = min((d for d, _ in limited), default=0)
            self.note("logs.shortest_retention_days", what, low, unread,
                      [n for d, n in limited if d < 365], True)
        else:
            self.note("logs.shortest_retention_days", what, None if unread else "no log groups", unread, (), True)
        trails, got, unread = {}, *self.each_region("cloudtrail", "describe-trails", "--include-shadow-trails")
        for _, a in got:
            trails.update({t["TrailARN"]: t for t in a["trailList"]})
        good, stopped = [], []
        for arn, t in trails.items():
            try:
                on = self.call("cloudtrail", "get-trail-status", "--name", arn, region=t.get("HomeRegion")).get("IsLogging")
                t["activity"] = bool(on) and records_activity(
                    self.call("cloudtrail", "get-event-selectors", "--trail-name", arn, region=t.get("HomeRegion")))
                (good if on else stopped).append(t)
            except (Hidden, Absent) as exc:
                unread.append(str(exc) or FAILED)
        full = [t for t in good if t["activity"]]
        self.note("logs.activity_trail_all_regions", "whether a trail records what is read and changed in the account, in every "
                  "region", any(t.get("IsMultiRegionTrail") for t in full), unread, (), True)
        self.note("logs.activity_trail_tamper_evident", "whether such a trail also lets a changed or deleted log file be "
                  "noticed", any(t.get("IsMultiRegionTrail") and t.get("LogFileValidationEnabled") for t in full), unread, (), True)
        self.note("logs.activity_trails_stopped", "trails that exist and are not recording", len(stopped), unread,
                  [t.get("Name", "") for t in stopped], True)
        off, unread = [], []
        for reg in self.regions:
            try:
                ids = self.call("guardduty", "list-detectors", region=reg)["DetectorIds"]
                if not any(self.call("guardduty", "get-detector", "--detector-id", i, region=reg).get("Status") == "ENABLED"
                           for i in ids):
                    off.append(reg)
            except (Hidden, Absent) as exc:
                unread.append(str(exc) or FAILED)
        self.note("logs.regions_without_threat_detection", "regions where GuardDuty is not on", len(off), unread, off, True)

    def identity(self):
        def call(*request):
            return self.call(*request, region=self.home)
        root = (("identity.root_mfa", "whether the account's root sign-in has a second factor", "AccountMFAEnabled"),
                ("identity.root_access_keys", "whether the root sign-in has access keys", "AccountAccessKeysPresent"))
        try:
            s = call("iam", "get-account-summary")["SummaryMap"]
            for key, what, field in root:
                self.note(key, what, bool(s[field]) if field in s else None, () if field in s else [FAILED])
        except (Hidden, Absent) as exc:
            for key, what, _ in root:
                self.note(key, what, None, [str(exc) or FAILED])
        what = "the shortest password the account accepts for an IAM user"
        try:
            n = call("iam", "get-account-password-policy")["PasswordPolicy"].get("MinimumPasswordLength", 6)
            self.note("identity.password_min_length", what, n)
        except Absent:
            self.note("identity.password_min_length", what, 8)     # AWS's own default where no policy is set
        except Hidden as exc:
            self.note("identity.password_min_length", what, None, [str(exc)])
        unread, console, bare, idle, longest, longest_user = [], [], [], [], 0, 0
        try:
            users = call("iam", "list-users")["Users"]
        except (Hidden, Absent) as exc:
            users, unread = [], [str(exc) or FAILED]
        for u in users:
            name, ages = u["UserName"], []
            try:
                try:
                    login = call("iam", "get-login-profile", "--user-name", name)["LoginProfile"]
                    console.append(name)
                    if not call("iam", "list-mfa-devices", "--user-name", name)["MFADevices"]:
                        bare.append(name)
                    # A password never used counts from the day it was made.
                    made, last = days_since(login["CreateDate"], self.now), u.get("PasswordLastUsed")
                    age = min(made, days_since(last, self.now)) if last else made
                    ages.append(age)
                    if age > 90:
                        idle.append(f"{name}: password, {age} days")
                except Absent:
                    pass       # no console password
                for k in call("iam", "list-access-keys", "--user-name", name)["AccessKeyMetadata"]:
                    if k.get("Status") != "Active":
                        continue
                    last = call("iam", "get-access-key-last-used", "--access-key-id",
                                k["AccessKeyId"])["AccessKeyLastUsed"].get("LastUsedDate")
                    age = days_since(last if last and last != "N/A" else k["CreateDate"], self.now)
                    ages.append(age)
                    if age > 90:
                        idle.append(f"{name}: access key ending {k['AccessKeyId'][-4:]}, {age} days")
                longest, longest_user = max([longest, *ages]), max(longest_user, min(ages, default=0))
            except (Hidden, Absent) as exc:
                unread.append(str(exc) or FAILED)
        self.note("identity.longest_unused_active_user_days", "days since the least active IAM user who can still sign in or use a "
                  "key last did either", longest_user, unread)
        self.note("identity.console_users", "IAM users who can sign in to the console with a password", len(console), unread)
        self.note("identity.console_users_without_mfa", "of those, the ones with no second factor", len(bare), unread, bare)
        self.note("identity.longest_unused_active_credential_days", "days the longest-unused active password or access key "
                  "of an IAM user has gone unused", longest, unread, idle)
        try:
            e = call("iam", "list-entities-for-policy", "--policy-arn", 
                     f"arn:{self.partition}:iam::aws:policy/AdministratorAccess")
            who = [f"{k}: {x[n]}" for k, n in (("PolicyUsers", "UserName"), ("PolicyGroups", "GroupName"),
                                              ("PolicyRoles", "RoleName")) for x in e.get(k) or []]
            self.note("identity.full_administrators", "users, groups and roles given AWS's full administrator policy",
                      len(who), (), who)
        except (Hidden, Absent) as exc:
            self.note("identity.full_administrators", "users, groups and roles given AWS's full administrator policy", None,
                      [str(exc) or FAILED])

    def buckets(self, account: str):
        keys = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")

        def on(*request) -> set:
            try:
                c = self.call(*request, region=self.home)["PublicAccessBlockConfiguration"]
                return {k for k in keys if c.get(k) is True}
            except Absent:
                return set()
        what = "storage buckets where AWS's four blocks on public access are not all on, for the account and the bucket together"
        loose, unread = [], []
        try:
            whole = on("s3control", "get-public-access-block", "--account-id", account)
            names = [] if len(whole) == len(keys) else [
                b["Name"] for b in self.call("s3api", "list-buckets", region=self.home).get("Buckets") or []]
        except (Hidden, Absent) as exc:
            whole, names, unread = set(), [], [str(exc) or FAILED]
        for b in names:
            try:
                if len(whole | on("s3api", "get-public-access-block", "--bucket", b)) < len(keys):
                    loose.append(b)
            except Hidden as exc:
                unread.append(str(exc))
        self.note("storage.buckets_without_full_public_block", what, len(loose), unread, loose)


def collect(call, now: dt.datetime, expect: str, regions=None, not_security_logs=()) -> tuple[dict, dict]:
    """(what may be committed, what only the person fixing it should see)."""
    me = call("sts", "get-caller-identity", region=(regions or ["us-east-1"])[0])
    account, partition = me.get("Account"), (str(me.get("Arn", "")).split(":") + ["", ""])[1] or "aws"
    if account != expect:
        raise SystemExit("collect_aws: these credentials belong to a different account from --expect-account; nothing was read")
    r = Reader(call, now, regions, list(not_security_logs), partition)
    r.run(account)
    out = {"export": compare.EXPORT, "collector": f"tools/collect_aws.py {VERSION}",
           "collected_at": now.isoformat(), "regions_read": len(r.regions), "every_enabled_region": r.every,
           "log_group_prefixes_left_out": len(not_security_logs), "readings": dict(sorted(r.readings.items()))}
    return out, {"collected_at": now.isoformat(), "account": account, "regions": r.regions,
                 "log_groups_left_out": list(not_security_logs), "found": r.details}


def in_git(path: str) -> bool:
    d = os.path.dirname(os.path.realpath(path))       # the file's own folder, if the path is a link
    while True:
        if os.path.exists(os.path.join(d, ".git")):
            return True
        if os.path.dirname(d) == d:
            return False
        d = os.path.dirname(d)


def show(out: dict) -> None:
    for key, r in out["readings"].items():
        v = r["value"]
        text = {True: "yes", False: "no"}.get(v, v) if isinstance(v, bool) else v
        print(f"  {key}: {text}" + ("" if r.get("covers_everything", True) else " (not everywhere was read)"))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    ap.add_argument("--out", help="where to write the readings (evidence/aws-readings.json)")
    ap.add_argument("--from", dest="source", help="compare readings already taken, without asking AWS anything")
    ap.add_argument("--expect-account", help="the 12-digit number of the account to read")
    ap.add_argument("--profile", help="the AWS command-line profile to use")
    ap.add_argument("--region", action="append", help="read only this region (repeat); default: every enabled one")
    ap.add_argument("--not-security-log", action="append", default=[], metavar="PREFIX",
                    help="leave out log groups whose name starts with this, because they hold no security logs (repeat)")
    ap.add_argument("--details", help="also write what the counts refer to, outside any git repository")
    ap.add_argument("--compare", metavar="RECORD", help="the settings record to hold the readings against")
    a = ap.parse_args(argv)
    if bool(a.source) == bool(a.out) or (a.source and not a.compare):
        ap.error("give --out to read AWS, or --from with --compare")
    if a.source:
        with open(a.source, encoding="utf-8") as fh:
            out = json.load(fh)
        bad = compare.problem_with(out)
        if bad:
            print(f"collect_aws: {a.source} {bad}", file=sys.stderr)
            return 2
    else:
        if not re.fullmatch(r"\d{12}", a.expect_account or ""):
            ap.error("--expect-account needs the account's 12-digit number")
        if any(not p.strip() for p in a.not_security_log):
            ap.error("--not-security-log needs the start of a name")
        if a.details and in_git(a.details):
            print("collect_aws: --details names weak points, so it cannot go inside a git repository", file=sys.stderr)
            return 2
        now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        try:
            out, details = collect(cli(a.profile), now, a.expect_account, a.region, a.not_security_log)
        except FileNotFoundError:
            print("collect_aws: the AWS command-line tool (aws) is not installed", file=sys.stderr)
            return 2
        except (Hidden, Absent) as exc:
            print(f"collect_aws: nothing was read: {exc or FAILED}. Check that you are signed in to AWS", file=sys.stderr)
            return 2
        if all(r["value"] in (HIDDEN, FAILED) for r in out["readings"].values()):
            print("collect_aws: nothing could be read with these credentials, so nothing was written", file=sys.stderr)
            return 2
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(out, fh, indent=2)
            fh.write("\n")
        print(f"wrote {a.out} ({out['regions_read']} region(s))")
        show(out)
        if a.details:
            fd = os.open(os.path.realpath(a.details), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(details, fh, indent=2)
                fh.write("\n")
            print(f"wrote {a.details}: it lists weak points by name. Keep it private, and delete it when they are fixed")
    if not a.compare:
        return 0
    with open(a.compare, encoding="utf-8") as fh:
        record = json.load(fh)
    found, compared = compare.compare(record, out["readings"])
    for sid, why in found:
        print(f"CONTRADICTED: {sid}: {why}")
    if found:
        print(f"{len(found)} setting(s) in the record do not match AWS. Fix the setting, or correct the record.")
        return 1
    if not compared:
        print("Nothing could be compared: no setting in the record has a reading to hold it against")
        return 0
    print(f"{len(compared)} setting(s) compared; AWS contradicts none of them. That does not show they are met: a person still "
          "answers for them")
    return 0


if __name__ == "__main__":
    sys.exit(main())
