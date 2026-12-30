#!/usr/bin/env python3
"""Self-test gate 35: the AWS reader (tools/collect_aws.py) and the comparison with the settings record.

Runs against a made-up account, never a real one. It proves the tool can only send read requests; that nothing which
names a person, server or address reaches the file meant for the repository; that what could not be read is never
written as "none"; and that each contradiction is found, by the tool and by the settings check. Then each guard is
broken on purpose, to show this gate notices.
"""
from __future__ import annotations

import contextlib
import copy
import datetime as dt
import io
import json
import os
import stat
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
HOME = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "checks"))
import collect_aws as c  # noqa: E402
import _aws_readings as m  # noqa: E402

NOW = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
ACCOUNT = "111122223333"
problems: list[str] = []
count = 0


def expect(label, got, want):
    global count
    count += 1
    if got != want:
        problems.append(f"{label}: got {got!r}, expected {want!r}")


def ago(days):
    return (NOW - dt.timedelta(days=days)).isoformat()


def rule(lo, hi, *cidrs, proto="tcp", v6=()):
    return {"IpProtocol": proto, "FromPort": lo, "ToPort": hi, "IpRanges": [{"CidrIp": x} for x in cidrs],
            "Ipv6Ranges": [{"CidrIpv6": x} for x in v6]}


def group(gid, *rules):
    return {"GroupId": gid, "GroupName": "name-" + gid, "IpPermissions": list(rules)}


WORLD = "0.0.0.0/0"


def clean():
    """A made-up account with nothing wrong: {(service, operation, region or argument): answer}."""
    a = {("sts", "get-caller-identity"): {"Account": ACCOUNT, "Arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/reader/x"},
         ("ec2", "describe-regions"): {"Regions": [{"RegionName": "us-east-1"}, {"RegionName": "us-west-2"}]},
         ("iam", "get-account-summary"): {"SummaryMap": {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0}},
         ("iam", "get-account-password-policy"): {"PasswordPolicy": {"MinimumPasswordLength": 16}},
         ("iam", "list-users"): {"Users": [{"UserName": "pat.example", "PasswordLastUsed": ago(2)}]},
         ("iam", "get-login-profile", "pat.example"): {"LoginProfile": {"CreateDate": ago(500)}},
         ("iam", "list-mfa-devices", "pat.example"): {"MFADevices": [{"SerialNumber": "x"}]},
         ("iam", "list-access-keys", "pat.example"): {"AccessKeyMetadata": []},
         ("iam", "list-entities-for-policy"): {"PolicyRoles": [{"RoleName": "admin-role"}]},
         ("s3control", "get-public-access-block"): {"PublicAccessBlockConfiguration": dict.fromkeys(
             ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"), True)},
         ("s3api", "list-buckets"): {"Buckets": [{"Name": "secret-bucket-name"}]},
         ("cloudtrail", "describe-trails"): {"trailList": [{"Name": "t", "TrailARN": "arn:t", "HomeRegion": "us-east-1",
                                                           "IsMultiRegionTrail": True, "LogFileValidationEnabled": True}]},
         ("cloudtrail", "get-trail-status"): {"IsLogging": True},
         ("cloudtrail", "get-event-selectors"): {"AdvancedEventSelectors": [{"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Management"]}]}]}}
    for r in ("us-east-1", "us-west-2"):
        a.update({("ec2", "describe-security-groups", r): {"SecurityGroups": [group("sg-1", rule(443, 443, WORLD))]},
                  ("ec2", "describe-network-interfaces", r): {"NetworkInterfaces": [{"VpcId": "vpc-1", "Groups": [{"GroupId": "sg-1"}], "Association": {"PublicIp": "198.51.100.7"}}]},
                  ("ec2", "describe-vpcs", r): {"Vpcs": [{"VpcId": "vpc-1"}]},
                  ("ec2", "describe-flow-logs", r): {"FlowLogs": [{"ResourceId": "vpc-1", "FlowLogStatus": "ACTIVE"}]},
                  ("ec2", "describe-volumes", r): {"Volumes": [{"VolumeId": "vol-1", "Encrypted": True}]},
                  ("ec2", "describe-instances", r): {"Reservations": [{"Instances": [{"InstanceId": "i-1", "MetadataOptions": {"HttpTokens": "required"}}]}]},
                  ("ec2", "get-ebs-encryption-by-default", r): {"EbsEncryptionByDefault": True},
                  ("rds", "describe-db-instances", r): {"DBInstances": [{"DBInstanceIdentifier": "db-1", "StorageEncrypted": True, "PubliclyAccessible": False, "BackupRetentionPeriod": 7}]},
                  ("logs", "describe-log-groups", r): {"logGroups": [{"logGroupName": "/app/web", "retentionInDays": 400}, {"logGroupName": "/app/keep"}]},
                  ("guardduty", "list-detectors", r): {"DetectorIds": ["d"]},
                  ("guardduty", "get-detector", r): {"Status": "ENABLED"}})
    return a


ARG = {"--user-name", "--access-key-id", "--bucket", "--prefix-list-id"}


def fake(answers):
    def call(service, op, *args, region=None):
        if (service, op) not in c.CALLS:
            raise ValueError("not allowed")
        named = next((args[i + 1] for i, x in enumerate(args) if x in ARG), None)
        for key in ((service, op, named), (service, op, region), (service, op)):
            if key in answers:
                v = answers[key]
                if isinstance(v, Exception):
                    raise v
                return copy.deepcopy(v)
        raise AssertionError(f"the made-up account has no answer for {service} {op} {args} {region}")
    return call


def read(change=None, **kw):
    a = clean()
    a.update(change or {})
    return c.collect(fake(a), NOW, ACCOUNT, **kw)


def val(change, key, **kw):
    r = read(change, **kw)[0]["readings"][key]
    return r["value"]


SG, NI = ("ec2", "describe-security-groups", "us-west-2"), ("ec2", "describe-network-interfaces", "us-west-2")
ADMIN, ALL, UNUSED = "network.admin_ports_open_to_internet", "network.all_ports_open_to_internet", "network.unused_open_groups"
PAT = "pat.example"


def sg(*rules):
    return {SG: {"SecurityGroups": [group("sg-1", *rules)]}}


def record(**over):
    s = {"network.admin_not_public": True, "network.deny_by_default": True, "auth.replay_resistant": True,
         "logs.retention_days": 365, "ids.inactive_disabled_days": 90, "ids.password_min_length": 12,
         "ids.single_factor_password_min_length": 0}  # nosec B105 - a setting's name, not a password
    s.update({k.replace("__", "."): v for k, v in over.items()})
    return {"settings": {k: {"value": v} for k, v in s.items()}}


def clash(change=None, rec=None, **kw):
    return sorted(k for k, _ in m.compare(rec or record(), read(change, **kw)[0]["readings"])[0])


def run():
    # 1. Read requests only.
    for service, op in sorted(c.CALLS):
        expect(f"{service} {op} only reads", op.startswith(("describe-", "get-", "list-")), True)
    for service, op in (("ec2", "terminate-instances"), ("iam", "create-user"), ("ssm", "get-parameter"),
                        ("secretsmanager", "get-secret-value"), ("s3api", "get-object")):
        try:
            c.cli(None)(service, op)
            expect(f"{service} {op} is refused", "sent", "refused")
        except ValueError:
            expect(f"{service} {op} is refused", "refused", "refused")
        except FileNotFoundError:
            expect(f"{service} {op} is refused", "sent", "refused")

    # 2. A clean account: nothing found, everything covered, nothing named.
    out, det = read()
    for k, r in out["readings"].items():
        expect(f"clean: {k} covers everything", r.get("covers_everything"), True)
    expect("a clean account contradicts nothing", clash(), [])
    expect("a role with full rights is counted", out["readings"]["identity.full_administrators"]["value"], 1)

    # 3. What each reading finds.
    expect("SSH open to the world", val(sg(rule(22, 22, WORLD)), ADMIN), 1)
    INNER = "network.open_groups_to_look_at"
    expect("SSH open over IPv6 is reported, not called certain", (val(sg(rule(22, 22, v6=("::/0",))), ADMIN), val(sg(rule(22, 22, v6=("::/0",))), INNER)), (0, 1))
    private = {**sg(rule(22, 22, WORLD)), NI: {"NetworkInterfaces": [{"VpcId": "vpc-1", "Groups": [{"GroupId": "sg-1"}]}]}}
    expect("an open group on something with no public address", (val(private, ADMIN), val(private, INNER), clash(private)), (0, 1, []))
    second = {**sg(rule(22, 22, WORLD)), NI: {"NetworkInterfaces": [{"VpcId": "vpc-1", "Groups": [{"GroupId": "sg-1"}], "PrivateIpAddresses": [{}, {"Association": {"PublicIp": "198.51.100.8"}}]}]}}
    expect("a public address on a second private one", val(second, ADMIN), 1)
    listed = {SG: {"SecurityGroups": [group("sg-1", {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "PrefixListIds": [{"PrefixListId": "pl-1"}]})]}}
    ENT = ("ec2", "get-managed-prefix-list-entries", "pl-1")
    expect("the world in a prefix list", val({**listed, ENT: {"Entries": [{"Cidr": "0.0.0.0/1"}, {"Cidr": "128.0.0.0/1"}]}}, ADMIN), 1)
    expect("an office in a prefix list", val({**listed, ENT: {"Entries": [{"Cidr": "203.0.113.0/24"}]}}, ADMIN), 0)
    expect("a prefix list that cannot be read is not none", val({**listed, ENT: c.Hidden(c.HIDDEN)}, ADMIN), c.HIDDEN)
    for rules in ([rule(1, 65535, WORLD)], [rule(0, 32767, WORLD), rule(32768, 65535, WORLD)], [rule(0, 65535, WORLD, proto="udp")]):
        expect(f"every port, as {len(rules)} rule(s)", val(sg(*rules), ALL), 1)
    expect("all but one port", val(sg(rule(1, 442, WORLD), rule(444, 65535, WORLD)), ALL), 0)
    expect("SSH open to one address", val(sg(rule(22, 22, "203.0.113.7/32")), ADMIN), 0)
    expect("SSH open to a private network", val(sg(rule(22, 22, "10.0.0.0/8")), ADMIN), 0)
    expect("the world in two halves", val(sg(rule(22, 22, "0.0.0.0/1", "128.0.0.0/1")), ADMIN), 1)
    expect("the world in two halves, in two rules", val(sg(rule(20, 30, "0.0.0.0/1"), rule(22, 22, "128.0.0.0/1")), ADMIN), 1)
    expect("a range that holds a database port", val(sg(rule(5000, 6000, WORLD)), ADMIN), 1)
    expect("web ports are not administrative", val(sg(rule(80, 443, WORLD)), ADMIN), 1 if any(80 <= p <= 443 for p in c.ADMIN_TCP) else 0)
    expect("remote desktop over UDP", val(sg(rule(3389, 3389, WORLD, proto="udp")), ADMIN), 1)
    expect("every protocol", (val(sg({"IpProtocol": "-1", "IpRanges": [{"CidrIp": WORLD}]}), ALL),
                              val(sg({"IpProtocol": "-1", "IpRanges": [{"CidrIp": WORLD}]}), ADMIN)), (1, 1))
    expect("ping is not a port", val(sg(rule(-1, -1, WORLD, proto="icmp")), ADMIN), 0)
    unused = {**sg(rule(22, 22, WORLD)), NI: {"NetworkInterfaces": []}}
    expect("an open group attached to nothing", (val(unused, ADMIN), val(unused, UNUSED)), (0, 1))
    blind = {**sg(rule(22, 22, WORLD)), NI: c.Hidden(c.HIDDEN)}
    expect("an open group whose use could not be read is not none", (val(blind, ADMIN), clash(blind)), (c.HIDDEN, []))
    for key, req, answer in (
            ("storage.unencrypted_disks", ("ec2", "describe-volumes"), {"Volumes": [{"VolumeId": "vol-9", "Encrypted": False}]}),
            ("storage.regions_not_encrypting_new_disks", ("ec2", "get-ebs-encryption-by-default"), {"EbsEncryptionByDefault": False}),
            ("compute.servers_with_old_metadata_service", ("ec2", "describe-instances"), {"Reservations": [{"Instances": [{"InstanceId": "i-9", "MetadataOptions": {"HttpTokens": "optional"}}]}]}),
            ("network.used_networks_without_flow_logs", ("ec2", "describe-flow-logs"), {"FlowLogs": []}),
            ("logs.regions_without_threat_detection", ("guardduty", "list-detectors"), {"DetectorIds": []}),
            ("logs.regions_without_threat_detection", ("guardduty", "get-detector"), {"Status": "DISABLED"}),
            ("database.unencrypted", ("rds", "describe-db-instances"), {"DBInstances": [{"DBInstanceIdentifier": "d", "StorageEncrypted": False}]}),
            ("database.public_address", ("rds", "describe-db-instances"), {"DBInstances": [{"DBInstanceIdentifier": "d", "PubliclyAccessible": True}]}),
            ("database.without_automatic_backups", ("rds", "describe-db-instances"), {"DBInstances": [{"DBInstanceIdentifier": "d", "BackupRetentionPeriod": 0}]})):
        expect(f"{key} finds one", val({(*req, "us-west-2"): answer}, key), 1)
        expect(f"{key}: a refusal in one region is not none", val({(*req, "us-west-2"): c.Hidden(c.HIDDEN)}, key), c.HIDDEN)
        r = read({(*req, "us-west-2"): answer, (*req, "us-east-1"): c.Hidden(c.HIDDEN)})[0]["readings"][key]
        expect(f"{key}: found in one region, refused in the other", (r["value"], r["covers_everything"]), (1, False))
    expect("one region of two is not everything", read(regions=["us-east-1"])[0]["readings"][ADMIN]["covers_everything"], False)
    expect("no trail", val({("cloudtrail", "describe-trails"): {"trailList": []}}, "logs.activity_trail_all_regions"), False)
    expect("a stopped trail does not count", (val({("cloudtrail", "get-trail-status"): {"IsLogging": False}}, "logs.activity_trail_all_regions"),
                                             val({("cloudtrail", "get-trail-status"): {"IsLogging": False}}, "logs.activity_trails_stopped")), (False, 1))
    expect("trails that cannot be read", val({("cloudtrail", "describe-trails"): c.Hidden(c.HIDDEN)}, "logs.activity_trail_all_regions"), c.HIDDEN)
    lone = {"trailList": [{"Name": "west", "TrailARN": "arn:w", "HomeRegion": "us-west-2", "IsMultiRegionTrail": False}]}
    west = {("cloudtrail", "describe-trails", "us-west-2"): lone, ("cloudtrail", "describe-trails", "us-east-1"): {"trailList": []}, ("cloudtrail", "get-trail-status"): {"IsLogging": False}}
    expect("a stopped trail in another region", val(west, "logs.activity_trails_stopped"), 1)
    SEL, ALLR = ("cloudtrail", "get-event-selectors"), "logs.activity_trail_all_regions"
    for name, sel, want in (("changes only", {"EventSelectors": [{"IncludeManagementEvents": True, "ReadWriteType": "WriteOnly"}]}, False),
                            ("data events only", {"EventSelectors": [{"IncludeManagementEvents": False, "ReadWriteType": "All"}]}, False),
                            ("the ordinary setting", {"EventSelectors": [{"IncludeManagementEvents": True, "ReadWriteType": "All"}]}, True),
                            ("advanced, reads left out", {"AdvancedEventSelectors": [{"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Management"]}, {"Field": "readOnly", "Equals": ["false"]}]}]}, False),
                            ("reads and changes in two parts", {"EventSelectors": [{"IncludeManagementEvents": True, "ReadWriteType": "ReadOnly"}, {"IncludeManagementEvents": True, "ReadWriteType": "WriteOnly"}]}, True),
                            ("advanced, reads and changes in two parts", {"AdvancedEventSelectors": [{"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Management"]}, {"Field": "readOnly", "Equals": [v]}]} for v in ("true", "false")]}, True),
                            ("advanced, data only", {"AdvancedEventSelectors": [{"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Data"]}]}]}, False)):
        expect(f"a trail recording {name}", val({SEL: sel}, ALLR), want)
    pab, bpab = ("s3control", "get-public-access-block"), ("s3api", "get-public-access-block", "secret-bucket-name")
    expect("a bucket nothing protects", val({pab: c.Absent(), bpab: c.Absent()}, "storage.buckets_without_full_public_block"), 1)
    expect("a bucket with its own block", val({pab: c.Absent(), bpab: clean()[pab]}, "storage.buckets_without_full_public_block"), 0)
    half = lambda *on: {"PublicAccessBlockConfiguration": {k: True for k in on}}
    expect("two blocks from the account and two from the bucket", val({pab: half("BlockPublicAcls", "IgnorePublicAcls"), bpab: half("BlockPublicPolicy", "RestrictPublicBuckets")}, "storage.buckets_without_full_public_block"), 0)
    expect("a bucket that cannot be read", val({pab: c.Absent(), bpab: c.Hidden(c.HIDDEN)}, "storage.buckets_without_full_public_block"), c.HIDDEN)
    expect("no root second factor", val({("iam", "get-account-summary"): {"SummaryMap": {"AccountMFAEnabled": 0, "AccountAccessKeysPresent": 1}}}, "identity.root_mfa"), False)
    expect("no password policy means AWS's 8", val({("iam", "get-account-password-policy"): c.Absent()}, "identity.password_min_length"), 8)

    # 4. Contradictions, and what is not one.
    lg = ("logs", "describe-log-groups", "us-west-2")
    short = {lg: {"logGroups": [{"logGroupName": "/debug/x", "retentionInDays": 30}]}}
    nomfa = {("iam", "list-mfa-devices", PAT): {"MFADevices": []}}
    expect("an open port contradicts", clash(sg(rule(22, 22, WORLD))), ["network.admin_not_public"])
    expect("an all-open group contradicts both", clash(sg(rule(0, 65535, WORLD))), ["network.admin_not_public", "network.deny_by_default"])
    expect("the record already says no", clash(sg(rule(22, 22, WORLD)), record(network__admin_not_public=False)), [])
    expect("a short log group contradicts", clash(short), ["logs.retention_days"])
    expect("a short log group left out by name", clash(short, not_security_logs=["/debug/"]), [])
    expect("a record that says for ever", clash(None, record(logs__retention_days=0)), ["logs.retention_days"])
    expect("no second factor contradicts", clash(nomfa), ["auth.replay_resistant", "ids.single_factor_password_min_length"])
    expect("a shorter password than recorded", clash({("iam", "get-account-password-policy"): c.Absent()}), ["ids.password_min_length"])
    expect("the password rule where nobody has a password", clash({("iam", "get-account-password-policy"): c.Absent(), ("iam", "get-login-profile", PAT): c.Absent()}), [])
    key = {("iam", "list-access-keys", PAT): {"AccessKeyMetadata": [{"AccessKeyId": "AKIAEXAMPLEEXAMPLE12", "Status": "Active", "CreateDate": ago(300)}]},
           ("iam", "get-access-key-last-used", "AKIAEXAMPLEEXAMPLE12"): {"AccessKeyLastUsed": {"LastUsedDate": ago(200)}}}
    expect("an unused key of someone who signs in contradicts nothing", (clash(key), val(key, "identity.longest_unused_active_credential_days")), ([], 200))
    away = {("iam", "list-users"): {"Users": [{"UserName": PAT, "PasswordLastUsed": ago(150)}]}}
    expect("someone who has not been in for months contradicts", clash({**key, **away}), ["ids.inactive_disabled_days"])
    never = {**key, ("iam", "get-access-key-last-used", "AKIAEXAMPLEEXAMPLE12"): {"AccessKeyLastUsed": {"ServiceName": "N/A"}}}
    expect("a key never used counts from when it was made", val(never, "identity.longest_unused_active_credential_days"), 300)
    off = copy.deepcopy(key)
    off[("iam", "list-access-keys", PAT)]["AccessKeyMetadata"][0]["Status"] = "Inactive"
    expect("a key turned off does not count", val(off, "identity.longest_unused_active_credential_days"), 2)
    expect("users that cannot be listed contradict nothing", clash({("iam", "list-users"): c.Hidden(c.HIDDEN)}), [])
    expect("only passwords alone, against the rule for two factors", clash({**nomfa, ("iam", "get-account-password-policy"): c.Absent()}, record(auth__replay_resistant=False, ids__single_factor_password_min_length=8)), [])
    one = read(regions=["us-east-1"])[0]["readings"]
    expect("none found in one region of two is not agreement", "network.admin_not_public" in m.compare(record(), one)[1], False)
    expect("none found everywhere is compared", "network.admin_not_public" in m.compare(record(), read()[0]["readings"])[1], True)
    expect("a record with nothing in it", m.compare({}, read(short)[0]["readings"])[0], [])
    expect("a record that is not one", m.compare([], read(short)[0]["readings"])[0], [])

    # 5. Nothing that names anything reaches the file for the repository.
    everything = {**away, **sg(rule(22, 22, WORLD)), **short, **nomfa, **key, pab: c.Absent(), bpab: c.Absent()}
    out, det = read(everything, not_security_logs=["/quiet/"])
    text = json.dumps(out)
    for secret in (ACCOUNT, PAT, "sg-1", "vpc-1", "secret-bucket-name", "/debug", "/quiet", "AKIA", "LE12", "admin-role", "us-west-2", "198.51.100"):
        expect(f"{secret} is not in the readings", secret in text, False)
    expect("the details do name them", all(x in json.dumps(det) for x in (PAT, "sg-1", "secret-bucket-name", "/debug")), True)
    expect("a whole key id is in neither", "AKIAEXAMPLE" in text + json.dumps(det), False)

    # 6. The wrong account is not read.
    try:
        c.collect(fake(clean()), NOW, "999999999999")
        expect("the wrong account", "read", "refused")
    except SystemExit:
        expect("the wrong account", "refused", "refused")

    # 7. The command: files, exit codes, and AWS's refusals told apart from other failures.
    with tempfile.TemporaryDirectory() as d:
        os.makedirs(os.path.join(d, "bin"))
        aws = os.path.join(d, "bin", "aws")
        open(aws, "w").write('#!/bin/sh\necho "An error occurred ($AWS_FAKE) when calling the X operation: no" >&2\nexit 254\n')
        os.chmod(aws, 0o700)
        old = os.environ["PATH"]
        os.environ["PATH"] = os.path.join(d, "bin") + os.pathsep + old
        try:
            for code, want in (("AccessDenied", c.HIDDEN), ("UnauthorizedOperation", c.HIDDEN), ("AccessDeniedException", c.HIDDEN),
                               ("ThrottlingException", c.FAILED), ("ExpiredToken", c.FAILED), ("NoSuchEntity", "absent"),
                               ("NoSuchEntityException", "absent"), ("NoSuchPublicAccessBlockConfiguration", "absent")):
                os.environ["AWS_FAKE"] = code
                try:
                    c.cli(None)("iam", "list-users")
                    got = "answered"
                except c.Absent:
                    got = "absent"
                except c.Hidden as exc:
                    got = str(exc)
                expect(f"AWS says {code}", got, want)
        finally:
            os.environ["PATH"] = old
            os.environ.pop("AWS_FAKE", None)

        def main(*args, answers=None):
            orig = c.cli
            c.cli = lambda profile: fake(answers or clean())
            buf = io.StringIO()
            try:
                with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
                    return c.main(list(args)), buf.getvalue()
            except SystemExit as exc:
                return exc.code, buf.getvalue()
            finally:
                c.cli = orig
        o, det_f, rec = (os.path.join(d, x) for x in ("r.json", "details.json", "rec.json"))
        json.dump(record(), open(rec, "w"))
        rc, said = main("--out", o, "--expect-account", ACCOUNT, "--details", det_f, "--compare", rec, answers={**clean(), **everything})
        expect("the command exits 1 on a contradiction", rc, 1)
        expect("the screen names nobody and nothing", any(x in said for x in (PAT, "sg-1", "secret-bucket-name", ACCOUNT)), False)
        expect("only the owner can read the details", stat.S_IMODE(os.stat(det_f).st_mode), 0o600)
        expect("the same from the file", main("--from", o, "--compare", rec)[0], 1)
        expect("a clean account exits 0", main("--out", o, "--expect-account", ACCOUNT, "--compare", rec)[0], 0)
        expect("no account number", main("--out", o)[0], 2)
        os.makedirs(os.path.join(d, "repo", ".git"))
        os.makedirs(os.path.join(d, "repo", "sub"))
        inside = os.path.join(d, "repo", "sub", "details.json")
        expect("details inside a repository are refused", (main("--out", o, "--expect-account", ACCOUNT, "--details", inside)[0], os.path.exists(inside)), (2, False))
        link = os.path.join(d, "innocent.json")
        os.symlink(inside, link)
        expect("details through a link into a repository are refused", (main("--out", o, "--expect-account", ACCOUNT, "--details", link)[0], os.path.exists(inside)), (2, False))
        shut = {k: (c.Hidden(c.HIDDEN) if k[0] != "sts" and k != ("ec2", "describe-regions") else v) for k, v in clean().items()}
        gone = os.path.join(d, "none.json")
        expect("nothing readable writes nothing", (main("--out", gone, "--expect-account", ACCOUNT, answers=shut)[0], os.path.exists(gone)), (2, False))

        # 8. The settings check makes the same comparison, on the committed file.
        repo = os.path.join(d, "sys")
        os.makedirs(os.path.join(repo, "evidence"))
        g = lambda *a: subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a], cwd=repo, check=True, capture_output=True)
        catalog = json.load(open(os.path.join(HOME, "catalog", "settings.json")))["settings"]
        want = {k: e["value"] for k, e in record()["settings"].items()}

        def good(s):
            t = s["test"]
            return want.get(s["id"], {"min": t.get("value"), "max": t.get("value"), "true": True}.get(t["kind"], (t.get("values") or [None])[0]))
        full = {"reviewed_at": NOW.isoformat(), "settings": {s["id"]: {
            "value": good(s), "where": "Provider console", "checked_on": NOW.date().isoformat(),
            "checked_by": {"kind": "human", "role": "maintainer"}, "evidence": ["evidence/console.md"]} for s in catalog}}
        json.dump(full, open(os.path.join(repo, "evidence", "security-settings.json"), "w"))
        open(os.path.join(repo, "evidence", "console.md"), "w").write("Notes from the provider's console.\n")
        json.dump({"roles": [{"id": "maintainer", "title": "Maintainer"}]}, open(os.path.join(repo, "baseline-scope.json"), "w"))
        g("init", "-q")

        def check(control, readings):
            p = os.path.join(repo, "evidence", "aws-readings.json")
            if readings is None:
                os.path.exists(p) and os.remove(p)
            else:
                open(p, "w").write(readings if isinstance(readings, str) else json.dumps(readings))
            g("add", "-A")
            g("commit", "-q", "--allow-empty", "-m", "x")
            r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "checks", "security_settings.py"), control, HOME],
                               cwd=repo, capture_output=True, text=True, env={**os.environ, "BASELINE_HOME": HOME}, timeout=120)
            return r.returncode, r.stdout
        bad_out = read(everything)[0]
        for control, names in (("BL-SC-03", "network.admin_not_public"), ("BL-AU-03", "logs.retention_days"),
                               ("BL-IA-03", "auth.replay_resistant"), ("BL-IA-04", "ids.inactive_disabled_days")):
            base = check(control, None)
            expect(f"{control} without readings", base[0], 0)
            expect(f"{control} with clean readings", check(control, read()[0])[0], 0)
            rc, said = check(control, bad_out)
            expect(f"{control} with a contradiction", (rc, f"{names}: AWS contradicts" in said), (1, True))
        expect("a control AWS says nothing about", check("BL-AC-05", bad_out)[0], 0)
        expect("a readings file that is not one", check("BL-SC-03", {"readings": {}})[0], 1)
        expect("a readings file that is not JSON", check("BL-SC-03", "{")[0], 1)
        for name, v in (("a count written as text", "3"), ("a negative count", -1), ("nothing", None), ("a fraction", 1.5)):
            expect(f"a readings file with {name}", check("BL-SC-03", {**read()[0], "readings": {ADMIN: {"value": v}}})[0], 1)
        dark = {**read()[0], "readings": {ADMIN: {"value": c.HIDDEN}}}
        rc, said = check("BL-SC-03", dark)
        expect("nothing to compare is said", (rc, "was not compared" in said, "no contradiction" in said), (0, True, False))
        late = {**read()[0], "collected_at": ago(-3)}
        expect("readings from the future", check("BL-SC-03", late)[0], 1)
        old_r = {**read()[0], "collected_at": ago(150)}
        rc, said = check("BL-SC-03", old_r)
        expect("old readings are named", (rc, "read it again" in said), (0, True))


def caught():
    global problems
    keep, problems = problems, []
    try:
        run()
        return bool(problems)
    except Exception:  # a broken guard that crashes the gate is caught too
        return True
    finally:
        problems = keep


def mutations():
    def swap(obj, name, new):
        old = getattr(obj, name)
        setattr(obj, name, new)
        try:
            return caught()
        finally:
            setattr(obj, name, old)
    note = c.Reader.note
    return {
        "a write request allowed": swap(c, "CALLS", c.CALLS | {("iam", "create-user")}),
        "a refusal read as none": swap(c.Reader, "note", lambda self, k, w, v, unread=(), names=(), regional=False: note(self, k, w, v, (), names, regional)),
        "names written into the readings": swap(c.Reader, "note", lambda self, k, w, v, unread=(), names=(), regional=False: note(self, k, w + " ".join(names), v, unread, names, regional)),
        "the world not recognised in pieces": swap(c, "is_world", lambda cidrs: WORLD in cidrs or "::/0" in cidrs),
        "details allowed in a repository": swap(c, "in_git", lambda p: False),
        "no contradiction ever found": swap(m, "compare", lambda a, b: ([], set())),
        "every AWS failure read as a refusal": swap(c, "DENIED", c.re.compile("")),
    }


run()
missed = [k for k, v in mutations().items() if not v] if not problems else []
n = count
if problems or missed:
    print("gate 35 FAILED:\n  " + "\n  ".join(problems + [f"not caught: {x}" for x in missed]))
    sys.exit(1)
print("  ok   the AWS reader: it can only read, names nothing in the file for the repository, never writes what it could "
      "not see as none, and both it and the settings check catch a record AWS contradicts; 7 broken guards caught")
