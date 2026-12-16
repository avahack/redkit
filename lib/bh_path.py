#!/usr/bin/env python3
"""BloodHound attack-path finder for SharpHound / bloodhound-python JSON exports."""

import collections
import glob
import json
import os
import sys
import zipfile

TYPE1 = {
    "users": "user",
    "groups": "group",
    "computers": "computer",
    "domains": "domain",
    "gpos": "gpo",
    "ous": "ou",
    "containers": "container",
}

TECH = {
    "MemberOf": "member of the group",
    "GenericAll": "GenericAll: add to group / reset password / shadow credentials",
    "GenericWrite": "GenericWrite: targeted Kerberoast or shadow credentials (AddKeyCredentialLink)",
    "Owns": "Owns: WriteDacl on self then full control",
    "WriteDacl": "WriteDacl: grant yourself GenericAll",
    "WriteOwner": "WriteOwner: set yourself owner, then WriteDacl",
    "ForceChangePassword": "ForceChangePassword: reset target password without old password",
    "AddMember": "AddMember: add yourself to the group",
    "AddSelf": "AddSelf: add yourself to the group",
    "AddKeyCredentialLink": "Shadow Credentials: certipy shadow auto / pywhisker",
    "AllowedToDelegate": "constrained delegation: getST -impersonate Administrator",
    "AllowedToAct": "RBCD: addcomputer + rbcd + getST",
    "AdminTo": "local admin: secretsdump / psexec to dump creds",
    "CanPSRemote": "WinRM: evil-winrm remote shell",
    "CanRDP": "RDP access",
    "ExecuteDCOM": "DCOM remote code execution",
    "HasSession": "active session: steal token/creds (lsassy/mimikatz)",
    "GetChangesAll": "DCSync: replicate secrets (dump krbtgt -> Golden Ticket)",
    "DCSync": "DCSync: dump the whole domain",
    "SyncLAPSPassword": "read LAPS password",
    "ReadGMSAPassword": "read gMSA managed password",
    "ReadLAPSPassword": "read LAPS local-admin password",
}

DCSYNC_RIGHTS = {"GetChangesAll", "DCSync", "GetChanges"}


def load_files(src):
    out = []
    if zipfile.is_zipfile(src):
        with zipfile.ZipFile(src) as zf:
            for name in zf.namelist():
                if name.endswith(".json"):
                    try:
                        out.append(json.loads(zf.read(name)))
                    except Exception:
                        pass
    elif os.path.isdir(src):
        for path in glob.glob(os.path.join(src, "**", "*.json"), recursive=True):
            try:
                with open(path, encoding="utf-8") as fh:
                    out.append(json.load(fh))
            except Exception:
                pass
    else:
        with open(src, encoding="utf-8") as fh:
            out.append(json.load(fh))
    return out


def results(x):
    if isinstance(x, dict):
        return x.get("Results") or x.get("results") or []
    return x or []


def main(argv):
    if not argv:
        print("usage: bh_path.py <zip-or-dir> [owned ...]", file=sys.stderr)
        return 2

    emit = "--emit" in argv
    argv = [a for a in argv if a != "--emit"]
    src = argv[0]
    owned = [o.upper() for o in argv[1:]]

    name = {}
    ntype = {}
    edges = collections.defaultdict(list)
    targets = set()
    domain_sids = set()

    for blob in load_files(src):
        typ = (blob.get("meta", {}) or {}).get("type", "")
        for obj in blob.get("data", []) or []:
            sid = obj.get("ObjectIdentifier") or (obj.get("Properties", {}) or {}).get("objectid")
            if not sid:
                continue
            props = obj.get("Properties", {}) or {}
            nm = (props.get("name") or props.get("distinguishedname") or sid).upper()
            name[sid] = nm
            ntype[sid] = TYPE1.get(typ, "")
            if props.get("highvalue") is True:
                targets.add(sid)
            if typ == "domains":
                domain_sids.add(sid)
            if nm.startswith(("DOMAIN ADMINS@", "ENTERPRISE ADMINS@", "ADMINISTRATORS@", "DOMAIN CONTROLLERS@", "KEY ADMINS@")):
                targets.add(sid)

            for ace in obj.get("Aces", []) or []:
                principal = ace.get("PrincipalSID")
                right = ace.get("RightName") or ace.get("Right")
                if not principal or not right:
                    continue
                edges[principal].append((sid, right))
                if right in DCSYNC_RIGHTS and typ == "domains":
                    targets.add(principal)

            for member in results(obj.get("Members")):
                mid = member.get("ObjectIdentifier") if isinstance(member, dict) else member
                if mid:
                    edges[mid].append((sid, "MemberOf"))

            for key, right in (
                ("LocalAdmins", "AdminTo"),
                ("PSRemoteUsers", "CanPSRemote"),
                ("RemoteDesktopUsers", "CanRDP"),
                ("DcomUsers", "ExecuteDCOM"),
                ("AllowedToAct", "AllowedToAct"),
            ):
                for pr in results(obj.get(key)):
                    pid = pr.get("ObjectIdentifier") if isinstance(pr, dict) else pr
                    if pid:
                        edges[pid].append((sid, right))

            for sess in results(obj.get("Sessions")):
                user_sid = sess.get("UserSID") if isinstance(sess, dict) else None
                if user_sid:
                    edges[sid].append((user_sid, "HasSession"))

            for deleg in obj.get("AllowedToDelegate", []) or []:
                did = deleg.get("ObjectIdentifier") if isinstance(deleg, dict) else deleg
                if did:
                    edges[sid].append((did, "AllowedToDelegate"))

    sids_by_name = {v: k for k, v in name.items()}
    sources = [s for s in owned if s in name] + [sids_by_name[o] for o in owned if o in sids_by_name]
    sources = list(dict.fromkeys(sources))

    if not emit:
        total_edges = sum(len(v) for v in edges.values())
        print(f"# BloodHound path analysis: {len(name)} nodes, {total_edges} edges, {len(targets)} high-value target(s)")
    if not targets:
        if not emit:
            print("no Domain Admin / high-value nodes found in the data")
        return 0

    if not emit:
        for principal, outs in edges.items():
            for dst, right in outs:
                if right in DCSYNC_RIGHTS and dst in domain_sids:
                    print(f"[DCSYNC] {name.get(principal, principal)} has {right} on the domain -> DCSync now (secretsdump -just-dc)")

    if not sources:
        if not emit:
            print("\n(no owned principals supplied; pass users you control to get owned->DA paths)")
            for principal, outs in edges.items():
                for dst, right in outs:
                    if dst in targets and right != "MemberOf":
                        print(f"[1-HOP-TO-DA] {name.get(principal, principal)}  =({right})=>  {name.get(dst, dst)}  [{TECH.get(right, right)}]")
        return 0

    prev = {s: None for s in sources}
    queue = collections.deque(sources)
    hit = None
    while queue:
        cur = queue.popleft()
        if cur in targets and cur not in sources:
            hit = cur
            break
        for dst, right in edges.get(cur, []):
            if dst not in prev:
                prev[dst] = (cur, right)
                queue.append(dst)
                if dst in targets:
                    hit = dst
                    queue.clear()
                    break

    if not hit:
        if not emit:
            print("\nno path from the owned principals to Domain Admin in this data (try collecting with -c All, or mark more owned principals)")
        return 0

    chain = []
    node = hit
    while prev.get(node):
        parent, right = prev[node]
        chain.append((parent, right, node))
        node = parent
    chain.reverse()

    if emit:
        for parent, right, dst in chain:
            print(
                "EDGE\t%s\t%s\t%s\t%s\t%s\t%s\t%s"
                % (parent, name.get(parent, parent), ntype.get(parent, ""), right, dst, name.get(dst, dst), ntype.get(dst, ""))
            )
        print("GOAL\t%s\t%s" % (hit, name.get(hit, hit)))
        return 0

    print(f"\n*** OWNED -> DOMAIN ADMIN path found ({len(chain)} hop(s)) ***")
    print(f"START (owned): {name.get(chain[0][0], chain[0][0])}")
    for i, (parent, right, dst) in enumerate(chain, 1):
        print(f"  {i}. {name.get(parent, parent)}  =({right})=>  {name.get(dst, dst)}")
        print(f"       abuse: {TECH.get(right, right)}")
    print(f"GOAL: {name.get(hit, hit)}  ==> Domain Admin")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
