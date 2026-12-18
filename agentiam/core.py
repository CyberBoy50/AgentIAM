import json
DANGEROUS_SCOPES={"*":"wildcard scope grants everything","admin":"full admin","write:all":"write everywhere",
"delete":"destructive","exec":"code execution","shell":"shell access","secrets:read":"reads secrets",
"iam:*":"full IAM control","billing":"billing access"}
def audit_policy(policy):
    findings=[]
    agents=policy.get("agents",[])
    audiences={}
    for a in agents:
        name=a.get("name","?")
        scopes=a.get("scopes",[])
        aud=a.get("audience","")
        if aud: audiences.setdefault(aud,[]).append(name)
        if not aud: findings.append({"agent":name,"severity":"high","detail":"no audience set - token can be replayed anywhere"})
        if not a.get("expires_minutes"): findings.append({"agent":name,"severity":"medium","detail":"no token expiry set"})
        elif a["expires_minutes"]>1440: findings.append({"agent":name,"severity":"medium","detail":f"token expiry {a['expires_minutes']}m is over 24h"})
        for s in scopes:
            if s in DANGEROUS_SCOPES:
                findings.append({"agent":name,"severity":"critical" if s in("*","admin","iam:*") else "high","detail":f"scope '{s}': {DANGEROUS_SCOPES[s]}"})
            if s.endswith(":*") and s not in DANGEROUS_SCOPES:
                findings.append({"agent":name,"severity":"medium","detail":f"wildcard scope '{s}' - narrow it"})
        if a.get("can_delegate") and not a.get("delegate_scopes"):
            findings.append({"agent":name,"severity":"high","detail":"can delegate without narrowed delegate_scopes (privilege escalation)"})
    for aud,names in audiences.items():
        if len(names)>3:
            findings.append({"agent":",".join(names),"severity":"low","detail":f"audience '{aud}' shared by {len(names)} agents - consider isolation"})
    order={"critical":0,"high":1,"medium":2,"low":3}
    findings.sort(key=lambda f:order[f["severity"]])
    score=max(0,100-sum({"critical":30,"high":15,"medium":7,"low":3}[f["severity"]] for f in findings))
    return {"agents":len(agents),"findings":findings,"score":score}
def narrow_scopes(scopes, allowed):
    return [s for s in scopes if s in allowed]
def token_exchange_plan(agent, target_audience, allowed_scopes):
    return {"agent":agent.get("name"),"from_audience":agent.get("audience"),"to_audience":target_audience,
            "granted_scopes":narrow_scopes(agent.get("scopes",[]),allowed_scopes),
            "expires_minutes":min(agent.get("expires_minutes") or 60,60),
            "note":"exchange mints a short-lived, audience-bound, narrowed token - never forward the original"}
