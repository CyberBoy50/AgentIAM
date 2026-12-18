import argparse, json, sys
from .core import audit_policy, token_exchange_plan
def main(argv=None):
    p=argparse.ArgumentParser(prog="agentiam",description="Audit AI-agent IAM policy: scopes, audiences, expiry, delegation. Plan narrowed token exchanges.")
    sub=p.add_subparsers(dest="cmd",required=True)
    a=sub.add_parser("audit"); a.add_argument("policy"); a.add_argument("--json",action="store_true"); a.add_argument("--min-score",type=int)
    b=sub.add_parser("exchange"); b.add_argument("policy"); b.add_argument("--agent",required=True); b.add_argument("--audience",required=True); b.add_argument("--allow",nargs="+",required=True)
    args=p.parse_args(argv)
    policy=json.load(open(args.policy,encoding="utf-8"))
    if args.cmd=="audit":
        r=audit_policy(policy)
        if args.json: print(json.dumps(r,indent=2))
        else:
            print(f"Audited {r['agents']} agent(s), score {r['score']}/100")
            for f in r["findings"]: print(f"[{f['severity'].upper()}] {f['agent']}: {f['detail']}")
            if not r["findings"]: print("No findings - least privilege looks good.")
        if args.min_score is not None and r["score"]<args.min_score: return 2
        return 0
    agent=next((x for x in policy.get("agents",[]) if x.get("name")==args.agent),None)
    if not agent: print("agent not found"); return 2
    print(json.dumps(token_exchange_plan(agent,args.audience,args.allow),indent=2))
    return 0
if __name__=="__main__":
    sys.exit(main())
