import json
EDGES=[("alice","team_share","read"),("alice","prod_db","admin"),("bob","team_share","read"),("carol","billing","read"),("dave","prod_db","read"),("erin","prod_db","admin"),("erin","audit_log","delete")]
POLICY={"prod_db":{"admin":["alice"]},"audit_log":{"delete":[]}}
def detect(edges=EDGES,policy=POLICY):
    violations=[]
    for user,resource,action in edges:
        allowed=policy.get(resource,{}).get(action)
        if allowed is not None and user not in allowed:
            violations.append({"user":user,"resource":resource,"action":action,"severity":"high" if action in ("admin","delete") else "medium","remediation":f"revoke {action} on {resource} for {user}"})
    return violations
def main():
    v=detect(); print(json.dumps({"violations":v,"count":len(v)},indent=2))
if __name__=="__main__": main()
