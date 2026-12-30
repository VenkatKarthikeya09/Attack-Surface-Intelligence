#!/usr/bin/env python3
"""Ingest Nmap XML and compare normalized asset inventory snapshots."""
import argparse,csv,json,sys,xml.etree.ElementTree as ET
from pathlib import Path
from datetime import datetime,timezone

def parse_nmap(path):
    root=ET.parse(path).getroot(); assets=[]
    for host in root.findall("host"):
        status=host.find("status")
        if status is not None and status.get("state")!="up": continue
        addr=host.find("address")
        if addr is None: continue
        names=[x.get("name") for x in host.findall("./hostnames/hostname")]
        services=[]
        for port in host.findall("./ports/port"):
            state=port.find("state"); service=port.find("service")
            services.append({"protocol":port.get("protocol"),"port":int(port.get("portid")),
              "state":state.get("state") if state is not None else "unknown",
              "service":service.get("name") if service is not None else "unknown",
              "product":service.get("product") if service is not None else None,
              "version":service.get("version") if service is not None else None})
        assets.append({"ip":addr.get("addr"),"hostname":names[0] if names else None,"services":services})
    return {"schema_version":"1.0","generated_utc":datetime.now(timezone.utc).isoformat(),"assets":assets}

def service_key(asset,service):
    return (asset["ip"],service["protocol"],service["port"])

def diff_assets(previous,current):
    old={(a["ip"],s["protocol"],s["port"]):s for a in previous["assets"] for s in a["services"] if s["state"]=="open"}
    new={(a["ip"],s["protocol"],s["port"]):s for a in current["assets"] for s in a["services"] if s["state"]=="open"}
    changes=[]
    for key,s in new.items():
        if key not in old:
            changes.append({"change":"newly-exposed-service","ip":key[0],"protocol":key[1],"port":key[2],"service":s.get("service")})
        elif old[key]!=s:
            changes.append({"change":"service-metadata-changed","ip":key[0],"protocol":key[1],"port":key[2],"before":old[key],"after":s})
    for key,s in old.items():
        if key not in new:
            changes.append({"change":"service-no-longer-observed-open","ip":key[0],"protocol":key[1],"port":key[2],"previous_service":s.get("service")})
    return changes

def main():
    ap=argparse.ArgumentParser(description=__doc__);sub=ap.add_subparsers(dest="cmd",required=True)
    i=sub.add_parser("ingest");i.add_argument("--nmap-xml",required=True);i.add_argument("--out",default="output")
    d=sub.add_parser("diff");d.add_argument("--previous",required=True);d.add_argument("--current",required=True);d.add_argument("--out",default="output")
    a=ap.parse_args();out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
    if a.cmd=="ingest":
        data=parse_nmap(a.nmap_xml);target=out/"assets.json";target.write_text(json.dumps(data,indent=2));print(f"Normalized {len(data['assets'])} asset(s) → {target}")
    else:
        previous=json.loads(Path(a.previous).read_text());current=json.loads(Path(a.current).read_text())
        changes=diff_assets(previous,current);target=out/"exposure-diff.json"
        target.write_text(json.dumps({"change_count":len(changes),"changes":changes},indent=2))
        print(f"Exposure changes: {len(changes)} → {target}")
if __name__=="__main__":
    try:main()
    except (OSError,ValueError,ET.ParseError,KeyError) as e:
        print(f"surface: error: {e}",file=sys.stderr);raise SystemExit(2)
