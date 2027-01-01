"""Fail-closed transport check for manually approved, sanitized BTWW v0.3.4/v0.3.5 HTML.
No access to the scientific repositories or private sources. No external calls.
The private-side release gate provides source/rights review; SHA binds exact bytes.
"""
import base64
import gzip
import hashlib
import io
import json
import math
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

PREVIOUS = "0.3.5-public-candidate"
PREVIOUS_HASH = "6e69f976b84183e6c5b2c8ec6561c7d1e7a5eaa50eafefff9347bee54481ffeb"
VERSION = "0.3.6-public-candidate"
SKELETON = "2b359c2382b87f0958a1898863b98dcd856b89eb0aa8da41554b36a28f9d1db6"
LEGACY_VERSION = "0.3.4-public-candidate"
LEGACY_SKELETON = "21466188b5225fe2dc8c74dc764de33e80eed69996c64be5c4abef03cdf41613"
MODELS = {"ecmwf_ifs", "ncep_gfs_global", "icon_global"}
TZ = ZoneInfo("America/Sao_Paulo")
DATA = re.compile(r'(<script id="bundle" type="application/json">)(.*?)(</script>)', re.S)

def check(ok):
    if not ok:
        raise ValueError("Release rejected: content, time or permitted structure differs")

def digest(b):
    return hashlib.sha256(b).hexdigest()

def ts(s):
    check(isinstance(s,str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z",s))
    return datetime.fromisoformat(s)

def skeleton_and_json(html):
    matches=list(DATA.finditer(html));check(len(matches)==1)
    match=matches[0]
    data=match[2]
    data_hash=base64.b64encode(hashlib.sha256(data.encode()).digest()).decode()
    marker="'sha256-"+data_hash+"'"
    check(html.count(marker)==1)
    norm=(html[:match.start(2)]+"__PAYLOAD__"+html[match.end(2):]).replace(marker,"'sha256-__DATA_HASH__'",1)
    return digest(norm.encode()),json.loads(data)

def verify(encoded, expected, now):
    check(isinstance(encoded,str) and 1<=len(encoded)<=60000 and re.fullmatch(r"[A-Za-z0-9+/=]+",encoded))
    check(isinstance(expected,str) and re.fullmatch(r"[0-9a-f]{64}",expected))
    with gzip.GzipFile(fileobj=io.BytesIO(base64.b64decode(encoded,validate=True))) as z:
        raw=z.read(250001)
    check(0<len(raw)<=250000 and digest(raw)==expected)
    sk,p=skeleton_and_json(raw.decode("utf-8"))
    check(set(p)=={"mode","version","cutoff","published_at","dates","sources","intervals","model_status","automatic","manual","rain_summary","observation_status"})
    legacy=p["version"]==LEGACY_VERSION
    check(p["mode"]=="public_static" and ((legacy and sk==LEGACY_SKELETON) or (p["version"]==PREVIOUS and sk==PREVIOUS_HASH) or (p["version"]==VERSION and sk==SKELETON)))
    cut,pub=ts(p["cutoff"]),ts(p["published_at"])
    check(cut<=pub<=now and now-cut<=timedelta(hours=2) and cut.astimezone(TZ).date()==now.astimezone(TZ).date())
    day=cut.astimezone(TZ).date()
    dates=[str(day+timedelta(days=i)) for i in range(3)]
    check(p["dates"]==dates and set(p["sources"])==MODELS)
    check(p["model_status"]=={**dict.fromkeys(MODELS,"Disponível"),"MONAN":"Divulgação em revisão","WN3":"Dados futuros restritos"})
    for s in p["sources"].values():
        check(set(s)=={"available","init","native_hours","fallback"} and s["init"] is None and type(s["native_hours"]) is int and s["native_hours"]==1 and type(s["fallback"]) is bool)
        a=ts(s["available"]);check(a<=cut and now-a<=timedelta(hours=16))
    if not legacy: check(len({s["available"] for s in p["sources"].values()})==1)
    check(type(p["intervals"]) is list and 1<=len(p["intervals"])<=216)
    actual={}
    primary=set()
    for x in p["intervals"]:
        check(set(x)==({"model","start","end","mm","prospective"} if legacy else {"model","start","end","mm","prospective","capture"}) and x["model"] in MODELS)
        a,b=ts(x["start"]),ts(x["end"])
        check(str(a.astimezone(TZ).date()) in dates and a.minute==a.second==0 and b-a==timedelta(hours=1))
        check(type(x["mm"]) in (int,float) and math.isfinite(x["mm"]) and x["mm"]>=0)
        latest=ts(p["sources"][x["model"]]["available"])
        capture=latest if legacy else ts(x["capture"])
        check(capture<=latest and cut-capture<=timedelta(hours=48 if p["version"]==VERSION and b<=cut else 24) and (capture==latest or a>=capture))
        check(type(x["prospective"]) is bool and x["prospective"]==(a>=capture))
        key=(x["model"],a);check(key not in actual)
        actual[key]=x["prospective"] and now-capture<=timedelta(hours=16)
        if capture==latest: primary.add(key)
    next_hour=now.replace(minute=0,second=0,microsecond=0)
    if next_hour<now: next_hour+=timedelta(hours=1)
    tomorrow=datetime.combine(day+timedelta(days=1),datetime.min.time(),TZ).astimezone(timezone.utc)
    pm=(now.astimezone(TZ).hour>=15 and all(ts(s["available"]).astimezone(TZ).date()==day and ts(s["available"]).astimezone(TZ).hour>=15 for s in p["sources"].values()) and all(a>=tomorrow for _,a in primary))
    check({m for m,_ in primary}==MODELS)
    start,n=(tomorrow,48) if pm else (next_hour,24)
    check(all(actual.get((m,start+timedelta(hours=i))) is True for m in MODELS for i in range(n)))
    check(p["manual"]==[])
    check(p["automatic"]==[dict(date=str(day-timedelta(days=i)),mm=None,status="AUSENTE",hours=0,minutes=0) for i in range(30,0,-1)])
    check(p["rain_summary"]=={k:dict(days=n,total_mm=None,valid_days=0) for k,n in [("yesterday",1),("week",7),("month",day.day-1)]})
    check(p["observation_status"]==dict.fromkeys(("automatic","manual"),"Divulgação de medições pendente de autorização."))
    return raw

if __name__=="__main__":
    try:
        artifact=verify(os.environ["BTWW_PAYLOAD"],os.environ["BTWW_SHA"],datetime.now(timezone.utc))
        out=Path("_site");out.mkdir(exist_ok=False);(out/"index.html").write_bytes(artifact)
        print("RELEASE_OK — sanitized HTML, SHA, template, source, time and coverage checked")
    except Exception:
        raise SystemExit("RELEASE_REJECTED — previous site preserved; review artifact privately") from None
