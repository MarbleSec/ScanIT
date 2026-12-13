#!/usr/bin/env python3
import ipaddress
import json
import os
import re
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import threading
import time
import webbrowser

from flask import Flask, Response, abort, jsonify, request

MAX_ADDRESSES = 65536
MAX_RATE = 10000
TOKEN = secrets.token_urlsafe(24)
app = Flask(__name__)
RUN = {"proc": None, "lock": threading.Lock(), "timed_out": False}

PORTS_RE = re.compile(r"^\d{1,5}([,-]\d{1,5})*$")
RANGE_RE = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})-(\d{1,3})$")
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")

TOOLS = {
    "nmap": {
        "name": "nmap", "bin": "nmap",
        "desc": "Host discovery / port checks",
        "modes": [
            {"id": "ping", "label": "Ping scan (default probes)", "fields": ["target"], "raw": False},
            {"id": "arp", "label": "ARP discovery (local subnet)", "fields": ["target", "iface"], "raw": True},
            {"id": "icmp", "label": "ICMP echo ping (-PE)", "fields": ["target"], "raw": True},
            {"id": "tcp", "label": "TCP SYN ping (-PS)", "fields": ["target", "ports"], "raw": False},
            {"id": "udp", "label": "UDP ping (-PU)", "fields": ["target", "ports"], "raw": True},
            {"id": "ports", "label": "TCP connect port check", "fields": ["target", "ports"], "raw": False},
        ],
    },
    "arp-scan": {
        "name": "arp-scan", "bin": "arp-scan",
        "desc": "finds hosts on the local network with ARP requests",
        "modes": [{"id": "scan", "label": "ARP sweep", "fields": ["iface", "target"], "raw": True}],
    },
    "netdiscover": {
        "name": "netdiscover", "bin": "netdiscover",
        "desc": "listens for ARP traffic / Active mode sweeps a range.",
        "modes": [
            {"id": "passive", "label": "Passive listen", "fields": ["iface", "duration"], "raw": True},
            {"id": "active", "label": "Active range sweep", "fields": ["iface", "target"], "raw": True},
        ],
    },
    "masscan": {
        "name": "masscan", "bin": "masscan",
        "desc": "High speed SYN port discovery",
        "modes": [{"id": "scan", "label": "SYN port discovery", "fields": ["iface", "target", "ports", "rate"], "raw": True}],
    },
    "fping": {
        "name": "fping", "bin": "fping",
        "desc": "Fast ICMP echo sweep across a range ",
        "modes": [{"id": "sweep", "label": "ICMP sweep", "fields": ["target"], "raw": True}],
    },
}


def local_networks():
    try:
        out = subprocess.run(["ip", "-j", "-4", "addr", "show"], capture_output=True, text=True, timeout=5).stdout
        nets = []
        for item in json.loads(out):
            if item.get("ifname") == "lo":
                continue
            for a in item.get("addr_info", []):
                net = ipaddress.ip_interface(f"{a['local']}/{a['prefixlen']}").network
                nets.append({"name": item["ifname"], "cidr": str(net)})
        return nets
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        return []


def iface_names():
    try:
        return [n for n in os.listdir("/sys/class/net") if n != "lo"]
    except OSError:
        return []


def has_raw_caps(path):
    if not shutil.which("getcap"):
        return False
    try:
        out = subprocess.run(["getcap", path], capture_output=True, text=True, timeout=3).stdout
        return "cap_net_raw" in out
    except (OSError, subprocess.SubprocessError):
        return False


def sudo_ok():
    try:
        return subprocess.run(["sudo", "-n", "true"], capture_output=True, timeout=3).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


class ScopeError(ValueError):
    pass


def parse_targets(text, strict):
    text = (text or "").strip()
    if not text or len(text) > 200:
        raise ValueError("Enter a target.")
    parts = [text] if strict else [p.strip() for p in re.split(r"[,\s]+", text) if p.strip()]
    for part in parts:
        try:
            net = ipaddress.ip_network(part, strict=False)
            if net.version != 4:
                raise ScopeError("Only IPv4 targets are supported.")
            if net.num_addresses > MAX_ADDRESSES:
                raise ScopeError(f"Scope limit: {part} covers more than {MAX_ADDRESSES} addresses. Use /16 or smaller.")
            continue
        except ScopeError:
            raise
        except ValueError:
            if strict:
                raise ValueError("Enter an IPv4 address or CIDR range, for example 192.168.1.0/24.")
        m = RANGE_RE.match(part)
        if m:
            octets = [int(x) for x in m.groups()]
            if max(octets) > 255 or octets[4] < octets[3]:
                raise ValueError(f"Invalid range: {part}")
        elif not HOST_RE.match(part):
            raise ValueError(f"Invalid target: {part}")
    return parts


def parse_ports(text):
    text = (text or "").strip().replace(" ", "")
    if not PORTS_RE.match(text) or any(int(n) > 65535 for n in re.findall(r"\d+", text)):
        raise ValueError("Ports must look like 80,443 or 1-1024 (maximum 65535).")
    return text


def build(tool, mode, p):
    spec = TOOLS[tool]
    mspec = next((m for m in spec["modes"] if m["id"] == mode), None)
    if not mspec:
        raise ValueError("Unknown mode.")
    fields = mspec["fields"]
    iface = None
    if "iface" in fields:
        iface = p.get("iface")
        if iface not in iface_names():
            raise ValueError("Select a network interface.")
    strict = tool != "nmap"
    targets = parse_targets(p.get("target"), strict) if "target" in fields else []
    ports = parse_ports(p.get("ports")) if "ports" in fields else None
    exe = shutil.which(spec["bin"])
    if not exe:
        raise ValueError(f"{spec['bin']} is not installed.")
    timeout = 900

    if tool == "nmap":
        cmd = [exe, "-T3", "--max-retries", "2"]
        cmd += {
            "ping": ["-sn"], "arp": ["-sn", "-PR", "-e", iface], "icmp": ["-sn", "-PE"],
            "tcp": ["-sn", f"-PS{ports}"], "udp": ["-sn", f"-PU{ports}"], "ports": ["-sT", "-Pn", "-p", ports],
        }[mode]
        cmd += targets
    elif tool == "arp-scan":
        cmd = [exe, "-I", iface, "--retry=2"] + (targets if targets else ["--localnet"])
    elif tool == "netdiscover":
        if mode == "passive":
            timeout = max(5, min(600, int(p.get("duration") or 30)))
            cmd = [exe, "-p", "-i", iface, "-P"]
        else:
            cmd = [exe, "-i", iface, "-r", targets[0], "-P"]
    elif tool == "masscan":
        rate = max(100, min(MAX_RATE, int(p.get("rate") or 1000)))
        cmd = [exe, targets[0], "-p", ports, "--rate", str(rate), "--wait", "3", "-e", iface]
    else:  # fping
        cmd = [exe, "-a", "-q", "-r", "1", "-g", targets[0]]

    return cmd, timeout, mspec["raw"]


def stream(cmd, timeout, hint_needed, tool_bin):
    yield "$ " + shlex.join(cmd) + "\n\n"
    out_text = []
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
    except OSError as exc:
        yield f"Failed to start: {exc}\n"
        RUN["proc"] = None
        return
    RUN["proc"] = proc
    RUN["timed_out"] = False

    def expire():
        RUN["timed_out"] = True
        proc.terminate()

    timer = threading.Timer(timeout, expire)
    timer.start()
    try:
        for line in proc.stdout:
            out_text.append(line.lower())
            yield line
    finally:
        timer.cancel()
        if proc.poll() is None:
            proc.kill()
        proc.wait()
        RUN["proc"] = None
    if RUN["timed_out"]:
        yield f"\nStopped after {timeout} seconds.\n"
    elif proc.returncode:
        yield f"\nExited with code {proc.returncode}.\n"
        joined = "".join(out_text)
        if hint_needed or any(k in joined for k in ("permission", "root", "not permitted", "privilege")):
            yield (f"This tool needs raw socket access. Grant it once with:\n"
                   f"  sudo setcap cap_net_raw,cap_net_admin+eip $(which {tool_bin})\n"
                   f"or allow passwordless sudo for it.\n")
    else:
        yield "\nDone.\n"


@app.before_request
def guard():
    host = request.host.split(":")[0]
    if host not in ("127.0.0.1", "localhost"):
        abort(403)
    if request.path.startswith("/api/") and request.headers.get("X-Token") != TOKEN:
        abort(403)


@app.get("/")
def index():
    return Response(PAGE.replace("__TOKEN__", TOKEN), mimetype="text/html")


@app.get("/api/tools")
def api_tools():
    tools = []
    for tid, spec in TOOLS.items():
        tools.append({**spec, "id": tid, "installed": bool(shutil.which(spec["bin"]))})
    return jsonify({"tools": tools, "networks": local_networks(), "ifaces": iface_names()})


@app.post("/api/run")
def api_run():
    p = request.get_json(silent=True) or {}
    tool, mode = p.get("tool"), p.get("mode")
    if tool not in TOOLS:
        return jsonify(error="Unknown tool."), 400
    try:
        cmd, timeout, raw = build(tool, mode, p)
    except (ValueError, TypeError) as exc:
        return jsonify(error=str(exc)), 400
    with RUN["lock"]:
        if RUN["proc"] is not None:
            return jsonify(error="A scan is already running. Stop it first."), 409
        unprivileged = False
        if raw and os.geteuid() != 0:
            if has_raw_caps(cmd[0]):
                pass
            elif sudo_ok():
                cmd = ["sudo", "-n"] + cmd
            else:
                unprivileged = True
        env_note = cmd
        RUN["proc"] = True
    gen = stream(env_note, timeout, unprivileged, TOOLS[tool]["bin"])
    return Response(gen, mimetype="text/plain")


@app.post("/api/stop")
def api_stop():
    proc = RUN["proc"]
    if proc not in (None, True):
        proc.terminate()
    return jsonify(ok=True)


PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>ScanIT</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
:root{
  --bg:#F4F5F7; --surface:#FFFFFF; --text:#1C2128; --muted:#5B6470;
  --border:#D5D9DF; --accent:#1F4E8C; --accent-text:#FFFFFF;
}
*{box-sizing:border-box}
html,body{height:100%;margin:0}
body{background:var(--bg);color:var(--text);font:15px/1.5 system-ui,"Segoe UI",sans-serif;display:grid;grid-template-columns:250px 1fr}
aside{background:var(--surface);border-right:1px solid var(--border);padding:20px 12px;overflow:auto}
aside h1{font-size:16px;font-weight:650;margin:0 8px 16px}
.tool{display:block;width:100%;text-align:left;background:none;border:1px solid transparent;border-radius:6px;padding:9px 10px;color:var(--text);cursor:pointer;font:inherit}
.tool small{display:block;color:var(--muted);font-size:12px}
.tool:hover{background:var(--bg)}
.tool.active{background:var(--bg);border-color:var(--border);font-weight:600}
main{padding:24px 28px;overflow:auto;display:flex;flex-direction:column;gap:16px;min-width:0}
main h2{margin:0;font-size:20px}
.desc{margin:0;color:var(--muted);max-width:70ch}
.panel{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:18px}
.form{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:14px}
label{display:block;font-size:13px;font-weight:600;margin-bottom:4px}
input,select{width:100%;padding:8px 10px;border:1px solid var(--border);border-radius:6px;background:var(--surface);color:var(--text);font:inherit}
input:focus,select:focus,button:focus-visible{outline:2px solid var(--accent);outline-offset:1px}
.row{display:flex;gap:10px;margin-top:16px;flex-wrap:wrap}
button.btn{padding:8px 16px;border-radius:6px;border:1px solid var(--border);background:var(--surface);color:var(--text);font:inherit;cursor:pointer}
button.btn.primary{background:var(--accent);border-color:var(--accent);color:var(--accent-text)}
button.btn:disabled{opacity:.5;cursor:not-allowed}
.note{color:var(--muted);font-size:13px;margin:0}
pre{flex:1;min-height:260px;margin:0;background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:14px;overflow:auto;font:13px/1.5 ui-monospace,"DejaVu Sans Mono",monospace;white-space:pre-wrap;word-break:break-word}
.warn{color:var(--text);border-left:3px solid var(--accent);padding-left:10px}
@media (max-width:760px){body{grid-template-columns:1fr}aside{border-right:0;border-bottom:1px solid var(--border)}}
</style></head>
<body>
<aside><h1>ScanIT</h1><div id="tools"></div></aside>
<main>
  <div><h2 id="title"></h2><p class="desc" id="desc"></p></div>
  <div class="panel">
    <div class="form" id="form"></div>
    <div class="row">
      <button class="btn primary" id="run">Run scan</button>
      <button class="btn" id="stop" disabled>Stop</button>
      <button class="btn" id="clear">Clear output</button>
      <button class="btn" id="copy">Copy output</button>
    </div>
  </div>
  <pre id="out">Output appears here.</pre>
</main>
<script>
const TOKEN="__TOKEN__";
const $=s=>document.querySelector(s);
const FIELDS={
  target:{label:"Target",type:"text",ph:"192.168.1.0/24"},
  ports:{label:"Ports",type:"text",ph:"80,443",val:"80,443"},
  iface:{label:"Interface",type:"select"},
  rate:{label:"Packets per second (100 to 10000)",type:"number",val:1000},
  duration:{label:"Listen time in seconds",type:"number",val:30}
};
let data={tools:[],networks:[],ifaces:[]}, cur=null, mode=null, touchedTarget=false;

const api=(path,body)=>fetch(path,{method:"POST",headers:{"X-Token":TOKEN,"Content-Type":"application/json"},body:JSON.stringify(body||{})});

async function init(){
  const r=await fetch("/api/tools",{headers:{"X-Token":TOKEN}});
  data=await r.json();
  const box=$("#tools");
  data.tools.forEach(t=>{
    const b=document.createElement("button");
    b.className="tool";b.dataset.id=t.id;
    b.innerHTML=`${t.name}<small>${t.installed?"Installed":"Not installed"}</small>`;
    b.onclick=()=>pick(t.id);
    box.appendChild(b);
  });
  pick(data.tools[0].id);
}

function pick(id){
  cur=data.tools.find(t=>t.id===id);
  mode=cur.modes[0].id;
  document.querySelectorAll(".tool").forEach(b=>b.classList.toggle("active",b.dataset.id===id));
  $("#title").textContent=cur.name;
  $("#desc").textContent=cur.desc+(cur.installed?"":" Not installed: install the "+cur.bin+" package to enable it.");
  touchedTarget=false;
  renderForm();
}

function renderForm(){
  const m=cur.modes.find(x=>x.id===mode);
  const f=$("#form");f.innerHTML="";
  if(cur.modes.length>1){
    f.appendChild(field("mode","Mode","select",cur.modes.map(x=>[x.id,x.label]),mode));
    $("#mode").onchange=e=>{mode=e.target.value;renderForm()};
  }
  m.fields.forEach(k=>{
    const d=FIELDS[k];
    if(d.type==="select"){
      const opts=data.ifaces.map(n=>[n,n]);
      f.appendChild(field(k,d.label,"select",opts,opts[0]&&opts[0][0]));
      $("#iface").onchange=prefillTarget;
    }else{
      f.appendChild(field(k,d.label,d.type,null,d.val||"",d.ph));
    }
  });
  if($("#target")){$("#target").oninput=()=>touchedTarget=true;prefillTarget()}
  $("#run").disabled=!cur.installed;
}

function field(id,label,type,opts,val,ph){
  const w=document.createElement("div");
  const l=document.createElement("label");l.htmlFor=id;l.textContent=label;w.appendChild(l);
  let el;
  if(type==="select"){
    el=document.createElement("select");
    opts.forEach(([v,t])=>{const o=document.createElement("option");o.value=v;o.textContent=t;el.appendChild(o)});
    if(val)el.value=val;
  }else{
    el=document.createElement("input");el.type=type;el.value=val||"";if(ph)el.placeholder=ph;
  }
  el.id=id;w.appendChild(el);return w;
}

function prefillTarget(){
  const t=$("#target"),i=$("#iface");
  if(!t||touchedTarget)return;
  const name=i?i.value:(data.networks[0]||{}).name;
  const n=data.networks.find(x=>x.name===name);
  if(n)t.value=n.cidr;
}

async function run(){
  const out=$("#out"),body={tool:cur.id,mode};
  ["target","ports","iface","rate","duration"].forEach(k=>{const e=$("#"+k);if(e)body[k]=e.value});
  out.textContent="";$("#run").disabled=true;$("#stop").disabled=false;
  try{
    const res=await api("/api/run",body);
    if(!res.ok){const j=await res.json();out.textContent=j.error||"Request failed.";return}
    const rd=res.body.getReader(),dec=new TextDecoder();
    for(;;){
      const {done,value}=await rd.read();if(done)break;
      out.textContent+=dec.decode(value,{stream:true});
      out.scrollTop=out.scrollHeight;
    }
  }catch(e){out.textContent+="\nConnection error: "+e.message}
  finally{$("#run").disabled=!cur.installed;$("#stop").disabled=true}
}

$("#run").onclick=run;
$("#stop").onclick=()=>api("/api/stop");
$("#clear").onclick=()=>{$("#out").textContent=""};
$("#copy").onclick=async()=>{
  try{await navigator.clipboard.writeText($("#out").textContent)}
  catch(e){const r=document.createRange();r.selectNodeContents($("#out"));const s=getSelection();s.removeAllRanges();s.addRange(r)}
};
init();
</script></body></html>
"""


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main():
    port = free_port()
    threading.Thread(
        target=lambda: app.run(host="127.0.0.1", port=port, debug=False, use_reloader=False, threaded=True),
        daemon=True,
    ).start()
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            break
        except OSError:
            time.sleep(0.1)
    url = f"http://127.0.0.1:{port}/"
    try:
        import webview
    except ImportError:
        print(f"pywebview not found (sudo pacman -S python-pywebview). Opening browser: {url}")
        webbrowser.open(url)
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            sys.exit(0)
    webview.create_window("ScanIT", url, width=1200, height=780, min_size=(820, 560))
    webview.start(gui="gtk")


if __name__ == "__main__":
    main()
